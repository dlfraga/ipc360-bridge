#!/usr/bin/env python3
"""Windows service process for the IPC360 RTSP bridge.

NSSM runs this file. It starts MediaMTX, then one pw_bridge.py child.
That child spawns three ffmpeg publishers (center, right, and left), so
Windows never hosts a video pipe. If any publisher exits, the bridge
exits and this supervisor starts the bridge again, which starts all three
publishers together. ONVIF PTZ stays inside pw_bridge.py, profile lens0
only (the center lens, which tracks). No second process is started for pan.

The account email, camera device id, and password are read from
windows/ipc360.ini, under [account] as email, device_id, and password.
They are placed only in the environment of the pw_bridge.py child. The
password is not logged and none of the three is passed on a command
line. The bridge strips them before starting ffmpeg.
"""

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

WIN = Path(__file__).resolve().parent
ROOT = WIN.parent
BIN = WIN / "bin"
LOGS = WIN / "logs"
ACCOUNT_FILE = WIN / "ipc360.ini"
RTSP_BASE = "rtsp://127.0.0.1:8554"
# ffmpeg -r for each publisher. The 5 Dec capture's median frame gap is
# about 70 ms (~14 fps) on center, right, and left while video is flowing.
# None of those lenses is a 2 fps keyframe stream. 15 is the stamp already
# used for the center lens, and the other two match it.
# path, fps, view
PUBLISHERS = (
    ("lens0", "15", "center"),
    ("lens1", "15", "right"),
    ("lens2", "15", "left"),
)

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200

_HANDLER_REF = None


class ConfigError(Exception):
    """A problem the operator has to fix. The service should stay stopped."""


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line, file=sys.stderr, flush=True)
    try:
        LOGS.mkdir(parents=True, exist_ok=True)
        path = LOGS / "supervisor.log"
        if path.exists() and path.stat().st_size > 10 * 1024 * 1024:
            backup = path.with_name("supervisor.log.1")
            if backup.exists():
                backup.unlink()
            path.replace(backup)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


class AppendLog:
    """Append-only child log. Rotated only while this process holds the handle."""

    def __init__(self, path, limit=10 * 1024 * 1024):
        self.path = path
        self.limit = limit
        self.handle = None
        self.reopen()

    def reopen(self):
        if self.handle is not None:
            try:
                self.handle.close()
            except OSError:
                pass
            self.handle = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self.path.exists() and self.path.stat().st_size > self.limit:
                backup = self.path.with_name(self.path.name + ".1")
                if backup.exists():
                    backup.unlink()
                self.path.replace(backup)
        except OSError:
            pass
        self.handle = open(self.path, "ab", buffering=0)

    def reopen_if_big(self):
        try:
            if self.path.exists() and self.path.stat().st_size > self.limit:
                self.reopen()
        except OSError:
            pass

    def close(self):
        if self.handle is None:
            return
        try:
            self.handle.close()
        except OSError:
            pass
        self.handle = None


def note(logf, text):
    line = "\r\n{0} {1}\r\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), text)
    try:
        logf.handle.write(line.encode("ascii", "replace"))
    except OSError:
        pass


def read_account_text(path):
    if not path.is_file():
        raise ConfigError("account file is missing: {0}".format(path))
    try:
        raw = path.read_bytes()
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise ConfigError("cannot read account file: {0}".format(detail))
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        try:
            return raw.decode("utf-16")
        except UnicodeError:
            raise ConfigError("account file is not valid UTF-16 text")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeError:
        raise ConfigError("account file is not valid UTF-8 text")


def parse_account(text):
    """Read [account] email, device_id, and password.

    The password is the text after the first '=' on its line, unchanged.
    Nothing returned here is written to the log by this function.
    """
    email = None
    device_id = None
    password = None
    in_account = False
    found = False
    # Match the installer's line breaks. splitlines() also cuts on
    # vertical tab and a few Unicode separators, which would change a password.
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_account = stripped[1:-1].strip().lower() == "account"
            if in_account:
                found = True
            continue
        if not in_account:
            continue
        if "=" not in line:
            raise ConfigError("account file has a line without a value")
        key, value = line.split("=", 1)
        key = key.strip().lower()
        if key == "email":
            email = value.strip()
        elif key == "device_id":
            device_id = value.strip()
        elif key == "password":
            password = value
    if not found:
        raise ConfigError("account file is missing [account]")
    if email is None:
        raise ConfigError("account file is missing email")
    if email == "" or "@" not in email or any(ch.isspace() for ch in email):
        raise ConfigError("account file email is empty or not an email address")
    if device_id is None:
        raise ConfigError("account file is missing device_id")
    try:
        number = int(device_id, 10)
    except ValueError:
        number = None
    if (
        number is None
        or device_id != str(number)
        or number < 1
        or number > 0xFFFFFFFF
    ):
        raise ConfigError(
            "account file device_id must be a positive 32-bit integer"
        )
    if password is None:
        raise ConfigError("account file is missing password")
    if password == "":
        raise ConfigError("account file password is empty")
    return email, str(number), password


def read_account(path):
    return parse_account(read_account_text(path))


def require_tree():
    needed = [
        BIN / "mediamtx.exe",
        BIN / "ffmpeg.exe",
        ROOT / "pw_bridge.py",
        ROOT / "mediamtx.yml",
    ]
    missing = [str(path) for path in needed if not path.is_file()]
    if missing:
        raise ConfigError("missing required file: " + "; ".join(missing))


def bridge_command():
    """One bridge process. It runs ffmpeg -r <fps> for each lens itself."""
    cmd = [
        sys.executable,
        "-u",
        str(ROOT / "pw_bridge.py"),
        "--seconds",
        "0",
        "--publish",
        "--ffmpeg",
        str(BIN / "ffmpeg.exe"),
        "--rtsp-base",
        RTSP_BASE,
        "--ffmpeg-log",
        str(LOGS / "ffmpeg.log"),
    ]
    for name, fps, _view in PUBLISHERS:
        cmd.extend(["--rate", "{0}={1}".format(name, fps)])
    return cmd


def mediamtx_command():
    return [str(BIN / "mediamtx.exe"), str(ROOT / "mediamtx.yml")]


def base_env():
    env = os.environ.copy()
    for name in ("IPC360_EMAIL", "IPC360_DEVICE_ID", "IPC360_PASSWORD"):
        env.pop(name, None)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def spawn(cmd, **kwargs):
    if os.name == "nt":
        flags = kwargs.get("creationflags", 0)
        kwargs["creationflags"] = flags | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    else:
        kwargs.pop("creationflags", None)
    return subprocess.Popen(cmd, **kwargs)


def terminate(proc, name):
    if proc is None or proc.poll() is not None:
        return
    log("stopping {0} pid {1}".format(name, proc.pid))
    if os.name == "nt":
        completed = subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        proc.terminate()
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            log("{0} pid {1} did not exit".format(name, proc.pid))


def stop_bridge(bridge):
    """Stop the bridge. taskkill /T also stops its three ffmpeg publishers."""
    terminate(bridge, "bridge")


def start_mediamtx(logf):
    return spawn(
        mediamtx_command(),
        stdin=subprocess.DEVNULL,
        stdout=logf.handle,
        stderr=subprocess.STDOUT,
        env=base_env(),
        cwd=str(LOGS),
    )


def start_bridge(email, device_id, password, bridge_log):
    env = base_env()
    env["IPC360_EMAIL"] = email
    env["IPC360_DEVICE_ID"] = device_id
    env["IPC360_PASSWORD"] = password
    return spawn(
        bridge_command(),
        stdin=subprocess.DEVNULL,
        stdout=bridge_log.handle,
        stderr=subprocess.STDOUT,
        env=env,
        cwd=str(LOGS),
    )


def wait_until_listening(stop_event, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if stop_event.is_set():
            return False
        try:
            with socket.create_connection(("127.0.0.1", 8554), timeout=1):
                return True
        except OSError:
            if stop_event.wait(0.4):
                return False
    return False


def exit_text(proc):
    if proc is None:
        return "none"
    code = proc.poll()
    if code is None:
        return "running"
    return str(code)


def install_stop_handler(stop_event):
    global _HANDLER_REF

    def on_signal(signum, frame):
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
        if sig is None:
            continue
        try:
            signal.signal(sig, on_signal)
        except (OSError, ValueError):
            pass

    if os.name != "nt":
        return

    import ctypes
    from ctypes import wintypes

    handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

    def handler(ctrl_type):
        # CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN.
        if ctrl_type in (0, 1, 2, 5, 6):
            stop_event.set()
            return True
        return False

    _HANDLER_REF = handler_type(handler)
    if not ctypes.windll.kernel32.SetConsoleCtrlHandler(_HANDLER_REF, True):
        log("could not install the console stop handler")


def supervise(stop_event):
    require_tree()
    email, device_id, password = read_account(ACCOUNT_FILE)
    log("IPC360 bridge supervisor starting")
    log("python " + sys.executable)
    for name, fps, view in PUBLISHERS:
        log("publishing {0}/{1} ({2}) -r {3}".format(RTSP_BASE, name, view, fps))
    log("ONVIF PTZ profile lens0 only (center)")

    mtx = None
    bridge = None
    mtx_log = None
    bridge_log = None
    recent = []
    pipeline_failures = 0

    def backoff():
        now = time.time()
        recent.append(now)
        del recent[:-8]
        kept = [stamp for stamp in recent if now - stamp < 120]
        recent[:] = kept
        if len(recent) >= 6:
            return 30
        if len(recent) >= 3:
            return 10
        return 3

    try:
        mtx_log = AppendLog(LOGS / "mediamtx.log")
        bridge_log = AppendLog(LOGS / "bridge.log")
        while not stop_event.is_set():
            if mtx is None or mtx.poll() is not None:
                if mtx is not None and mtx.poll() is not None:
                    log("mediamtx exited ({0})".format(mtx.returncode))
                stop_bridge(bridge)
                bridge = None
                mtx_log.reopen_if_big()
                note(mtx_log, "starting mediamtx")
                mtx = start_mediamtx(mtx_log)
                if not wait_until_listening(stop_event, 20) or mtx.poll() is not None:
                    if mtx.poll() is not None:
                        log("mediamtx exited while opening TCP 8554 ({0})".format(mtx.returncode))
                    else:
                        log("MediaMTX did not open TCP 8554")
                    terminate(mtx, "mediamtx")
                    mtx = None
                    if stop_event.wait(backoff()):
                        break
                    continue
                log("MediaMTX is listening on :8554")
                if stop_event.wait(0.5):
                    break

            bridge_log.reopen_if_big()
            note(bridge_log, "starting pw_bridge.py (lens0 lens1 lens2)")
            try:
                bridge = start_bridge(email, device_id, password, bridge_log)
            except OSError as exc:
                detail = exc.strerror or str(exc)
                log("could not start the bridge: {0}".format(detail))
                bridge = None
                if stop_event.wait(backoff()):
                    break
                continue
            started = time.time()
            log("bridge started; publishers lens0, lens1, and lens2 restart with it")
            reason = None
            while not stop_event.is_set():
                if mtx.poll() is not None:
                    reason = "mediamtx"
                    break
                if bridge.poll() is not None:
                    reason = "bridge"
                    break
                if stop_event.wait(1.0):
                    break
            if stop_event.is_set():
                break
            log(
                "{0} stopped (bridge={1} mediamtx={2}); restarting lens0, lens1, and lens2".format(
                    reason,
                    exit_text(bridge),
                    exit_text(mtx),
                )
            )
            stop_bridge(bridge)
            bridge = None
            if mtx.poll() is not None:
                terminate(mtx, "mediamtx")
                mtx = None
                pipeline_failures = 0
            elif time.time() - started < 20:
                pipeline_failures += 1
                if pipeline_failures >= 3:
                    log("republish failed three times, restarting MediaMTX")
                    terminate(mtx, "mediamtx")
                    mtx = None
                    pipeline_failures = 0
            else:
                pipeline_failures = 0
            if stop_event.wait(backoff()):
                break
    finally:
        log("service stopping")
        stop_bridge(bridge)
        terminate(mtx, "mediamtx")
        for item in (mtx_log, bridge_log):
            if item is not None:
                item.close()
        log("service stopped")
    return 0


def main():
    stop_event = threading.Event()
    install_stop_handler(stop_event)
    try:
        return supervise(stop_event)
    except ConfigError as exc:
        log(str(exc))
        return 2
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        log("supervisor error: {0}: {1}".format(type(exc).__name__, exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())

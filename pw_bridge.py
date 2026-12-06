#!/usr/bin/env python3
"""Log in to an IPC360 / Puwell cloud camera and write Annex-B H.264.

The phone app does not use RTSP. This speaks the same TCP login and UDP
media protocol: sp.ipc365.com:19000, the control server returned at login,
then the UDP relay from command 0x4f4e. Video packets are command 0x9c45.

The account email, camera device id, and password come from the
environment variables IPC360_EMAIL, IPC360_DEVICE_ID, and
IPC360_PASSWORD. `--email` and `--device-id` override the first two
for one run. The password is never written to disk by this program.

Three lenses share one UDP flow. An IDR names its lens with SEI byte 17:
0x00 center (the tracking lens), 0x40 right, 0x80 left. P-frames are not
marked, so they are matched back by H.264 frame_num. `--publish` writes
each lens to its own ffmpeg RTSP publisher (lens0, lens1, lens2). `-o`
still writes one lens, the center lens unless `--lens` says otherwise.
"""

import argparse
import hashlib
import os
import queue
import random
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAGIC = b"\xcc\xdd\xee\xff"
LOGIN_HOST = "sp.ipc365.com"
LOGIN_PORT = 19000
APP_CODE = 165

CMD_NONCE = 0x272E
CMD_LOGIN = 0x2788
CMD_BIND = 0x277C
CMD_SIGNIN = 0x4EE8
CMD_CHANNEL = 0x4EEA
CMD_RELAY_REQ = 0x4F4D
CMD_RELAY = 0x4F4E
CMD_WRAP = 0x4FAE
CMD_PLAY = 0x4F5D
CMD_TCP_PING = 0x0001
CMD_UDP_PUNCH = 0x9C5F
CMD_UDP_PUNCH_ACK = 0x9C60
CMD_UDP_SUB = 0x9C64
CMD_UDP_SUB_ACK = 0x9C65
CMD_UDP_PING = 0x0011
CMD_MEDIA = 0x9C45
# Phone PTZ. Not ONVIF on the camera. See LensDemux / OnvifPtz below.
CMD_PTZ = 0x4F77
# Full-deflection values the phone sends for one press. ONVIF positive X
# (right) is sent as +APP_PAN. ONVIF negative X (left) is sent as -APP_PAN.
APP_PAN = 360
APP_TILT = 180
PTZ_MOVE = 1
PTZ_STOP = 0x0C
PTZ_HOME = 0

FLAG_OTHER = 0x10003
# First word of the relay request in the capture. The app sends this ahead
# of the device id; the server answers 0x4f4e either way we have observed.
RELAY_MARK = 0x00014252

CONNECT_TIMEOUT = 12
IO_TIMEOUT = 12
# A quiet relay used to leave this process in the read loop forever. MediaMTX
# then drops the idle RTSP publisher and Blue Iris gets 404, while the
# supervisor still sees the bridge running. Re-open the session instead.
RELAY_SILENCE = 12.0
RELAY_FIRST_VIDEO = 20.0
# MediaMTX RTSP port. ONVIF GetStreamUri points Blue Iris here.
RTSP_PORT = 8554
# Size the camera sends once 0x4fb2 has been sent. See README.
STREAM_WIDTH = 1920
STREAM_HEIGHT = 1080
# token, display name, PTZ. Only the center lens (lens0) moves.
ONVIF_PROFILES = (
    ("lens0", "Center", True),
    ("lens1", "Right", False),
    ("lens2", "Left", False),
)


class RelayDropped(Exception):
    """The media relay stopped sending video. The caller signs in again."""


# Same socket the relay will answer on. A NAT that rewrites the source port
# only forwards media sent to the port these servers observe.
STUN_SERVERS = (
    ("stun.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
)


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def pack_msg(cmd, token, payload, flags=0):
    total = 20 + len(payload)
    return MAGIC + struct.pack("<IIII", cmd, token, total, flags) + payload


def cstr(buf, limit=256):
    raw = buf[:limit]
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    return raw.decode("ascii", "replace")


def brief(pkt):
    """Short description that drops long strings (tokens, digests)."""
    if len(pkt) < 20:
        return pkt.hex()
    cmd = int.from_bytes(pkt[4:8], "little")
    payload = pkt[20:]
    words = [
        int.from_bytes(payload[i : i + 4], "little")
        for i in range(0, min(len(payload) - (len(payload) % 4), 32), 4)
    ]
    strings = []
    cur = bytearray()
    for b in payload:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= 4:
                text = cur.decode("ascii")
                strings.append(text if len(text) < 24 else f"<str {len(text)}>")
            cur = bytearray()
    if len(cur) >= 4:
        text = cur.decode("ascii")
        strings.append(text if len(text) < 24 else f"<str {len(text)}>")
    return (
        f"cmd=0x{cmd:04x} len={len(pkt)} "
        f"words={[hex(w) for w in words]} strings={strings}"
    )


class Reader:
    """Background TCP reader. Send stays on the caller, under send_lock."""

    def __init__(self, sock):
        self.sock = sock
        self.send_lock = threading.Lock()
        self.q = queue.Queue()
        self.dead = False
        self._th = threading.Thread(target=self._run, name="tcp-read", daemon=True)
        self._th.start()

    def send(self, cmd, token, payload, flags=0):
        data = pack_msg(cmd, token, payload, flags)
        with self.send_lock:
            self.sock.sendall(data)

    def _run(self):
        buf = b""
        self.sock.settimeout(1.0)
        try:
            while True:
                try:
                    chunk = self.sock.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while True:
                    if len(buf) < 4:
                        break
                    if buf[:4] != MAGIC:
                        nxt = buf.find(MAGIC, 1)
                        buf = b"" if nxt < 0 else buf[nxt:]
                        continue
                    if len(buf) < 20:
                        break
                    total = int.from_bytes(buf[12:16], "little")
                    if total < 20 or total > 2_000_000:
                        buf = buf[1:]
                        continue
                    if len(buf) < total:
                        break
                    self.q.put(buf[:total])
                    buf = buf[total:]
        finally:
            self.dead = True
            self.q.put(None)

    def wait(self, predicate, timeout):
        deadline = time.time() + timeout
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return None
            try:
                pkt = self.q.get(timeout=min(remain, 1.0))
            except queue.Empty:
                if self.dead:
                    return None
                continue
            if pkt is None:
                return None
            if predicate(pkt):
                return pkt


def recv_one(sock, timeout):
    sock.settimeout(timeout)
    buf = b""
    while True:
        if len(buf) >= 20 and buf[:4] == MAGIC:
            total = int.from_bytes(buf[12:16], "little")
            if 20 <= total <= 2_000_000 and len(buf) >= total:
                return buf[:total], buf[total:]
            if total < 20 or total > 2_000_000:
                buf = buf[1:]
                continue
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            return None, buf
        if not chunk:
            return None, buf
        buf += chunk


def connect(host, port):
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    last = None
    for fam, typ, proto, _, addr in infos:
        s = socket.socket(fam, typ, proto)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(CONNECT_TIMEOUT)
        try:
            s.connect(addr)
            return s
        except OSError as exc:
            last = exc
            s.close()
    raise OSError(f"connect {host}:{port} failed: {last}")


def password_digest(password, nonce):
    """MD5( lowercase-hex(MD5(password)) + nonce ).

    Checked against the digest in the sample capture. The nonce is the
    string from command 0x272e, without a trailing NUL.
    """
    inner = hashlib.md5(password.encode("utf-8")).hexdigest()
    return hashlib.md5((inner + nonce).encode("utf-8")).hexdigest()


def fixed_str(text, size):
    raw = text.encode("ascii")
    if len(raw) >= size:
        raise ValueError(f"field does not fit in {size} bytes")
    return raw.ljust(size, b"\x00")


def login(email, password, client_token):
    log(f"login tcp {LOGIN_HOST}:{LOGIN_PORT}")
    sock = connect(LOGIN_HOST, LOGIN_PORT)
    try:
        email_field = fixed_str(email, 64)
        sock.sendall(pack_msg(CMD_NONCE, client_token, email_field + struct.pack("<H", 1)))
        pkt, pending = recv_one(sock, IO_TIMEOUT)
        if pkt is None:
            raise TimeoutError(f"no nonce reply, buffered {pending[:64].hex()}")
        if int.from_bytes(pkt[4:8], "little") != CMD_NONCE:
            raise RuntimeError(f"unexpected nonce reply {brief(pkt)}")
        nonce = cstr(pkt[20:], 64)
        if not nonce:
            raise RuntimeError(f"empty nonce {brief(pkt)}")
        log(f"nonce received ({len(nonce)} bytes)")
        digest = password_digest(password, nonce)
        payload = email_field + fixed_str(digest, 64)
        payload += struct.pack("<HHI", 3, 1, APP_CODE)
        payload = payload.ljust(332, b"\x00")
        sock.sendall(pack_msg(CMD_LOGIN, client_token, payload))
        # The nonce reply and the login reply can share a read.
        pkt = None
        buf = pending
        sock.settimeout(IO_TIMEOUT)
        deadline = time.time() + IO_TIMEOUT
        while time.time() < deadline:
            if len(buf) >= 20 and buf[:4] == MAGIC:
                total = int.from_bytes(buf[12:16], "little")
                if 20 <= total <= 2_000_000 and len(buf) >= total:
                    pkt = buf[:total]
                    break
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        if pkt is None:
            raise TimeoutError("no login reply")
        if int.from_bytes(pkt[4:8], "little") != CMD_LOGIN or len(pkt) < 20 + 24:
            raise RuntimeError(f"login rejected {brief(pkt)}")
        body = pkt[20:]
        user_id, ip_le, port = struct.unpack_from("<III", body, 0)
        token = cstr(body[24:], 160)
        if user_id == 0 or not token or port == 0:
            raise RuntimeError(f"login rejected {brief(pkt)}")
        host = socket.inet_ntoa(struct.pack("<I", ip_le))
        login_ip = sock.getpeername()[0]
        log(f"login ok user={user_id} control={host}:{port}")
        return user_id, host, port, token, login_ip
    finally:
        sock.close()


def bind_device(user_id, device_id, session, client_token):
    log(f"bind device {device_id}")
    sock = connect(LOGIN_HOST, LOGIN_PORT)
    try:
        payload = struct.pack("<IIII", user_id, device_id, 1, 1)
        payload += fixed_str(session, 128)
        sock.sendall(pack_msg(CMD_BIND, client_token, payload))
        pkt, _ = recv_one(sock, IO_TIMEOUT)
        if pkt is None:
            raise TimeoutError("no bind reply")
        if int.from_bytes(pkt[4:8], "little") != CMD_BIND or len(pkt) < 28:
            raise RuntimeError(f"bind rejected {brief(pkt)}")
        dev, handle = struct.unpack_from("<II", pkt[20:], 0)
        log(f"bind ok device={dev} handle={handle}")
        if handle == 0:
            raise RuntimeError(f"bind returned a zero handle {brief(pkt)}")
        return handle
    finally:
        sock.close()


def be_port(port):
    """Port the way command 0x4f4d / 0x4f4e store it: big-endian u16, then 0."""
    return struct.pack(">H", port) + b"\x00\x00"


def ignore_udp_connreset(sock):
    """Windows reports ICMP unreachable as WinError 10053 or 10054.

    socket.ioctl rejects SIO_UDP_CONNRESET, so this calls WSAIoctl directly.
    A failure here must not stop the bridge. The read loop also ignores the
    error, because exiting kills ffmpeg and Blue Iris then gets 404.
    """
    if os.name != "nt":
        return
    try:
        import ctypes

        flag = ctypes.c_uint32(0)
        returned = ctypes.c_uint32(0)
        ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)
        ioctl = ws2.WSAIoctl
        ioctl.argtypes = [
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        ioctl.restype = ctypes.c_int
        failed = ioctl(
            sock.fileno(),
            0x9800000C,
            ctypes.byref(flag),
            ctypes.sizeof(flag),
            None,
            0,
            ctypes.byref(returned),
            None,
            None,
        )
        if failed:
            log(f"udp connreset ioctl failed ({ctypes.get_last_error()})")
    except Exception:
        return


def clear_udp_error(sock):
    """Drop one queued ICMP error so the next select() can block again."""
    try:
        sock.recvfrom(65535)
    except OSError:
        return


def parse_stun_mapped(data, tid):
    if len(data) < 20 or data[4:8] != b"\x21\x12\xa4\x42" or data[8:20] != tid:
        return None
    msg_len = int.from_bytes(data[2:4], "big")
    off = 20
    end = min(len(data), 20 + msg_len)
    while off + 4 <= end:
        attr, alen = struct.unpack_from(">HH", data, off)
        val = data[off + 4 : off + 4 + alen]
        off += 4 + ((alen + 3) & ~3)
        if attr not in (0x0001, 0x0020) or len(val) < 8 or val[1] != 0x01:
            continue
        port = int.from_bytes(val[2:4], "big")
        ipb = val[4:8]
        if attr == 0x0020:
            port ^= 0x2112
            ipb = bytes(b ^ m for b, m in zip(ipb, b"\x21\x12\xa4\x42"))
        if port == 0:
            continue
        return socket.inet_ntoa(ipb), port
    return None


def stun_mapped_port(sock):
    """Public UDP port of this socket, or None if no STUN server answers."""
    for host, port in STUN_SERVERS:
        try:
            addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        except OSError:
            continue
        tid = os.urandom(12)
        req = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + tid
        try:
            sock.sendto(req, addr)
        except OSError:
            continue
        sock.settimeout(1.5)
        try:
            deadline = time.time() + 1.5
            while time.time() < deadline:
                try:
                    data, _src = sock.recvfrom(2048)
                except socket.timeout:
                    break
                mapped = parse_stun_mapped(data, tid)
                if mapped:
                    return mapped
        finally:
            sock.settimeout(None)
    return None


def send_udsign(ctrl, token, device_id, user_id, handle):
    """Command 0x4fb2 the phone sends before it asks for video.

    mgr_udsign_get_bysharer builds 236 bytes: device, user, length 0xdc,
    inner command 0x15f9c, device, user, the bind handle, unix time, then
    zeros. Every full-HD capture sends this three times. The 0x4f5d play
    bodies (stream fields 0, 10, 20) are the same with or without it, and
    the camera stays on 640x360 when the packet is missing.
    """
    payload = struct.pack(
        "<IIIIIIII",
        device_id,
        user_id,
        0xDC,
        0x15F9C,
        device_id,
        user_id,
        handle,
        int(time.time()),
    )
    ctrl.send(0x4FB2, token, payload.ljust(236, b"\x00"))


def send_udsign_before_play(ctrl, token, device_id, user_id, handle):
    """Three 0x4fb2 packets, then the caller sends 0x4f5d.

    The first play in a session already did this. A later play that skips
    it leaves every lens on the low stream.
    """
    for _ in range(3):
        send_udsign(ctrl, token, device_id, user_id, handle)


def relay_request(device_id, channel, user_id, port, login_ip):
    """Command 0x4f4d the way the app sends it.

    The address in the middle is the login server, not the PC. The port is
    the one the relay sends media to: the public NAT port when the router
    rewrites the source port, otherwise the local port.
    """
    payload = struct.pack("<IIIIII", RELAY_MARK, device_id, channel, user_id, 0, 0)
    payload += be_port(port) + socket.inet_aton(login_ip) + be_port(port)
    payload += struct.pack("<II", 0, 0)
    return payload


def parse_relay(pkt):
    body = pkt[20:]
    if len(body) < 28:
        return None
    ip = socket.inet_ntoa(body[20:24])
    port = struct.unpack_from(">H", body, 24)[0]
    channel = struct.unpack_from("<I", body, 8)[0]
    if port == 0 or ip == "0.0.0.0":
        return None
    return ip, port, channel


class BitReader:
    def __init__(self, data):
        self.data = data
        self.bit = 0

    def u(self, n):
        v = 0
        for _ in range(n):
            if self.bit // 8 >= len(self.data):
                raise EOFError
            v = (v << 1) | ((self.data[self.bit // 8] >> (7 - (self.bit % 8))) & 1)
            self.bit += 1
        return v

    def ue(self):
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
            if zeros > 31:
                raise ValueError("exp-golomb")
        return (1 << zeros) - 1 + (self.u(zeros) if zeros else 0)


def rbsp(nal):
    out = bytearray()
    i = 0
    while i < len(nal):
        if i + 2 < len(nal) and nal[i] == 0 and nal[i + 1] == 0 and nal[i + 2] == 3:
            out += nal[i : i + 2]
            i += 3
        else:
            out.append(nal[i])
            i += 1
    return bytes(out)


def split_nals(blob):
    starts = []
    i = 0
    while True:
        j = blob.find(b"\x00\x00\x00\x01", i)
        if j < 0:
            break
        starts.append(j + 4)
        i = j + 4
    return [blob[a:b] for a, b in zip(starts, starts[1:] + [len(blob)])]


def is_idr(blob):
    return b"\x00\x00\x00\x01\x65" in blob


def sps_nal(blob):
    j = blob.find(b"\x00\x00\x00\x01\x67")
    if j < 0:
        return None
    k = blob.find(b"\x00\x00\x00\x01", j + 4)
    return blob[j + 4 : k if k > 0 else j + 64]


def frame_num_bits(sps):
    """log2_max_frame_num_minus4 + 4, from the SPS. This camera uses 8."""
    try:
        br = BitReader(rbsp(sps)[1:])
        profile = br.u(8)
        br.u(8)
        br.u(8)
        br.ue()
        if profile in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
            chroma = br.ue()
            if chroma == 3:
                br.u(1)
            br.ue()
            br.ue()
            br.u(1)
            if br.u(1):
                return 8
        return br.ue() + 4
    except (EOFError, ValueError, IndexError):
        return 8


def slice_frame_num(blob, nbits):
    for nal in split_nals(blob):
        if (nal[0] & 0x1F) not in (1, 5):
            continue
        try:
            br = BitReader(rbsp(nal)[1:])
            br.ue()
            br.ue()
            br.ue()
            return br.u(nbits)
        except (EOFError, ValueError, IndexError):
            return None
    return None


def idr_lens(blob):
    """Lens id from an IDR SEI. 0x00 is the center lens, 0x40 the right, 0x80 the left.

    P-frames carry a short SEI that does not contain this byte. Reading it
    there returns 0 and would pull every lens into the center stream.
    """
    for nal in split_nals(blob):
        if (nal[0] & 0x1F) == 6 and len(nal) > 17 and nal[2] == 0xC0:
            return nal[17]
    return None


# SEI marker, RTSP path, view, default ffmpeg -r.
# On the 5 Dec capture the median gap is about 70 ms (~14 fps) on every
# lens while video is flowing. 15 is the stamp already used for the center lens.
# Right and left are the same kind of stream, not 2 fps keyframe stills.
LENSES = (
    (0x00, "lens0", "center", "15"),
    (0x40, "lens1", "right", "15"),
    (0x80, "lens2", "left", "15"),
)
LENS_INFO = {marker: (name, view, fps) for marker, name, view, fps in LENSES}


def stream_summary(asm):
    parts = []
    for marker, st in sorted(asm.stream.items()):
        name, view, _fps = LENS_INFO.get(marker, (hex(marker), "", ""))
        parts.append(
            f"{name} {view} frames={st['frames']} idrs={st['idrs']} bytes={st['bytes']}"
        )
    return " ".join(parts)


class LensDemux:
    """Reassemble 0x9c45 and write Annex-B for one or more lenses.

    All three lenses share the flow, including packets flagged 0x10003.
    An IDR names its lens. A P-frame belongs to the lens whose frame_num
    it continues. Each configured lens is its own elementary stream, so a
    right slice is never spliced into the center view. A changed SPS is
    written only as part of the following IDR of that lens.
    """

    # Global frame numbers to hold so a reordered frame is still emitted
    # before a later one. About half a second at the combined frame rate.
    HOLDBACK = 24

    def __init__(self, out, lens=0x00, outputs=None):
        if outputs is None:
            outputs = {lens: out}
        self.outputs = outputs
        self.lens = lens
        self.parts = {}
        self.pending = {}
        self.chains = {}
        self.high = 0
        self.low_streak = 0
        self.fn_bits = 8
        self.bytes = 0
        self.frames = 0
        self.idrs = 0
        self.skipped = 0
        self.unmatched = 0
        self.video_pkts = 0
        self.lenses = {}
        self.tick = 0
        self.stream = {
            marker: {
                "last_sps": None,
                "need_idr": True,
                "bytes": 0,
                "frames": 0,
                "idrs": 0,
            }
            for marker in outputs
        }

    def feed(self, pkt):
        if len(pkt) < 48 or pkt[:4] != MAGIC:
            return
        if int.from_bytes(pkt[4:8], "little") != CMD_MEDIA:
            return
        flags = int.from_bytes(pkt[28:32], "little")
        frame = int.from_bytes(pkt[32:36], "little")
        hint = int.from_bytes(pkt[40:44], "little")
        plen = int.from_bytes(pkt[44:48], "little")
        if flags not in (0x10000, 0x10001, FLAG_OTHER):
            return
        payload = pkt[48 : 48 + plen]
        # A new relay starts its frame counter over. One stray datagram
        # from the previous relay must not do that, and must not move the
        # high-water mark either.
        if self.high and frame > self.high + 5000:
            return
        if self.high and frame + 1000 < self.high:
            self.low_streak += 1
            if self.low_streak < 40:
                return
            self._flush_pending()
            self.chains.clear()
            self.pending.clear()
            self.parts.clear()
            for st in self.stream.values():
                st["need_idr"] = True
                st["last_sps"] = None
            self.high = 0
            self.low_streak = 0
        else:
            self.low_streak = 0
        self.high = max(self.high, frame)
        self.video_pkts += 1
        count = (hint >> 16) & 0xFF
        index = hint & 0xFFFF
        if count <= 0:
            count = 1
        slot = self.parts.setdefault(frame, {})
        slot[index] = payload
        slot["count"] = max(slot.get("count", 1), count)
        if all(i in slot for i in range(slot["count"])):
            self._finish(frame)
        self._pump()

    def _finish(self, frame):
        slot = self.parts.pop(frame, None)
        if not slot or 0 not in slot:
            return
        indexes = sorted(i for i in slot if isinstance(i, int))
        blob = b"".join(slot[i] for i in indexes)
        if b"\x00\x00\x00\x01" not in blob:
            return
        self.tick += 1
        lens = self._assign(blob)
        if lens is None or lens not in self.outputs:
            self.skipped += 1
            return
        self.pending[frame] = (lens, blob)
        if is_idr(blob):
            self.idrs += 1
            self.stream[lens]["idrs"] += 1

    def _assign(self, blob):
        sps = sps_nal(blob)
        if sps is not None:
            self.fn_bits = frame_num_bits(sps) or 8
        if is_idr(blob):
            lens = idr_lens(blob)
            if lens is None:
                return None
            self.lenses[lens] = self.lenses.get(lens, 0) + 1
            self.chains[lens] = {"expect": 1, "tick": self.tick}
            return lens
        fn = slice_frame_num(blob, self.fn_bits)
        if fn is None:
            return None
        exact = [lens for lens, state in self.chains.items() if state["expect"] == fn]
        if len(exact) == 1:
            lens = exact[0]
        elif len(exact) > 1:
            # Two fixed lenses stay in lockstep. The one that has been
            # waiting longer owns this frame_num; the other takes the copy.
            lens = min(exact, key=lambda item: self.chains[item]["tick"])
        else:
            near = [
                item
                for item, state in self.chains.items()
                if (fn - state["expect"]) % 256 == 1
            ]
            if len(near) != 1:
                self.unmatched += 1
                return None
            lens = near[0]
        self.chains[lens]["expect"] = (fn + 1) & 255
        self.chains[lens]["tick"] = self.tick
        return lens

    def _pump(self):
        ready = [frame for frame in self.pending if frame <= self.high - self.HOLDBACK]
        for frame in sorted(ready):
            self._write(self.pending.pop(frame))

    def _write(self, item):
        lens, blob = item
        st = self.stream[lens]
        out = self.outputs[lens]
        sps = sps_nal(blob)
        if sps is not None and sps != st["last_sps"]:
            if not is_idr(blob):
                st["need_idr"] = True
                return
            st["last_sps"] = sps
            st["need_idr"] = False
        if st["need_idr"]:
            if not is_idr(blob):
                return
            if sps is not None:
                st["last_sps"] = sps
            st["need_idr"] = False
        try:
            out.write(blob)
            out.flush()
        except OSError as exc:
            name = LENS_INFO.get(lens, (hex(lens),))[0]
            raise RuntimeError(f"output {name} closed: {exc}") from exc
        st["bytes"] += len(blob)
        st["frames"] += 1
        self.bytes += len(blob)
        self.frames += 1

    def _flush_pending(self):
        for frame in sorted(self.pending):
            self._write(self.pending[frame])
        self.pending.clear()

    def flush(self):
        for frame in list(self.parts):
            self._finish(frame)
        self.parts.clear()
        self._flush_pending()
        for out in self.outputs.values():
            try:
                out.flush()
            except OSError as exc:
                raise RuntimeError(f"output closed: {exc}") from exc


def onvif_speeds(x, y):
    """Map ONVIF velocity (-1..1) onto the phone's pan and tilt integers.

    ONVIF positive pan (X) is right and is sent as the phone's positive pan.
    ONVIF negative pan is left and is sent as negative pan. ONVIF positive
    tilt is up and is sent as the phone's positive y.
    """
    pan = int(round(float(x) * APP_PAN))
    tilt = int(round(float(y) * APP_TILT))
    pan = max(-APP_PAN, min(APP_PAN, pan))
    tilt = max(-APP_TILT, min(APP_TILT, tilt))
    return pan, tilt


class PtzLink:
    """Sends command 0x4f77 on the control connection already used for video."""

    def __init__(self, reader, token, device_id, user_id):
        self.reader = reader
        self.token = token
        self.device_id = device_id
        self.user_id = user_id
        self.lock = threading.Lock()
        self.move = None
        self.deadline = 0.0

    def send(self, action, pan, tilt):
        payload = struct.pack(
            "<IIiiiii",
            self.device_id,
            self.user_id,
            int(action),
            0,
            0,
            int(pan),
            int(tilt),
        )
        payload = payload.ljust(52, b"\x00")
        self.reader.send(CMD_PTZ, self.token, payload)

    def set_move(self, pan, tilt, hold=1.0):
        with self.lock:
            self.move = (pan, tilt)
            self.deadline = time.monotonic() + max(0.2, hold)
        try:
            self.send(PTZ_MOVE, pan, tilt)
        except OSError as exc:
            log(f"ptz send failed: {exc}")

    def stop(self):
        with self.lock:
            self.move = None
        try:
            self.send(PTZ_STOP, 0, 0)
        except OSError as exc:
            log(f"ptz stop failed: {exc}")

    def home(self):
        with self.lock:
            self.move = None
        try:
            self.send(PTZ_HOME, 0, 0)
        except OSError as exc:
            log(f"ptz home failed: {exc}")

    def repeat(self):
        with self.lock:
            move = self.move
            expired = move is not None and time.monotonic() > self.deadline
        if move is None:
            return
        if expired:
            self.stop()
            log("ptz stop")
            return
        try:
            self.send(PTZ_MOVE, move[0], move[1])
        except OSError:
            return


def _xml_local(tag):
    return tag.rsplit("}", 1)[-1]


def _soap(body, nsuri_extra=""):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
        'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
        'xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema"'
        f"{nsuri_extra}>"
        f"<s:Body>{body}</s:Body></s:Envelope>"
    )


def _ptz_config():
    space = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace"
    return (
        '<tt:Name>ptz0</tt:Name>'
        "<tt:UseCount>1</tt:UseCount>"
        "<tt:NodeToken>node0</tt:NodeToken>"
        f"<tt:DefaultContinuousPanTiltVelocitySpace>{space}</tt:DefaultContinuousPanTiltVelocitySpace>"
    )


def _lan_ipv4():
    """Address a client on the Windows host can use to reach this WSL box."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def _http_host_name(host_header, fallback):
    """Hostname the ONVIF client connected to, without the HTTP port."""
    host = (host_header or "").split(",")[0].strip()
    if host.startswith("["):
        end = host.find("]")
        name = host[1:end] if end > 1 else ""
    elif host.count(":") == 1:
        name = host.rsplit(":", 1)[0]
    else:
        name = host
    if name in ("", "0.0.0.0", "::"):
        return fallback
    return name


def _profile_xml(token, name, ptz):
    width, height = STREAM_WIDTH, STREAM_HEIGHT
    body = (
        f'<trt:Profiles token="{token}" fixed="true">'
        f"<tt:Name>{name}</tt:Name>"
        f'<tt:VideoSourceConfiguration token="vsrc_{token}">'
        f"<tt:Name>{token}</tt:Name><tt:UseCount>1</tt:UseCount>"
        f"<tt:SourceToken>vsrc_{token}</tt:SourceToken>"
        f'<tt:Bounds x="0" y="0" width="{width}" height="{height}"/>'
        "</tt:VideoSourceConfiguration>"
        f'<tt:VideoEncoderConfiguration token="venc_{token}">'
        f"<tt:Name>{token}</tt:Name><tt:UseCount>1</tt:UseCount>"
        "<tt:Encoding>H264</tt:Encoding>"
        f"<tt:Resolution><tt:Width>{width}</tt:Width><tt:Height>{height}</tt:Height></tt:Resolution>"
        "<tt:Quality>4</tt:Quality>"
        "<tt:RateControl><tt:FrameRateLimit>15</tt:FrameRateLimit>"
        "<tt:EncodingInterval>1</tt:EncodingInterval>"
        "<tt:BitrateLimit>2048</tt:BitrateLimit></tt:RateControl>"
        "<tt:H264><tt:GovLength>30</tt:GovLength><tt:H264Profile>High</tt:H264Profile></tt:H264>"
        "<tt:SessionTimeout>PT60S</tt:SessionTimeout>"
        "</tt:VideoEncoderConfiguration>"
    )
    if ptz:
        body += '<tt:PTZConfiguration token="ptz0">' + _ptz_config() + "</tt:PTZConfiguration>"
    return body + "</trt:Profiles>"


def _is_wsd_probe(data):
    text = data.decode("utf-8", "replace").lower()
    if "probematches" in text or "probe" not in text:
        return False
    if "networkvideotransmitter" in text:
        return True
    return "types" not in text


def _wsd_message_id(data):
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return "uuid:0"
    for el in root.iter():
        if _xml_local(el.tag) == "MessageID" and el.text:
            return el.text.strip()
    return "uuid:0"


def _probe_match(data, xaddr, device_id):
    relates = _wsd_message_id(data)
    mid = f"uuid:{uuid.uuid4()}"
    endpoint = str(uuid.uuid5(uuid.NAMESPACE_OID, f"ipc360-bridge-{device_id}"))
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        "<s:Header>"
        f"<a:MessageID>{mid}</a:MessageID>"
        f"<a:RelatesTo>{relates}</a:RelatesTo>"
        "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>"
        "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action>"
        "</s:Header><s:Body><d:ProbeMatches><d:ProbeMatch>"
        "<a:EndpointReference>"
        f"<a:Address>urn:uuid:{endpoint}</a:Address>"
        "</a:EndpointReference>"
        "<d:Types>dn:NetworkVideoTransmitter</d:Types>"
        "<d:Scopes>onvif://www.onvif.org/type/NetworkVideoTransmitter "
        "onvif://www.onvif.org/name/IPC360 "
        "onvif://www.onvif.org/hardware/PA40B5C0A</d:Scopes>"
        f"<d:XAddrs>{xaddr}</d:XAddrs>"
        "<d:MetadataVersion>1</d:MetadataVersion>"
        "</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
    )


class WsDiscovery:
    """UDP 3702 ProbeMatches so an ONVIF client can find this bridge.

    WSL2 does not deliver this multicast to the Windows host. A client on
    this machine can still probe 239.255.255.250:3702. Blue Iris on Windows
    adds the camera by the HTTP address instead.
    """

    def __init__(self, xaddr, device_id):
        self.xaddr = xaddr
        self.device_id = device_id
        self.stop = threading.Event()
        self.sock = None

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", 3702))
        except OSError as exc:
            log(f"ws-discovery bind failed: {exc}")
            sock.close()
            return
        membership = struct.pack(
            "4s4s", socket.inet_aton("239.255.255.250"), socket.inet_aton("0.0.0.0")
        )
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        except OSError as exc:
            log(f"ws-discovery multicast join failed: {exc}")
        sock.settimeout(1.0)
        self.sock = sock
        threading.Thread(target=self._run, name="ws-discovery", daemon=True).start()
        log(f"ws-discovery udp/3702 {self.xaddr}")

    def close(self):
        self.stop.set()
        sock = self.sock
        self.sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _run(self):
        sock = self.sock
        while sock is not None and not self.stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if not _is_wsd_probe(data):
                continue
            try:
                sock.sendto(_probe_match(data, self.xaddr, self.device_id).encode("utf-8"), addr)
            except OSError:
                break
            log(f"ws-discovery probe match to {addr[0]}:{addr[1]}")


class OnvifPtz:
    """ONVIF device, media, and PTZ for Blue Iris.

    GetProfiles and GetStreamUri advertise the three RTSP paths. PTZ still
    moves only lens0 (center, the tracking lens). lens1 (right) and lens2
    (left) are fixed.
    """

    def __init__(self, link, host, port, device_id):
        self.link = link
        self.host = host
        self.port = port
        self.device_id = device_id
        self.httpd = None
        self.discovery = None
        self.advertise_ip = "127.0.0.1"

    def start(self):
        self.advertise_ip = _lan_ipv4()
        handler = self._handler()
        self.httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, name="onvif", daemon=True).start()
        shown = self.advertise_ip if self.host in ("0.0.0.0", "") else self.host
        self.discovery = WsDiscovery(
            f"http://{shown}:{self.port}/onvif/device_service",
            self.device_id,
        )
        self.discovery.start()
        log(
            f"onvif http://{shown}:{self.port}/onvif/device_service "
            f"profiles lens0 lens1 lens2 bind {self.host}"
        )

    def close(self):
        if self.discovery is not None:
            self.discovery.close()
            self.discovery = None
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd = None

    def _handler(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length else b""
                shown = outer.advertise_ip if outer.host in ("0.0.0.0", "") else outer.host
                host = self.headers.get("Host") or f"{shown}:{outer.port}"
                action = self.headers.get("SOAPAction", "")
                try:
                    payload = outer.dispatch(raw, host, action)
                    status = 200
                except ET.ParseError:
                    payload = _soap("<s:Fault><s:Reason><s:Text>bad xml</s:Text></s:Reason></s:Fault>")
                    status = 500
                data = payload.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/soap+xml; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, fmt, *args):
                return

        return Handler

    def dispatch(self, raw, host, action):
        op = ""
        root = None
        if raw:
            root = ET.fromstring(raw)
            for el in root.iter():
                name = _xml_local(el.tag)
                if name == "Body":
                    for child in list(el):
                        op = _xml_local(child.tag)
                        break
                    break
        if not op and action:
            op = action.strip('"').rsplit("/", 1)[-1]
        base = f"http://{host}"
        return self._reply(op, root, base)

    def _reply(self, op, root, base):
        device = f"{base}/onvif/device_service"
        media = f"{base}/onvif/media_service"
        ptz = f"{base}/onvif/ptz_service"
        if op in ("GetSystemDateAndTime", ""):
            now = time.gmtime()
            return _soap(
                "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
                "<tt:DateTimeType>NTP</tt:DateTimeType>"
                "<tt:DaylightSavings>false</tt:DaylightSavings>"
                "<tt:TimeZone><tt:TZ>UTC0</tt:TZ></tt:TimeZone>"
                "<tt:UTCDateTime>"
                f"<tt:Time><tt:Hour>{now.tm_hour}</tt:Hour><tt:Minute>{now.tm_min}</tt:Minute>"
                f"<tt:Second>{now.tm_sec}</tt:Second></tt:Time>"
                f"<tt:Date><tt:Year>{now.tm_year}</tt:Year><tt:Month>{now.tm_mon}</tt:Month>"
                f"<tt:Day>{now.tm_mday}</tt:Day></tt:Date>"
                "</tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
            )
        if op == "GetCapabilities":
            return _soap(
                "<tds:GetCapabilitiesResponse><tds:Capabilities>"
                f"<tt:Device><tt:XAddr>{device}</tt:XAddr></tt:Device>"
                f"<tt:Media><tt:XAddr>{media}</tt:XAddr></tt:Media>"
                f"<tt:PTZ><tt:XAddr>{ptz}</tt:XAddr></tt:PTZ>"
                "</tds:Capabilities></tds:GetCapabilitiesResponse>"
            )
        if op == "GetServices":
            rows = []
            for ns, addr, major in (
                ("http://www.onvif.org/ver10/device/wsdl", device, 2),
                ("http://www.onvif.org/ver10/media/wsdl", media, 2),
                ("http://www.onvif.org/ver20/ptz/wsdl", ptz, 2),
            ):
                rows.append(
                    "<tds:Service>"
                    f"<tds:Namespace>{ns}</tds:Namespace>"
                    f"<tds:XAddr>{addr}</tds:XAddr>"
                    "<tds:Version>"
                    f"<tt:Major>{major}</tt:Major><tt:Minor>0</tt:Minor>"
                    "</tds:Version></tds:Service>"
                )
            return _soap("<tds:GetServicesResponse>" + "".join(rows) + "</tds:GetServicesResponse>")
        if op == "GetDeviceInformation":
            return _soap(
                "<tds:GetDeviceInformationResponse>"
                "<tds:Manufacturer>IPC360</tds:Manufacturer>"
                "<tds:Model>PA40B5C0A</tds:Model>"
                "<tds:FirmwareVersion>bridge</tds:FirmwareVersion>"
                f"<tds:SerialNumber>{self.device_id}</tds:SerialNumber>"
                "<tds:HardwareId>lens0</tds:HardwareId>"
                "</tds:GetDeviceInformationResponse>"
            )
        if op in ("GetProfiles", "GetProfile"):
            wanted = _profile_token(root) if op == "GetProfile" else ""
            rows = [
                _profile_xml(token, name, ptz)
                for token, name, ptz in ONVIF_PROFILES
                if not wanted or token == wanted
            ]
            if not rows:
                token, name, ptz = ONVIF_PROFILES[0]
                rows = [_profile_xml(token, name, ptz)]
            tag = "GetProfileResponse" if op == "GetProfile" else "GetProfilesResponse"
            return _soap(f"<trt:{tag}>" + "".join(rows) + f"</trt:{tag}>")
        if op == "GetStreamUri":
            token = _profile_token(root) or "lens0"
            known = {item[0] for item in ONVIF_PROFILES}
            if token not in known:
                token = "lens0"
            stream_host = _http_host_name(base.split("://", 1)[-1], self.advertise_ip)
            uri = f"rtsp://{stream_host}:{RTSP_PORT}/{token}"
            # RTP/RTSP/TCP: MediaMTX interleaves RTP on the RTSP TCP connection.
            return _soap(
                "<trt:GetStreamUriResponse><trt:MediaUri>"
                f"<tt:Uri>{uri}</tt:Uri>"
                "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>"
                "<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
                "<tt:Timeout>PT60S</tt:Timeout>"
                "</trt:MediaUri></trt:GetStreamUriResponse>"
            )
        if op in ("GetVideoSources",):
            rows = []
            for token, _name, _ptz in ONVIF_PROFILES:
                rows.append(
                    f'<trt:VideoSources token="vsrc_{token}">'
                    f"<tt:Resolution><tt:Width>{STREAM_WIDTH}</tt:Width>"
                    f"<tt:Height>{STREAM_HEIGHT}</tt:Height></tt:Resolution>"
                    "</trt:VideoSources>"
                )
            return _soap("<trt:GetVideoSourcesResponse>" + "".join(rows) + "</trt:GetVideoSourcesResponse>")
        if op in ("GetConfigurations", "GetConfiguration"):
            return _soap(
                '<tptz:GetConfigurationsResponse><tptz:PTZConfiguration token="ptz0">'
                + _ptz_config()
                + "</tptz:PTZConfiguration></tptz:GetConfigurationsResponse>"
            )
        if op in ("GetNodes", "GetNode"):
            space = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace"
            return _soap(
                '<tptz:GetNodesResponse><tptz:PTZNode token="node0" FixedHomePosition="true">'
                "<tt:Name>node0</tt:Name><tt:SupportedPTZSpaces>"
                "<tt:ContinuousPanTiltVelocitySpace>"
                f"<tt:URI>{space}</tt:URI>"
                "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange>"
                "<tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange>"
                "</tt:ContinuousPanTiltVelocitySpace></tt:SupportedPTZSpaces>"
                "<tt:MaximumNumberOfPresets>0</tt:MaximumNumberOfPresets>"
                "<tt:HomeSupported>true</tt:HomeSupported>"
                "</tptz:PTZNode></tptz:GetNodesResponse>"
            )
        if op == "GetStatus":
            return _soap(
                "<tptz:GetStatusResponse><tptz:PTZStatus><tt:MoveStatus>"
                "<tt:PanTilt>IDLE</tt:PanTilt><tt:Zoom>IDLE</tt:Zoom>"
                "</tt:MoveStatus></tptz:PTZStatus></tptz:GetStatusResponse>"
            )
        if op == "GetPresets":
            return _soap("<tptz:GetPresetsResponse/>")
        if op == "ContinuousMove":
            if _other_profile(root):
                return _soap("<tptz:ContinuousMoveResponse/>")
            x, y = _pantilt(root)
            pan, tilt = onvif_speeds(x, y)
            if pan == 0 and tilt == 0:
                self.link.stop()
                log("ptz stop")
            else:
                self.link.set_move(pan, tilt, _xs_duration(root))
                log(f"ptz move pan={pan} tilt={tilt}")
            return _soap("<tptz:ContinuousMoveResponse/>")
        if op == "Stop":
            if _other_profile(root):
                return _soap("<tptz:StopResponse/>")
            self.link.stop()
            log("ptz stop")
            return _soap("<tptz:StopResponse/>")
        if op == "GotoHomePosition":
            if _other_profile(root):
                return _soap("<tptz:GotoHomePositionResponse/>")
            self.link.home()
            log("ptz home")
            return _soap("<tptz:GotoHomePositionResponse/>")
        if op in ("GetServiceCapabilities", "GetNode"):
            return _soap(f"<tptz:{op}Response/>")
        return _soap(f"<tptz:{op or 'Empty'}Response/>")


def _xs_duration(root):
    """ONVIF Timeout, as seconds. A missing value keeps the move for one second."""
    if root is None:
        return 1.0
    for el in root.iter():
        if _xml_local(el.tag) != "Timeout" or not el.text:
            continue
        text = el.text.strip().upper()
        if text.startswith("PT") and text.endswith("S"):
            try:
                return float(text[2:-1])
            except ValueError:
                return 1.0
    return 1.0


def _profile_token(root):
    if root is None:
        return ""
    for el in root.iter():
        if _xml_local(el.tag) == "ProfileToken" and el.text:
            return el.text.strip()
    return ""


def _other_profile(root):
    """True when the request names a profile other than the center lens.

    A missing token is lens0, which is what an existing Blue Iris PTZ
    client sends. lens1 and lens2 are fixed, so those tokens do not move.
    """
    token = _profile_token(root)
    if token and token != "lens0":
        log(f"ptz ignored for profile {token}")
        return True
    return False


def _pantilt(root):
    if root is None:
        return 0.0, 0.0
    for el in root.iter():
        if _xml_local(el.tag) == "PanTilt" and ("x" in el.attrib or "y" in el.attrib):
            return float(el.attrib.get("x", "0") or 0), float(el.attrib.get("y", "0") or 0)
    return 0.0, 0.0


def parse_rates(items):
    rates = {name: fps for _marker, name, _view, fps in LENSES}
    aliases = {}
    for marker, name, _view, _fps in LENSES:
        aliases[name] = name
        aliases[hex(marker)] = name
        aliases[str(marker)] = name
    for item in items:
        key, sep, fps = item.partition("=")
        if not sep:
            raise ValueError(f"rate must look like lens0=15, not {item}")
        name = aliases.get(key.strip().lower())
        if name is None:
            raise ValueError(f"unknown lens in --rate {item}")
        fps = fps.strip()
        if not fps.isdigit() or int(fps) <= 0:
            raise ValueError(f"fps must be a positive integer in --rate {item}")
        rates[name] = fps
    return rates


def parse_output_map(spec):
    aliases = {}
    for marker, name, _view, _fps in LENSES:
        aliases[name] = marker
        aliases[hex(marker)] = marker
        aliases[str(marker)] = marker
    outputs = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        key, sep, path = part.partition("=")
        if not sep or not path:
            raise ValueError(f"output must look like lens0=path, not {part}")
        marker = aliases.get(key.strip().lower())
        if marker is None:
            raise ValueError(f"unknown lens in --outputs {part}")
        outputs[marker] = path
    if not outputs:
        raise ValueError("--outputs was empty")
    return outputs


def _die_with_parent():
    """Ask Linux to signal this child when the bridge exits."""
    try:
        import ctypes

        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(1, 15)
    except Exception:
        return


def popen_hidden(cmd, **kwargs):
    """Start a child with no console window on Windows.

    On Linux the child gets SIGTERM if this process dies, so a restarted
    bridge does not leave the previous ffmpeg publishers running.
    """
    if os.name == "nt":
        flags = kwargs.pop("creationflags", 0)
        kwargs["creationflags"] = flags | 0x08000000
        kwargs.pop("preexec_fn", None)
    else:
        kwargs.pop("creationflags", None)
        kwargs.setdefault("preexec_fn", _die_with_parent)
    return subprocess.Popen(cmd, **kwargs)


class FfmpegPublishers:
    """One ffmpeg per lens. Each stdin is one Annex-B stream.

    The Windows service starts this bridge as a single child. These three
    publishers are grandchildren, so one restart of the bridge brings all
    three back. A dead publisher fails this process; the service starts it
    again. ffmpeg does not inherit IPC360_EMAIL, IPC360_DEVICE_ID, or
    IPC360_PASSWORD.
    """

    def __init__(self, ffmpeg, base_url, rates, log_path):
        self.ffmpeg = ffmpeg
        self.base_url = base_url.rstrip("/")
        self.rates = rates
        self.log_path = log_path
        self.procs = []
        self.log_handle = None

    def start(self):
        sink = subprocess.DEVNULL
        if self.log_path:
            parent = os.path.dirname(os.path.abspath(self.log_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            try:
                if (
                    os.path.isfile(self.log_path)
                    and os.path.getsize(self.log_path) > 10 * 1024 * 1024
                ):
                    backup = self.log_path + ".1"
                    if os.path.exists(backup):
                        os.remove(backup)
                    os.replace(self.log_path, backup)
            except OSError:
                pass
            self.log_handle = open(self.log_path, "ab", buffering=0)
            sink = self.log_handle
        env = os.environ.copy()
        for name in ("IPC360_EMAIL", "IPC360_DEVICE_ID", "IPC360_PASSWORD"):
            env.pop(name, None)
        env["AV_LOG_FORCE_NOCOLOR"] = "1"
        env["NO_COLOR"] = "1"
        outputs = {}
        try:
            for marker, name, view, _default in LENSES:
                fps = self.rates[name]
                url = f"{self.base_url}/{name}"
                cmd = [
                    self.ffmpeg,
                    "-hide_banner",
                    "-loglevel",
                    "warning",
                    "-fflags",
                    "+genpts+igndts+nobuffer",
                    "-f",
                    "h264",
                    "-r",
                    str(fps),
                    "-i",
                    "pipe:0",
                    "-an",
                    "-c",
                    "copy",
                    "-f",
                    "rtsp",
                    "-rtsp_transport",
                    "tcp",
                    url,
                ]
                log(f"publish {name} ({view}) -r {fps} {url}")
                if self.log_handle is not None:
                    line = "\r\n{0} starting {1} ({2}) -r {3} {4}\r\n".format(
                        time.strftime("%Y-%m-%d %H:%M:%S"), name, view, fps, url
                    )
                    try:
                        self.log_handle.write(line.encode("ascii", "replace"))
                    except OSError:
                        pass
                proc = popen_hidden(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=sink,
                    stderr=subprocess.STDOUT,
                    env=env,
                    bufsize=0,
                )
                self.procs.append((name, proc))
                outputs[marker] = proc.stdin
        except Exception:
            self.close()
            raise
        return outputs

    def dead(self):
        gone = []
        for name, proc in self.procs:
            code = proc.poll()
            if code is not None:
                gone.append(f"{name} exit {code}")
        return gone

    def close(self):
        for _name, proc in self.procs:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                proc.stdin = None
        deadline = time.time() + 3
        for _name, proc in self.procs:
            remain = deadline - time.time()
            if remain > 0 and proc.poll() is None:
                try:
                    proc.wait(timeout=remain)
                except subprocess.TimeoutExpired:
                    pass
        for name, proc in self.procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    log(f"publisher {name} did not exit")
        self.procs = []
        if self.log_handle is not None:
            try:
                self.log_handle.close()
            except OSError:
                pass
            self.log_handle = None


def run(email, password, device_id, seconds, outputs, subscribe, ptz_host, ptz_port, publishers=None):
    while True:
        try:
            return _session(
                email,
                password,
                device_id,
                seconds,
                outputs,
                subscribe,
                ptz_host,
                ptz_port,
                publishers,
            )
        except (RelayDropped, OSError) as exc:
            if seconds > 0:
                raise
            if publishers is not None:
                dead = publishers.dead()
                if dead:
                    raise RuntimeError("publisher exited: " + ", ".join(dead)) from exc
            log(f"{exc}; signing in again")
            time.sleep(1)


def _session(email, password, device_id, seconds, outputs, subscribe, ptz_host, ptz_port, publishers=None):
    client_token = random.randrange(0x100000, 0xFFFFFF)
    user_id, ctrl_host, ctrl_port, session, login_ip = login(email, password, client_token)
    handle = bind_device(user_id, device_id, session, client_token)

    log(f"control tcp {ctrl_host}:{ctrl_port}")
    ctrl_sock = connect(ctrl_host, ctrl_port)
    ctrl = Reader(ctrl_sock)
    sign_payload = struct.pack("<HHIIII", 1, 1, user_id, user_id, 0, 0)
    sign_payload += fixed_str(session, 128)
    ctrl.send(CMD_SIGNIN, client_token, sign_payload)
    signed = ctrl.wait(
        lambda p: int.from_bytes(p[4:8], "little") == CMD_SIGNIN or b"success" in p or b"fail" in p,
        IO_TIMEOUT,
    )
    if signed is None or b"client sign in success" not in signed:
        detail = brief(signed) if signed is not None else "no reply (connection closed)"
        raise RuntimeError(f"sign-in failed {detail}")
    log("sign-in ok")
    # The app's first control message after sign-in. The server echoes it.
    ctrl.send(0x0007, client_token, b"\x00\x00\x00\x00")

    stop = threading.Event()

    def heartbeats():
        while not stop.wait(3.0):
            try:
                ctrl.send(CMD_TCP_PING, client_token, struct.pack("<II", user_id, 0))
            except OSError:
                return

    threading.Thread(target=heartbeats, name="tcp-ping", daemon=True).start()

    ptz = None
    link = PtzLink(ctrl, client_token, device_id, user_id)

    def ptz_repeat():
        while not stop.wait(0.25):
            link.repeat()

    if ptz_port:
        try:
            ptz = OnvifPtz(link, ptz_host, ptz_port, device_id)
            ptz.start()
            threading.Thread(target=ptz_repeat, name="ptz-repeat", daemon=True).start()
        except OSError as exc:
            log(f"onvif ptz port {ptz_port} unavailable ({exc}); video continues")
            ptz = None

    ctrl.send(
        CMD_CHANNEL,
        client_token,
        struct.pack("<IIII", device_id, 0, 1, 10),
    )
    chan_pkt = ctrl.wait(
        lambda p: int.from_bytes(p[4:8], "little") == CMD_CHANNEL and len(p) >= 36,
        4,
    )
    if chan_pkt is None:
        channel = 41
        log("channel query timed out, using 41")
    else:
        channel = struct.unpack_from("<I", chan_pkt, 20 + 12)[0]
        log(f"channel {channel}")
        if channel == 0:
            channel = 41

    # Commands the app sends before it asks for the relay. Without them the
    # relay answers the punch and still sends no video.
    devuser = struct.pack("<II", device_id, user_id)

    def wrap_cmd(cmd, extra):
        payload = struct.pack("<IIII", handle, device_id, user_id, len(extra))
        payload += struct.pack("<I", cmd) + extra
        ctrl.send(CMD_WRAP, client_token, payload)

    wrap_cmd(0x4F85, devuser + struct.pack("<I", 1))
    wrap_cmd(0x017709, devuser)
    ctrl.send(
        CMD_WRAP,
        client_token,
        struct.pack("<IIII", handle, device_id, user_id, 0) + struct.pack("<I", 0x4F6A) + devuser,
    )
    ctrl.send(0x4FB0, client_token, devuser + struct.pack("<II", 0, 0x01771F))
    ctrl.send(
        0x4FB0,
        client_token,
        devuser + struct.pack("<I", 8) + struct.pack("<I", 0x4F93) + devuser,
    )
    wrap_cmd(0x4F66, devuser)
    ctrl.send(0x4F71, client_token, devuser)
    # Same places as the phone: once after 0x4f71, twice after 0x4fd4.
    send_udsign(ctrl, client_token, device_id, user_id, handle)
    ctrl.send(
        CMD_WRAP,
        client_token,
        struct.pack("<IIII", handle, device_id, user_id, 0) + struct.pack("<I", 0x4FF6),
    )
    ctrl.send(0x4FB0, client_token, devuser + struct.pack("<II", 0, 0x4FD4))
    send_udsign(ctrl, client_token, device_id, user_id, handle)
    send_udsign(ctrl, client_token, device_id, user_id, handle)
    opened = []
    open_deadline = time.monotonic() + 1.5
    while time.monotonic() < open_deadline:
        pkt = ctrl.wait(lambda p: True, min(0.4, open_deadline - time.monotonic()))
        if pkt is None:
            continue
        opened.append(int.from_bytes(pkt[4:8], "little"))
    if opened:
        log("device open " + " ".join(f"0x{cmd:04x}" for cmd in opened))
    else:
        log("device open got no reply")

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 0))
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    ignore_udp_connreset(udp)
    local_port = udp.getsockname()[1]
    mapped = stun_mapped_port(udp)
    if mapped:
        advertised = mapped[1]
        log(f"udp local port {local_port} public {mapped[0]}:{advertised}")
    else:
        advertised = local_port
        log(f"udp local port {local_port} (stun did not answer, advertising the local port)")

    relay_payload = relay_request(device_id, channel, user_id, advertised, login_ip)
    ctrl.send(CMD_RELAY_REQ, client_token, relay_payload)
    relay_pkt = ctrl.wait(
        lambda p: int.from_bytes(p[4:8], "little") == CMD_RELAY,
        IO_TIMEOUT,
    )
    parsed = parse_relay(relay_pkt) if relay_pkt is not None else None
    if parsed is None:
        detail = brief(relay_pkt) if relay_pkt is not None else "no 0x4f4e reply"
        log(f"relay reply unusable ({detail}), retrying")
        ctrl.send(CMD_RELAY_REQ, client_token, relay_payload)
        relay_pkt = ctrl.wait(
            lambda p: int.from_bytes(p[4:8], "little") == CMD_RELAY,
            IO_TIMEOUT,
        )
        parsed = parse_relay(relay_pkt) if relay_pkt is not None else None
    if parsed is None:
        detail = brief(relay_pkt) if relay_pkt is not None else "no 0x4f4e reply"
        raise RuntimeError(f"no media relay {detail}")
    relay_ip, relay_port, relay_channel = parsed
    if relay_channel:
        channel = relay_channel
    log(f"relay {relay_ip}:{relay_port} channel {channel}")

    udp_fault_logged = False

    def note_udp_fault(exc):
        """Keep reading after WinError 10053/10054. Exiting drops the RTSP publisher."""
        nonlocal udp_fault_logged
        clear_udp_error(udp)
        if udp_fault_logged:
            return
        udp_fault_logged = True
        log(f"udp socket error: {exc}")

    def udp_hello():
        punch = pack_msg(CMD_UDP_PUNCH, client_token, struct.pack("<III", device_id, user_id, 0))
        sub = pack_msg(
            CMD_UDP_SUB,
            client_token,
            struct.pack("<IIIIII", user_id, 0, channel, 0, 0x00010001, device_id),
        )
        try:
            udp.sendto(punch, (relay_ip, relay_port))
            udp.sendto(punch, (relay_ip, relay_port))
            udp.sendto(sub, (relay_ip, relay_port))
        except OSError as exc:
            note_udp_fault(exc)

    def play(which):
        inner = struct.pack("<IIIIIII", CMD_PLAY, device_id, user_id, 2, which, 0, 0)
        payload = struct.pack("<IIII", handle, device_id, user_id, len(inner) - 4) + inner
        ctrl.send(CMD_WRAP, client_token, payload)

    def play_again():
        send_udsign_before_play(ctrl, client_token, device_id, user_id, handle)
        for which in subscribe:
            play(which)

    asm = LensDemux(None, 0x00, outputs=outputs)
    video_seen = False
    seen_cmds = set()

    def take_udp(data):
        nonlocal video_seen
        if len(data) < 8 or data[:4] != MAGIC:
            return None
        cmd = int.from_bytes(data[4:8], "little")
        if cmd == CMD_MEDIA:
            if not video_seen:
                video_seen = True
                log("video packets arriving")
            asm.feed(data)
        elif cmd not in seen_cmds:
            seen_cmds.add(cmd)
            log(f"udp cmd=0x{cmd:04x} len={len(data)}")
        return cmd

    def drain(seconds):
        cmds = set()
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            wait = min(0.25, max(0.0, end - time.monotonic()))
            try:
                readable, _, _ = select.select([udp], [], [], wait)
            except OSError as exc:
                note_udp_fault(exc)
                time.sleep(0.05)
                continue
            if not readable:
                continue
            while True:
                try:
                    data, _addr = udp.recvfrom(65535)
                except OSError:
                    break
                cmd = take_udp(data)
                if cmd is not None:
                    cmds.add(cmd)
                try:
                    more, _, _ = select.select([udp], [], [], 0)
                except OSError as exc:
                    note_udp_fault(exc)
                    break
                if not more:
                    break
        return cmds

    # The app punches, waits for 0x9c60, punches again, and only then sends
    # play. Play sent before that answer does not start the camera.
    answered = False
    for _ in range(4):
        udp_hello()
        got = drain(1.0)
        if got & {CMD_UDP_PUNCH_ACK, CMD_UDP_SUB_ACK, CMD_MEDIA}:
            answered = True
            break
    if answered:
        log("relay answered")
    else:
        log("relay did not answer the punch")
    udp_hello()
    stalled = False
    stall_reason = None
    try:
        for which in subscribe:
            play(which)
    except OSError as exc:
        log(f"socket error: {exc}")
        stalled = True
        stall_reason = str(exc)
    else:
        log("play sent for fields " + ", ".join(str(v) for v in subscribe))

    started = time.monotonic()
    if seconds <= 0:
        deadline = float("inf")
        if not stalled:
            log("reading video until stopped")
    else:
        deadline = started + seconds
        if not stalled:
            log(f"reading video for {seconds:.0f}s")
    last_hello = time.monotonic()
    last_play = time.monotonic()
    last_udp_ping = time.monotonic()
    last_report = time.monotonic()
    last_media = time.monotonic()
    media_pkts = 0
    replayed_stall = False
    while not stalled and time.monotonic() < deadline:
        if publishers is not None:
            dead = publishers.dead()
            if dead:
                raise RuntimeError("publisher exited: " + ", ".join(dead))
        now = time.monotonic()
        if asm.video_pkts != media_pkts:
            media_pkts = asm.video_pkts
            last_media = now
            replayed_stall = False
        silent = now - last_media
        if video_seen and silent > 5.0 and not replayed_stall:
            try:
                udp_hello()
                play_again()
            except OSError as exc:
                log(f"socket error: {exc}")
                stalled = True
                stall_reason = str(exc)
                break
            replayed_stall = True
            log("relay silent, play sent again")
        limit = RELAY_SILENCE if video_seen else RELAY_FIRST_VIDEO
        if silent > limit:
            stalled = True
            log(f"relay silent for {silent:.0f}s pkts={asm.video_pkts}")
            break
        if now - last_hello > 2.0 and asm.video_pkts == 0:
            udp_hello()
            last_hello = now
        if now - last_play > 5.0 and asm.video_pkts == 0:
            try:
                play_again()
            except OSError as exc:
                log(f"socket error: {exc}")
                stalled = True
                stall_reason = str(exc)
                break
            last_play = now
            log("play sent again")
        if video_seen and now - last_udp_ping > 3.0:
            ping = pack_msg(
                CMD_UDP_PING,
                client_token,
                struct.pack("<III", user_id, 0, device_id),
            )
            try:
                udp.sendto(ping, (relay_ip, relay_port))
            except OSError:
                pass
            last_udp_ping = now
        wait = min(0.5, max(0.05, deadline - time.monotonic()))
        try:
            readable, _, _ = select.select([udp], [], [], wait)
        except OSError as exc:
            note_udp_fault(exc)
            time.sleep(0.05)
            continue
        if not readable:
            continue
        while time.monotonic() < deadline:
            try:
                data, _addr = udp.recvfrom(65535)
            except OSError:
                break
            take_udp(data)
            try:
                more, _, _ = select.select([udp], [], [], 0)
            except OSError as exc:
                note_udp_fault(exc)
                break
            if not more:
                break
        if video_seen and now - last_report > 2.0:
            log(
                f"video pkts={asm.video_pkts} frames={asm.frames} "
                f"idrs={asm.idrs} bytes={asm.bytes} {stream_summary(asm)}"
            )
            last_report = now
    stop.set()
    asm.flush()
    if ptz is not None:
        ptz.close()
    udp.close()
    ctrl_sock.close()
    log(
        f"done pkts={asm.video_pkts} frames={asm.frames} idrs={asm.idrs} "
        f"dropped={asm.skipped} unmatched={asm.unmatched} "
        f"bytes={asm.bytes} lenses={asm.lenses}"
    )
    log(stream_summary(asm))
    if stalled:
        raise RelayDropped(stall_reason or f"relay silent pkts={asm.video_pkts}")
    if asm.bytes == 0:
        raise RuntimeError("login worked but no H.264 arrived")
    return asm


def demux_pcap(path, out, lens=0x00, outputs=None):
    """Feed a PCAPdroid capture through the same demux the live bridge uses."""
    import subprocess

    cmd = [
        "tshark",
        "-r",
        str(path),
        "-Y",
        "udp && udp.length>40 && data contains cc:dd:ee:ff",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-e",
        "frame.time_relative",
        "-e",
        "data.data",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    asm = LensDemux(out, lens, outputs=outputs)
    order = []
    for line in proc.stdout:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2 or not parts[1]:
            continue
        try:
            rel = float(parts[0]) if parts[0] else 0.0
            raw = bytes.fromhex(parts[1].replace(":", ""))
        except ValueError:
            continue
        order.append((rel, raw))
    proc.wait()
    if proc.returncode:
        raise RuntimeError(f"tshark exited {proc.returncode}")
    order.sort()
    for _rel, raw in order:
        asm.feed(raw)
    asm.flush()
    return asm


def login_account(email_arg, device_arg):
    """Email, device id, and password for a live login.

    Returns (email, password, device_id), or None after logging what is
    missing. A capture demux does not call this.
    """
    email = (email_arg or os.environ.get("IPC360_EMAIL") or "").strip()
    device_text = (device_arg or "").strip()
    if not device_text:
        device_text = (os.environ.get("IPC360_DEVICE_ID") or "").strip()
    problems = []
    if not email:
        problems.append("Set IPC360_EMAIL in the environment.")
    elif "@" not in email or any(ch.isspace() for ch in email):
        problems.append("Set IPC360_EMAIL to an email address.")
    device_id = None
    if not device_text:
        problems.append("Set IPC360_DEVICE_ID in the environment.")
    else:
        try:
            device_id = int(device_text, 10)
        except ValueError:
            device_id = None
        if (
            device_id is None
            or device_text != str(device_id)
            or device_id < 1
            or device_id > 0xFFFFFFFF
        ):
            problems.append("Set IPC360_DEVICE_ID to a positive 32-bit integer.")
            device_id = None
    password = os.environ.get("IPC360_PASSWORD")
    if not password:
        problems.append("Set IPC360_PASSWORD in the environment.")
    if problems:
        for line in problems:
            log(line)
        return None
    return email, password, device_id


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--email",
        default="",
        help="account email (default: the IPC360_EMAIL environment variable)",
    )
    ap.add_argument(
        "--device-id",
        default="",
        help="camera device id (default: the IPC360_DEVICE_ID environment variable)",
    )
    ap.add_argument("--seconds", type=float, default=8.0, help="how long to read video")
    ap.add_argument(
        "-o",
        "--output",
        default="streams/live_main.h264",
        help="Annex-B output path, or - for stdout",
    )
    ap.add_argument(
        "--lens",
        type=lambda s: int(s, 0),
        default=0x00,
        help="SEI lens marker to keep (default 0x00, the center lens)",
    )
    ap.add_argument(
        "--subscribe",
        default="0,10,20",
        help="play-command fields, comma-separated (default 0,10,20)",
    )
    ap.add_argument(
        "--pcap",
        default="",
        help="demux this capture instead of logging in (no password needed)",
    )
    ap.add_argument("--ptz-port", type=int, default=8000, help="ONVIF PTZ port, 0 to disable")
    ap.add_argument(
        "--ptz-host",
        default="0.0.0.0",
        help="address the ONVIF PTZ port binds (default 0.0.0.0, all interfaces)",
    )
    ap.add_argument(
        "--outputs",
        default="",
        help="write several lenses, e.g. lens0=a.h264,lens1=b.h264,lens2=c.h264",
    )
    ap.add_argument(
        "--publish",
        action="store_true",
        help="spawn ffmpeg and publish lens0 (center), lens1 (right), and lens2 (left)",
    )
    ap.add_argument("--ffmpeg", default="ffmpeg", help="ffmpeg used by --publish")
    ap.add_argument(
        "--rtsp-base",
        default="rtsp://127.0.0.1:8554",
        help="RTSP prefix for --publish; lens0, lens1, and lens2 are appended",
    )
    ap.add_argument(
        "--rate",
        action="append",
        default=[],
        help="ffmpeg -r for one publisher, e.g. lens1=15 (default 15 for every lens)",
    )
    ap.add_argument(
        "--ffmpeg-log",
        default="",
        help="file that receives ffmpeg output when --publish is set",
    )
    args = ap.parse_args()
    publishers = None
    opened = []
    out = None
    close_single = False
    try:
        if args.publish and args.outputs:
            log("Use either --publish or --outputs, not both.")
            return 2
        if args.publish and args.pcap:
            log("--publish is for the live camera. Demux a capture with --outputs.")
            return 2
        account = None
        if args.publish:
            account = login_account(args.email, args.device_id)
            if account is None:
                return 2
            try:
                rates = parse_rates(args.rate)
            except ValueError as exc:
                log(str(exc))
                return 2
            publishers = FfmpegPublishers(args.ffmpeg, args.rtsp_base, rates, args.ffmpeg_log)
            try:
                outputs = publishers.start()
            except OSError as exc:
                log(f"could not start ffmpeg: {exc}")
                return 1
        elif args.outputs:
            try:
                spec = parse_output_map(args.outputs)
            except ValueError as exc:
                log(str(exc))
                return 2
            outputs = {}
            for marker, path in spec.items():
                parent = os.path.dirname(os.path.abspath(path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                handle = open(path, "wb")
                opened.append(handle)
                outputs[marker] = handle
                name, view, _fps = LENS_INFO[marker]
                log(f"writing {name} ({view}) {path}")
        else:
            if args.output == "-":
                out = sys.stdout.buffer
            else:
                parent = os.path.dirname(os.path.abspath(args.output))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                out = open(args.output, "wb")
                close_single = True
                log(f"writing {args.output}")
            outputs = {args.lens: out}
        if args.pcap:
            asm = demux_pcap(args.pcap, out, args.lens, outputs=outputs)
            log(
                f"done pkts={asm.video_pkts} frames={asm.frames} idrs={asm.idrs} "
                f"dropped={asm.skipped} unmatched={asm.unmatched} "
                f"bytes={asm.bytes} lenses={asm.lenses}"
            )
            log(stream_summary(asm))
            empty = [
                LENS_INFO.get(marker, (hex(marker),))[0]
                for marker, st in asm.stream.items()
                if st["bytes"] == 0
            ]
            if empty or asm.bytes == 0:
                raise RuntimeError("no H.264 for " + ", ".join(empty or ["output"]))
            return 0
        if account is None:
            account = login_account(args.email, args.device_id)
            if account is None:
                return 2
        email, password, device_id = account
        subscribe = tuple(int(part, 0) for part in args.subscribe.split(",") if part != "")
        run(
            email,
            password,
            device_id,
            args.seconds,
            outputs,
            subscribe or (0, 10, 20),
            args.ptz_host,
            args.ptz_port,
            publishers,
        )
    except Exception as exc:
        log(f"error: {exc}")
        if not args.pcap:
            log("hash variant: md5(hex(md5(password)) + nonce)")
        return 1
    finally:
        if publishers is not None:
            publishers.close()
        for handle in opened:
            try:
                handle.close()
            except OSError:
                pass
        if close_single and out is not None:
            out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

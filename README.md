# IPC360 Home camera to Blue Iris

![IPC360 Home camera](evidences/Camera-ProductImage.png)

This bridge logs into an IPC360 Home / Puwell camera and republishes the video as RTSP for Blue Iris. This camera is model `00000PA40B5C0A-GMY_061011`, with three lenses. It also serves ONVIF PTZ for the center lens.

## Lenses

`lens0` is the center lens. It tracks movement. `lens1` is the right lens. `lens2` is the left lens. Right and left stay fixed.

Center (`lens0`):

![Center lens](evidences/lens0_center_01.jpg)
![Center lens, second still](evidences/lens0_center_02.jpg)

Right (`lens1`):

![Right lens](evidences/lens1_right_01.jpg)

Left (`lens2`):

![Left lens](evidences/lens2_left_02.jpg)

## Install on the Blue Iris PC

On the Windows PC that runs Blue Iris, open PowerShell as Administrator, go to this folder, and run:

```text
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1
```

Python 3.8 or newer has to be on PATH. Install it from [python.org](https://www.python.org/downloads/windows/) with "Add python.exe to PATH", and choose "Install for all users" when the installer offers it. The script looks for `py -3` or `python`.

The installer asks for the account email, the camera device id, and the password. The password is not shown as it is typed. They are stored only in `windows\ipc360.ini`. That file is gitignored, and the installer limits it to SYSTEM and Administrators. Running the installer again keeps the saved account. To replace it:

```text
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1 -ResetAccount
```

`-ResetEmail`, `-ResetDevice`, and `-ResetPassword` still change that one field inside `windows\ipc360.ini`. If `windows\ipc360.ini` is missing and the older `windows\ipc360-email.txt`, `windows\ipc360-device.txt`, and `windows\ipc360-password.txt` files are all present, the installer copies them into `windows\ipc360.ini` and deletes the text files.

The installer downloads MediaMTX, ffmpeg, and NSSM, then registers the service `IPC360Bridge`. The service starts at boot, after the network is up, and restarts if the bridge stops. One process publishes `lens0`, `lens1`, and `lens2` together. It also opens inbound TCP 8554. The RTSP URLs have no username or password, so other machines on the LAN can open them.

After replacing `pw_bridge.py`, `mediamtx.yml`, or `windows\service_runner.py`, restart the service from an Administrator PowerShell:

```text
Restart-Service IPC360Bridge
```

Logs are in `windows\logs\`:

| File | Contents |
| --- | --- |
| `supervisor.log` | starts, restarts, stops |
| `bridge.log` | login and relay; a healthy line is `video packets arriving` |
| `ffmpeg.log` | republish into MediaMTX |
| `mediamtx.log` | RTSP server |
| `service-stderr.log` | the service process, captured by NSSM |

Remove the service and the firewall rule. Binaries, logs, and the account file stay:

```text
powershell -ExecutionPolicy Bypass -File .\windows\uninstall.ps1
```

Remove the service, the downloaded programs, the logs, and the account file:

```text
powershell -ExecutionPolicy Bypass -File .\windows\uninstall.ps1 -Purge
```

## Blue Iris

Add three cameras. Make and model are Generic / RTSP H.264, transport is TCP, and the stream is the main stream. Leave the username and password blank.

```text
rtsp://127.0.0.1:8554/lens0
rtsp://127.0.0.1:8554/lens1
rtsp://127.0.0.1:8554/lens2
```

`lens0` is center, `lens1` is right, and `lens2` is left. From another PC, use the Blue Iris PC's LAN address in place of `127.0.0.1`. The installer prints that address when it finishes.

PTZ is ONVIF on the bridge, and it moves only the center lens. On that camera set the protocol to ONVIF, host `127.0.0.1`, port `8000`, profile `lens0`, with no user and no password. Leave PTZ off for the right and left cameras.

A LAN scan will not discover the bridge. Type the host and port. `GetStreamUri` returns the three RTSP URLs.

## Account

The operator supplies the account email, the camera device id, and the password. This repository does not contain them.

On Linux, set `IPC360_EMAIL`, `IPC360_DEVICE_ID`, and `IPC360_PASSWORD`. `--email` and `--device-id` override the email and the device id for one run. Linux keeps using those environment variables.

On Windows, the installer writes `windows\ipc360.ini`:

```ini
[account]
email=
device_id=
password=
```

The service reads that file and sets `IPC360_EMAIL`, `IPC360_DEVICE_ID`, and `IPC360_PASSWORD` for the bridge process. The file is gitignored.

## Linux

The same process can run on Linux. Install MediaMTX and ffmpeg, start MediaMTX with this folder's config (`mediamtx mediamtx.yml`), then run `IPC360_EMAIL=... IPC360_DEVICE_ID=... IPC360_PASSWORD=... python3 pw_bridge.py --seconds 0 --publish`. `--seconds 0` reads until the process is stopped. MediaMTX listens on port 8554.

## Stream

The bridge logs in through the IPC360 cloud, takes the relay address for that session, and receives three H.264 lenses in one UDP flow. Keyframes are split by the SEI lens id, and other frames stay with the lens whose H.264 `frame_num` they continue. Full HD requires the session setup packet `0x4fb2`, which the bridge sends before it asks for video.

## Demux a capture

To write one H.264 file per lens from a local capture, without logging in:

```text
python3 pw_bridge.py --pcap capture.pcapng --outputs lens0=lens0.h264,lens1=lens1.h264,lens2=lens2.h264
```

`tshark` has to be on PATH. Use `--outputs` for a capture; `--publish` is for the live camera.

Captures under `private/` are local-only and gitignored.

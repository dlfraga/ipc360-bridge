# IPC360 / Puwell camera protocol

`pw_bridge.py` logs in with this protocol and republishes the three H.264 lenses. The phone app uses the same TCP and UDP messages.

Lens names: `lens0` center (tracks, SEI `0x00`), `lens1` right (`0x40`), `lens2` left (`0x80`).

Integers are little-endian unless a field says otherwise. `device_id`, `user_id`, and the bind `handle` are `u32` fields. This camera's values are omitted.

## Transport

Login and control are TCP. Video is UDP. Both use the same 20-byte header.

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | Magic `cc dd ee ff` |
| 4 | 4 | Command id |
| 8 | 4 | See below |
| 12 | 4 | Total length, header included |
| 16 | 4 | `0` on phone requests and on every bridge request |
| 20 |  | Payload |

TCP is a byte stream of these frames. One read can hold more than one frame. The bridge takes `total` bytes when the magic matches and `total` is at least 20.

UDP media datagrams start on the magic, and the length at offset 12 equals the datagram size.

- In `utils::send_msg_tcp` the phone writes `(revision) | (0x69 << 16)`. This build's revision string is `$Rev: 4836 $`, so the word is `0x006912e4`. Client requests carry that word, except sign-in `0x4ee8`, which carries `0x006a12e4` (high half `0x6a`, same revision).
- The bridge writes a random `u32` in `0x100000`–`0xFFFFFF` and reuses it for every message of the session (`client_token` in `pack_msg`). Login completes with that word.
- Reply values include `0`, `1`, `0x006912e4`, and `0x006912e5`.

Offset 16 is `0` on phone requests and on every bridge request. A `0x2726` reply has `1` there.

## Account login

Account login is TCP to `sp.ipc365.com` port 19000. The digest below is the algorithm.

### Nonce, command `0x272e`

Request payload, 66 bytes (frame 86):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 64 | Account email, ASCII, NUL-padded |
| 64 | 2 | `u16` `1` |

Reply frame is 36 bytes (16-byte payload). The nonce is the C string at the start of the payload. The 16-byte payload holds a 15-byte nonce and a trailing NUL. The bridge reads up to 64 bytes and stops at the NUL.

### Password digest and login, command `0x2788`

```text
digest = MD5( lowercase-hex( MD5(password as UTF-8) ) + nonce )
```

Both MD5 results are the 32-character lowercase hex form. `nonce` is the string from `0x272e`, without the NUL. `password_digest` in `pw_bridge.py` is this function. The digest field is 64 bytes of lowercase hex ASCII.

Request payload, padded with zeros to 332 bytes (frame 352):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 64 | Email, same padding as the nonce request |
| 64 | 64 | Digest, ASCII, NUL-padded |
| 128 | 2 | `u16` `3` |
| 130 | 2 | `u16` `1` |
| 132 | 4 | `u32` `165` (`APP_CODE`) |
| 136 | 196 | Zeros |

Reply frame is 240 bytes (220-byte payload). The bridge reads:

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | `user_id` |
| 4 | 4 | Control server IPv4, little-endian `u32` (`inet_ntoa` of those four bytes) |
| 8 | 4 | Control server TCP port |
| 24 |  | Session string, C string. The bridge stops at the NUL and accepts at most 160 bytes |

On the wire the port is 19001 and the session string is 72 bytes. The rest of the 220-byte payload is unused. The following control connection is TCP to that host and port.

The bridge closes the login socket after this reply. The phone then sends `0x2759`, `0x2762`, `0x2726`, `0x2770`, and `0x276e` on the login connection. Their payloads are unknown.

### Device bind, command `0x277c`

A new TCP connection to `sp.ipc365.com:19000`. Request payload, 144 bytes (frame 164):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | `user_id` |
| 4 | 4 | `device_id` |
| 8 | 4 | `1` |
| 12 | 4 | `1` |
| 16 | 128 | Session string from the login reply, NUL-padded |

Reply frame is 44 bytes. Payload:

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | `device_id` |
| 4 | 4 | Bind `handle`. The bridge rejects `0` |
| 8 | 16 | Zeros |

The bridge closes this socket. The handle is the value later written into `0x4fb2` and into the `0x4fae` wrapper.

## Control connection

TCP to the host and port from the login reply. That port is 19001.

### Sign-in, command `0x4ee8`

Request payload, 148 bytes (frame 168):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 2 | `u16` `1` |
| 2 | 2 | `u16` `1` |
| 4 | 4 | `user_id` |
| 8 | 4 | `user_id` |
| 12 | 4 | `0` |
| 16 | 4 | `0` |
| 20 | 128 | Session string, NUL-padded |

The first four bytes are the `u32` `0x00010001`. The reply payload contains the ASCII `client sign in success`. The bridge requires that text. The reply frame is 152 bytes and its first payload `u32` is `2`.

### Next control messages

The bridge sends command `0x0007` with four zero bytes (frame 24). The server replies with four bytes. That reply word and the unix time in the following `0x4fb2` differ by 2. The reply is unused.

Command `0x0001` is the TCP keepalive. Payload is `user_id`, then `u32` `0` (frame 28). The bridge sends it every 3 seconds and ignores the reply. The server answers `0x0001` on about the same interval.

### Channel, command `0x4eea`

Request payload, 16 bytes (frame 36): `device_id`, `0`, `1`, `10`.

The reply's `u32` at payload offset 12 is the channel. It is 41 (`0x29`). The bridge uses 41 when the reply does not arrive within 4 seconds or the field is 0. Other words in the 24-byte reply payload are unused.

### Commands before play

The bridge wraps several commands in `0x4fae`. Wrapper payload:

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | Bind `handle` |
| 4 | 4 | `device_id` |
| 8 | 4 | `user_id` |
| 12 | 4 | Length field, as in the table below |
| 16 | 4 | Inner command |
| 20 |  | Inner payload |

The phone sends the same command ids. The bridge sends them in this order:

| Order | Outer | Inner | Length field | Bytes after the inner command |
| --- | --- | --- | --- | --- |
| 1 | `0x4fae` | `0x4f85` | 12 | `device_id`, `user_id`, `u32` `1` |
| 2 | `0x4fae` | `0x017709` | 8 | `device_id`, `user_id` |
| 3 | `0x4fae` | `0x4f6a` | 0 | `device_id`, `user_id` |
| 4 | `0x4fb0` |  |  | `device_id`, `user_id`, `u32` `0`, `u32` `0x01771f` (frame 36) |
| 5 | `0x4fb0` |  |  | `device_id`, `user_id`, `u32` `8`, `u32` `0x4f93`, `device_id`, `user_id` (frame 44) |
| 6 | `0x4fae` | `0x4f66` | 8 | `device_id`, `user_id` |
| 7 | `0x4f71` |  |  | `device_id`, `user_id` (frame 28) |
| 8 | `0x4fb2` |  |  | Full-HD setup, below |
| 9 | `0x4fae` | `0x4ff6` | 0 | Nothing |
| 10 | `0x4fb0` |  |  | `device_id`, `user_id`, `u32` `0`, `u32` `0x4fd4` (frame 36) |
| 11 | `0x4fb2` |  |  | Same setup |
| 12 | `0x4fb2` |  |  | Same setup |

The phone sends `0x4f66` after the first `0x4fb2`, and sends `0x4f6a` and `0x4f71` earlier than the bridge. The set of commands and the three `0x4fb2` frames are the same. Video follows either order.

The server also sends `0x4fb1` (frame 256) around these replies. The bridge ignores it. The body is unused.

### Full-HD setup, command `0x4fb2`

The phone sends this before play. `mgr_udsign_get_bysharer` builds a 236-byte buffer and `utils::send_msg_tcp` sends it as command `0x4fb2`. The constant pool next to that function is `u32` `0xDC`, `u32` `0x15F9C`. The bridge writes the same buffer (frame 256):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | `device_id` |
| 4 | 4 | `user_id` |
| 8 | 4 | `0xDC` |
| 12 | 4 | `0x15F9C` |
| 16 | 4 | `device_id` |
| 20 | 4 | `user_id` |
| 24 | 4 | Bind `handle` |
| 28 | 4 | Unix time, `u32` (`time.time()` in the bridge; the SDK stores the caller's int here) |
| 32 | 204 | Zeros |

The two `device_id` words match, the two `user_id` words match, the handle matches the bind reply, and bytes 32–235 are zero. The phone sends the packet three times.

The play command `0x4f5d` is the same with or without `0x4fb2`. Without `0x4fb2` the camera stays on 640×360 (`send_udsign` in `pw_bridge.py`). With `0x4fb2` the picture is the 1920×1080 stream in the video section.

### Ack, command `0x4fb3`

The server answers each `0x4fb2` with `0x4fb3`, frame 256, three replies per request.

The first 24 payload bytes are:

| Offset | Contents |
| --- | --- |
| 0 | `device_id` |
| 4 | `user_id` |
| 8 | `u32` `0x2e735863` on every reply |
| 12 | `u32` `0x15f92`, `0x15f93`, or `0x15f96` (one of each in the three replies) |
| 16 | `device_id` |
| 20 | Bind `handle` |

After the handle the three replies differ: a `u32` of `0x30` appears at different offsets (once, or three times), and the other bytes of that region are zero. The meaning of `0x2e735863`, the offset-12 variants, and `0x30` is unknown.

A later login can still return the 640×360 picture after `0x4fb3` has arrived. The cause is unknown.

### Play, command `0x4f5d`, carried in `0x4fae`

The bridge's default fields are 0, 10, and 20 (`--subscribe`). One `0x4fae` frame per field (frame 64):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | Bind `handle` |
| 4 | 4 | `device_id` |
| 8 | 4 | `user_id` |
| 12 | 4 | `24` |
| 16 | 4 | `0x4f5d` |
| 20 | 4 | `device_id` |
| 24 | 4 | `user_id` |
| 28 | 4 | `2` |
| 32 | 4 | Field: `0`, `10`, or `20` |
| 36 | 4 | `0` |
| 40 | 4 | `0` |

The phone sends those three fields with the constant `2` and the two trailing zeros. All three lenses then arrive on one UDP flow.

The bridge sends play only after the relay has answered the UDP punch (or has already sent media). On a stall, or when no video has arrived yet, it sends three `0x4fb2` frames again and then play. Skipping that setup on a later play leaves the low picture.

## UDP relay and video

### Learning the relay, command `0x4f4d` / `0x4f4e`

The bridge binds a UDP socket, asks STUN for the mapped address, and if STUN answers, puts that public port in `0x4f4d`. Otherwise it puts the local port. The address in the middle of the request is the login server peer (`getpeername` of the TCP 19000 socket). Both port fields are the client's UDP source port, and the four address bytes are the login peer. The phone's media socket is UDP port 4000.

Request payload, 44 bytes (frame 64):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | `0x00014252` |
| 4 | 4 | `device_id` |
| 8 | 4 | Channel |
| 12 | 4 | `user_id` |
| 16 | 8 | Zeros |
| 24 | 4 | Advertised UDP port, big-endian `u16`, then `00 00` |
| 28 | 4 | Login server IPv4, network order |
| 32 | 4 | Same port, big-endian `u16`, then `00 00` |
| 36 | 8 | Zeros |

Reply command `0x4f4e`, also a 64-byte frame. The bridge reads:

| Payload offset | Contents |
| --- | --- |
| 8 | Channel, `u32`. Replaces the channel from `0x4eea` when nonzero |
| 20 | Relay IPv4, four bytes, network order |
| 24 | Relay UDP port, big-endian `u16` |

A port of 0 or an address of `0.0.0.0` is rejected. The relay port is 19005 and the channel is 41. Other reply words are unused. The bridge uses the host and port from the reply. 19001 and 19005 are the ports on the wire.

### Punch and subscribe

To the relay UDP address:

| Command | Direction | Payload |
| --- | --- | --- |
| `0x9c5f` | Client to relay, and the relay also sends it | `device_id`, `user_id`, `u32` `0` (frame 32) |
| `0x9c60` | Relay to client | Frame 32. The bridge treats the command as the ack. The body is unused |
| `0x9c64` | Client to relay | `user_id`, `0`, channel, `0`, `u32` `0x00010001`, `device_id` (frame 44) |
| `0x9c65` | Relay to client | Frame 52. The bridge treats the command as the ack. The body starts with the channel, then `0` |

The bridge sends `0x9c5f` twice and `0x9c64` once, and repeats that until it sees `0x9c60`, `0x9c65`, or video `0x9c45`. The phone sends the same two commands more than once before play. Play sent before the punch ack does not start the camera (`_session` in `pw_bridge.py`).

After video is flowing, the bridge sends `0x0011` about every 3 seconds: `user_id`, `0`, `device_id` (frame 32). The phone sends that too.

UDP also carries command `0x2f00` on port 19020, and relay commands `0x9c63`, `0x9c41`, and `0x9c66`. Their bodies are unknown.

### Video, command `0x9c45`

One UDP flow carries all three lenses, Annex-B H.264 (start code `00 00 00 01`). The demuxer in `LensDemux` uses a 48-byte header:

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 20 | Common header. Command is `0x9c45`. Offset 8 and offset 16 are unused |
| 20 | 4 | Constant for the whole flow. Unused. Meaning unknown |
| 24 | 4 | Equals the channel (`0x29`). Unused |
| 28 | 4 | Flags. The demuxer keeps only `0x10000`, `0x10001`, and `0x10003` |
| 32 | 4 | Frame number. Every piece of one access unit has the same value |
| 36 | 4 | Usually increases by 1 from one datagram to the next, with large jumps. Unused |
| 40 | 4 | Hint. Index is the low 16 bits. Piece count is bits 16–23. A count of 0 is treated as 1 |
| 44 | 4 | Payload length, `total - 48` |
| 48 |  | Payload bytes |

Pieces with the same frame number are concatenated in index order.

The three flag values split like this:

- `0x10001`: index 0 and the payload starts with the Annex-B start code. Often the whole access unit.
- `0x10000`: usually a later piece of a multi-piece access unit. Some first pieces use it too.
- `0x10003`: one piece, payload filled with `0x55` / `0xD5`, no 4-byte start code. The demuxer drops a finished blob that does not contain `00 00 00 01`. Its purpose is unknown.

SPS:

- `profile_idc` 100 (High), `chroma_format_idc` 1 (4:2:0)
- `log2_max_frame_num_minus4` 4, so `frame_num` is 8 bits
- Coded size 1920×1088, `frame_mbs_only_flag` 1, crop `(0, 0, 0, 4)`. With 4:2:0 crop units that is 1920×1080

The bridge advertises 1920×1080 after `0x4fb2` has been sent.

An IDR (NAL type 5) carries an SEI NAL (type 6) with `nal[2] == 0xC0`. The lens id is `nal[17]`:

| Byte | Lens | View |
| --- | --- | --- |
| `0x00` | `lens0` | Center, the lens that tracks |
| `0x40` | `lens1` | Right, fixed |
| `0x80` | `lens2` | Left, fixed |

P-frames have an SEI whose `nal[2]` is `0x10`. A P-frame stays with the lens whose `frame_num` it continues. After an IDR the next expected `frame_num` is 1, then `(frame_num + 1) mod 256`.

While frames arrive, the median gap on each lens is about 70 ms (about 14 fps). `ffmpeg -r 15` on the publisher stamps timestamps on that Annex-B input.

## PTZ

Pan and tilt are TCP command `0x4f77` on the control connection. Payload 52 bytes (frame 72):

| Offset | Size | Contents |
| --- | --- | --- |
| 0 | 4 | `device_id` |
| 4 | 4 | `user_id` |
| 8 | 4 | Action, signed `i32` |
| 12 | 4 | `0` |
| 16 | 4 | `0` |
| 20 | 4 | Pan, signed `i32` |
| 24 | 4 | Tilt, signed `i32` |
| 28 | 24 | Zeros |

Only the center lens moves.

| Action | Name in the bridge | Pan | Tilt |
| --- | --- | --- | --- |
| `1` | Move | `-360` to `+360` | `-180` to `+180` |
| `0x0C` | Release | `0` | `0` |
| `0` | Reset (ONVIF home) | `0` | `0` |

Phone `0x4f77` frames use only those three actions, and only the magnitudes 0, ±360, and ±180.

ONVIF velocity from Blue Iris is scaled in `onvif_speeds`. Full deflection is the phone's values. ONVIF +X (right) is pan `+360` and ONVIF −X (left) is pan `−360`. ONVIF +Y (up) is tilt `+180` and ONVIF −Y (down) is tilt `−180`. The phone sends those magnitudes. Which gesture produces `+360` is unknown.

The bridge repeats action `1` about every 0.25 seconds until the ONVIF timeout ends, then sends action `0x0C`. The phone sends a move and a release. The packet is the same.

## ONVIF

The camera session is the TCP and UDP protocol above.

ONVIF in this repo is the bridge's own HTTP server (`OnvifPtz` in `pw_bridge.py`), bound locally for Blue Iris. `GetStreamUri` returns the bridge's RTSP URLs. PTZ requests on that server become `0x4f77` on the control connection.

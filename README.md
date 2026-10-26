# CO3093_CN_group2_as1

# VC Chat – chat over TCP, reliable file transfer over UDP

Distributed, streaming-based client–server collaboration app (Network Application Development project).

| Channel                                        | Used for                                                                                                                                                              | Why                                                                                                                                                                               |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TCP** (one persistent connection per client) | handshake, login/authentication, user list & status, global chat, private messages, typing indicator, heartbeat, file _offers/accept/decline/verdict_ (steps 2, 3, 5) | messages must never lose or reorder a single character                                                                                                                            |
| **UDP** (raw sockets, bound on demand)         | **file data only** (step 6)                                                                                                                                           | we implement the reliability ourselves, QUIC-style: sequence numbers, ACK/SACK, sliding window, selective retransmission, RTT/RTO, CUBIC congestion control, per-transfer streams |

Everything is encrypted with AES-256-GCM (both channels). The UI is plain HTML + client-side JavaScript served by a small HTTP
server written on raw TCP sockets (no Flask/Django/WebSockets/`http.server`).

## 1. Requirements

- Python 3.10+ (tested on 3.13), Windows / macOS / Linux
- One third-party package: `cryptography` (AES-GCM) → `pip install cryptography`

## 2. Run

Three terminals in the project folder:

```bash
# 1) server (same port number is opened for TCP and for UDP)
python server.py --port 9000 --key "my shared secret"

# 2) client A
python client.py --server 127.0.0.1:9000 --key "my shared secret" --ui-port 8080

# 3) client B (another UI port; same machine is fine)
python client.py --server 127.0.0.1:9000 --key "my shared secret" --ui-port 8081
```

Open `http://127.0.0.1:8080/` and `http://127.0.0.1:8081/`. Any username (2–20 chars) / password (≥3) works:
**a new username is registered automatically on first login**, afterwards the same password is required (salted PBKDF2 in `users.json`).

Several machines: start the server with `--host 0.0.0.0`, open **TCP _and_ UDP** port 9000 in the firewall, clients use `--server <server-ip>:9000`.
`--key` must be identical everywhere (a wrong key makes every frame fail AES-GCM authentication).

### Using the UI

- Left: online users with live status. **# Everyone** = global chat, click a user = private chat.
- 📎 (in a private chat) offers a file. The receiver gets **Accept / Decline** in the _File transfers_ panel. Progress bars on both sides, then a **Download** link (files are saved in `downloads-<ui-port>/`).
- Bottom bar: TCP ping, state of the UDP file channel (RTT, congestion window, packets in flight, retransmissions).
- If the TCP connection breaks (server restart, network loss) the client shows _reconnecting_ and logs in again automatically.

### Options

| Option                        | Where  | Meaning                                                                     |
| ----------------------------- | ------ | --------------------------------------------------------------------------- |
| `--key` (env `VC_KEY`)        | both   | shared secret → AES-256 key                                                 |
| `--loss 0.1`                  | both   | **simulate** 10 % loss of outgoing **UDP** packets (demo of retransmission) |
| `--ui-port`, `--download-dir` | client | local web UI port, where received files go                                  |
| `--host --port --db`          | server | bind address, port (TCP+UDP), user database                                 |
| `-v`                          | both   | debug logging                                                               |

## 3. Tests

```bash
python test_system.py
```

Real server + real clients on localhost: registration/login, wrong password, wrong AES key, UDP without TCP login refused, presence,
global chat, DM, 5 KB UTF-8 message, status, **chat while a file is transferring**, file transfer with SHA-256 check (3 MB without loss,
400 KB with 5 % UDP loss), UDP re-binding for later transfers, logout notification.

## 4. Layout

| File                         | Purpose                                                                                                     |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `protocol.py`                | frame/header format, message types, flags                                                                   |
| `crypto.py`                  | AES-256-GCM, PBKDF2 key derivation                                                                          |
| `transport.py`               | `TcpLink` (framed encrypted TCP) + `Endpoint/Channel` (reliable multi-stream UDP: window, SACK, RTO, CUBIC) |
| `server.py`                  | TCP session per client (login, presence, chat, file control) + UDP relay of file data                       |
| `client_core.py`             | client logic (no UI): TCP link, reconnect, on-demand UDP channel, file send/receive                         |
| `webui.py`, `web/index.html` | raw-socket HTTP server + browser UI (client-side JS only)                                                   |
| `client.py`                  | client entry point                                                                                          |
| `test_system.py`             | automated tests                                                                                             |
| `REPORT.md`                  | technical report                                                                                            |

## 5. Rubric mapping

| #   | Step                                     | Where                                                                                       |
| --- | ---------------------------------------- | ------------------------------------------------------------------------------------------- |
| 1   | Protocol design                          | `protocol.py`, `REPORT.md` §2                                                               |
| 2   | Handshake over **TCP**                   | `server._tcp_session`, `client_core._connect_and_login`                                     |
| 3   | Authentication & user state              | `server.UserDB`, `tcp_login`, `sessions` (name, IP, status, UDP channel)                    |
| 4   | Concurrency                              | thread per TCP client + UDP recv/timer/worker threads                                       |
| 5   | Messaging over TCP                       | `h_chat`, `h_dm`, `h_typing`, `h_status`                                                    |
| 6   | File transfer over **UDP** (own seq/ACK) | `transport.Channel`, `client_core._send_loop`, `server.on_udp_message`                      |
| 7   | Resilience                               | heartbeat + idle timeout, auto-reconnect, dead-peer detection, isolated handler errors      |
| 8   | Security                                 | AES-256-GCM on TCP and UDP, header as AAD; UDP bind needs the session id from the TCP login |
| 9   | HTTP UI                                  | `webui.py`, `web/index.html`                                                                |
| 10  | Testing                                  | `test_system.py`                                                                            |

## 6. Notes / limitations

- The server relays file chunks (max 32 MiB per file); clients never need to reach each other directly.
- Congestion control is CUBIC; BBR is not implemented.
- Pre-shared key: no key exchange / forward secrecy; the server can read messages because it routes them.

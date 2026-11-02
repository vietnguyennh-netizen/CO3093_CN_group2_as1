# CO3093_CN_group2_as1

# VC Chat – chat over TCP, reliable file transfer over UDP

Distributed, streaming-based client–server collaboration app (Network Application Development project).

| Channel                                        | Used for                                                                                                                                                              | Why                                                                                                                                                                               |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TCP** (one persistent connection per client) | handshake, login/authentication, user list & status, global chat, private messages, typing indicator, heartbeat, file _offers/accept/decline/verdict_ (steps 2, 3, 5) | messages must never lose or reorder a single character                                                                                                                            |
| **UDP** (raw sockets, bound on demand)         | **file data only** (step 6)                                                                                                                                           | we implement the reliability ourselves, QUIC-style: sequence numbers, ACK/SACK, sliding window, selective retransmission, RTT/RTO, CUBIC congestion control, per-transfer streams |

Everything is encrypted with AES-256-GCM (both channels). The UI is plain HTML + client-side JavaScript served by a small HTTP server written on raw TCP sockets (no Flask/Django/WebSockets/`http.server`).

---

## 1. Requirements & Setup

- **Python:** 3.10+ (tested on Windows & macOS)
- **Dependencies:** `cryptography` (AES-GCM encryption)

### Environment Setup

Create and activate a virtual environment (`venv`) to ensure smooth execution on both macOS and Windows without environment permission conflicts.
Run these commands from the project root directory, the directory that contains
`requirements.txt`. If your terminal is one level above the project folder,
enter the project folder first:

```bash
cd CO3093_CN_group2_as1-main
```

#### **On macOS / Linux:**

```bash
# 1. Create a virtual environment
python3 -m venv venv

# 2. Activate the environment
source venv/bin/activate

# 3. Install required packages
pip install -r requirements.txt
```

#### **On Windows (PowerShell / Command Prompt):**

```cmd
# 1. Create a virtual environment
python -m venv venv

# 2. Activate the environment
.\venv\Scripts\activate   # PowerShell: .\venv\Scripts\Activate.ps1

# 3. Install required packages
pip install -r requirements.txt
```

---

## 2. Quick Start / How to Run

Open **three separate terminal windows** inside the project root directory.
Activate the existing `venv` in each terminal, then enter the `src` folder
before running the commands below:

```bash
cd src

# Terminal 1: Start Server (same port opened for both TCP & UDP)
python server.py --port 9000 --key "my shared secret"

# Terminal 2: Start Client A
python client.py --server 127.0.0.1:9000 --key "my shared secret" --ui-port 8080
python client.py --server 192.168.1.104:9000 --key "my shared secret" --ui-port 8080

# Terminal 3: Start Client B (different UI port)
python client.py --server 127.0.0.1:9000 --key "my shared secret" --ui-port 8081
```

_(Note: On macOS without `venv`, use `python3` instead of `python`)._

### Accessing the Web UI

1. Open your browser to `http://127.0.0.1:8080/` (Client A) and `http://127.0.0.1:8081/` (Client B).
2. Enter any username (2–20 chars) and password (≥3 chars):
   - **First time login:** Account is registered automatically.
   - **Subsequent logins:** Same password is required (authenticated via salted PBKDF2 in `users.json`).

### Multi-machine Setup

- Run server with `--host 0.0.0.0` and open **TCP and UDP** port 9000 in your firewall.
- Clients connect using `--server <server-ip>:9000`.
- The `--key` string must be identical across all clients and server (AES-256-GCM authentication).

### Using the UI Features

- **Left Panel:** Online user directory with real-time status. Click **# Everyone** for global chat, or click a user for private messaging.
- **File Sharing 📎:** Send a file request in private chat. Receiver gets an **Accept / Decline** prompt in the _File transfers_ panel. Live progress bars track transfer state; completed files are saved in `downloads-<ui-port>/`.
- **Bottom Metrics Bar:** Real-time metrics showing TCP ping, UDP RTT, congestion window size, active packets in flight, and retransmission stats.
- **Auto-Reconnect:** If the TCP link drops, the client automatically attempts reconnection and re-authentication.

### Command Line Options

| Option                        | Command Level   | Description                                                          |
| ----------------------------- | --------------- | -------------------------------------------------------------------- |
| `--key` (env `VC_KEY`)        | Server & Client | Shared secret key for AES-256-GCM frame encryption                   |
| `--loss 0.1`                  | Server & Client | **Simulate packet loss** (e.g., 10% UDP loss) to test retransmission |
| `--ui-port`, `--download-dir` | Client          | Local web UI port and target directory for downloaded files          |
| `--host`, `--port`, `--db`    | Server          | Network bind address, port (TCP/UDP), user database path             |
| `-v`                          | Server & Client | Enable verbose debug logging                                         |

---

## 3. Automated Tests

Run the full system test suite locally with:

```bash
python test_modules.py

python test_system.py
```

_(Note: On macOS without `venv`, use `python3` instead of `python`)._

**Test Coverage:** User registration/login, invalid password rejection, invalid AES key handling, unauthenticated UDP access blocking, online presence, global chat, direct messages, large message payloads (5 KB UTF-8), chat during file transfer, file integrity validation via SHA-256 (3 MB lossless, 400 KB with 5% UDP loss simulation), UDP re-binding, and disconnect cleanup.

---

## 4. Architecture & File Layout

| File                         | Purpose                                                                             |
| ---------------------------- | ----------------------------------------------------------------------------------- |
| `protocol.py`                | Frame structure, header packing/unpacking, message types, and bit flags             |
| `crypto.py`                  | AES-256-GCM symmetric encryption & PBKDF2 key derivation                            |
| `transport.py`               | `TcpLink` (framed TCP) & `Endpoint/Channel` (UDP sliding window, SACK, RTO, CUBIC)  |
| `server.py`                  | Server main loop: TCP session handling, auth, chat routing, UDP file chunk relay    |
| `client_core.py`             | Core client network logic: TCP connection manager, UDP stream worker, file handlers |
| `webui.py`, `web/index.html` | Custom raw-socket HTTP web server & client frontend UI                              |
| `client.py`                  | Client CLI entry point                                                              |
| `test_system.py`             | End-to-end automated test runner                                                    |
| `test_modules.py`            | Unit tests for each file                                                            |
| `users.json`                 | User database (username, salted PBKDF2 password hash, last login timestamp)         |
| `REPORT.md`                  | Detailed technical report for project submission                                    |

---

## 5. Course Rubric Mapping

| Step | Requirement                       | Implementation Reference                                                        |
| ---- | --------------------------------- | ------------------------------------------------------------------------------- |
| 1    | Custom Protocol Design            | `protocol.py`, `REPORT.md` §2                                                   |
| 2    | Basic TCP Handshake               | `server._tcp_session`, `client_core._connect_and_login`                         |
| 3    | Authentication & State Management | `server.UserDB`, `tcp_login`, `sessions` (IP, ports, auth state)                |
| 4    | Concurrency                       | Thread-per-client TCP handlers + UDP listener/timer background threads          |
| 5    | Message Streaming & Routing       | `h_chat`, `h_dm`, `h_typing`, `h_status`                                        |
| 6    | Reliable File Transfer over UDP   | `transport.Channel`, `client_core._send_loop`, `server.on_udp_message`          |
| 7    | Network Resilience & Recovery     | Heartbeat mechanism, idle timeouts, auto-reconnect, isolated exception handlers |
| 8    | Security Layer                    | Payload & header encryption via AES-256-GCM; TCP-authenticated UDP session IDs  |
| 9    | Client UI (HTTP / JS)             | `webui.py`, `web/index.html`                                                    |
| 10   | Testing & Code Quality            | `test_system.py`, `test_modules.py`                                             |

---

## 6. Known Limitations

- **File Relay:** Server relays file chunks (up to 32 MiB); clients do not require direct peer-to-peer connectivity.
- **Congestion Control:** Uses CUBIC algorithm (BBR is not implemented).
- **Key Management:** Relies on a pre-shared passphrase (`--key`); does not implement full PKI/Forward Secrecy.

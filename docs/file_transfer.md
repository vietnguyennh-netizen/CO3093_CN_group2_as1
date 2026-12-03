# Reliable Multi-Stream UDP File Transfer Architecture & Specification (`transport.py`)

This document provides a comprehensive technical specification of the reliable file transfer subsystem implemented across [`src/transport.py`](../src/transport.py), [`src/crypto.py`](../src/crypto.py), and [`src/client_core.py`](../src/client_core.py). It covers the architectural design, algorithmic foundations, problems solved, detailed implementation of core transport components, and auxiliary support functions.

---

## 1. Overview & Architectural Design

### 1.1. Hybrid Architecture: TCP Control Plane + QUIC-style Reliable UDP Data Plane

The system decouples control signaling from high-volume bulk file transfers by operating two complementary transport channels:

1. **TCP Control Plane (`TcpLink`):**
   - Handles connection handshake, authentication, user presence, real-time messaging (global chat, direct messages, typing indicators), and file transfer negotiation (`MSG_FILE_SEND`, `MSG_FILE_OK`, `MSG_FILE_NO`, `MSG_FILE_DONE`).
   - Guarantees strict ordering and lossless delivery for control messages where missing a single byte would invalidate session state.

2. **Reliable Multi-Stream UDP Data Plane (`Endpoint` & `Channel`):**
   - Dedicated solely to bulk file chunk transmission.
   - Implements an application-layer QUIC-like reliability engine on top of raw UDP sockets (`socket.SOCK_DGRAM`), providing packet sequencing, selective acknowledgments (SACK), fast retransmission, RTT/RTO estimation, CUBIC congestion control, and independent stream multiplexing.

```mermaid
flowchart TD
    subgraph ControlPlane["Control Plane (TCP Socket)"]
        TCP["TcpLink: Handshake, Login, Chat, DM, File Negotiation (SEND/OK/NO/DONE)"]
    end

    subgraph DataPlane["Data Plane (Raw UDP Sockets)"]
        UDP["Endpoint: Port Binding, Raw Datagram I/O, Event Timers"]
        CH["Channel: Sliding Window, SACK, RTO Timer, CUBIC Congestion Control"]
        SM["Multi-Stream Demux: Stream 1 (File A), Stream 2 (File B)"]
        UDP --> CH --> SM
    end

    App["Application Logic (client_core.py / server.py)"] --> ControlPlane
    App --> DataPlane
```

---

### 1.2. Key Techniques & Algorithms Used

1. **Modular 16-Bit Packet Sequencing:**
   - Every reliable datagram carries a 16-bit packet sequence number (`0-65535`).
   - Sequence ordering and boundary comparisons are computed using circular modular arithmetic (`seq_lt`) to be completely immune to wrap-around overflow.

2. **Sliding Window & Pipelining:**
   - Packets are transmitted concurrently up to the window capacity:
     $$\text{Window Limit} = \min(\lfloor \text{cwnd} \rfloor, \; \text{MAX\_WINDOW})$$
   - Allows high-bandwidth link saturation without waiting for stop-and-wait per-packet acknowledgments.

3. **Cumulative ACK + SACK (Selective Acknowledgments):**
   - Receiver responds to every reliable packet with an ACK containing:
     - `cum_ack`: The next contiguous expected sequence number.
     - Up to 24 selective range blocks `[start_seq, end_seq]` representing out-of-order packet clusters successfully received and buffered.
   - Prevents retransmitting packets that have already arrived safely at the receiver.

4. **Jacobson/Karels RTT & RTO Estimator (RFC 6298):**
   - Calculates Smoothed Round Trip Time ($\text{SRTT}$) and RTT Variance ($\text{RTTVAR}$):
     $$\text{RTTVAR} \leftarrow 0.75 \times \text{RTTVAR} + 0.25 \times |\text{SRTT} - R|$$
     $$\text{SRTT} \leftarrow 0.875 \times \text{SRTT} + 0.125 \times R$$
     $$\text{RTO} \leftarrow \min\left(\text{MAX\_RTO}, \; \max\left(\text{MIN\_RTO}, \; \text{SRTT} + \max(0.01, 4 \times \text{RTTVAR})\right)\right)$$
   - **Karn's Rule:** RTT samples are only measured from packets acknowledged on their initial attempt (`tries == 0`), avoiding ambiguous RTT measurements from retransmissions.

5. **Dual Retransmission Strategy:**
   - **SACK-based Fast Retransmit:** If $\ge 3$ higher-sequence packets have been acknowledged past a missing datagram, the missing packet is flagged and retransmitted immediately without waiting for timer expiry.
   - **RTO Expiry with Exponential Backoff:** If the acknowledgment is delayed, a 20 ms timer thread triggers retransmission of timed-out packets and doubles RTO ($\text{RTO} \leftarrow \min(3.0\text{s}, 2 \times \text{RTO})$).

6. **CUBIC Congestion Control (RFC 8312):**
   - Operates in Slow Start when $\text{cwnd} < \text{ssthresh}$ ($\text{cwnd} \leftarrow \text{cwnd} + 1$ per ACK).
   - In Congestion Avoidance, window growth follows a cubic function of elapsed time $t$ since the last loss event:
     $$W(t) = C(t - K)^3 + W_{\max}, \quad K = \sqrt[3]{\frac{W_{\max} - W}{\text{CUBIC\_C}}}$$
   - On loss events, window reduction uses multiplicative decrease: $\text{ssthresh} \leftarrow \text{cwnd} \times \beta$ with $\beta = 0.7$.

7. **Multi-Stream Demultiplexing:**
   - The 12-byte header contains an independent 8-bit `stream` identifier.
   - Each stream encapsulates its own 32-bit contiguous `stream_seq` and fragment completion flag (`INNER` struct `!IB`).
   - Packets on different streams are delivered and reassembled independently.

8. **Authenticated AEAD Encryption (AES-256-GCM):**
   - Every UDP datagram payload is sealed with a 12-byte random nonce and 16-byte authentication tag using keys derived in `src/crypto.py`.
   - The 12-byte protocol header is supplied as Additional Authenticated Data (AAD). Any corrupted bit drops the packet immediately with no acknowledgment generated, seamlessly activating transport retransmission.

9. **End-to-End Cryptographic Integrity (SHA-256):**
   - Prior to sending, the sender computes the whole-file SHA-256 digest.
   - Upon stream reassembly on the receiving endpoint, the full binary is verified against the digest using constant-time verification before saving to disk.

---

### 1.3. Problems Solved & Technical Achievements

| Problem in Conventional Designs | How This Architecture Solves It | Technical Achievement |
| :--- | :--- | :--- |
| **Head-of-Line (HoL) Blocking** | Bulk file data is completely decoupled from TCP chat and split into independent UDP streams. | A 50 MB file transfer running at line rate never delays real-time chat, typing indicators, or status updates by a single millisecond. |
| **Cross-Stream Dependency** | Each file transfer uses its own `stream` ID and sequential buffer `st["buf"]`. | Packet loss in File Transfer A stalls only Stream A; Stream B continues streaming without interruption. |
| **Full Retransmission Waste** | SACK ranges pinpoint exactly which packet numbers arrived out of order. | Only missing datagrams are retransmitted, conserving bandwidth over lossy networks. |
| **Congestion Collapse** | CUBIC dynamically adjusts the transmission rate based on RTT, loss events, and time-based cubic curves. | High throughput over high Bandwidth-Delay Product (BDP) links while maintaining network fairness. |
| **Bit-Corruption on the Wire** | AES-256-GCM AEAD Tag validates the entire payload and header. | Corrupted datagrams fail decryption and are dropped silently without ACK, triggering automatic retransmission. |
| **Unauthorized File Ingestion** | The server checks token validity against established TCP logins before accepting UDP channels. | Prevents blind UDP injection, session hijacking, or unauthorized relaying. |

---

## 2. Core Classes & Primary Functions

The core transmission logic resides in three primary classes within `src/transport.py`: `Channel`, `Endpoint`, and `TcpLink`.

```mermaid
classDiagram
    class Endpoint {
        +Cipher cipher
        +dict channels
        +socket sock
        +bool server_mode
        +connect(addr, sid) Channel
        +close_channel(ch)
        +_seal(mtype, flags, stream, seq, plain) bytes
        +_open(data) tuple
        +_recv_loop()
        +_timer_loop()
    }

    class Channel {
        +Endpoint ep
        +tuple addr
        +deque pending
        +dict inflight
        +float cwnd
        +float rto
        +send(mtype, body, stream, reliable) bool
        +_pump()
        +_on_ack(plain)
        +_retransmit(p, now)
        +_stream_in(mtype, stream, plain)
        +tick(now)
    }

    class TcpLink {
        +socket sock
        +Cipher cipher
        +Queue q
        +send(mtype, body) bool
        +recv() tuple
        +_write_loop()
        +close()
    }

    Endpoint "1" *-- "many" Channel : manages
```

---

### 2.1. Class `Channel`: Reliable Peered Transport Engine

Represents an established bi-directional UDP connection between client and server.

#### `Channel.send(self, mtype: int, body=None, stream: int = 0, reliable: bool = True) -> bool`
- **Purpose:** Queues an application message or file chunk for transmission. It is non-blocking.
- **Implementation Logic:**
  1. Serializes `body` into bytes using `protocol.encode_body(body)`.
  2. If `reliable` is `False`, directly invokes `Endpoint._tx()` and exits.
  3. Slices large payloads into fragments of size up to `MAX_FRAG` (1,100 bytes) to maintain total datagram size strictly under 1,280 bytes (avoiding IP fragmentation).
  4. For each fragment, packs an `INNER` prefix (`stream_seq: uint32`, `last: uint8`), increments `self.stream_tx[stream]`, and enqueues `(mtype, stream, inner_payload)` into `self.pending`.
  5. Invokes `self._pump()` to transmit as many fragments as the current congestion window allows.

#### `Channel._pump(self)`
- **Purpose:** Drains packets from `self.pending` into the physical network while respecting window limits.
- **Implementation Logic:**
  1. Computes the maximum allowed packets in flight: `limit = max(1, min(int(self.cwnd), MAX_WINDOW))`.
  2. While `self.pending` has items and `len(self.inflight) < limit`:
     - Dequeues item, assigns packet sequence number `self.next_seq`, and advances it modulo $2^{16}$.
     - Encrypts and frames the packet via `self.ep._seal()` with `FLAG_RELIABLE` enabled.
     - Records an `_Inflight` tracking record (storing wire bytes, timestamp, retry count) in `self.inflight[seq]`.
     - Transmits wire bytes over UDP via `self.ep._raw()`.

#### `Channel._on_ack(self, plain: bytes)`
- **Purpose:** Processes incoming cumulative ACKs and SACK ranges from the receiver.
- **Implementation Logic:**
  1. Unpacks `cum_ack` and selective range blocks `[(a_0, b_0), (a_1, b_1), ...]`.
  2. Identifies all inflight sequence numbers acknowledged by `cum_ack` or covered by SACK ranges.
  3. Measures RTT from packets acked without prior retransmissions (`tries == 0`) and updates RTO via `_rtt_sample()`.
  4. Calls `_cc_on_ack()` to expand `cwnd` according to Slow Start or CUBIC curves.
  5. **Fast Retransmit:** Inspects remaining unacknowledged packets. If $\ge 3$ later packets have been acknowledged past an unacked sequence number, flags the packet and retransmits it immediately.
  6. Calls `_pump()` to immediately utilize freed window slots.

#### `Channel._stream_in(self, mtype: int, stream: int, plain: bytes)`
- **Purpose:** Manages in-order delivery and fragment reassembly on a per-stream basis on the receiver side.
- **Implementation Logic:**
  1. Parses `sseq` (32-bit stream sequence number) and `last` flag from the `INNER` header.
  2. Drops duplicate fragments (`sseq < expected`).
  3. If fragment arrives out of order (`sseq > expected`), stores it in stream buffer `st["buf"]`.
  4. When the expected sequence number arrives, appends payload to `st["partial"]` and drains subsequent contiguous buffered fragments from `st["buf"]`.
  5. When a fragment with `last == 1` is processed, delivers the complete reconstructed message to `self.inbox` and resets the stream accumulator.

#### `Channel.tick(self, now: float)`
- **Purpose:** Invoked periodically by the endpoint's timer loop (every 20 ms) to manage retransmissions and peer liveness.
- **Implementation Logic:**
  1. Iterates over `self.inflight.values()`. If `now - p.sent_at >= self.rto`:
     - Checks if retry count exceeded `MAX_RETRIES` (12). If so, marks `self.dead = True` and logs peer failure.
     - Retransmits timed-out packets via `_retransmit()`.
     - Doubles RTO (exponential backoff capped at 3.0 s) and invokes `_loss_event(timeout=True)`.
  2. Calls `_pump()` to refresh window utilization.

---

### 2.2. Class `Endpoint`: Network I/O and Channel Multiplexer

Binds raw UDP sockets, hosts execution threads, and dispatches packets.

#### `Endpoint.__init__(self, passphrase, bind=("0.0.0.0", 0), server=False, ...)`
- **Purpose:** Binds the physical UDP socket, configures OS buffers, and spawns background worker threads.
- **Implementation Logic:**
  1. Instantiates `Cipher(passphrase)` for authenticated encryption.
  2. Creates and binds `socket.socket(socket.AF_INET, socket.SOCK_DGRAM)`.
  3. Sets `SO_RCVBUF` and `SO_SNDBUF` to 4 MiB each to prevent OS socket buffer overflows during high-throughput bursts.
  4. Launches two daemon threads: `_recv_loop` (network datagram listener) and `_timer_loop` (periodic 20 ms timer).

#### `Endpoint._seal(self, mtype, flags, stream, seq, plain: bytes) -> bytes`
- **Purpose:** Constructs the 12-byte protocol header and seals the payload with AEAD encryption.
- **Implementation Logic:**
  1. Sets `FLAG_ENC` on header flags.
  2. Formats the 12-byte protocol header: `P.build_header(mtype, seq, OVERHEAD + len(plain), flags, stream)`.
  3. Encrypts payload with `self.cipher.seal(plain, aad=header)`.
  4. Returns `header + ciphertext_and_tag`.

#### `Endpoint._open(self, data: bytes)`
- **Purpose:** Authenticates and unpacks an incoming wire datagram.
- **Implementation Logic:**
  1. Checks if length $\ge 12$ bytes and unpacks header.
  2. Passes ciphertext and header AAD to `self.cipher.open(data[12:], aad=data[:12])`.
  3. Returns `(mtype, flags, stream, seq, plain)` if valid; returns `None` if tampered with or corrupted.

#### `Endpoint._dispatch(self, data, addr)`
- **Purpose:** Decrypts datagrams and routes them to the associated `Channel`.
- **Implementation Logic:**
  1. Unpacks and decrypts data via `_open()`. If validation fails, drops silently.
  2. On server mode: Validates `MSG_CONNECT` packets against TCP session tokens (`sid_ok`) before binding a new `Channel` to `addr`.
  3. Routes authentic packets to `ch.on_packet()`.

---

### 2.3. Class `TcpLink`: Framed Encrypted TCP Transport

Manages persistent TCP sessions for control messaging and file negotiation.

#### `TcpLink.send(self, mtype: int, body=None) -> bool`
- **Purpose:** Enqueues a message for transmission over TCP without blocking the caller.
- **Implementation Logic:**
  1. Serializes body into bytes.
  2. Prepares 12-byte header with `FLAG_ENC` and encrypts payload with `self.cipher.seal(plain, hdr)`.
  3. Places `hdr + sealed_blob` onto thread-safe queue `self.q` drained by `_write_loop`.

#### `TcpLink.recv(self) -> tuple[int, bytes]`
- **Purpose:** Blocks until one complete encrypted frame is read and decrypted from the TCP stream.
- **Implementation Logic:**
  1. Reads exactly 12 bytes (`_recv_exact`) and unpacks header.
  2. Validates frame size $\le 1$ MiB.
  3. Reads exactly `length` bytes from socket and decrypts using `self.cipher.open()`.
  4. Returns `(mtype, decrypted_plaintext)`.

---

## 3. Supplementary Support Functions & Integration Workflow

### 3.1. Arithmetic & Network Utilities

* **`seq_lt(a: int, b: int) -> bool`**
  - Evaluates whether sequence number $a < b$ in 16-bit circular modular space.
  - Calculated as: `a != b and ((a - b) & 0xFFFF) >= 0x8000`. Handles wrap-around seamlessly (e.g., $65535 < 0$ evaluates to `True`).

* **`_recv_exact(sock, n: int) -> bytes`**
  - Iteratively reads from a streaming TCP socket until exactly $n$ bytes have been collected or raises `ConnectionError` if the peer disconnects prematurely. Solves TCP packet fragmentation and concatenation.

* **`Channel.net_stats(self) -> dict`**
  - Returns a real-time telemetry dictionary containing current network performance metrics:
    - `rtt_ms`: Smoothed round trip time in milliseconds.
    - `rto_ms`: Current retransmission timeout in milliseconds.
    - `cwnd`: Congestion window size in packets.
    - `inflight`: Number of packets currently in flight.
    - `queued`: Number of fragments awaiting window capacity.
    - `sent`, `retx`, `rx`, `dup`: Cumulative packet counters.

* **`Channel.backlog(self) -> int`**
  - Returns the sum of pending and inflight packets (`len(self.pending) + len(self.inflight)`). Used by `client_core.py` to implement flow control and back-pressure.

---

### 3.2. End-to-End File Transfer Workflow (`client_core.py`)

```mermaid
sequenceDiagram
    autonumber
    participant ClientA as Sender (Client A)
    participant Server as Central Server
    participant ClientB as Receiver (Client B)

    Note over ClientA,ClientB: Phase 1: Negotiation over TCP (Control Plane)
    ClientA->>ClientA: Hash file: sha256 = compute_sha256_file(path)
    ClientA->>Server: TCP MSG_FILE_SEND {to: "bob", name, size, sha256, ref}
    Server->>ClientB: TCP MSG_FILE_SEND (Forward offer)
    ClientB->>Server: TCP MSG_FILE_OK {ref, ok: true}
    Server->>ClientA: TCP MSG_FILE_OK {ref, to: "bob", sid}

    Note over ClientA,ClientB: Phase 2: Reliable Streaming over UDP (Data Plane)
    ClientA->>Server: UDP Channel Handshake (MSG_CONNECT with session token)
    loop For each 1000-byte file chunk
        ClientA->>Server: UDP MSG_FILE_DATA (Fragmented, Sequenced, Encrypted)
        Server->>ClientB: UDP MSG_FILE_DATA (Relayed)
        ClientB-->>Server: UDP MSG_ACK (Cumulative + SACK)
        Server-->>ClientA: UDP MSG_ACK (Relayed)
    end
    ClientA->>Server: UDP MSG_FILE_DONE {file_id, sha256}
    Server->>ClientB: UDP MSG_FILE_DONE (Relayed)

    Note over ClientA,ClientB: Phase 3: Integrity Verification & Verdict over TCP
    ClientB->>ClientB: Verify: verify_sha256_file(received_path, sha256)
    ClientB->>Server: TCP MSG_FILE_DONE {file_id, ok: true}
    Server->>ClientA: TCP MSG_FILE_DONE {file_id, ok: true}
```

1. **Pre-computation:** Sender computes the whole-file SHA-256 hash using streaming blocks via `compute_sha256_file()`.
2. **TCP Negotiation:** Sender issues `MSG_FILE_SEND` over TCP. The receiver accepts via `MSG_FILE_OK` (or declines with `MSG_FILE_NO`).
3. **Pipelined UDP Streaming:** Sender streams 1,000-byte chunks into `ch.send(P.MSG_FILE_DATA, chunk, stream=stream)`. The reliable `Channel` fragments, sequences, encrypts with AES-256-GCM, and pipelines chunks through the sliding window.
4. **Relay & Back-pressure:** The server relays UDP chunks. The sender monitors `ch.backlog()`; if backlog exceeds 300 packets, sender pauses reading from disk, preventing memory bloat.
5. **Reassembly & Cryptographic Verdict:** Receiver's `_stream_in` reassembles fragments in sequence. Once the final fragment arrives, receiver writes the file to disk, verifies the SHA-256 hash, and signals completion via `MSG_FILE_DONE`.

---

## 4. Parameter Reference Table

| Constant | Value | Description |
| :--- | :--- | :--- |
| `MAX_FRAG` | `1100` bytes | Maximum payload per datagram, keeping total UDP packet size under 1,280 bytes. |
| `MAX_WINDOW` | `256` packets | Hard upper bound of unacknowledged packets permitted in flight. |
| `INIT_CWND` | `10.0` packets | Initial congestion window size for Slow Start. |
| `MAX_RETRIES` | `12` attempts | Maximum consecutive retransmissions before marking peer as dead. |
| `MIN_RTO` / `MAX_RTO` | `0.15` s / `3.0` s | Lower and upper clamping bounds for Retransmission Timeout. |
| `RX_WINDOW` | `1024` packets | Sequence number forward acceptance window for out-of-order buffering. |
| `CUBIC_C` | `2.0` | CUBIC scaling constant determining acceleration rate. |
| `CUBIC_BETA` | `0.7` | Multiplicative window decrease factor applied upon loss events. |
| `OVERHEAD` | `28` bytes | AEAD expansion per datagram: 12-byte Nonce + 16-byte Tag. |
| `CHUNK` | `1000` bytes | Application file slice read from disk in `client_core.py`. |

---

### 3.2. End-to-End File Transfer Workflow (`client_core.py`)

```mermaid
sequenceDiagram
    autonumber
    participant ClientA as Sender (Client A)
    participant Server as Central Server
    participant ClientB as Receiver (Client B)

    Note over ClientA,ClientB: Phase 1: Negotiation over TCP (Control Plane)
    ClientA->>ClientA: Hash file: sha256 = compute_sha256_file(path)
    ClientA->>Server: TCP MSG_FILE_SEND {to: "bob", name, size, sha256, ref}
    Server->>ClientB: TCP MSG_FILE_SEND (Forward offer)
    ClientB->>Server: TCP MSG_FILE_OK {ref, ok: true}
    Server->>ClientA: TCP MSG_FILE_OK {ref, to: "bob", sid}

    Note over ClientA,ClientB: Phase 2: Reliable Streaming over UDP (Data Plane)
    ClientA->>Server: UDP Channel Handshake (MSG_CONNECT with session token)
    loop For each 1000-byte file chunk
        ClientA->>Server: UDP MSG_FILE_DATA (Fragmented, Sequenced, Encrypted)
        Server->>ClientB: UDP MSG_FILE_DATA (Relayed)
        ClientB-->>Server: UDP MSG_ACK (Cumulative + SACK)
        Server-->>ClientA: UDP MSG_ACK (Relayed)
    end
    ClientA->>Server: UDP MSG_FILE_DONE {file_id, sha256}
    Server->>ClientB: UDP MSG_FILE_DONE (Relayed)

    Note over ClientA,ClientB: Phase 3: Integrity Verification & Verdict over TCP
    ClientB->>ClientB: Verify: verify_sha256_file(received_path, sha256)
    ClientB->>Server: TCP MSG_FILE_DONE {file_id, ok: true}
    Server->>ClientA: TCP MSG_FILE_DONE {file_id, ok: true}
```

1. **Pre-computation:** Sender computes the whole-file SHA-256 hash using streaming blocks via `compute_sha256_file()`.
2. **TCP Negotiation:** Sender issues `MSG_FILE_SEND` over TCP. The receiver accepts via `MSG_FILE_OK` (or declines with `MSG_FILE_NO`).
3. **Pipelined UDP Streaming:** Sender streams 1,000-byte chunks into `ch.send(P.MSG_FILE_DATA, chunk, stream=stream)`. The reliable `Channel` fragments, sequences, encrypts with AES-256-GCM, and pipelines chunks through the sliding window.
4. **Relay & Back-pressure:** The server relays UDP chunks. The sender monitors `ch.backlog()`; if backlog exceeds 300 packets, sender pauses reading from disk, preventing memory bloat.
5. **Reassembly & Cryptographic Verdict:** Receiver's `_stream_in` reassembles fragments in sequence. Once the final fragment arrives, receiver writes the file to disk, verifies the SHA-256 hash, and signals completion via `MSG_FILE_DONE`.

---

## 4. Parameter Reference Table

| Constant | Value | Description |
| :--- | :--- | :--- |
| `MAX_FRAG` | `1100` bytes | Maximum payload per datagram, keeping total UDP packet size under 1,280 bytes. |
| `MAX_WINDOW` | `256` packets | Hard upper bound of unacknowledged packets permitted in flight. |
| `INIT_CWND` | `10.0` packets | Initial congestion window size for Slow Start. |
| `MAX_RETRIES` | `12` attempts | Maximum consecutive retransmissions before marking peer as dead. |
| `MIN_RTO` / `MAX_RTO` | `0.15` s / `3.0` s | Lower and upper clamping bounds for Retransmission Timeout. |
| `RX_WINDOW` | `1024` packets | Sequence number forward acceptance window for out-of-order buffering. |
| `CUBIC_C` | `2.0` | CUBIC scaling constant determining acceleration rate. |
| `CUBIC_BETA` | `0.7` | Multiplicative window decrease factor applied upon loss events. |
| `OVERHEAD` | `28` bytes | AEAD expansion per datagram: 12-byte Nonce + 16-byte Tag. |
| `CHUNK` | `1000` bytes | Application file slice read from disk in `client_core.py`. |

---

## 5. Library Dependencies & Module Roles

The networking and transport implementation in `src/transport.py` is written on Python standard library modules paired with the project's cryptographic engine:

### 5.1. Python Standard Library (`stdlib`)
| Module | Specific Import / Function | Role & Implementation Responsibility |
| :--- | :--- | :--- |
| **`socket`** | `AF_INET`, `SOCK_DGRAM`, `SOCK_STREAM`, `SOL_SOCKET`, `SO_RCVBUF`, `SO_SNDBUF` | Creates and binds raw UDP sockets for multi-stream file streaming and TCP stream sockets for control links; configures 4 MiB socket buffers. |
| **`threading`** | `Thread`, `Lock`, `RLock` | Manages concurrent execution: dedicated receiver thread (`_recv_loop`), high-resolution 20 ms timer thread (`_timer_loop`), per-channel worker threads, and thread-safe lock synchronization. |
| **`queue`** | `Queue` | Thread-safe FIFO message queues for non-blocking asynchronous TCP writes (`_write_loop`) and UDP channel inbox event dispatching. |
| **`collections`** | `deque` | High-performance double-ended queue holding pending sliding window packets awaiting window availability (`self.pending`). |
| **`struct`** | `pack`, `unpack`, `unpack_from`, `Struct("!IB")` | Formats and parses binary protocol headers, sequence numbers, stream identifiers, cumulative ACKs, and SACK selective range blocks. |
| **`time`** | `time.time`, `time.sleep` | High-resolution timestamping for RTT and RTO calculations, exponential backoff, timeout detection, and CUBIC epoch elapsed time $t$. |
| **`random`** | `random.random` | Generates floating-point random numbers to simulate packet loss on outgoing datagrams when configured with the `--loss` parameter. |
| **`json`** | `loads`, `dumps` | Encodes and decodes JSON control payloads, session identification tokens (`sid`), and channel IDs (`cid`). |
| **`logging`** | `getLogger` | Structured event logging and diagnostics under the `"vc.transport"` logger namespace. |

### 5.2. Internal Application Modules
| Module Path | Imported Component | Role & Implementation Responsibility |
| :--- | :--- | :--- |
| **`protocol`** (`P`) | Header formats, constants, flags | Supplies `HEADER_FORMAT`, `HEADER_SIZE`, packet building/unpacking functions, message types (`MSG_FILE_DATA`, `MSG_ACK`), and bitmask flags (`FLAG_ENC`, `FLAG_RELIABLE`). |
| **`crypto`** | `Cipher`, `CryptoError`, `OVERHEAD` | Authenticated AEAD payload sealing and opening; provides `OVERHEAD = 28` bytes (12-byte Nonce + 16-byte Tag) for packet framing calculations. |

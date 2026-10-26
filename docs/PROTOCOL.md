# VCP/1 Protocol Specification Document

**VCP/1** (Virtual Collaboration Protocol Version 1) is a custom application-layer protocol built for real-time messaging, active user discovery, and reliable streaming/file transfer over local networks. This specification acts as a clear, binding contract between the client and the server.

### Core Architecture & Technical Premises

- **Hybrid Transport Architecture:**
  - **TCP Link:** Used for persistent control signaling, authentication, presence, broadcast chat, and direct messaging (guaranteeing in-order delivery without message drops).
  - **UDP Streaming:** Used for high-throughput, time-sensitive file transfers with independent stream multiplexing to eliminate Head-of-Line (HoL) blocking. Reliability (Sequencing, SACK, Retransmission, and Congestion Control) is handled at the application layer.
- **Data Delivery Method:** Message routing and peer discovery are arbitrated through a central server/tracker.
- **Numeric Formatting:** Network Byte Order (Big-Endian) across all multi-byte header fields.
- **Text Standardization:** UTF-8 encoding for all string payloads and JSON bodies.
- **Security:** Authenticated encryption via AES-256-GCM. The 12-byte header serves as Additional Authenticated Data (AAD).

---

### Packet Structure

Each datagram / frame consists of a fixed **12-byte header**, followed by a variable-length payload.

|   Byte    |    0    |   1   |   2    |   3    |   4    |   5    |    6    |  7  |    8    |   9    |   10   |   11   |
| :-------: | :-----: | :---: | :----: | :----: | :----: | :----: | :-----: | :-: | :-----: | :----: | :----: | :----: |
| **Field** |  Magic  | Magic |  Ver   |  Type  | Flags  | Stream |   Seq   | Seq | Length  | Length | Length | Length |
| **Size**  | 2 bytes |       | 1 byte | 1 byte | 1 byte | 1 byte | 2 bytes |     | 4 bytes |        |        |        |

> **Payload (Length bytes, can be 0 up to 1 MiB)**

#### Table 1: Header Fields Description

| Field      | Offset |  Size   |  Type   | Description                                                                                     |
| :--------- | :----: | :-----: | :-----: | :---------------------------------------------------------------------------------------------- |
| **Magic**  |   0    | 2 bytes |  char   | Fixed `0x56 0x43` (ASCII `"VC"`). Packets with invalid magic bytes are dropped immediately.     |
| **Ver**    |   2    | 1 byte  |  uint8  | Protocol version, currently set to `1`.                                                         |
| **Type**   |   3    | 1 byte  |  uint8  | Message type identifier (see Table 3).                                                          |
| **Flags**  |   4    | 1 byte  | bitmask | Operational control flags (see Table 2).                                                        |
| **Stream** |   5    | 1 byte  |  uint8  | Stream Identifier (`0` = Control/Chat signaling; `1–255` = Multiplexed file transfers).         |
| **Seq**    |   6    | 2 bytes | uint16  | Sequence number (`0–65535`, wraps around). Used for reliable ordering and packet loss tracking. |
| **Length** |   8    | 4 bytes | uint32  | Total byte size of the payload (includes the 28-byte GCM overhead if encrypted).                |

#### Table 2: Flags Field Bitmask (Updated)

|   Bit   |  Mask  |     Name     | Description                                                                                  |
| :-----: | :----: | :----------: | :------------------------------------------------------------------------------------------- |
|  **0**  | `0x01` | **RELIABLE** | **Reliable:** Packet is sequenced, requires an explicit ACK, and is retransmitted if lost.   |
|  **1**  | `0x02` |   **EOM**    | **End-of-Message:** Indicates the final chunk/packet of a fragmented message or file stream. |
|  **2**  | `0x04` |   **ENC**    | **Encrypted:** Indicates the payload is encrypted with AES-256-GCM.                          |
|  **3**  | `0x08` |   **BIN**    | **Binary:** Indicates payload contains raw binary data rather than serialized JSON.          |
| **4–7** |   -    |      -       | Reserved for future extensions (must be transmitted as `0`).                                 |

---

### Message Types

_Direction notation:_ `C -> S` indicates Client to Server, `S -> C` indicates Server to Client, `Bidirectional` indicates both directions.

#### Table 3: Complete Message Types List

|           Hex Code           | Message Name |   Direction   | Payload | Description                                 |
| :--------------------------: | :----------- | :-----------: | :-----: | :------------------------------------------ |
|     **Connection Group**     |              |               |         |                                             |
|             0x01             | CONNECT      |    C -> S     |  JSON   | Handshake initiation                        |
|             0x02             | CONN_OK      |    S -> C     |  JSON   | Handshake acknowledged                      |
|             0x03             | QUIT         | Bidirectional |  Empty  | Graceful connection termination             |
|             0x04             | ERROR        |    S -> C     |  JSON   | Protocol or state error notification        |
|             0x05             | ACK          | Bidirectional | Binary  | Transport-level Cumulative ACK + SACK body  |
|       **Login Group**        |              |               |         |                                             |
|             0x10             | LOGIN        |    C -> S     |  JSON   | Client authentication request               |
|             0x11             | LOGIN_OK     |    S -> C     |  JSON   | Login success with user session details     |
|             0x12             | LOGIN_FAIL   |    S -> C     |  JSON   | Login failed (invalid credentials)          |
| **Friends / Presence Group** |              |               |         |                                             |
|             0x20             | USERS        | Bidirectional |  JSON   | Active online peer list                     |
|             0x21             | USER_IN      |    S -> C     |  JSON   | User online event broadcast                 |
|             0x22             | USER_OUT     |    S -> C     |  JSON   | User offline event broadcast                |
|             0x23             | PING         | Bidirectional |  JSON   | Liveness check (Heartbeat ping)             |
|             0x24             | PONG         | Bidirectional |  JSON   | Heartbeat response (RTT calculation)        |
|             0x25             | STATUS       | Bidirectional |  JSON   | Broadcast custom status (online/away/busy)  |
|     **Messaging Group**      |              |               |         |                                             |
|             0x30             | CHAT         | Bidirectional |  JSON   | Global public chat broadcast                |
|             0x31             | DM           | Bidirectional |  JSON   | Direct unicast message between peers        |
|             0x32             | TYPING       | Bidirectional |  JSON   | Real-time typing notification               |
|   **File Transfer Group**    |              |               |         |                                             |
|             0x40             | FILE_SEND    | Bidirectional |  JSON   | Transfer offer / metadata (name, size, SHA) |
|             0x41             | FILE_OK      | Bidirectional |  JSON   | Receiver accepts transfer offer             |
|             0x42             | FILE_NO      | Bidirectional |  JSON   | Receiver declines / cancels transfer        |
|             0x43             | FILE_DATA    | Bidirectional | Binary  | Raw file data chunk                         |
|             0x44             | FILE_DONE    | Bidirectional |  JSON   | Final transfer confirmation / verdict       |

---

### Packet Byte Structure Example (CONNECT Packet)

**Header Binary Layout (12 Bytes):**

```text
56 43 | 01 | 01 | 00 | 00 | 00 01 | 00 00 00 1B
Magic  Ver Type Flag Stream  Seq       Length = 27
```

# Giao Thức Truyền Tải Dữ Liệu (Protocol Specification)

## 1. Payload Data (27 Bytes UTF-8 JSON)

```json
{ "client": "desktop-app/2.4" }
```

---

## 2. JSON Payload Schemas per Message Type

### CONNECT (0x01)

```json
{
  "client": "desktop-app/2.4"
}
```

### CONN_OK (0x02)

```json
{
  "server_time": 1711928000.5,
  "proto": 1,
  "udp_port": 9000
}
```

### ERROR (0x04)

```json
{
  "code": "access_denied",
  "detail": "Invalid token or state"
}
```

### LOGIN (0x10)

```json
{
  "username": "viet_nguyen",
  "password": "my_secure_password_123"
}
```

### LOGIN_OK (0x11)

```json
{
  "username": "viet_nguyen",
  "sid": "7a8b9c0d1e2f3a4b",
  "udp_port": 9000,
  "users": [
    { "name": "charlie", "status": "online" },
    { "name": "emma", "status": "away" }
  ]
}
```

### LOGIN_FAIL (0x12)

```json
{
  "reason": "Wrong password"
}
```

### USERS (0x20)

```json
{
  "users": [
    { "name": "charlie", "status": "online" },
    { "name": "emma", "status": "busy" },
    { "name": "viet_nguyen", "status": "online" }
  ]
}
```

### USER_IN (0x21)

```json
{
  "name": "grace",
  "status": "online"
}
```

### USER_OUT (0x22)

```json
{
  "name": "grace"
}
```

### STATUS (0x25)

```json
{
  "user": "viet_nguyen",
  "status": "away"
}
```

### CHAT (0x30)

**Client -> Server:**

```json
{
  "text": "good morning everyone"
}
```

**Server -> Client:**

```json
{
  "from": "viet_nguyen",
  "text": "good morning everyone",
  "ts": 1711928120.0
}
```

### DM (0x31)

**Client -> Server:**

```json
{
  "to": "charlie",
  "text": "are you free right now?"
}
```

**Server -> Client:**

```json
{
  "from": "viet_nguyen",
  "to": "charlie",
  "text": "are you free right now?",
  "ts": 1711928150.0
}
```

### TYPING (0x32)

```json
{
  "to": "charlie"
}
```

### FILE_SEND (0x40)

```json
{
  "to": "charlie",
  "file_id": 105,
  "name": "project_document.docx",
  "size": 2097152,
  "sha256": "8e3b7a1f...",
  "ref": "t1"
}
```

### FILE_OK (0x41)

```json
{
  "file_id": 105
}
```

### FILE_NO (0x42)

```json
{
  "file_id": 105,
  "reason": "declined"
}
```

### FILE_DATA (0x43)

- **Format:** Binary Chunk
- **Structure:**
  - `file_id` (4 bytes, uint32)
  - `chunk_index` (4 bytes, uint32)
  - `raw_bytes` (N bytes data)

### FILE_DONE (0x44)

```json
{
  "file_id": 105,
  "ok": true,
  "reason": ""
}
```

---

### Error Codes and Connection Handling Policies

| Code | Status Name                                         | Post-Transmission Handling                               |
| :--: | :-------------------------------------------------- | :------------------------------------------------------- |
| 400  | Malformed Packet (Corrupted JSON or missing fields) | Keep connection alive                                    |
| 401  | Not Authenticated                                   | Keep connection alive                                    |
| 403  | Invalid Password                                    | Keep connection alive, terminate after 3 failed attempts |
| 404  | Target User Not Found                               | Keep connection alive                                    |
| 405  | Message Not Allowed in Current State                | Keep connection alive                                    |
| 409  | Username Already Online                             | Keep connection alive                                    |
| 413  | Payload Exceeds Max Limit (1 MiB)                   | Terminate connection                                     |
| 426  | Invalid Magic or Protocol Version                   | Terminate connection                                     |
| 408  | Request Timeout                                     | Terminate connection                                     |

# VCP/1 Protocol Specification Document

**VCP/1** (Vietnam Chat Protocol Version 1) is a custom application-layer protocol built for chat and file sharing programs running on a local area network (LAN). This specification acts as a clear, binding contract between the client and the server. By following these rules, both sides can easily connect and talk to each other without needing any extra setup.

### Core Architecture & Technical Premises

- **Transport Foundation:** The system uses standard TCP connections for control/messaging and UDP for heartbeat/discovery and reliable file chunk transfer (`FILE_DATA` / `FILE_ACK`).
- **Data Delivery Method:** Every text message and file control message is sent through a central server, while file chunks are transferred over UDP with application-layer sequence numbers, sliding window, ACKs, and retransmission.
- **Numeric Formatting:** Every multi-byte number inside the fixed header is organized using big-endian format, matching traditional network byte alignment.
- **Text Standardization:** All textual data and string variables must use standard UTF-8 encoding.
- **Port Assignment:** The system listens on TCP port 5000 by default, though developers can modify this parameter if necessary.

---

### Packet Structure

Each packet consists of a fixed 12-byte header, followed by a variable-length payload.

|   Byte    |    0    |   1   |   2    |   3    |   4    |   5    |    6    |  7  |    8    |   9    |   10   |   11   |
| :-------: | :-----: | :---: | :----: | :----: | :----: | :----: | :-----: | :-: | :-----: | :----: | :----: | :----: |
| **Field** |  Magic  | Magic |  Ver   |  Type  | Flags  |  Rsv   |   Seq   | Seq | Length  | Length | Length | Length |
| **Size**  | 2 bytes |       | 1 byte | 1 byte | 1 byte | 1 byte | 2 bytes |     | 4 bytes |        |        |        |

> **Payload (Length bytes, can be 0)**

#### Table 1: Header Fields Description

| Field    | Offset |  Size   |  Type  | Description                                                            |
| :------- | :----: | :-----: | :----: | :--------------------------------------------------------------------- |
| Magic    |   0    | 2 bytes |  char  | Always 0x56 0x43 ("VC"). Connection terminates if mismatched.          |
| Version  |   2    | 1 byte  | uint8  | Protocol version, currently set to 1.                                  |
| Type     |   3    | 1 byte  | uint8  | Message type identifier (see Table 3).                                 |
| Flags    |   4    | 1 byte  |  bit   | Operational flags (see Table 2).                                       |
| Reserved |   5    | 1 byte  | uint8  | Reserved for future use; send as 0, receiver should ignore.            |
| Seq      |   6    | 2 bytes | uint16 | Incremental sequence number from sender; responses mirror request Seq. |
| Length   |   8    | 4 bytes | uint32 | Total byte size of the payload.                                        |

#### Table 2: Flags Field Bitmask

| Bit | Mask | Name | Description                                  |
| :-: | :--: | :--: | :------------------------------------------- |
|  0  | 0x01 | EOM  | End-of-Message indicator.                    |
|  1  | 0x02 | ENC  | Encrypted payload flag.                      |
|  2  | 0x04 | BIN  | Binary payload indicator (non-JSON payload). |
| 3-7 |  -   |  -   | Reserved, must send as 0.                    |

---

### Message Types

_Direction notation:_ `C -> S` indicates client to server transmission, `S -> C` indicates server to client transmission.

#### Table 3: Complete Message Types List

|           Hex Code           | Message Name |   Direction   | Payload | Description                                      |
| :--------------------------: | :----------- | :-----------: | :-----: | :----------------------------------------------- |
|     **Connection Group**     |              |               |         |                                                  |
|             0x01             | CONNECT      |    C -> S     |  JSON   | Request connection                               |
|             0x02             | CONN_OK      |    S -> C     |  JSON   | Connection successful                            |
|             0x03             | QUIT         | Bidirectional |  Empty  | Quit / Leave (standard command style)            |
|             0x04             | ERROR        |    S -> C     |  JSON   | Report error                                     |
|       **Login Group**        |              |               |         |                                                  |
|             0x10             | LOGIN        |    C -> S     |  JSON   | Send user/pass to enter                          |
|             0x11             | LOGIN_OK     |    S -> C     |  JSON   | Login successful                                 |
|             0x12             | LOGIN_FAIL   |    S -> C     |  JSON   | Wrong password, try again                        |
| **Friends / Presence Group** |              |               |         |                                                  |
|             0x20             | USERS        | Bidirectional |  JSON   | Online users list                                |
|             0x21             | USER_IN      |    S -> C     |  JSON   | Someone entered (IN)                             |
|             0x22             | USER_OUT     |    S -> C     |  JSON   | Someone left (OUT)                               |
|             0x23             | PING         | Bidirectional |  Empty  | Ask "Still there?"                               |
|             0x24             | PONG         | Bidirectional |  Empty  | Answer "Still here!"                             |
|             0x25             | STATUS       | Bidirectional |  JSON   | Change status (Online/Busy/Away)                 |
|     **Messaging Group**      |              |               |         |                                                  |
|             0x30             | CHAT         | Bidirectional |  JSON   | Public room chat (Broadcast)                     |
|             0x31             | DM           | Bidirectional |  JSON   | Direct Message (Private)                         |
|             0x32             | TYPING       | Bidirectional |  JSON   | Typing status...                                 |
|   **File Transfer Group**    |              |               |         |                                                  |
|             0x40             | FILE_SEND    | Bidirectional |  JSON   | Want to send this file                           |
|             0x41             | FILE_OK      | Bidirectional |  JSON   | Agree to receive file                            |
|             0x42             | FILE_NO      | Bidirectional |  JSON   | Decline to receive file                          |
|             0x43             | FILE_DATA    | Bidirectional | Binary  | Raw file data chunks (4B file_id + chunk_bytes)  |
|             0x44             | FILE_DONE    | Bidirectional |  JSON   | File transfer finished (DONE)                    |
|             0x45             | FILE_ACK     | Bidirectional |  JSON   | Acknowledge received file chunk over UDP         |

---

### Packet Byte Structure Example (CONNECT Packet)

**Header Binary Layout:**

```text
56 43 | 01 | 01 | 01 | 00 | 00 01 | 00 00 00 1B
Magic  Ver Type Flag Rsv   Seq       Length = 27
```

**Payload Data:**

```json
{ "client": "desktop-app/2.4" }
```

---

### JSON & Binary Payload Schemas per Message Type

**CONNECT (0x01)**

```json
{
  "client": "desktop-app/2.4"
}
```

**CONN_OK (0x02)**

```json
{
  "server": "vcp1-server/1.0",
  "heartbeat": 30
}
```

**ERROR (0x04)**

```json
{
  "code": 403,
  "reason": "access denied"
}
```

**LOGIN (0x10)**

```json
{
  "username": "viet_nguyen",
  "password": "my_secure_password_123"
}
```

**LOGIN_OK (0x11)**

```json
{
  "username": "viet_nguyen",
  "users": ["charlie", "emma", "frank"]
}
```

**LOGIN_FAIL (0x12)**

```json
{
  "code": 401,
  "reason": "invalid password"
}
```

**USERS (0x20)**

```json
{
  "users": ["charlie", "emma", "frank", "viet_nguyen"]
}
```

**USER_IN (0x21)**

```json
{
  "username": "grace"
}
```

**USER_OUT (0x22)**

```json
{
  "username": "grace",
  "reason": "logout"
}
```

**STATUS (0x25)**

```json
{
  "status": "AWAY"
}
```

**CHAT (0x30)**

- **C -> S:**
  ```json
  {
    "text": "good morning everyone"
  }
  ```
- **S -> C:**
  ```json
  {
    "from": "viet_nguyen",
    "text": "good morning everyone",
    "ts": 1792454400
  }
  ```

**DM (0x31)**

- **C -> S:**
  ```json
  {
    "to": "charlie",
    "text": "are you free right now?"
  }
  ```
- **S -> C:**
  ```json
  {
    "from": "viet_nguyen",
    "to": "charlie",
    "text": "are you free right now?",
    "ts": 1792454460
  }
  ```

**TYPING (0x32)**

```json
{
  "is_typing": false
}
```

**FILE_SEND (0x40)**

```json
{
  "to": "charlie",
  "file_id": 105,
  "name": "project_document.docx",
  "size": 2097152,
  "chunk_size": 32768,
  "sha256": "8e3b7a1f..."
}
```

**FILE_OK (0x41)**

```json
{
  "to": "viet_nguyen",
  "file_id": 105
}
```

**FILE_NO (0x42)**

```json
{
  "to": "viet_nguyen",
  "file_id": 105,
  "reason": "storage full"
}
```

**FILE_DATA (0x43) — Binary Payload Layout (`Flags` includes `BIN = 0x04`, last chunk includes `EOM = 0x01`)**

```text
+-----------------------+------------------------------------+
| file_id (4 bytes, !I) | raw_chunk_bytes (0 .. chunk_size)  |
+-----------------------+------------------------------------+
Header Seq = chunk index (0, 1, 2, ...)
```

**FILE_DONE (0x44)**

```json
{
  "to": "viet_nguyen",
  "file_id": 105,
  "ok": true
}
```

**FILE_ACK (0x45)**

```json
{
  "file_id": 105
}
```
_(Note: Header `Seq` mirrors the acknowledged chunk's `Seq` number)_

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

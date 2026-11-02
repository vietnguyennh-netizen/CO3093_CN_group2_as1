import struct
import json

MAGIC = b"VC"
VERSION = 1
HEADER_FORMAT = "!2sBBBBHI"  # 12 bytes: Magic(2s), Ver(B), Type(B), Flags(B), Stream(B), Seq(H), Len(I)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
# Flags 
FLAG_RELIABLE = 0x01  # Bit 0 (0000 0001): Gói cần ACK & Retransmit (cho UDP)
FLAG_EOM      = 0x02  # Bit 1 (0000 0010): End-of-Message (Gói cuối của file/tin nhắn)
FLAG_ENC      = 0x04  # Bit 2 (0000 0100): Payload đã được mã hóa AES
FLAG_BIN      = 0x08  # Bit 3 (0000 1000): Payload là dữ liệu nhị phân (Binary)

# Connection Group
MSG_CONNECT   = 0x01
MSG_CONN_OK   = 0x02
MSG_QUIT      = 0x03
MSG_ERROR     = 0x04
MSG_ACK       = 0x05

# Login Group
MSG_LOGIN     = 0x10
MSG_LOGIN_OK  = 0x11
MSG_LOGIN_FAIL= 0x12

# Friends / Presence Group
MSG_USERS     = 0x20
MSG_USER_IN   = 0x21
MSG_USER_OUT  = 0x22
MSG_PING      = 0x23
MSG_PONG      = 0x24
MSG_STATUS    = 0x25  # Feature mới

# Messaging Group
MSG_CHAT      = 0x30
MSG_DM        = 0x31
MSG_TYPING    = 0x32  # Feature mới

# File Transfer Group
MSG_FILE_SEND = 0x40
MSG_FILE_OK   = 0x41
MSG_FILE_NO   = 0x42
MSG_FILE_DATA = 0x43
MSG_FILE_DONE = 0x44

MAX_PAYLOAD_SIZE = 1024 * 1024
MSG_NAMES = {v: k for k, v in list(globals().items()) if k.startswith("MSG_")}


def encode_body(body) -> bytes:
    """Serialize a message body (dict/list -> JSON, str -> UTF-8, bytes as is)."""
    if body is None:
        payload = b""
    elif isinstance(body, (dict, list)):
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif isinstance(body, str):
        payload = body.encode("utf-8")
    elif isinstance(body, (bytes, bytearray, memoryview)):
        payload = bytes(body)
    else:
        payload = str(body).encode("utf-8")
    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError("Payload exceeds maximum limit of 1 MiB")
    return payload


def decode_json(data: bytes):
    """Parse a JSON body; returns {} for an empty body."""
    if not data:
        return {}
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"Malformed JSON or invalid UTF-8 payload: {e}")




def build_header(mtype: int, seq: int, length: int, flags: int = 0, stream: int = 0) -> bytes:
    return struct.pack(HEADER_FORMAT, MAGIC, VERSION, mtype, flags, stream, seq & 0xFFFF, length)


def pack_packet(mtype: int, seq: int, body: dict | str | bytes | None = None,
                flags: int = 0, stream: int = 0) -> bytes:
    """Plain (unencrypted) packet = header + payload. Mostly useful for tests/debugging;
    the real transport encrypts the payload (see transport.py / crypto.py)."""
    payload = encode_body(body)
    return build_header(mtype, seq, len(payload), flags, stream) + payload


def unpack_header(header_bytes: bytes):
    """Returns (mtype, flags, stream, seq, length)."""
    if len(header_bytes) < HEADER_SIZE:
        raise ValueError("Header size too small")
    magic, ver, mtype, flags, stream, seq, length = struct.unpack(HEADER_FORMAT, header_bytes[:HEADER_SIZE])
    if magic != MAGIC or ver != VERSION:
        raise ValueError("Invalid Magic or Protocol Version")
    if length > MAX_PAYLOAD_SIZE + 64:
        raise ValueError("Length field too large")
    if mtype not in MSG_NAMES:
        raise ValueError(f"Unknown Message Type: {mtype}")
    return mtype, flags, stream, seq, length
import struct
import json

MAGIC = b"VC"
VERSION = 1
HEADER_FORMAT = "!2sBBBBHI"  # 12 bytes: Magic(2s), Ver(B), Type(B), Flags(B), Rsv(B), Seq(H), Len(I)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# Connection Group
MSG_CONNECT   = 0x01
MSG_CONN_OK   = 0x02
MSG_QUIT      = 0x03
MSG_ERROR     = 0x04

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



def build_header(mtype: int, seq: int, length: int, flags: int = 0, rsv: int = 0) -> bytes:
    return struct.pack(HEADER_FORMAT, MAGIC, VERSION, mtype, flags, rsv, seq & 0xFFFF, length)


def pack_packet(mtype: int, seq: int, body: dict | str | bytes | None = None,
                flags: int = 0, rsv: int = 0) -> bytes:
    """Plain (unencrypted) packet = header + payload. Mostly useful for tests/debugging;
    the real transport encrypts the payload (see transport.py / crypto.py)."""
    payload = encode_body(body)
    return build_header(mtype, seq, len(payload), flags, rsv) + payload


def unpack_header(header_bytes: bytes):
    """Returns (mtype, flags, rsv, seq, length)."""
    if len(header_bytes) < HEADER_SIZE:
        raise ValueError("Header size too small")
    magic, ver, mtype, flags, rsv, seq, length = struct.unpack(HEADER_FORMAT, header_bytes[:HEADER_SIZE])
    if magic != MAGIC or ver != VERSION:
        raise ValueError("Invalid Magic or Protocol Version")
    if length > MAX_PAYLOAD_SIZE + 64:
        raise ValueError("Length field too large")
    if mtype not in MSG_NAMES:
        raise ValueError(f"Unknown Message Type: {mtype}")
    return mtype, flags, rsv, seq, length
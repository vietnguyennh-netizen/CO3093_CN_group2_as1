import struct
import json

MAGIC = b"VC"
VERSION = 1
HEADER_FORMAT = "!2sBBBBHI"  # 12 bytes: Magic(2s), Ver(B), Type(B), Flags(B), Rsv(B), Seq(H), Len(I)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PAYLOAD_SIZE = 1024 * 1024  # 1 MiB limit

# Flags Bitmask
FLAG_EOM = 0x01
FLAG_ENC = 0x02
FLAG_BIN = 0x04

# File Data Binary Prefix
FILE_DATA_PREFIX_FORMAT = "!I"
FILE_DATA_PREFIX_SIZE = struct.calcsize(FILE_DATA_PREFIX_FORMAT)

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
MSG_FILE_ACK  = 0x45  # new Feauture

"""Đóng gói payload của MSG_FILE_DATA với {4 byte file_id (!I), raw_chunk_bytes.}"""
def pack_file_data_payload(file_id: int, chunk_bytes: bytes) -> bytes:
    if not (0 <= file_id <= 0xFFFFFFFF):
        raise ValueError("file_id must be a 32-bit unsigned integer")
    return struct.pack(FILE_DATA_PREFIX_FORMAT, file_id) + chunk_bytes

"""Giải nén payload của MSG_FILE_DATA thành {4 byte file_id (!I), raw_chunk_bytes}."""
def unpack_file_data_payload(payload: bytes) -> tuple[int, bytes]:
    if len(payload) < FILE_DATA_PREFIX_SIZE:
        raise ValueError("FILE_DATA payload too short (missing 4-byte file_id)")
    (file_id,) = struct.unpack(FILE_DATA_PREFIX_FORMAT, payload[:FILE_DATA_PREFIX_SIZE])
    return file_id, payload[FILE_DATA_PREFIX_SIZE:]


"""Đóng gói gói tin (TCP/UDP): trả về header và payload."""
def pack_packet(mtype: int, seq: int, body: dict | str | bytes | None = None, flags: int = 0) -> bytes:
    if body is None:
        payload = b""
    elif isinstance(body, (dict, list)):
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif isinstance(body, str):
        payload = body.encode("utf-8")
    elif isinstance(body, bytes):
        payload = body
    else:
        payload = str(body).encode("utf-8")

    if len(payload) > MAX_PAYLOAD_SIZE:  # 1 MiB limit
        raise ValueError("Payload exceeds maximum limit of 1 MiB")

    header = struct.pack(HEADER_FORMAT, MAGIC, VERSION, mtype, flags, 0, seq & 0xFFFF, len(payload))
    return header + payload


"""Giải nén header gói tin, dùng cho TCP hoặc UDP datagram."""
def unpack_header(header_bytes: bytes):
    if len(header_bytes) < HEADER_SIZE:
        raise ValueError("Header size too small")
    magic, ver, mtype, flags, rsv, seq, length = struct.unpack(HEADER_FORMAT, header_bytes[:HEADER_SIZE])
    if magic != MAGIC or ver != VERSION:
        raise ValueError("Invalid Magic or Protocol Version")
    if length > MAX_PAYLOAD_SIZE:
        raise ValueError("Payload exceeds maximum limit of 1 MiB")
    return mtype, flags, seq, length

"""Giải nén toàn bộ gói tin (dùng cho UDP datagram hoặc buffer đã đọc đủ): trả về (mtype, flags, seq, payload)."""
def unpack_packet(packet_bytes: bytes):
    if len(packet_bytes) < HEADER_SIZE:
        raise ValueError("Packet too short to contain VCP/1 header")
    mtype, flags, seq, length = unpack_header(packet_bytes[:HEADER_SIZE])
    payload = packet_bytes[HEADER_SIZE:]
    if len(payload) != length:
        raise ValueError(f"Payload length mismatch: header says {length}, got {len(payload)}")
    return mtype, flags, seq, payload

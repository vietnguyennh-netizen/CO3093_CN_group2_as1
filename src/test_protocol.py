import socket
import struct
import threading
import time
import pytest

import protocol as P
from crypto import Cipher
from transport import _recv_exact, TcpLink

KEY = "test-secret-key-123"
cipher = Cipher(KEY)


# =====================================================================
# S1-01: Packet hợp lệ & Decode
# =====================================================================
def test_s1_01_valid_packet():
    data = {"user": "alice", "msg": "hello"}
    raw = P.pack_packet(P.MSG_LOGIN, seq=1, body=data)

    mtype, flags, stream, seq, length = P.unpack_header(raw[: P.HEADER_SIZE])
    assert mtype == P.MSG_LOGIN
    assert seq == 1

    body = P.decode_json(raw[P.HEADER_SIZE :])
    assert body == data


# =====================================================================
# S1-02: Ký tự đặc biệt, Tiếng Việt, Emoji, Payload rỗng & JSON lỗi
# =====================================================================
def test_s1_02_empty_and_special_payload():
    # 1. Payload rỗng
    raw_empty = P.pack_packet(P.MSG_PING, seq=1, body=None)
    _, _, _, _, length = P.unpack_header(raw_empty[: P.HEADER_SIZE])
    assert length == 0
    assert P.decode_json(raw_empty[P.HEADER_SIZE :]) == {}

    # 2. Tiếng Việt + Emoji + Xuống dòng
    special_text = "Xin chào Bách Khoa! 🇻🇳 🎉\nDòng 2\n\tTab"
    raw_special = P.pack_packet(P.MSG_CHAT, seq=2, body=special_text)
    decoded_text = raw_special[P.HEADER_SIZE :].decode("utf-8")
    assert decoded_text == special_text


def test_s1_02_malformed_json_raises_error():
    broken_bytes = b'{"name": "alice", broken_json'
    with pytest.raises(Exception):
        P.decode_json(broken_bytes)


# =====================================================================
# S1-03: Header ngắn (< 12 bytes)
# =====================================================================
def test_s1_03_short_header_raises_error():
    short_raw = b"VC\x01\x01"  # Chỉ có 4 bytes
    with pytest.raises(ValueError, match="Header size too small"):
        P.unpack_header(short_raw)


# =====================================================================
# S1-04: Magic / Version sai & Message Type lạ
# =====================================================================
def test_s1_04_invalid_magic_or_version():
    bad_magic = struct.pack("!2sBBBBHI", b"XX", 1, P.MSG_LOGIN, 0, 0, 1, 0)
    with pytest.raises(ValueError, match="Invalid Magic or Protocol Version"):
        P.unpack_header(bad_magic)

    bad_version = struct.pack("!2sBBBBHI", P.MAGIC, 99, P.MSG_LOGIN, 0, 0, 1, 0)
    with pytest.raises(ValueError, match="Invalid Magic or Protocol Version"):
        P.unpack_header(bad_version)


def test_s1_04_unknown_message_type_raises_error():
    # 0xFE = 254 (không nằm trong danh sách MSG_NAMES)
    bad_type = struct.pack("!2sBBBBHI", P.MAGIC, P.VERSION, 0xFE, 0, 0, 1, 0)
    with pytest.raises(ValueError, match="Unknown [mM]essage [tT]ype"):
        P.unpack_header(bad_type)


# =====================================================================
# S1-03 & S1-04 (Tầng Transport): Payload bị cắt cụt giữa chừng
# =====================================================================
def test_s1_03_s1_04_truncated_payload():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    def sender():
        client = socket.socket()
        client.connect(("127.0.0.1", port))
        # Khai báo payload dài 100B nhưng chỉ gửi 20B rồi ngắt
        fake_hdr = P.build_header(P.MSG_CHAT, 1, 100)
        client.sendall(fake_hdr + b"12345678901234567890")
        client.close()

    t = threading.Thread(target=sender)
    t.start()
    conn, _ = server_sock.accept()

    hdr = _recv_exact(conn, P.HEADER_SIZE)
    _, _, _, _, length = P.unpack_header(hdr)
    assert length == 100

    # Phải bắt được lỗi khi dữ liệu bị cắt giữa chừng
    with pytest.raises(ConnectionError):
        _recv_exact(conn, length)

    conn.close()
    server_sock.close()
    t.join()


# =====================================================================
# S1-05: TCP dính gói (Sticky) và xé nhỏ gói (Fragmented)
# =====================================================================
def test_s1_05_tcp_sticky_and_fragmented_stream():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    # Đóng gói 3 packet chuẩn thô
    pkt1 = P.pack_packet(P.MSG_CHAT, 1, {"text": "Tin nhan 1"})
    pkt2 = P.pack_packet(P.MSG_CHAT, 2, {"text": "Tin nhan 2"})
    pkt3 = P.pack_packet(P.MSG_DM,   3, {"text": "Tin nhan 3 bi cat nho"})

    def sender():
        client = socket.socket()
        client.connect(("127.0.0.1", port))
        
        # 1. Gửi dính 2 gói pkt1 và pkt2 vào 1 lần send
        client.sendall(pkt1 + pkt2)
        time.sleep(0.05)

        # 2. Xé nhỏ gói pkt3 gửi làm 3 mảnh ngắt quãng
        client.sendall(pkt3[:5])
        time.sleep(0.02)
        client.sendall(pkt3[5:15])
        time.sleep(0.02)
        client.sendall(pkt3[15:])
        
        time.sleep(0.05)
        client.close()

    t = threading.Thread(target=sender)
    t.start()
    
    conn, _ = server_sock.accept()
    

    # Đọc tuần tự từng gói ra từ TCP stream (giải quyết cả dính gói lẫn xé gói)
    received_packets = []
    for _ in range(3):
        hdr = _recv_exact(conn, P.HEADER_SIZE)
        mtype, flags, stream, seq, length = P.unpack_header(hdr)
        payload = _recv_exact(conn, length)
        body = P.decode_json(payload)
        received_packets.append((mtype, seq, body))

    conn.close()
    server_sock.close()
    t.join()

    # Kiểm tra kết quả
    assert received_packets[0][2]["text"] == "Tin nhan 1"
    assert received_packets[1][2]["text"] == "Tin nhan 2"
    assert received_packets[2][2]["text"] == "Tin nhan 3 bi cat nho"
    print("PASS: TCP Sticky and Fragmentation handling works perfectly!")
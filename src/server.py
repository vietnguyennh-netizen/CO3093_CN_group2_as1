import socket
import sys
from protocol import (
    HEADER_SIZE,
    MSG_CONNECT,
    MSG_CONN_OK,
    MSG_ERROR,
    pack_packet,
    unpack_header,
)

HOST = "127.0.0.1"
PORT = 8888

def recv_exact(sock, num_bytes):
    """Đọc chính xác num_bytes từ socket. Trả về None nếu client ngắt kết nối giữa chừng."""
    data = bytearray()
    while len(data) < num_bytes:
        try:
            packet = sock.recv(num_bytes - len(data))
            if not packet:
                return None  # Client đã đóng socket
            data.extend(packet)
        except (ConnectionResetError, socket.timeout):
            return None
    return bytes(data)

def start_server():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_sock.bind((HOST, PORT))
        server_sock.listen(5)
        print(f"[*] Server dang lang nghe tai {HOST}:{PORT}...")

        while True:
            conn, addr = server_sock.accept()
            print(f"\n[+] Co ket noi moi tu {addr}")
            conn.settimeout(5.0)  # Giới hạn 5s cho việc bắt tay

            try:
                # 1. Nhận 12 bytes Header
                header_bytes = recv_exact(conn, HEADER_SIZE)
                if not header_bytes:
                    print("[-] Client ngat ket noi truoc khi gui goi tin.")
                    continue

                mtype, flags, seq, length = unpack_header(header_bytes)

                # 2. Nhận phần Payload
                payload_bytes = recv_exact(conn, length) if length > 0 else b""

                # 3. Xử lý bắt tay Handshake
                if mtype == MSG_CONNECT:
                    print(f"[<] Nhan MSG_CONNECT (Seq={seq}) tu {addr}")
                    
                    # (Tùy chọn: Bật dòng sleep bên dưới khi muốn test S2-05 Timeout)
                    import time; time.sleep(10)

                    # Gửi phản hồi ACK (MSG_CONN_OK)
                    ack_packet = pack_packet(
                        mtype=MSG_CONN_OK,
                        seq=seq,
                        body={"status": "success", "msg": "Handshake OK"}
                    )
                    conn.sendall(ack_packet)
                    print(f"[>] Da gui MSG_CONN_OK ve cho {addr}. Handshake thanh cong!")
                else:
                    err_packet = pack_packet(MSG_ERROR, seq=seq, body="Goi tin khong hop le")
                    conn.sendall(err_packet)

            except (socket.timeout, ConnectionResetError, ValueError) as e:
                print(f"[!] Loi xu ly client {addr}: {e}")
            finally:
                conn.close()
                print(f"[*] Da dong socket voi {addr} an toan.")

    except KeyboardInterrupt:
        print("\n[*] Server dang dung...")
    finally:
        server_sock.close()

if __name__ == "__main__":
    start_server()
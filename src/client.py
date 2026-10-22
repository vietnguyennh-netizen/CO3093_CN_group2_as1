import socket
import sys
from protocol import (
    HEADER_SIZE,
    MSG_CONNECT,
    MSG_CONN_OK,
    pack_packet,
    unpack_header,
)

def do_handshake(host="127.0.0.1", port=8888, timeout_sec=3.0):
    client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_sock.settimeout(timeout_sec)  # Chống treo vô hạn (S2-02, S2-03, S2-05)

    try:
        print(f"[*] Dang ket noi toi Server {host}:{port}...")
        client_sock.connect((host, port))
        print("[+] Ket noi TCP thanh cong! Dang gui loi chao Handshake...")

        # 1. Gửi gói MSG_CONNECT
        packet = pack_packet(
            mtype=MSG_CONNECT,
            seq=1,
            body={"client_version": 1, "app": "VC_Collab"}
        )
        client_sock.sendall(packet)

        # 2. Chờ nhận ACK (MSG_CONN_OK) từ Server
        header_bytes = client_sock.recv(HEADER_SIZE)
        if not header_bytes or len(header_bytes) < HEADER_SIZE:
            print("[!] Server dong ket noi ma khong gui phan hoi.")
            return False

        mtype, flags, seq, length = unpack_header(header_bytes)
        body = client_sock.recv(length).decode("utf-8") if length > 0 else ""

        if mtype == MSG_CONN_OK:
            print(f"[SUCCESS] Handshake hoan tat! Nhan tu Server: {body}")
            return True
        else:
            print(f"[FAIL] Server tu choi handshake (Mtype={hex(mtype)}).")
            return False

    except ConnectionRefusedError:
        print("[ERROR] Khong the ket noi: Server chua bat hoac sai Port!")
        return False
    except socket.timeout:
        print(f"[ERROR] Timeout! Qua {timeout_sec}s ma khong nhan duoc ACK tu Server.")
        return False
    except Exception as e:
        print(f"[ERROR] Loi ngoai le: {e}")
        return False
    finally:
        client_sock.close()
        print("[*] Da dong socket Client an toan.")

if __name__ == "__main__":
    target_port = 8888
    if len(sys.argv) > 1:
        target_port = int(sys.argv[1])
    do_handshake(port=target_port)
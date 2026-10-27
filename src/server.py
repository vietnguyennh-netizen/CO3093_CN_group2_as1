
import sys
import threading
import time
import protocol
import config
import socket 
import auth
import user_manager
class Session:
    def __init__(self, conn, addr):
        self.conn = conn
        self.addr = addr # (ip, port) tuple
        self.username = None
        self.udp_port = None
        self.state = config.STATE_CONNECTED
        self.last_seen = time.time()
        self.send_lock = threading.Lock()
        self.failed_logins = 0


def recv_exact(conn:socket.socket, n: int ):
    # Purpose: Receive exactly n bytes from the connection, raising an error if the connection is closed prematurely
    buf = b""
    while len(buf) < n:
        chunk = n - len(buf)
        data = conn.recv(chunk)
        if data == b"":
            raise ConnectionError("Connection closed by peer")
        buf = buf + data
    return buf

    # Turn raw command line into (host, post) tuple
    # Input: ["src/server.py", "0.0.0.0", "5000"]   
    #        └─ argv[0] ────┘  └argv[1]┘└argv[2]┘
    # Output: ("0.0.0.0", 5000)
def parse_args(argv):   
    # Purpose: Parse command line arguments into (host, port) tuple
    if (len(argv) == 1): 
        return (config.HOST, config.PORT)
    if (len(argv) == 2):
        return (argv[1], config.PORT)
    return (argv[1], int(argv[2]))

def read_packet(conn: socket.socket):
    # Purpose: Read a packet from the connection, returning the  message type, sequence number, and payload bytes.
    header = recv_exact(conn, protocol.HEADER_SIZE)
    mtype, flags, seq, length = protocol.unpack_header(header)
    if length > config.MAX_PAYLOAD:
        raise ValueError("Message Length exceed max payload length")
    body = recv_exact(conn, length)
    return mtype, seq, body

def handle_client(sess : Session, manager):
    # Purpose: Handle client session in a separate thread
    try:
        config.log("INFO", f"Handling client {sess.addr}, endpoint: {sess.conn.getsockname()}")
        while True:
            mtype, seq, body = read_packet(sess.conn)
            if (mtype == protocol.MSG_CONNECT and sess.state == config.STATE_CONNECTED):
                # Purpose: Handle the initial connection request from the client, prevent race condition when 2 sockets try to send data at the same time
                # Lock the send_lock to ensure thread-safe sending of the connection acknowledgment packet
                # Send the packet with the connection acknowledgment message (MSG_CONN_OK) to the client, including server information in the payload
                # Release the send_lock after sending the packet to allow other threads to send data
                config.log("INFO", f"CONNECT from {sess.addr} -> CONN_OK")
                packet = protocol.pack_packet(protocol.MSG_CONN_OK, seq, {"server": "vcp1-server/1.0"})
                try:
                    sess.send_lock.acquire()
                    sess.conn.send(packet)
                except OSError as e:
                    config.log("ERROR", f"{e} sending to {sess.addr}")
                finally:
                    sess.send_lock.release()
                sess.state = config.STATE_HANDSHAKEN
            elif (mtype == protocol.MSG_LOGIN and sess.state == config.STATE_HANDSHAKEN):
                # Purpose: Handle the login request
                config.log("INFO", f"LOGIN from {sess.addr} -> LOGIN_OK or LOGIN_FAIL")
                
            else:
                config.log("INFO", f"Received message type {mtype} from {sess.addr}, seq: {seq}, length: {len(body)}")
                packet = protocol.pack_packet(protocol.MSG_ERROR, seq, {"error": "Unexpected message type"})
                try:
                    sess.send_lock.acquire()
                    sess.conn.send(packet)
                except OSError as e:
                    config.log("ERROR", f"{e} sending to {sess.addr}")
                finally:
                    sess.send_lock.release()

            sess.last_seen = time.time()

    except OSError as e:
        config.log("ERROR", f"{e} handling client {sess.addr}")
    except ValueError as e:
        config.log("ERROR", f"Malformed packet from {sess.addr}: {e}")
    finally:
        try:
            sess.conn.close()
        except OSError:
            pass
        config.log("INFO", f"Closed connection with {sess.addr}")

# Main thread : Accepts handshakes and spawns new threads for each client session: new Session, state = CONNECTED
# Worker thread: Log greetings first
# Worker thread: Wait for handshake, send CONN_OK, state = HANDSHAKEN. If handshake fails, send ERROR, state = CLOSING
# 

def main():
    host, port = parse_args(sys.argv)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    manager = user_manager.UserManager()

    try:
        # Bind the socket to the specified host and port, and start listening for incoming connections
        # Purpose: Setup the factory-server socket to accept incoming client connections
        sock.bind((host, port))
        sock.listen(config.BACKLOG)
        # Get the actual host and port the server is listening on (useful if port 0 was specified)
        real_host, real_port = sock.getsockname()
        config.log("INFO", f"Server listening on {real_host}:{real_port}")
        
    except OSError as e:
        config.log("ERROR", f"Failed to bind to {host}:{port} - {e}")
        sock.close()
        sys.exit(1)

    try:
        # Purpose: Generate per-client session objects for each incoming connection
        while True:
            conn, addr = sock.accept()
            sess = Session(conn, addr)
            # Create a new thread to handle the client session
            client_thread = threading.Thread(target=handle_client, args=(sess, manager), daemon=True)
            client_thread.start()
    except OSError as e:
        config.log("ERROR", f"Error accepting connections: {e}")
    except KeyboardInterrupt:
        config.log("INFO", "Server shutting down due to keyboard interrupt.")
    finally:
        sock.close()
        config.log("INFO", "Server socket closed.")


if __name__ == "__main__":
    main()
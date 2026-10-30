
import sys
import threading
import time

from django.db.models import manager
import protocol
import config
import socket 
import auth
import user_manager
import discovery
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
    mtype, flags, stream, seq, length = protocol.unpack_header(header)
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
                packet = protocol.pack_packet(protocol.MSG_CONN_OK, seq, {"server_time": time.time(), "proto": protocol.VERSION, "udp_port": config.UDP_PORT})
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
                payload = protocol.decode_json(body)
                username = payload.get("username")

                # Invalid Username
                if not auth.validate_username(username):
                    config.log("INFO", f"Invalid username '{username}' from {sess.addr}")
                    packet = protocol.pack_packet(protocol.MSG_LOGIN_FAIL, seq, {"reason": "invalid username"})
                    sess.failed_logins += 1

                # Duplicate path
                elif not manager.add_session(username, sess):
                    config.log("INFO", f"Duplicated username '{username}' from {sess.addr}")
                    packet = protocol.pack_packet(protocol.MSG_LOGIN_FAIL, seq, {"reason": "username already online"})
                    sess.failed_logins += 1
                else:
                # Success path
                    sess.username = username
                    sess.state = config.STATE_AUTHENTICATED
                    config.log("INFO", f"Login Success from {sess.addr}")
                    packet = protocol.pack_packet(protocol.MSG_LOGIN_OK, seq, {"username" : username, "sid": str(id(sess)), "udp_port" : config.UDP_PORT, "users": [{"name": s.username, "status": "online"} for s in manager.snapshot() if s is not sess and s.username is not None]})

                try:
                    sess.send_lock.acquire()
                    sess.conn.send(packet)
                except OSError as e:
                    config.log("ERROR", f"{e} sending to {sess.addr}")
                finally:
                    sess.send_lock.release()

                if sess.failed_logins >= config.MAX_FAILED_LOGINS:
                    config.log("INFO", "Exceed max login attempts")
                    break

                # After a successful login, notify the other online users that a new user joined.
                if sess.state == config.STATE_AUTHENTICATED:
                    userin_packet = protocol.pack_packet(protocol.MSG_USER_IN, seq, {"name": username, "status": "online"})
                    sessions = manager.snapshot()
                    for s in sessions:
                        if s is not sess:
                            try:
                                s.send_lock.acquire()
                                s.conn.send(userin_packet)
                            except OSError as e:
                                config.log("ERROR", f"{e} sending to {s.addr}")
                            finally:
                                s.send_lock.release()

            elif (mtype == protocol.MSG_CHAT and sess.state == config.STATE_AUTHENTICATED):
                # Purpose: Handle chat messages from authenticated clients, broadcasting the message to all other authenticated clients.
                payload = protocol.decode_json(body)
                text = payload.get("text")
                from_user = sess.username
                ts = time.time() # Timestamp
                chat_packet = protocol.pack_packet(protocol.MSG_CHAT, 0, {"text": text, "from": from_user, "ts": ts})
                sessions = manager.snapshot()
                for s in sessions:
                    try:
                        s.send_lock.acquire()
                        s.conn.send(chat_packet)
                    except OSError as e:
                        config.log("ERROR", f"{e} sending to {s.addr}")
                    finally:
                        s.send_lock.release()

            elif (mtype == protocol.MSG_DM and sess.state == config.STATE_AUTHENTICATED):
                # Purpose : Handle direct messages (DM) from authenticated clients, sending the message only to the specified recipient if they are online.
                payload = protocol.decode_json(body)
                to = payload.get("to")
                text = payload.get("text")
                from_user = sess.username
                ts = time.time() # Timestamp
                dm_packet = protocol.pack_packet(protocol.MSG_DM, 0, {"text": text, "from": from_user, "to": to, "ts": ts})

                send_user = manager.get_user(to)
                if send_user is not None:
                    try:
                        send_user.send_lock.acquire()
                        send_user.conn.send(dm_packet)
                    except OSError as e:
                        config.log("ERROR", f"{e} sending to {send_user.addr}")
                    finally:
                        send_user.send_lock.release()
                else:
                    config.log("INFO", f"User '{to}' not found for DM from {sess.addr}")
                    error_packet = protocol.pack_packet(protocol.MSG_ERROR, seq, { "code": "not_found", "detail": "Target User Not Found" })
                    try:
                        sess.send_lock.acquire()
                        sess.conn.send(error_packet)
                    except OSError as e:
                        config.log("ERROR", f"{e} sending to {sess.addr}")
                    finally:
                        sess.send_lock.release()

            elif (mtype in (protocol.MSG_FILE_SEND, protocol.MSG_FILE_OK, protocol.MSG_FILE_NO, protocol.MSG_FILE_DONE) and sess.state == config.STATE_AUTHENTICATED):
                # Purpose : Route 4 control messages 
                # Your module routes three control messages:
                # FILE_SEND — "I want to send you this file" (offer)
                # FILE_OK — "yes, go ahead" (accept)
                # FILE_NO — "no, declined" (decline)

                # A ---FILE_SEND--> Server ---FILE_SEND--> B
                # B ---FILE_OK----> Server ---FILE_OK----> A
                # A ---FILE_DATA (UDP, direct)-----------> B
                # A ---FILE_DONE--> Server ---FILE_DONE--> B
                if mtype == protocol.MSG_FILE_SEND:
                    payload = protocol.decode_json(body)
                    file_id = payload.get("file_id")
                    from_user = sess.username
                    to_user = payload.get("to")
                    manager.record_transfer(file_id, from_user, to_user)

                    target_user = manager.get_user(to_user)
                    if target_user is not None:
                        try:
                            target_user.send_lock.acquire()
                            target_user.conn.send(protocol.pack_packet(protocol.MSG_FILE_SEND, seq, payload))
                        except OSError as e:
                            config.log("ERROR", f"{e} sending to {target_user.addr}")
                        finally:
                            target_user.send_lock.release()
                    else:
                        config.log("INFO", f"User '{to_user}' not found for FILE_SEND from {sess.addr}")
                        error_packet = protocol.pack_packet(protocol.MSG_ERROR, 0, { "code": "not_found", "detail": "Target User Not Found" })
                        try:
                            sess.send_lock.acquire()
                            sess.conn.send(error_packet)
                        except OSError as e:
                            config.log("ERROR", f"{e} sending to {sess.addr}")
                        finally:
                            sess.send_lock.release()
                else:
                    # Other file type handling (FILE_OK, FILE_NO, FILE_DONE)
                    payload = protocol.decode_json(body)
                    file_id = payload.get("file_id")
                    transfer = manager.get_transfer(file_id)
                    if transfer is None:
                        # No transfer record found for the given file_id
                        config.log("INFO", f"No transfer record found for file_id '{file_id}' from {sess.addr}")
                        error_packet = protocol.pack_packet(protocol.MSG_ERROR, seq, { "code": "not_found", "detail": "Transfer Record Not Found" })
                        try:
                            sess.send_lock.acquire()
                            sess.conn.send(error_packet)
                        except OSError as e:
                            config.log("ERROR", f"{e} sending to {sess.addr}")
                        finally:
                            sess.send_lock.release()
                    else:
                        # Purpose: Forward the file control message to the intended recipient based on the transfer record
                        from_user, to_user = transfer 
                        if sess.username.lower() == from_user.lower():
                            peer = to_user
                        else:
                            peer = from_user

                        target_user = manager.get_user(peer)
                        if target_user is not None:
                            try:
                                target_user.send_lock.acquire()
                                target_user.conn.send(protocol.pack_packet(mtype, 0, payload))
                            except OSError as e:
                                config.log("ERROR", f"{e} sending to {target_user.addr}")
                            finally:
                                target_user.send_lock.release()
                        else:
                            config.log("INFO", f"User '{peer}' not found for file control message from {sess.addr}")
                            error_packet = protocol.pack_packet(protocol.MSG_ERROR, seq, { "code": "not_found", "detail": "Target User Not Found" })
                            try:
                                sess.send_lock.acquire()
                                sess.conn.send(error_packet)
                            except OSError as e:
                                config.log("ERROR", f"{e} sending to {sess.addr}")
                            finally:
                                sess.send_lock.release()




            elif (mtype == protocol.MSG_QUIT):
                # Purpose: Graceful connection termination — the client is done. Break the loop so the
                # finally block closes the socket and announces USER_OUT exactly once.
                config.log("INFO", f"QUIT from {sess.addr}")
                break

            else:
                config.log("INFO", f"Received message type {mtype} from {sess.addr}, seq: {seq}, length: {len(body)}")
                packet = protocol.pack_packet(protocol.MSG_ERROR, seq, {"code": "not_allowed", "detail": "message not allowed in current state"})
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
            try:
                sess.conn.close()
            except OSError as e:
                config.log("ERROR", f"{e} closing connection with {sess.addr}")
            if sess.username is not None:
                removed = manager.remove_session(sess.username)
                if removed:
                    userout_packet = protocol.pack_packet(protocol.MSG_USER_OUT, 0, {"name": sess.username})
                    sessions = manager.snapshot()
                    for s in sessions:
                        try:
                            s.send_lock.acquire()
                            s.conn.send(userout_packet)
                        except OSError as e:
                            config.log("ERROR", f"{e} sending to {s.addr}")
                        finally:
                            s.send_lock.release()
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

    # Start the discovery thread to handle UDP heartbeats and session reaping
    # Start 2 threads: one for discovery (UDP heartbeats) and one for reaper (session cleanup)
    discovery_thread = threading.Thread(target=discovery.heartbeat_loop, args=(manager,), daemon=True)
    reaper_thread = threading.Thread(target=discovery.reaper_loop, args=(manager,), daemon=True)
    discovery_thread.start()
    reaper_thread.start()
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
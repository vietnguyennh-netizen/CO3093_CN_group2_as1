import socket
import time
import protocol
import config

def heartbeat_loop(manager):
    # Purpose: Periodically send heartbeat messages to all connected clients.
    # Bind the heartbeat loop to the manager instance, so it can access the user sessions.
    # Create UDP socket
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)  # Enable broadcast
    udp_sock.bind((config.HOST, config.UDP_PORT))  # Bind to the UDP port for sending heartbeats

    try :
        while True:
            data, addr = udp_sock.recvfrom(4096)
            # Miroring read packet for diagram, extract header and payload
            try:
                header = data[:protocol.HEADER_SIZE]
                mtype, flags, stream, seq, length = protocol.unpack_header(header)
                payload = protocol.decode_json(data[protocol.HEADER_SIZE:])
                username = payload.get("username")
                # VGalidation
                if mtype == protocol.MSG_PING:
                    username = payload.get("username")
                    if username is None:
                        continue          # malformed heartbeat — ignore, don't touch the table
                    sess = manager.get_user(username)
                    if sess is None:
                        continue          # not logged in — ignore
                    sess.last_seen = time.time()
                    sess.udp_port = addr[1]
            except ValueError  as e:
                config.log("ERROR", f"Failed to process heartbeat packet from {addr}: {e}")
    except OSError as e:
        config.log("ERROR", f"Heartbeat loop encountered an error: {e}")

def reaper_loop(manager):
    # Purpose: Periodically check for inactive sessions and remove them.
    while True:
        time.sleep(config.HEARTBEAT_INTERVAL)  # sweep once per second so stale sessions are reaped promptly
        try:
            for s in manager.snapshot():
                if s.username is None:
                    continue  # not authenticated yet — nothing to reap
                if time.time() - s.last_seen > config.HEARTBEAT_TIMEOUT:
                    config.log("INFO", f"Session for user {s.username} timed out due to inactivity.")
                    removed = manager.remove_session(s.username)
                    if removed:
                        user_out_packet = protocol.pack_packet(protocol.MSG_USER_OUT, 0, {"name": s.username})
                        # Broadcast USER_OUT to the remaining online users (the removed user is already gone).
                        for other in manager.snapshot():
                            try:
                                other.send_lock.acquire()
                                other.conn.send(user_out_packet)
                            except OSError as e:
                                config.log("ERROR", f"Failed to send USER_OUT packet to {other.username}: {e}")
                            finally:
                                other.send_lock.release()
                        # Close the dead session's socket to wake its blocked handler thread.
                        try:
                            s.conn.close()
                        except OSError as e:
                            config.log("ERROR", f"Failed to close connection for {s.username}: {e}")
                        config.log("INFO", f"Session for user {s.username} removed from active sessions.")
        
        except Exception as e:
            config.log("ERROR", f"Reaper loop encountered an error: {e}")
                    
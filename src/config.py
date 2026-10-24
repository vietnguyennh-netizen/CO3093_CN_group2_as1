import time

HOST = "0.0.0.0"
PORT = 5000
UDP_PORT = 5001

TCP_TIMEOUT = 15.0 #Seconds

HEARTBEAT_INTERVAL = 5.0 #Seconds
HEARTBEAT_TIMEOUT = 15.0 #Seconds

BACKLOG = 5

MAX_PAYLOAD = 1024 * 1024 # 1 MiB
MAX_USERNAME = 32  # Max username length
MAX_FAILED_LOGINS = 3 # Max failed login attempts before lockout

# STATE CONSTRAINTS
STATE_CONNECTED = 0
STATE_HANDSHAKEN = 1
STATE_AUTHENTICATED = 2
STATE_CLOSING = 3

def log(level, msg) -> None:
    stamp = time.strftime("%H:%M:%S" )
    print(f"{stamp} {level}: {msg}")

import threading

class UserManager:
    def __init__(self):
        self.sessions = {}  # Dictionary to hold active sessions, keyed by lowercase username
        self.lock = threading.Lock()  # Lock for thread-safe access to the sessions dictionary

        self.transfers = {}  # Dictionary to hold file transfer records, keyed by file_id
    def add_session(self, username: str, session) ->bool:
        # Purpose: Add new session, check and insert into sessions dictionary
        username_lower = username.lower()
        # Use with to guarantee the lock is released after the block is executed
        try:
            self.lock.acquire()
            if username_lower in self.sessions:
                return False
            self.sessions[username_lower] = session
            return True 
        finally:
            self.lock.release()

    def remove_session(self, username: str) -> bool:
        # Purpose: Remove session, check and remove from sessions dictionary
        username_lower = username.lower()
        try:
            self.lock.acquire()
            removed = self.sessions.pop(username_lower, None)
            return removed is not None
        finally:
            self.lock.release()

    def get_user(self, username: str):
        username_lower = username.lower()
        try:
            self.lock.acquire()
            session = self.sessions.get(username_lower)
            return session
        finally:
            self.lock.release()

    def snapshot(self) -> list:
        try:
            self.lock.acquire()
            session_list = []
            for session in self.sessions.values():
                session_list.append(session)
            return session_list
        finally:
            self.lock.release()

    def record_transfer(self, file_id, from_user, to_user):
        # Purpose: record a file transfer between users
        try:
            self.lock.acquire()
            self.transfers[file_id] = (from_user, to_user)
        finally:
            self.lock.release()

    def get_transfer(self, file_id):
        try:
            self.lock.acquire()
            return self.transfers.get(file_id)
        finally:
            self.lock.release()

    def get_endpoint(self, username):
        username_lower = username.lower()
        try:
            self.lock.acquire()
            session = self.sessions.get(username_lower)
            if session is None or session.udp_port is None:
                return None
            return (session.addr[0], session.udp_port)
        finally:
            self.lock.release()
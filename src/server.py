#!/usr/bin/env python3
"""server.py - VC collaboration server.

Two channels per client
  TCP (persistent) : handshake CONNECT/CONN_OK, LOGIN, presence (users, status, heartbeat),
                     global chat, DM, typing and the control messages of file transfers
                     (offer / accept / decline / final verdict).                 -> steps 2, 3, 5
  UDP              : the file data only (FILE_DATA + FILE_DONE), over our own reliable transport
                     (sequence numbers, ACK/SACK, retransmission, CUBIC).         -> step 6
                     The UDP channel is bound to a logged-in user with the one-time-per-session id
                     ("sid") that LOGIN_OK delivered over TCP, so strangers cannot use it.

Threads: 1 TCP accept thread, 1 thread per TCP client, 1 UDP receive thread, 1 UDP timer thread,
1 worker thread per UDP channel, 1 maintenance thread.                          -> step 4

Run:  python server.py --host 0.0.0.0 --port 9000 --key "my secret"     (same port number for TCP and UDP)
"""
import argparse
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
import struct
import threading
import time

import protocol as P
from crypto import (
    CryptoError,
    generate_x25519_keypair,
    compute_x25519_shared_secret,
    compute_psk_auth,
    verify_psk_auth,
)
from transport import Endpoint, TcpLink

log = logging.getLogger("vc.server")

IDLE_TIMEOUT = 15          # TCP: no frame (clients ping every 3 s) -> client is dropped
UDP_IDLE = 60              # UDP channel without traffic is closed (re-bound on the next transfer)
MAX_FILE = 32 * 1024 * 1024
USER_RE = re.compile(r"^[A-Za-z0-9_.-]{2,20}$")
STATUSES = {"online", "away", "busy"}


class UserDB:
    """Tiny persistent credential store (salted PBKDF2). Unknown names are registered on first login."""

    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        try:
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {}

    @staticmethod
    def _hash(pw, salt):
        return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 100_000).hex()

    def verify_or_register(self, name, pw):
        """Returns (ok, created)."""
        with self.lock:
            rec = self.data.get(name)
            if rec is None:
                salt = secrets.token_hex(16)
                self.data[name] = {"salt": salt, "hash": self._hash(pw, salt)}
                try:
                    with open(self.path, "w", encoding="utf-8") as f:
                        json.dump(self.data, f)
                except OSError as e:
                    log.warning("cannot save user db: %s", e)
                return True, True
            return hmac.compare_digest(rec["hash"], self._hash(pw, rec["salt"])), False


class Server:
    def __init__(self, host="0.0.0.0", port=9000, key="vc-demo-key", db_path="users.json", loss=0.0):
        self.key = key
        self.db = UserDB(db_path)
        self.lock = threading.RLock()
        self.sessions = {}      # username -> {"link": TcpLink, "sid", "udp": Channel|None, "status", "since", "ip"}
        self.by_sid = {}        # sid -> username
        self.files = {}         # file_id -> {"from","to","name","size","t"}
        self.next_fid = 1
        self.running = True
        self.ep = Endpoint(key, (host, port), server=True, on_message=self.on_udp_message,
                           on_dead=self._drop_udp, loss=loss, sid_ok=self._sid_ok)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((host, self.ep.port))
        self.tcp.listen(64)
        self.handlers = {                                   # TCP messages of logged-in users
            P.MSG_USERS: self.h_users, P.MSG_PING: self.h_ping, P.MSG_STATUS: self.h_status,
            P.MSG_CHAT: self.h_chat, P.MSG_DM: self.h_dm, P.MSG_TYPING: self.h_typing,
            P.MSG_FILE_SEND: self.h_file_send, P.MSG_FILE_OK: self.h_file_ok, P.MSG_FILE_NO: self.h_file_no,
            P.MSG_FILE_DONE: self.h_file_verdict,
        }
        threading.Thread(target=self._tcp_accept, name="tcp-accept", daemon=True).start()
        threading.Thread(target=self._maintenance, name="maintenance", daemon=True).start()
        log.info("server listening on TCP+UDP %s:%d", host, self.ep.port)

    @property
    def port(self):
        return self.ep.port

    def stop(self):
        self.running = False
        try:
            self.tcp.close()
        except OSError:
            pass
        with self.lock:
            links = [s["link"] for s in self.sessions.values()]
        for l in links:
            l.close()
        self.ep.stop()

    # ------------------------------------------------------------------ helpers
    def _users_list(self):
        with self.lock:
            return [{"name": n, "status": s["status"]} for n, s in sorted(self.sessions.items())]

    def _broadcast(self, mtype, body, exclude=None):
        with self.lock:
            links = [s["link"] for n, s in self.sessions.items() if n != exclude]
        for l in links:
            l.send(mtype, body)

    def _send_to(self, name, mtype, body):
        with self.lock:
            s = self.sessions.get(name)
        return bool(s) and s["link"].send(mtype, body)

    def _udp_to(self, name, mtype, body, stream):
        with self.lock:
            s = self.sessions.get(name)
            ch = s["udp"] if s else None
        return bool(ch) and ch.send(mtype, body, stream=stream)

    @staticmethod
    def _err(link, code, detail, **extra):
        link.send(P.MSG_ERROR, dict(code=code, detail=detail, **extra))

    def _sid_ok(self, token):
        with self.lock:
            return token in self.by_sid

    def _remove(self, name, link, reason):
        """Forget a user (only if the session still belongs to this TCP link)."""
        with self.lock:
            s = self.sessions.get(name)
            if not s or s["link"] is not link:
                return
            del self.sessions[name]
            self.by_sid.pop(s["sid"], None)
            dropped = [(fid, f) for fid, f in self.files.items() if name in (f["from"], f["to"])]
            for fid, _ in dropped:
                del self.files[fid]
        if s["udp"]:
            self.ep.close_channel(s["udp"])
        log.info("user %s left (%s)", name, reason)
        for fid, f in dropped:
            other = f["to"] if f["from"] == name else f["from"]
            self._send_to(other, P.MSG_FILE_NO, {"file_id": fid, "reason": f"{name} disconnected"})
        self._broadcast(P.MSG_USER_OUT, {"name": name})

    # ------------------------------------------------------------------ TCP: handshake, login, session
    def _tcp_accept(self):
        while self.running:
            try:
                conn, addr = self.tcp.accept()
            except OSError:
                break
            threading.Thread(target=self._tcp_session, args=(conn, addr), name=f"tcp-{addr[1]}",
                             daemon=True).start()

    def _tcp_session(self, conn, addr):
        link, name = TcpLink(conn, self.ep.cipher.clone()), None
        try:
            conn.settimeout(10)                              # a client must log in within 10 s
            while True:
                mtype, plain = link.recv()
                try:
                    b = P.decode_json(plain)
                    if not isinstance(b, dict):
                        raise ValueError
                except ValueError:
                    self._err(link, "bad_request", "malformed JSON body")
                    continue
                if mtype == P.MSG_QUIT:
                    break
                if name is None:                             # ---- not logged in yet
                    if mtype == P.MSG_CONNECT:
                        log.info("TCP connection from %s:%d (client=%s)", addr[0], addr[1], b.get("client"))
                        resp = {"server_time": time.time(), "proto": P.VERSION,
                                "udp_port": self.ep.port}
                        shared_secret = None
                        if "eph_pub" in b:
                            try:
                                c_pub_bytes = bytes.fromhex(b["eph_pub"])
                                c_auth = b.get("auth", "")
                                if not verify_psk_auth(self.key, b"CLIENT:", c_pub_bytes, c_auth):
                                    raise CryptoError("client PSK auth failed (MitM or wrong key)")
                                s_priv, s_pub_bytes = generate_x25519_keypair()
                                s_auth = compute_psk_auth(self.key, b"SERVER:", s_pub_bytes, extra=c_pub_bytes)
                                shared_secret = compute_x25519_shared_secret(s_priv, c_pub_bytes)
                                resp["eph_pub"] = s_pub_bytes.hex()
                                resp["auth"] = s_auth
                            except Exception as e:
                                log.warning("Handshake crypto error from %s:%d: %s", addr[0], addr[1], e)
                                link.abort()
                                break
                        link.send(P.MSG_CONN_OK, resp)
                        if shared_secret is not None:
                            link.cipher.rekey(shared_secret)
                    elif mtype == P.MSG_LOGIN:
                        res = self.tcp_login(b, addr, link)
                        if isinstance(res, str):
                            link.send(P.MSG_LOGIN_FAIL, {"reason": res})
                        else:
                            name = res["username"]
                            conn.settimeout(IDLE_TIMEOUT)    # from now on the heartbeat keeps us alive
                            link.send(P.MSG_LOGIN_OK, res)
                            self._broadcast(P.MSG_USER_IN, {"name": name, "status": "online"}, exclude=name)
                    else:
                        self._err(link, "not_logged_in", "login first")
                else:                                        # ---- logged in
                    h = self.handlers.get(mtype)
                    if h:
                        h(name, b, link)
        except socket.timeout:
            log.info("timeout: %s", name or f"{addr[0]} (never logged in)")
        except (OSError, ValueError, CryptoError):
            pass                                             # closed, wrong key or garbage: just drop it
        except Exception:
            log.exception("tcp session error")
        finally:
            if name:
                self._remove(name, link, "disconnected")
            link.close()

    def tcp_login(self, b, peer, link):
        """Returns the LOGIN_OK body (dict) or an error string."""
        name, pw = str(b.get("username", "")).strip(), str(b.get("password", ""))
        if not USER_RE.match(name):
            return "Username must be 2-20 characters: letters, digits, _ . -"
        if len(pw) < 3:
            return "Password must have at least 3 characters"
        ok, created = self.db.verify_or_register(name, pw)
        if not ok:
            log.info("failed login for %s from %s", name, peer[0])
            return "Wrong password"
        sid = secrets.token_hex(8)
        with self.lock:
            old = self.sessions.get(name)
            if old:
                self.by_sid.pop(old["sid"], None)
            self.sessions[name] = {"link": link, "sid": sid, "udp": None, "status": "online",
                                   "since": time.time(), "ip": peer[0], 'port': peer[1]}
            self.by_sid[sid] = name
        if old:                                              # same account logged in elsewhere / crashed
            old["link"].send(P.MSG_ERROR, {"code": "kicked", "detail": "logged in from another location"})
            threading.Timer(1.0, old["link"].close).start()
            if old["udp"]:
                self.ep.close_channel(old["udp"])
        log.info("login: %s from %s%s", name, peer[0], " (new account)" if created else "")
        return {"username": name, "users": self._users_list(), "created": created,
                "sid": sid, "udp_port": self.ep.port}

    # ------------------------------------------------------------------ TCP handlers
    def h_users(self, name, b, link):
        link.send(P.MSG_USERS, {"users": self._users_list()})

    def h_ping(self, name, b, link):
        link.send(P.MSG_PONG, {"t": b.get("t")})

    def h_status(self, name, b, link):
        st = b.get("status")
        if st not in STATUSES:
            return self._err(link, "bad_request", "unknown status")
        with self.lock:
            self.sessions[name]["status"] = st
        self._broadcast(P.MSG_STATUS, {"user": name, "status": st})

    def h_chat(self, name, b, link):
        text = str(b.get("text", ""))[:8000]
        if text.strip():
            self._broadcast(P.MSG_CHAT, {"from": name, "text": text, "ts": time.time()})

    def h_dm(self, name, b, link):
        to, text = str(b.get("to", "")), str(b.get("text", ""))[:8000]
        if not text.strip():
            return
        msg = {"from": name, "to": to, "text": text, "ts": time.time()}
        if not self._send_to(to, P.MSG_DM, msg):
            return self._err(link, "no_such_user", f"{to} is not online")
        if to != name:
            link.send(P.MSG_DM, msg)                         # echo so the sender sees it, ordered

    def h_typing(self, name, b, link):
        to = b.get("to")
        msg = {"from": name, "to": to}
        if to:
            self._send_to(to, P.MSG_TYPING, msg)
        else:
            self._broadcast(P.MSG_TYPING, msg, exclude=name)

    # ---- file transfer control (TCP): SEND(offer) -> OK/NO ; data + DONE go over UDP ; verdict over TCP
    def h_file_send(self, name, b, link):
        to, fname = str(b.get("to", "")), str(b.get("name", "file"))[:200]
        ref = b.get("ref")
        try:
            size = int(b.get("size", 0))
        except (TypeError, ValueError):
            size = 0
        if size <= 0 or size > MAX_FILE:
            return self._err(link, "bad_file", f"file size must be 1..{MAX_FILE} bytes", ref=ref)
        with self.lock:
            if to == name or to not in self.sessions:
                return self._err(link, "no_such_user", f"{to} is not available", ref=ref)
            fid = self.next_fid
            self.next_fid += 1
            self.files[fid] = {"from": name, "to": to, "name": fname, "size": size, "t": time.time()}
        link.send(P.MSG_FILE_SEND, {"file_id": fid, "ref": ref, "status": "pending", "to": to})
        self._send_to(to, P.MSG_FILE_SEND, {"file_id": fid, "from": name, "name": fname,
                                            "size": size, "sha256": b.get("sha256")})
        log.info("file offer #%d %s -> %s (%s, %d bytes)", fid, name, to, fname, size)

    def _file(self, b, who, role):
        try:
            fid = int(b.get("file_id"))
        except (TypeError, ValueError):
            return None, None
        f = self.files.get(fid)
        return (fid, f) if f and f[role] == who else (None, None)

    def h_file_ok(self, name, b, link):
        fid, f = self._file(b, name, "to")
        if f:
            self._send_to(f["from"], P.MSG_FILE_OK, {"file_id": fid})

    def h_file_no(self, name, b, link):
        fid, f = self._file(b, name, "to")
        if f:
            with self.lock:
                self.files.pop(fid, None)
            self._send_to(f["from"], P.MSG_FILE_NO, {"file_id": fid, "reason": b.get("reason", "declined")})

    def h_file_verdict(self, name, b, link):
        """Receiver's final result (TCP) -> forwarded to the sender (TCP)."""
        fid, f = self._file(b, name, "to")
        if f:
            with self.lock:
                self.files.pop(fid, None)
            self._send_to(f["from"], P.MSG_FILE_DONE, b)
            log.info("file #%d finished ok=%s", fid, b.get("ok"))

    # ------------------------------------------------------------------ UDP: bind + file relay
    def on_udp_message(self, ch, mtype, stream, body):
        if mtype == P.MSG_CONNECT:
            return self._udp_bind(ch)
        if not ch.user:
            return ch.send(P.MSG_ERROR, {"code": "no_session", "detail": "bind the UDP channel first"})
        if mtype == P.MSG_FILE_DATA:
            if len(body) < 8:
                return
            f = self.files.get(struct.unpack_from("!I", body)[0])
            if f and f["from"] == ch.user:
                self._udp_to(f["to"], P.MSG_FILE_DATA, body, stream)     # same stream => ordered at receiver
        elif mtype == P.MSG_FILE_DONE:
            try:
                b = P.decode_json(body)
                f = self.files.get(int(b.get("file_id")))
            except (ValueError, TypeError, AttributeError):
                return
            if f and f["from"] == ch.user:                               # sender finished -> receiver
                self._udp_to(f["to"], P.MSG_FILE_DONE, b, stream)

    def _udp_bind(self, ch):
        """First UDP packet: bind this UDP address to the user whose TCP login issued the sid."""
        with self.lock:
            name = self.by_sid.get(ch.token)
            s = self.sessions.get(name) if name else None
            if not s:
                return ch.send(P.MSG_ERROR, {"code": "no_session", "detail": "login first"})
            old, s["udp"], ch.user = s["udp"], ch, name
        if old and old is not ch:
            self.ep.close_channel(old)
        log.info("UDP channel for %s bound to %s:%d", name, ch.addr[0], ch.addr[1])
        ch.send(P.MSG_CONN_OK, {"cid": ch.sid, "server_time": time.time()})

    def _drop_udp(self, ch):
        with self.lock:
            s = self.sessions.get(ch.user) if ch.user else None
            if s and s["udp"] is ch:
                s["udp"] = None
        self.ep.close_channel(ch)

    # ------------------------------------------------------------------ housekeeping
    def _maintenance(self):
        while self.running:
            time.sleep(2)
            now = time.time()
            for ch in list(self.ep.channels.values()):
                idle = now - ch.last_rx
                if idle > (UDP_IDLE if ch.user else 30):
                    self._drop_udp(ch)
            with self.lock:
                for fid in [k for k, f in self.files.items() if now - f["t"] > 900]:
                    del self.files[fid]


def main():
    ap = argparse.ArgumentParser(description="VC collaboration server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000, help="port number used for both TCP (chat) and UDP (files)")
    ap.add_argument("--key", default=os.environ.get("VC_KEY", "vc-demo-key"),
                    help="shared secret used to derive the AES key (must match the clients)")
    ap.add_argument("--db", default="users.json")
    ap.add_argument("--loss", type=float, default=0.0, help="simulate outgoing UDP packet loss (0..1)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    srv = Server(a.host, a.port, a.key, a.db, a.loss)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("shutting down")
        srv.stop()


if __name__ == "__main__":
    main()

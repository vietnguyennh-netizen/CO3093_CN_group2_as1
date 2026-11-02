"""client_core.py - Network + data logic of the client (no UI code in here).

Two channels to the server:
  * TCP  (persistent TcpLink): handshake, login, presence, chat, DM, typing, heartbeat and the control
         messages of file transfers (offer / accept / decline / final verdict).
  * UDP  (reliable transport of transport.py): ONLY the file data (FILE_DATA + FILE_DONE). The UDP channel
         is bound on demand, when a transfer starts, with the session id the server issued at login.

The UI (webui.py + web/index.html) only talks to the public methods of ClientCore and reads `snapshot()`:

    web/index.html (view)  ->  webui.py (HTTP adapter)  ->  ClientCore (logic)  ->  transport.py (TCP / UDP)
"""
import hashlib
import logging
import math
import os
import re
import secrets
import socket
import struct
import threading
import time

import protocol as P
from crypto import (
    Cipher,
    CryptoError,
    generate_x25519_keypair,
    compute_x25519_shared_secret,
    compute_psk_auth,
    verify_psk_auth,
)
from transport import Endpoint, TcpLink

log = logging.getLogger("vc.client")

CHUNK = 1000                 # file bytes per FILE_DATA packet
SEND_BACKLOG = 300           # back-pressure: max unacked UDP packets queued by a file sender
MAX_FILE = 32 * 1024 * 1024
LIVENESS_TIMEOUT = 10        # no TCP frame from the server for this long -> reconnect
UDP_REUSE = 30               # a UDP channel unused for longer is re-bound (the server closes it after 60 s)
EMPTY_NET = {"rtt_ms": 0, "rto_ms": 0, "cwnd": 0, "inflight": 0, "queued": 0, "sent": 0, "retx": 0,
             "rx": 0, "dup": 0}


def _safe_name(name: str) -> str:
    name = os.path.basename(str(name).replace("\\", "/"))
    name = re.sub(r"[^\w.\- ()]", "_", name).strip(" .")
    return name or "file"


class ClientCore:
    def __init__(self, server, key, download_dir="downloads", loss=0.0):
        self.server, self.key, self.loss = server, key, loss
        self.cipher = Cipher(key)
        self.dl_dir = download_dir
        os.makedirs(self.dl_dir, exist_ok=True)
        self.lock = threading.RLock()
        self.login_lock = threading.Lock()
        self.udp_lock = threading.Lock()
        self.tcp = None                    # TcpLink
        self.ep = None                     # UDP Endpoint (file data only)
        self.udp_ch = None
        self.udp_used = 0.0
        self.sid, self.udp_port = None, server[1]
        self.last_rx = 0.0
        self.status = "disconnected"       # disconnected | connecting | online | reconnecting
        self.me = None
        self.creds = None
        self.error = ""
        self.users = {}                    # name -> status
        self.messages = []
        self._mid = 0
        self.epoch = 0
        self.transfers = {}                # local id -> dict
        self._tid = 0
        self.typing = {}
        self.app_rtt = None
        self._token = 0
        self._force_reconnect = False
        self._ev_udp = threading.Event()

    # ================================================================== public API
    def login(self, username, password):
        with self.login_lock:
            if self.status in ("online", "reconnecting"):
                return False, "Already logged in"
            self.creds = (username, password)
            with self.lock:
                self.status, self.error = "connecting", ""
                self.messages.clear()
                self.users.clear()
                self.transfers.clear()
                self.epoch += 1
            ok, reason = self._connect_and_login()
            if not ok:
                self._teardown()
                with self.lock:
                    self.status, self.error = "disconnected", reason
                return False, reason
            with self.lock:
                self.status = "online"
                self._token += 1
                token = self._token
            threading.Thread(target=self._maintenance, args=(token,), name="maintenance", daemon=True).start()
            return True, ""

    def logout(self):
        with self.lock:
            self._token += 1
            link = self.tcp
            self.status, self.me = "disconnected", None
        if link:
            link.send(P.MSG_QUIT, {})
            time.sleep(0.25)
        self._teardown()
        for t in list(self.transfers.values()):
            self._fail(t, "logged out")

    def send_chat(self, text):
        return self._send(P.MSG_CHAT, {"text": text[:8000]})

    def send_dm(self, to, text):
        return self._send(P.MSG_DM, {"to": to, "text": text[:8000]})

    def send_typing(self, to=None):
        if self.status == "online":
            self._send(P.MSG_TYPING, {"to": to})

    def set_status(self, status):
        return self._send(P.MSG_STATUS, {"status": status})

    def send_file(self, to, path, name=None, cleanup=False):
        """Offer a local file to user `to` (TCP). The data flows over UDP after the peer accepts."""
        if self.status != "online":
            return False, "Not connected"
        try:
            size = os.path.getsize(path)
        except OSError as e:
            return False, str(e)
        if size <= 0 or size > MAX_FILE:
            return False, f"File must be between 1 byte and {MAX_FILE // (1024 * 1024)} MiB"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for blk in iter(lambda: f.read(1 << 20), b""):
                h.update(blk)
        name = _safe_name(name or path)
        with self.lock:
            self._tid += 1
            tid = f"t{self._tid}"
            t = {"id": tid, "dir": "out", "peer": to, "name": name, "size": size, "path": path,
                 "sha": h.hexdigest(), "state": "waiting", "progress": 0.0, "file_id": None,
                 "reason": "", "cleanup": cleanup}
            self.transfers[tid] = t
        ok, why = self._send(P.MSG_FILE_SEND, {"to": to, "name": name, "size": size,
                                               "sha256": t["sha"], "ref": tid})
        if not ok:
            self._fail(t, why)
            return False, why
        return True, tid

    def respond_file(self, tid, accept):
        with self.lock:
            t = self.transfers.get(tid)
        if not t or t["dir"] != "in" or t["state"] != "offered":
            return False, "No such offer"
        if accept:
            if not self._ensure_udp():                        # data will arrive over UDP: open it first
                self._send(P.MSG_FILE_NO, {"file_id": t["file_id"], "reason": "receiver cannot open UDP"})
                self._fail(t, "UDP channel unavailable (blocked by a firewall?)")
                return False, t["reason"]
            part = os.path.join(self.dl_dir, f".part-{secrets.token_hex(4)}")
            t["part"] = part
            t["fh"] = open(part, "wb")
            t["fh_lock"] = threading.Lock()
            t["got"] = set()
            t["state"] = "receiving"
            self._send(P.MSG_FILE_OK, {"file_id": t["file_id"]})
        else:
            t["state"] = "declined"
            self._send(P.MSG_FILE_NO, {"file_id": t["file_id"], "reason": "declined"})
        return True, ""

    def get_download(self, tid):
        t = self.transfers.get(tid)
        if t and t["dir"] == "in" and t["state"] == "done":
            return t["path"], t["name"]
        return None, None

    def snapshot(self, since=0):
        with self.lock:
            now = time.time()
            ch = self.udp_ch
            transfers = []
            for t in self.transfers.values():
                transfers.append({k: t[k] for k in ("id", "dir", "peer", "name", "size", "state",
                                                    "progress", "reason")})
            net = None
            if self.tcp:
                udp = ch.net_stats() if ch else EMPTY_NET
                net = dict(udp, app_rtt_ms=self.app_rtt, loss_sim=self.loss, udp_open=bool(ch and not ch.closed))
            return {
                "status": self.status, "me": self.me, "error": self.error, "epoch": self.epoch,
                "users": [{"name": n, "status": s} for n, s in sorted(self.users.items())],
                "messages": [m for m in self.messages if m["id"] > since],
                "transfers": transfers,
                "typing": [n for n, ts in self.typing.items() if now - ts < 3],
                "net": net,
                "server": f"{self.server[0]}:{self.server[1]}",
            }

    # ================================================================== connection handling
    def _close_link(self):
        link, ch = self.tcp, self.udp_ch
        self.tcp, self.udp_ch, self.udp_used = None, None, 0.0
        if link:
            link.abort()
        if ch and self.ep:
            self.ep.close_channel(ch)

    def _teardown(self):
        self._close_link()
        ep, self.ep = self.ep, None
        if ep:
            ep.stop()

    def _connect_and_login(self):
        """TCP: CONNECT/CONN_OK + LOGIN/LOGIN_OK, then keep the TCP link open for everything but file data."""
        self._close_link()
        if self.ep is None:
            self.ep = Endpoint(self.key, ("0.0.0.0", 0), server=False,
                               on_message=self.on_udp_message, loss=self.loss)
        try:
            sock = socket.create_connection(self.server, timeout=6)
        except OSError:
            return False, "Cannot reach the server (is it running? is the address right?)"
        self.cipher = Cipher(self.key, is_server=False)
        link, reply = TcpLink(sock, self.cipher), None
        try:
            sock.settimeout(8)
            eph_priv, eph_pub_bytes = generate_x25519_keypair()
            auth_tag = compute_psk_auth(self.key, b"CLIENT:", eph_pub_bytes)
            link.send(P.MSG_CONNECT, {
                "client": "vc-python/1.0",
                "eph_pub": eph_pub_bytes.hex(),
                "auth": auth_tag,
            })
            mtype, plain = link.recv()
            if mtype != P.MSG_CONN_OK:
                raise ValueError("unexpected handshake reply")
            conn_ok = P.decode_json(plain)
            if "eph_pub" in conn_ok:
                s_pub_bytes = bytes.fromhex(conn_ok["eph_pub"])
                s_auth = conn_ok.get("auth", "")
                if not verify_psk_auth(self.key, b"SERVER:", s_pub_bytes, s_auth, extra=eph_pub_bytes):
                    raise CryptoError("server auth verification failed (possible MitM)")
                shared_secret = compute_x25519_shared_secret(eph_priv, s_pub_bytes)
                self.cipher.rekey(shared_secret)

            link.send(P.MSG_LOGIN, {"username": self.creds[0], "password": self.creds[1]})
            mtype, plain = link.recv()
            reply = P.decode_json(plain)
            if mtype == P.MSG_LOGIN_FAIL:
                link.abort()
                return False, reply.get("reason", "Login failed")
            if mtype != P.MSG_LOGIN_OK:
                raise ValueError("unexpected login reply")
            sock.settimeout(None)
        except socket.timeout:
            link.abort()
            return False, "Handshake timed out"
        except (OSError, ValueError, CryptoError):
            link.abort()
            return False, "Handshake failed (server down, or a different --key?)"
        self._apply_login(reply)
        with self.lock:
            self.tcp, self.sid = link, reply["sid"]
            self.udp_port = int(reply.get("udp_port", self.server[1]))
            self.last_rx = time.time()
        threading.Thread(target=self._tcp_reader, args=(link,), name="tcp-reader", daemon=True).start()
        return True, ""

    def _tcp_reader(self, link):
        while True:
            try:
                mtype, plain = link.recv()
            except (OSError, ValueError, CryptoError):
                break
            if link is not self.tcp:
                return
            self.last_rx = time.time()
            try:
                self._on_tcp(mtype, plain)
            except Exception:
                log.exception("handler error")
        if link is self.tcp and self.status == "online":
            self._force_reconnect = True

    def _maintenance(self, token):
        """TCP heartbeat + liveness check + automatic reconnect with back-off."""
        last_ping = 0.0
        while self._token == token:
            time.sleep(0.5)
            now = time.time()
            link = self.tcp
            if self.status == "online" and link:
                if now - last_ping >= 3:
                    last_ping = now
                    link.send(P.MSG_PING, {"t": now})
                if link.closed or self._force_reconnect or now - self.last_rx > LIVENESS_TIMEOUT:
                    self._reconnect(token)

    def _reconnect(self, token):
        log.warning("connection lost - reconnecting")
        self._force_reconnect = False
        with self.lock:
            self.status = "reconnecting"
            self._add("system", text="Connection lost, trying to reconnect...")
        for t in list(self.transfers.values()):
            self._fail(t, "connection lost")
        delay = 1.0
        while self._token == token:
            ok, reason = self._connect_and_login()
            if ok:
                with self.lock:
                    self.status = "online"
                    self._add("system", text="Reconnected.")
                return
            if reason in ("Wrong password",):
                with self.lock:
                    self.status, self.error = "disconnected", reason
                self._token += 1
                return
            time.sleep(delay)
            delay = min(delay * 2, 8)

    def _send(self, mtype, body):
        link = self.tcp
        if self.status != "online" or not link or not link.send(mtype, body):
            return False, "Not connected to the server"
        return True, ""

    # ---- UDP channel (file data only)
    def _ensure_udp(self):
        """Make sure a bound, fresh UDP channel exists (binds it with the session id from the TCP login)."""
        with self.udp_lock:
            ch, now = self.udp_ch, time.time()
            if ch and not ch.closed and not ch.dead and now - self.udp_used < UDP_REUSE:
                self.udp_used = now
                return True
            if not self.ep or not self.sid:
                return False
            cid = secrets.token_hex(6)                       # new channel id => server starts fresh state
            self._ev_udp.clear()
            ch = self.ep.connect((self.server[0], self.udp_port), cid)
            self.udp_ch = ch
            ch.send(P.MSG_CONNECT, {"sid": self.sid, "cid": cid})
            if not self._ev_udp.wait(5):
                self.ep.close_channel(ch)
                self.udp_ch = None
                return False
            self.udp_used = time.time()
            return True

    # ================================================================== incoming TCP messages
    def _add(self, kind, **kw):
        with self.lock:
            self._mid += 1
            self.messages.append(dict(id=self._mid, ts=time.time(), kind=kind, **kw))
            if len(self.messages) > 2000:
                del self.messages[:500]

    def _on_tcp(self, mtype, plain):
        try:
            b = P.decode_json(plain)
        except ValueError:
            return
        h = {
            P.MSG_USERS: self._on_users, P.MSG_USER_IN: self._on_user_in, P.MSG_USER_OUT: self._on_user_out,
            P.MSG_STATUS: self._on_status, P.MSG_PONG: self._on_pong, P.MSG_CHAT: self._on_chat,
            P.MSG_DM: self._on_dm, P.MSG_TYPING: self._on_typing, P.MSG_ERROR: self._on_error,
            P.MSG_FILE_SEND: self._on_file_send, P.MSG_FILE_OK: self._on_file_ok,
            P.MSG_FILE_NO: self._on_file_no, P.MSG_FILE_DONE: self._on_file_done,
        }.get(mtype)
        if h:
            h(b)

    def _apply_login(self, b):
        with self.lock:
            self.me = b.get("username")
            self.users = {u["name"]: u["status"] for u in b.get("users", [])}
            if self.status != "reconnecting":
                self._add("system", text=f"Connected as {self.me}" + (" (new account created)" if b.get("created") else ""))

    def _on_users(self, b):
        with self.lock:
            self.users = {u["name"]: u["status"] for u in b.get("users", [])}

    def _on_user_in(self, b):
        with self.lock:
            self.users[b["name"]] = b.get("status", "online")
            self._add("system", text=f"{b['name']} joined")

    def _on_user_out(self, b):
        with self.lock:
            self.users.pop(b.get("name"), None)
            self.typing.pop(b.get("name"), None)
            self._add("system", text=f"{b.get('name')} left")

    def _on_status(self, b):
        with self.lock:
            if b.get("user") in self.users:
                self.users[b["user"]] = b.get("status", "online")

    def _on_pong(self, b):
        try:
            self.app_rtt = round((time.time() - float(b.get("t"))) * 1000, 1)
        except (TypeError, ValueError):
            pass

    def _on_chat(self, b):
        self._add("chat", sender=b.get("from"), text=b.get("text", ""), mine=b.get("from") == self.me)
        self.typing.pop(b.get("from"), None)

    def _on_dm(self, b):
        mine = b.get("from") == self.me
        self._add("dm", sender=b.get("from"), peer=b.get("to") if mine else b.get("from"),
                  text=b.get("text", ""), mine=mine)
        self.typing.pop(b.get("from"), None)

    def _on_typing(self, b):
        with self.lock:
            self.typing[b.get("from")] = time.time()

    def _on_error(self, b):
        if b.get("ref"):
            t = self.transfers.get(b["ref"])
            if t:
                self._fail(t, b.get("detail", "error"))
        self._add("system", text=f"Error: {b.get('detail', b.get('code'))}", level="error")
        if b.get("code") == "kicked":
            with self.lock:
                self.status, self.error = "disconnected", "Logged in from another location"
                self._token += 1

    # ================================================================== UDP: file data
    def on_udp_message(self, ch, mtype, stream, body):
        if ch is not self.udp_ch:
            return
        if mtype == P.MSG_CONN_OK:
            self._ev_udp.set()
        elif mtype == P.MSG_FILE_DATA:
            self._on_file_data(body)
        elif mtype == P.MSG_FILE_DONE:
            try:
                self._on_file_done(P.decode_json(body))
            except ValueError:
                pass
        elif mtype == P.MSG_ERROR:
            self.udp_used = 0.0                              # server lost our UDP binding: re-bind next time

    # ================================================================== file transfer
    def _by_fid(self, fid, direction):
        with self.lock:
            for t in self.transfers.values():
                if t["file_id"] == fid and t["dir"] == direction:
                    return t
        return None

    def _fail(self, t, reason):
        if t["state"] in ("done", "failed", "rejected", "declined"):
            return
        t["state"], t["reason"] = "failed", reason
        fh = t.pop("fh", None)
        if fh:
            fh.close()
            try:
                os.remove(t["part"])
            except OSError:
                pass
        if t.get("cleanup"):
            try:
                os.remove(t["path"])
            except OSError:
                pass

    def _on_file_send(self, b):
        if "from" in b:                                       # incoming offer
            with self.lock:
                self._tid += 1
                tid = f"t{self._tid}"
                self.transfers[tid] = {"id": tid, "dir": "in", "peer": b["from"], "name": _safe_name(b.get("name")),
                                       "size": int(b.get("size", 0)), "sha": b.get("sha256"), "file_id": b["file_id"],
                                       "state": "offered", "progress": 0.0, "reason": ""}
                self._add("system", text=f"{b['from']} wants to send you {b.get('name')}")
        else:                                                 # ticket for our own offer
            t = self.transfers.get(b.get("ref"))
            if t:
                t["file_id"] = b["file_id"]

    def _on_file_ok(self, b):
        t = self._by_fid(b.get("file_id"), "out")
        if t and t["state"] == "waiting":
            t["state"] = "sending"
            threading.Thread(target=self._send_loop, args=(t,), daemon=True).start()

    def _on_file_no(self, b):
        fid = b.get("file_id")
        for d in ("out", "in"):
            t = self._by_fid(fid, d)
            if t and t["state"] not in ("done",):
                if b.get("reason") == "declined":
                    t["state"], t["reason"] = "rejected", "declined by peer"
                else:
                    self._fail(t, b.get("reason", "cancelled"))

    def _send_loop(self, t):
        fid, total = t["file_id"], math.ceil(t["size"] / CHUNK)
        stream = 1 + (fid % 200)                              # one UDP stream per transfer
        try:
            if not self._ensure_udp():
                raise ConnectionError("UDP channel unavailable (blocked by a firewall?)")
            ch = self.udp_ch
            with open(t["path"], "rb") as f:
                idx = 0
                while True:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    while ch.backlog() > SEND_BACKLOG:        # back-pressure from the congestion window
                        if ch.dead or ch.closed or ch is not self.udp_ch:
                            raise ConnectionError("connection lost")
                        time.sleep(0.002)

                    file_flags = P.FLAG_BIN | P.FLAG_RELIABLE
                    if idx == total - 1:
                        file_flags |= P.FLAG_EOM

                    if not ch.send(P.MSG_FILE_DATA, struct.pack("!II", fid, idx) + chunk, stream=stream):
                        raise ConnectionError("connection lost")
                    idx += 1
                    self.udp_used = time.time()
                    t["progress"] = max(0.0, min(0.99, (idx - ch.backlog()) / total))
            ch.send(P.MSG_FILE_DONE, {"file_id": fid, "chunks": idx, "sha256": t["sha"]}, stream=stream)
            t["state"] = "verifying"
        except Exception as e:
            self._fail(t, str(e))

    def _on_file_data(self, raw):
        if len(raw) < 8:
            return
        fid, idx = struct.unpack_from("!II", raw)
        t = self._by_fid(fid, "in")
        if not t or t["state"] != "receiving":
            return
        self.udp_used = time.time()
        with t["fh_lock"]:
            if idx in t["got"]:
                return
            t["fh"].seek(idx * CHUNK)
            t["fh"].write(raw[8:])
            t["got"].add(idx)
        t["progress"] = min(0.99, len(t["got"]) * CHUNK / max(1, t["size"]))

    def _on_file_done(self, b):
        fid = b.get("file_id")
        t_out = self._by_fid(fid, "out")
        if t_out and "ok" in b:                               # verdict of the receiver (arrives over TCP)
            if b["ok"]:
                t_out["state"], t_out["progress"] = "done", 1.0
                if t_out.get("cleanup"):
                    try:
                        os.remove(t_out["path"])
                    except OSError:
                        pass
            else:
                self._fail(t_out, b.get("reason", "receiver reported a failure"))
            return
        t = self._by_fid(fid, "in")                           # sender finished (arrives over UDP, after the data)
        if not t or t["state"] != "receiving":
            return
        ok, why = True, ""
        with t["fh_lock"]:
            t["fh"].close()
            t.pop("fh", None)
        total = math.ceil(t["size"] / CHUNK)
        if len(t["got"]) != total:
            ok, why = False, f"missing chunks ({len(t['got'])}/{total})"
        else:
            h = hashlib.sha256()
            with open(t["part"], "rb") as f:
                for blk in iter(lambda: f.read(1 << 20), b""):
                    h.update(blk)
            if t["sha"] and h.hexdigest() != t["sha"]:
                ok, why = False, "checksum mismatch"
        if ok:
            final = os.path.join(self.dl_dir, t["name"])
            base, ext = os.path.splitext(final)
            n = 1
            while os.path.exists(final):
                final, n = f"{base} ({n}){ext}", n + 1
            os.replace(t["part"], final)
            t["path"], t["state"], t["progress"] = final, "done", 1.0
            self._add("system", text=f"Received {t['name']} from {t['peer']}")
        else:
            self._fail(t, why)
        self._send(P.MSG_FILE_DONE, {"file_id": fid, "ok": ok, "reason": why})

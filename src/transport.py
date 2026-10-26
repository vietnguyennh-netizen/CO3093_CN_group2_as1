"""transport.py - the two transports of the application.

1. TcpLink  - framed + AES-GCM encrypted message link over a TCP socket. Used for the handshake,
              login, presence, chat/DM and the control messages of file transfers (steps 2, 3, 5).
              TCP itself guarantees that no message is ever lost or re-ordered.

2. Endpoint / Channel - a reliable, encrypted, multi-stream transport on top of RAW UDP, used ONLY
              for file data (step 6). It is a small QUIC-like layer written with the ``socket`` module:

  * Sequencing      : every reliable datagram has a 16-bit packet number (wrap-around safe).
  * Sliding window  : at most min(cwnd, MAX_WINDOW) packets in flight.
  * ACK + SACK      : receiver answers every packet with (cumulative ACK, selective ranges).
  * Retransmission  : only the missing packets are resent (SACK based fast retransmit after
                      3 later packets were acked, or RTO timer with exponential back-off).
  * RTT / RTO       : Jacobson/Karels estimator (RFC 6298), Karn's rule.
  * Congestion ctrl : CUBIC (slow start -> cubic growth, multiplicative decrease beta=0.7).
  * Streams         : the header "stream" byte; every file uses its own stream, delivered in order
                      on its own (stream sequence numbers) => transfers never block each other.
  * Fragmentation   : messages bigger than MAX_FRAG are split into fragments and re-assembled.
  * Encryption      : AES-256-GCM (crypto.py), header used as AAD, for TCP frames and UDP datagrams.
  * Concurrency     : 1 recv thread + 1 timer thread per endpoint, 1 worker thread per UDP channel.
"""
import json
import logging
import queue
import random
import socket
import struct
import threading
import time
from collections import deque

import protocol as P
from crypto import Cipher, CryptoError, OVERHEAD

log = logging.getLogger("vc.transport")

MAX_FRAG = 1100          # payload bytes per datagram (keeps datagrams < 1280 B)
MAX_WINDOW = 256         # hard cap of packets in flight
INIT_CWND = 10
MAX_RETRIES = 12         # retransmissions of one packet before the peer is declared dead
MIN_RTO, MAX_RTO = 0.15, 3.0
RX_WINDOW = 1024         # how far ahead of the cumulative ACK we accept packets
CUBIC_C, CUBIC_BETA = 2.0, 0.7
INNER = struct.Struct("!IB")   # stream_seq (u32) + last-fragment flag (u8)


def seq_lt(a: int, b: int) -> bool:
    """a < b in 16-bit modular arithmetic."""
    return a != b and ((a - b) & 0xFFFF) >= 0x8000


class _Inflight:
    __slots__ = ("seq", "data", "sent_at", "tries", "fast")

    def __init__(self, seq, data, now):
        self.seq, self.data, self.sent_at, self.tries, self.fast = seq, data, now, 0, False


class Channel:
    """One peer connection (client <-> server)."""

    def __init__(self, ep: "Endpoint", addr, sid=None):
        self.ep, self.addr, self.sid = ep, addr, sid
        self.lock = threading.RLock()
        self.user = None            # application data (server: logged-in user name)
        self.token = None           # server: session token presented in the UDP CONNECT
        self.dead = False
        self.closed = False
        self._dead_notified = False
        self.last_rx = time.time()
        self.created = time.time()
        # ---- sender state
        self.next_seq = 0
        self.pending = deque()      # (mtype, stream, inner_payload) waiting for window space
        self.inflight = {}          # seq -> _Inflight
        self.stream_tx = {}         # stream -> next stream_seq
        # ---- congestion control (CUBIC)
        self.cwnd = float(INIT_CWND)
        self.ssthresh = float(MAX_WINDOW)
        self.w_max = 0.0
        self.epoch = None
        self.k = 0.0
        self.origin = 0.0
        self.last_loss = 0.0
        # ---- RTT
        self.srtt = None
        self.rttvar = 0.0
        self.rto = 0.5
        self.min_rtt = None
        # ---- receiver state
        self.rx_next = 0
        self.rx_ooo = set()
        self.streams = {}           # stream -> dict(next, buf, partial)
        self.stats = {"sent": 0, "retx": 0, "rx": 0, "dup": 0}
        self.inbox = queue.Queue()
        self.worker = threading.Thread(target=self._run, name=f"chan-{addr}", daemon=True)
        self.worker.start()

    # ------------------------------------------------------------------ app facing
    def send(self, mtype: int, body=None, stream: int = 0, reliable: bool = True) -> bool:
        """Queue a message. Never blocks. Returns False if the channel is unusable."""
        if self.closed or self.dead:
            return False
        data = P.encode_body(body)
        if not reliable:
            self.ep._tx(self.addr, mtype, 0, stream, 0, data)
            return True
        with self.lock:
            sseq = self.stream_tx.get(stream, 0)
            frags = [data[i:i + MAX_FRAG] for i in range(0, len(data), MAX_FRAG)] or [b""]
            for i, frag in enumerate(frags):
                last = 1 if i == len(frags) - 1 else 0
                self.pending.append((mtype, stream, INNER.pack(sseq, last) + frag))
                sseq = (sseq + 1) & 0xFFFFFFFF
            self.stream_tx[stream] = sseq
            self._pump()
        return True

    def backlog(self) -> int:
        """Number of packets not yet acknowledged (queued + in flight)."""
        return len(self.pending) + len(self.inflight)

    def net_stats(self) -> dict:
        with self.lock:
            return {
                "rtt_ms": round((self.srtt or 0) * 1000, 1),
                "rto_ms": round(self.rto * 1000),
                "cwnd": round(self.cwnd, 1),
                "inflight": len(self.inflight),
                "queued": len(self.pending),
                "sent": self.stats["sent"],
                "retx": self.stats["retx"],
                "rx": self.stats["rx"],
                "dup": self.stats["dup"],
            }

    def close(self):
        if self.closed:
            return
        self.closed = True
        with self.lock:
            self.pending.clear()
            self.inflight.clear()
        self.inbox.put(None)

    # ------------------------------------------------------------------ worker thread
    def _run(self):
        while True:
            item = self.inbox.get()
            if item is None:
                break
            mtype, stream, body = item
            try:
                self.ep.on_message(self, mtype, stream, body)
            except Exception:  # an application bug must never kill the connection thread
                log.exception("handler error for %s", P.MSG_NAMES.get(mtype, mtype))

    # ------------------------------------------------------------------ sender side
    def _pump(self):
        """Move packets from `pending` into the network while the window allows."""
        now = time.time()
        limit = max(1, min(int(self.cwnd), MAX_WINDOW))
        while self.pending and len(self.inflight) < limit:
            mtype, stream, inner = self.pending.popleft()
            seq = self.next_seq
            self.next_seq = (seq + 1) & 0xFFFF
            wire = self.ep._seal(mtype, P.FLAG_RELIABLE, stream, seq, inner)
            self.inflight[seq] = _Inflight(seq, wire, now)
            self.stats["sent"] += 1
            self.ep._raw(wire, self.addr)

    def _retransmit(self, p: _Inflight, now: float):
        p.tries += 1
        p.sent_at = now
        self.stats["retx"] += 1
        self.ep._raw(p.data, self.addr)

    def _on_ack(self, plain: bytes):
        try:
            cum, n = struct.unpack_from("!HB", plain)
            ranges = [struct.unpack_from("!HH", plain, 3 + 4 * i) for i in range(n)]
        except struct.error:
            return
        now = time.time()
        with self.lock:
            acked = []
            for seq in self.inflight:
                if seq_lt(seq, cum) or any(((seq - a) & 0xFFFF) <= ((b - a) & 0xFFFF) for a, b in ranges):
                    acked.append(seq)
            rtt = None
            for seq in acked:
                p = self.inflight.pop(seq)
                if p.tries == 0:                # Karn's rule: ignore retransmitted samples
                    rtt = now - p.sent_at
            if rtt is not None:
                self._rtt_sample(rtt)
            if acked:
                self._cc_on_ack(len(acked), now)
            # SACK based fast retransmit: >=3 packets received after a missing one
            if ranges and self.inflight:
                loss = False
                for seq, p in list(self.inflight.items()):
                    if p.fast:
                        continue
                    later = sum(((b - a) & 0xFFFF) + 1 for a, b in ranges if seq_lt(seq, a))
                    if later >= 3:
                        p.fast = True
                        self._retransmit(p, now)
                        loss = True
                if loss:
                    self._loss_event(now, timeout=False)
            self._pump()

    def _rtt_sample(self, r: float):
        self.min_rtt = r if self.min_rtt is None else min(self.min_rtt, r)
        if self.srtt is None:
            self.srtt, self.rttvar = r, r / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
            self.srtt = 0.875 * self.srtt + 0.125 * r
        self.rto = min(MAX_RTO, max(MIN_RTO, self.srtt + max(0.01, 4 * self.rttvar)))

    def _cc_on_ack(self, n: int, now: float):
        if self.cwnd < self.ssthresh:                       # slow start
            self.cwnd = min(self.cwnd + n, MAX_WINDOW)
            return
        if self.epoch is None:                              # start of a CUBIC epoch
            self.epoch = now
            if self.cwnd < self.w_max:
                self.k = ((self.w_max - self.cwnd) / CUBIC_C) ** (1 / 3)
                self.origin = self.w_max
            else:
                self.k, self.origin = 0.0, self.cwnd
        t = now - self.epoch + (self.min_rtt or 0.0)
        target = self.origin + CUBIC_C * (t - self.k) ** 3
        if target > self.cwnd:
            inc = min(n, n * (target - self.cwnd) / self.cwnd)
        else:
            inc = n * 0.01 / self.cwnd
        self.cwnd = min(self.cwnd + inc, MAX_WINDOW)

    def _loss_event(self, now: float, timeout: bool):
        if not timeout and now - self.last_loss < (self.srtt or 0.2):
            return                                          # one reduction per RTT
        self.last_loss = now
        self.w_max = self.cwnd
        self.ssthresh = max(2.0, self.cwnd * CUBIC_BETA)
        self.cwnd = 2.0 if timeout else self.ssthresh
        self.epoch = None

    def tick(self, now: float):
        """Called by the endpoint timer thread every ~20 ms: RTO handling + window refill."""
        with self.lock:
            if self.dead or self.closed:
                return
            timed_out = False
            for p in list(self.inflight.values()):
                if now - p.sent_at >= self.rto:
                    if p.tries >= MAX_RETRIES:
                        self.dead = True
                        log.warning("peer %s considered dead (no ACK)", self.addr)
                        return
                    self._retransmit(p, now)
                    timed_out = True
            if timed_out:
                self.rto = min(MAX_RTO, self.rto * 2)       # exponential back-off
                self._loss_event(now, timeout=True)
            self._pump()

    # ------------------------------------------------------------------ receiver side
    def on_packet(self, mtype, flags, stream, seq, plain):
        self.last_rx = time.time()
        if mtype == P.MSG_ACK:
            self._on_ack(plain)
            return
        if not flags & P.FLAG_RELIABLE:                     # unreliable datagram (PING/PONG...)
            self.inbox.put((mtype, stream, plain))
            return
        new = False
        with self.lock:
            diff = (seq - self.rx_next) & 0xFFFF
            if diff >= 0x8000:                              # old duplicate
                self.stats["dup"] += 1
            elif diff == 0:
                new = True
                self.rx_next = (self.rx_next + 1) & 0xFFFF
                while self.rx_next in self.rx_ooo:
                    self.rx_ooo.discard(self.rx_next)
                    self.rx_next = (self.rx_next + 1) & 0xFFFF
            elif diff < RX_WINDOW:
                if seq in self.rx_ooo:
                    self.stats["dup"] += 1
                else:
                    self.rx_ooo.add(seq)
                    new = True
            self.stats["rx"] += 1
            self._send_ack()
        if new:
            self._stream_in(mtype, stream, plain)

    def _send_ack(self):
        offs = sorted((s - self.rx_next) & 0xFFFF for s in self.rx_ooo)
        ranges = []
        for o in offs:
            if ranges and o == ranges[-1][1] + 1:
                ranges[-1][1] = o
            else:
                ranges.append([o, o])
        ranges = ranges[:24]
        body = struct.pack("!HB", self.rx_next, len(ranges))
        for a, b in ranges:
            body += struct.pack("!HH", (self.rx_next + a) & 0xFFFF, (self.rx_next + b) & 0xFFFF)
        self.ep._tx(self.addr, P.MSG_ACK, 0, 0, 0, body)

    def _stream_in(self, mtype, stream, plain):
        """Per-stream in-order delivery + fragment re-assembly (runs on the recv thread)."""
        if len(plain) < INNER.size:
            return
        sseq, last = INNER.unpack_from(plain)
        data = plain[INNER.size:]
        st = self.streams.setdefault(stream, {"next": 0, "buf": {}, "partial": bytearray()})
        diff = (sseq - st["next"]) & 0xFFFFFFFF
        if diff >= 0x80000000:
            return                                          # duplicate
        if diff > 0:
            if len(st["buf"]) < 4096:
                st["buf"][sseq] = (mtype, last, data)
            return
        item = (mtype, last, data)
        while item is not None:
            m, lst, d = item
            st["partial"] += d
            if len(st["partial"]) > P.MAX_PAYLOAD_SIZE:
                st["partial"] = bytearray()
            elif lst:
                self.inbox.put((m, stream, bytes(st["partial"])))
                st["partial"] = bytearray()
            st["next"] = (st["next"] + 1) & 0xFFFFFFFF
            item = st["buf"].pop(st["next"], None)


class Endpoint:
    """A UDP socket + crypto + channels. Used by both the server and the client."""

    def __init__(self, passphrase, bind=("0.0.0.0", 0), server=False,
                 on_message=None, on_dead=None, loss=0.0, sid_ok=None):
        self.cipher = Cipher(passphrase)
        self.sid_ok = sid_ok                  # server: accepts a UDP CONNECT only for a session id issued over TCP
        self.server_mode = server
        self.on_message = on_message
        self.on_dead = on_dead
        self.loss = loss                      # simulated packet loss for outgoing datagrams
        self.channels = {}
        self.clock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
            except OSError:
                pass
        self.sock.bind(bind)
        self.sock.settimeout(0.2)
        self.running = True
        self._threads = [threading.Thread(target=self._recv_loop, name="udp-recv", daemon=True),
                         threading.Thread(target=self._timer_loop, name="udp-timer", daemon=True)]
        for t in self._threads:
            t.start()

    @property
    def port(self):
        return self.sock.getsockname()[1]

    # ------------------------------------------------------------------ channels
    def connect(self, addr, sid) -> Channel:
        with self.clock:
            old = self.channels.get(addr)
            if old:
                old.close()
            ch = Channel(self, addr, sid)
            self.channels[addr] = ch
        return ch

    def close_channel(self, ch: Channel):
        ch.close()
        with self.clock:
            if self.channels.get(ch.addr) is ch:
                del self.channels[ch.addr]

    def stop(self):
        self.running = False
        for ch in list(self.channels.values()):
            ch.close()
        try:
            self.sock.close()
        except OSError:
            pass

    # ------------------------------------------------------------------ wire helpers
    def _seal(self, mtype, flags, stream, seq, plain: bytes) -> bytes:
        flags |= P.FLAG_ENC
        hdr = P.build_header(mtype, seq, OVERHEAD + len(plain), flags, stream)
        return hdr + self.cipher.seal(plain, hdr)

    def _raw(self, data: bytes, addr):
        if self.loss and random.random() < self.loss:
            return
        try:
            self.sock.sendto(data, addr)
        except OSError as e:
            log.debug("sendto failed: %s", e)

    def _tx(self, addr, mtype, flags, stream, seq, plain: bytes):
        self._raw(self._seal(mtype, flags, stream, seq, plain), addr)

    def _open(self, data: bytes):
        if len(data) < P.HEADER_SIZE:
            return None
        try:
            mtype, flags, stream, seq, length = P.unpack_header(data[:P.HEADER_SIZE])
            if len(data) != P.HEADER_SIZE + length:
                return None
            plain = self.cipher.open(data[P.HEADER_SIZE:], data[:P.HEADER_SIZE])
        except (ValueError, CryptoError):
            return None                                     # garbage / wrong key / tampered
        return mtype, flags, stream, seq, plain

    # ------------------------------------------------------------------ threads
    def _recv_loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:                                 # e.g. WSAECONNRESET on Windows
                if not self.running:
                    break
                continue
            try:
                self._dispatch(data, addr)
            except Exception:
                log.exception("dispatch error")

    def _dispatch(self, data, addr):
        parsed = self._open(data)
        if not parsed:
            return
        mtype, flags, stream, seq, plain = parsed
        ch = self.channels.get(addr)
        if self.server_mode:
            if mtype == P.MSG_CONNECT and flags & P.FLAG_RELIABLE:
                token, cid = self._peek(plain)
                if ch is None or (cid and ch.sid != cid):   # new UDP channel from this address
                    if self.sid_ok and not self.sid_ok(token):   # nobody logged in over TCP with this token
                        self._tx(addr, P.MSG_ERROR, 0, 0, 0,
                                 P.encode_body({"code": "no_session", "detail": "login first"}))
                        return
                    if ch:
                        self.close_channel(ch)
                        if self.on_dead:
                            self.on_dead(ch)
                    with self.clock:
                        ch = Channel(self, addr, cid)
                        ch.token = token
                        self.channels[addr] = ch
            elif ch is None:
                self._tx(addr, P.MSG_ERROR, 0, 0, 0,
                         P.encode_body({"code": "no_session", "detail": "please reconnect"}))
                return
        if ch is None or ch.closed:
            return
        ch.on_packet(mtype, flags, stream, seq, plain)

    @staticmethod
    def _peek(plain):
        """UDP CONNECT body -> (session token issued over TCP, channel id)."""
        try:
            b = json.loads(plain[INNER.size:].decode("utf-8"))
            return b.get("sid"), b.get("cid")
        except Exception:
            return None, None

    def _timer_loop(self):
        while self.running:
            time.sleep(0.02)
            now = time.time()
            for ch in list(self.channels.values()):
                try:
                    ch.tick(now)
                except Exception:
                    log.exception("tick error")
                if ch.dead and not ch._dead_notified:
                    ch._dead_notified = True
                    if self.on_dead:
                        try:
                            self.on_dead(ch)
                        except Exception:
                            log.exception("on_dead error")


# ---------------------------------------------------------------------- TCP link
MAX_TCP_FRAME = P.MAX_PAYLOAD_SIZE + 64


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return bytes(buf)


class TcpLink:
    """Message link over TCP. A frame has the same layout as a UDP datagram (12-byte header +
    nonce + AES-GCM ciphertext + tag); the Len field delimits frames on the byte stream.

    * send() never blocks: frames go to a queue drained by a writer thread (a slow peer cannot
      stall the thread that broadcasts to everybody).
    * recv() blocks and is meant to be called by exactly one reader thread.
    """
    MAX_QUEUE = 5000

    def __init__(self, sock, cipher: Cipher):
        self.sock, self.cipher = sock, cipher
        self.q = queue.Queue()
        self.closed = False
        self.last_rx = time.time()
        threading.Thread(target=self._write_loop, name="tcp-writer", daemon=True).start()

    def send(self, mtype: int, body=None) -> bool:
        if self.closed:
            return False
        if self.q.qsize() > self.MAX_QUEUE:                 # peer does not read: drop it
            self.abort()
            return False
        plain = P.encode_body(body)
        hdr = P.build_header(mtype, 0, OVERHEAD + len(plain), flags=P.FLAG_ENC)
        self.q.put(hdr + self.cipher.seal(plain, hdr))
        return True

    def recv(self):
        """Returns (mtype, plaintext). Raises OSError / ValueError / CryptoError on problems."""
        hdr = _recv_exact(self.sock, P.HEADER_SIZE)
        mtype, _flags, _stream, _seq, length = P.unpack_header(hdr)
        if length > MAX_TCP_FRAME:
            raise ValueError("frame too large")
        plain = self.cipher.open(_recv_exact(self.sock, length), hdr)
        self.last_rx = time.time()
        return mtype, plain

    def _write_loop(self):
        while True:
            data = self.q.get()
            if data is None:
                break
            try:
                self.sock.sendall(data)
            except OSError:
                break
        self.abort()

    def close(self):
        """Graceful: frames already queued are still written, then the socket is closed."""
        if not self.closed:
            self.closed = True
            self.q.put(None)

    def abort(self):
        """Immediate close; unblocks a reader stuck in recv()."""
        self.closed = True
        for fn in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
            try:
                fn()
            except OSError:
                pass
        self.q.put(None)

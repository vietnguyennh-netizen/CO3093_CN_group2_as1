#!/usr/bin/env python3
"""test_system.py - local network simulation test (step 10).

Starts a real server and several real clients on localhost (TCP chat/login + UDP file data) and checks:
login/auth, presence, global chat, DM, fragmentation of a large message, status,
file transfer with SHA-256 verification, wrong key / wrong password, and the same
scenario again with simulated packet loss.

Run:  python test_system.py
"""
import hashlib
import logging
import os
import shutil
import sys
import tempfile
import time

from client_core import ClientCore
from server import Server

logging.basicConfig(level=logging.ERROR)
KEY = "test-key"
fails = []


def check(name, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + name + (f"  [{extra}]" if extra else ""))
    if not cond:
        fails.append(name)


def wait(cond, timeout=15, step=0.05):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return False


def msgs(c, kind):
    return [m for m in c.snapshot(0)["messages"] if m["kind"] == kind]


def scenario(loss, size):
    tmp = tempfile.mkdtemp(prefix="vc-test-")
    srv = Server("127.0.0.1", 0, KEY, os.path.join(tmp, "users.json"), loss)
    addr = ("127.0.0.1", srv.port)
    a = ClientCore(addr, KEY, os.path.join(tmp, "dl-a"), loss)
    b = ClientCore(addr, KEY, os.path.join(tmp, "dl-b"), loss)
    try:
        print(f"\n=== scenario: loss={loss:.0%}, file={size} bytes ===")
        ok, why = a.login("alice", "secret1")
        check("alice registers + logs in", ok, why)
        ok, why = b.login("bob", "secret2")
        check("bob registers + logs in", ok, why)
        check("alice sees bob (presence)", wait(lambda: any(u["name"] == "bob" for u in a.snapshot()["users"])))
        a.send_chat("hello everyone")
        check("global chat reaches both", wait(lambda: len(msgs(a, "chat")) == 1 and len(msgs(b, "chat")) == 1))
        a.send_dm("bob", "psst")
        check("DM delivered to bob and echoed to alice",
              wait(lambda: len(msgs(b, "dm")) == 1 and len(msgs(a, "dm")) == 1))
        big = "x" * 5000 + "é✓" * 100
        b.send_chat(big)
        check("large (5 KB, UTF-8) message delivered intact",
              wait(lambda: any(m["text"] == big for m in msgs(a, "chat"))))
        b.set_status("busy")
        check("status change propagates", wait(lambda: {u["name"]: u["status"] for u in a.snapshot()["users"]}.get("bob") == "busy"))

        data = os.urandom(size)
        src = os.path.join(tmp, "payload.bin")
        open(src, "wb").write(data)
        ok, tid = a.send_file("bob", src, name="payload.bin")
        check("file offer accepted by server", ok, str(tid))
        check("bob sees the offer", wait(lambda: any(t["state"] == "offered" for t in b.snapshot()["transfers"])))
        in_id = [t["id"] for t in b.snapshot()["transfers"] if t["dir"] == "in"][0]
        b.respond_file(in_id, True)
        t0 = time.time()
        b.send_chat("chat-during-transfer")
        check("chat (TCP) is not blocked by the running file transfer (UDP)",
              wait(lambda: any(m["text"] == "chat-during-transfer" for m in msgs(a, "chat")), timeout=3))
        done = wait(lambda: any(t["state"] == "done" for t in b.snapshot()["transfers"]), timeout=90)
        dt = time.time() - t0
        check("file received", done, f"{dt:.1f}s, {size / max(dt, 1e-9) / 1024:.0f} KB/s")
        if done:
            path, _ = b.get_download(in_id)
            check("file content identical (SHA-256)", hashlib.sha256(open(path, "rb").read()).hexdigest() == hashlib.sha256(data).hexdigest())
            check("sender is told the transfer completed", wait(lambda: any(t["dir"] == "out" and t["state"] == "done" for t in a.snapshot()["transfers"])))
        net = a.snapshot()["net"]
        print(f"        sender stats: sent={net['sent']} retx={net['retx']} cwnd={net['cwnd']} rtt={net['rtt_ms']}ms")

        # HoL test: chat while a file is in flight must not wait for the file stream
        b.send_chat("after-file")
        check("chat still flows after transfer", wait(lambda: any(m["text"] == "after-file" for m in msgs(a, "chat"))))

        a.logout()
        check("bob is told alice left", wait(lambda: not any(u["name"] == "alice" for u in b.snapshot()["users"])))
    finally:
        for c in (a, b):
            try:
                c.logout()
            except Exception:
                pass
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)


def rebind_test():
    """The UDP channel is bound on demand: a second transfer after the channel went stale must re-bind."""
    import client_core
    print("\n=== UDP channel re-bind ===")
    tmp = tempfile.mkdtemp(prefix="vc-test-")
    srv = Server("127.0.0.1", 0, KEY, os.path.join(tmp, "users.json"))
    addr = ("127.0.0.1", srv.port)
    a, b = ClientCore(addr, KEY, os.path.join(tmp, "a")), ClientCore(addr, KEY, os.path.join(tmp, "b"))
    old = client_core.UDP_REUSE
    try:
        a.login("amy", "pw-amy"); b.login("bo", "pw-bo")
        wait(lambda: any(u["name"] == "bo" for u in a.snapshot()["users"]))
        for n in (1, 2):
            client_core.UDP_REUSE = 0                       # every transfer must open a brand-new UDP channel
            data = os.urandom(50_000 * n)
            src = os.path.join(tmp, f"f{n}.bin")
            open(src, "wb").write(data)
            a.send_file("bo", src)
            wait(lambda: sum(t["state"] == "offered" for t in b.snapshot()["transfers"]) >= 1)
            tid = [t["id"] for t in b.snapshot()["transfers"] if t["state"] == "offered"][0]
            b.respond_file(tid, True)
            check(f"transfer #{n} completes after UDP re-bind",
                  wait(lambda: b.get_download(tid)[0] is not None, 15) and
                  open(b.get_download(tid)[0], "rb").read() == data)
        check("TCP session unaffected (user still online)", any(u["name"] == "amy" for u in b.snapshot()["users"]))
    finally:
        client_core.UDP_REUSE = old
        for c in (a, b):
            c.logout()
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)


def security_tests():
    print("\n=== security / auth ===")
    tmp = tempfile.mkdtemp(prefix="vc-test-")
    srv = Server("127.0.0.1", 0, KEY, os.path.join(tmp, "users.json"))
    addr = ("127.0.0.1", srv.port)
    try:
        bad = ClientCore(addr, "WRONG-KEY", os.path.join(tmp, "x"))
        t0 = time.time()
        ok, why = bad.login("eve", "pw123")
        check("client with wrong AES key cannot connect", not ok, f"{why} ({time.time() - t0:.1f}s)")
        # a UDP CONNECT with a made-up session id (no TCP login) must never get a CONN_OK
        import protocol as P
        from transport import Endpoint
        got = []
        ep = Endpoint(KEY, ("127.0.0.1", 0), on_message=lambda ch, m, st, body: got.append(m))
        ch = ep.connect(addr, "c0ffee")
        ch.send(P.MSG_CONNECT, {"sid": "deadbeefdeadbeef", "cid": "c0ffee"})
        time.sleep(1.0)
        ep.stop()
        check("UDP CONNECT without prior TCP login is refused", P.MSG_CONN_OK not in got and len(srv.sessions) == 0)
        good = ClientCore(addr, KEY, os.path.join(tmp, "g"))
        good.login("carol", "right-pw")
        good.logout()
        again = ClientCore(addr, KEY, os.path.join(tmp, "g2"))
        ok, why = again.login("carol", "wrong-pw")
        check("wrong password rejected", not ok and "password" in why.lower(), why)
        ok, why = again.login("carol", "right-pw")
        check("correct password accepted", ok, why)
        again.logout()
    finally:
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    scenario(0.0, 3 * 1024 * 1024)
    scenario(0.05, 400 * 1024)
    rebind_test()
    security_tests()
    print("\nRESULT:", "ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
    sys.exit(1 if fails else 0)

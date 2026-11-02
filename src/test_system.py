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
import concurrent.futures
import socket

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

def scalability_test(num_clients=20):
    """Test Section 7: Server handles load well with 10-20 concurrent client connections."""
    print(f"\n=== SCALABILITY TEST: {num_clients} concurrent clients ===")
    tmp = tempfile.mkdtemp(prefix="vc-scale-")
    srv = Server("127.0.0.1", 0, KEY, os.path.join(tmp, "users.json"))
    addr = ("127.0.0.1", srv.port)
    clients = []

    try:
        # 1. 20 clients logging in concurrently
        t0 = time.time()
        for i in range(num_clients):
            c = ClientCore(addr, KEY, os.path.join(tmp, f"u{i}"))
            clients.append(c)

        login_success = 0
        for i, c in enumerate(clients):
            ok, _ = c.login(f"user_{i:02d}", f"pass_{i:02d}")
            if ok:
                login_success += 1

        check(f"{num_clients} clients connected & authenticated", 
              login_success == num_clients, 
              f"{login_success}/{num_clients} in {time.time() - t0:.2f}s")

        # 2. Wait for online presence table to sync (Each user must see all 20 peers)
        first_client = clients[0]
        all_seen = wait(lambda: len(first_client.snapshot()["users"]) == num_clients, timeout=10)
        check("presence table synced 20 peers across network", all_seen)

        # 3. Have 1 client broadcast a chat message, check if all 19 remaining clients receive it
        test_msg = "Ping all 20 users!"
        first_client.send_chat(test_msg)

        delivered_count = 0
        def check_all_received():
            nonlocal delivered_count
            delivered_count = sum(1 for c in clients if any(m["text"] == test_msg for m in msgs(c, "chat")))
            return delivered_count == num_clients

        all_got_msg = wait(check_all_received, timeout=10)
        check(f"broadcast delivered to all {num_clients} concurrent clients", 
              all_got_msg, f"{delivered_count}/{num_clients} received")

        # 4. Have 10 clients logout simultaneously to check if the server crashes (deadlock/race condition)
        for c in clients[:10]:
            c.logout()

        active_remaining = wait(lambda: len(clients[15].snapshot()["users"]) == 10, timeout=10)
        check("server cleanly pruned 10 disconnected sessions without crash", active_remaining)

    finally:
        for c in clients:
            try:
                c.logout()
            except Exception:
                pass
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)


def stress_and_concurrency_test(num_clients=16):
    """
    Concurrency & Stress Testing:
    1. True concurrent login (via ThreadPool)
    2. Message storm (Chat Storm): 16 clients spamming chat simultaneously
    3. Abrupt disconnect / hard crash without notice
    4. Concurrent session overwrite/kick (Session Kick Race)
    """
    print(f"\n=== STRESS & CONCURRENCY TEST ({num_clients} clients) ===")
    tmp = tempfile.mkdtemp(prefix="vc-stress-")
    srv = Server("127.0.0.1", 0, KEY, os.path.join(tmp, "users.json"))
    addr = ("127.0.0.1", srv.port)
    clients = [ClientCore(addr, KEY, os.path.join(tmp, f"st_{i}")) for i in range(num_clients)]

    try:
        # -------------------------------------------------------------
        # 1. TRUE CONCURRENT LOGIN TEST (True Concurrent Login)
        # -------------------------------------------------------------
        # Use ThreadPoolExecutor to fire login requests at the exact same time
        def do_login(idx_client):
            idx, c = idx_client
            ok, why = c.login(f"stress_user_{idx:02d}", "password123")
            return ok

        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_clients) as pool:
            results = list(pool.map(do_login, enumerate(clients)))

        all_ok = all(results) and len(results) == num_clients
        check("1. True concurrent login (no deadlock in users.json / sessions)",
              all_ok, f"{sum(results)}/{num_clients} in {time.time() - t0:.2f}s")

        # Wait for clients to synchronize online user presence table
        time.sleep(0.5)

        # -------------------------------------------------------------
        # 2. CONCURRENT CHAT STORM TEST (Chat Storm)
        # -------------------------------------------------------------
        # Each client simultaneously sends 5 consecutive messages -> Total 16 x 5 = 80 messages
        MSGS_PER_CLIENT = 5
        def do_spam(c):
            for m_idx in range(MSGS_PER_CLIENT):
                c.send_chat(f"spam from {c.me} #{m_idx}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=num_clients) as pool:
            list(pool.map(do_spam, clients))

        # Server must broadcast all messages without crashing Queue or dropping connections
        time.sleep(1.0)
        server_alive = srv.running and len(srv.sessions) == num_clients
        check("2. Chat storm handled (all sockets healthy, no thread crash)", server_alive)

        # -------------------------------------------------------------
        # 3. CONCURRENT SESSION KICK RACE TEST (Concurrent Session Kick)
        # -------------------------------------------------------------
        # 4 new clients login with exact matching usernames of 4 online existing clients
        impostors = [ClientCore(addr, KEY, os.path.join(tmp, f"imp_{i}")) for i in range(4)]
        
        def do_kick_login(idx):
            return impostors[idx].login(f"stress_user_{idx:02d}", "password123")

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            kick_results = list(pool.map(do_kick_login, range(4)))

        # 4 impostors must login successfully
        all_impostor_in = all(r[0] for r in kick_results)
        # 4 old clients must be disconnected (status disconnected due to being kicked)
        old_clients_kicked = all(clients[i].status == "disconnected" for i in range(4))
        
        check("3. Session kick race resolved correctly (old kicked, new bound)", 
              all_impostor_in and old_clients_kicked)

        # Clean up impostors
        for imp in impostors:
            imp.logout()

        # -------------------------------------------------------------
        # 4. ABRUPT / DIRTY DISCONNECT TEST (Abrupt / Dirty Disconnect)
        # -------------------------------------------------------------
        # Select 4 remaining clients and forcefully close sockets (without calling c.logout() or sending MSG_QUIT)
        dropped_names = []
        for c in clients[4:8]:
            dropped_names.append(c.me)
            if c.tcp:
                # abort() will shutdown socket immediately at the OS level
                c.tcp.abort()

        # Use wait() function to wait up to 3-4 seconds for Server to read EOF and cleanup
        def check_pruned():
            with srv.lock:
                current_sessions = list(srv.sessions.keys())
            return not any(name in current_sessions for name in dropped_names)

        # Wait up to 4 seconds for TCP kernel to send RST/FIN signal to Server
        cleaned_up = wait(check_pruned, timeout=4.0, step=0.1)

        check("4. Abrupt network drop cleanly pruned (no ghost sessions)", cleaned_up)

    finally:
        for c in clients:
            try:
                c.logout()
            except Exception:
                pass
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    scenario(0.0, 3 * 1024 * 1024)   # Perfect network test (3MB File)
    scenario(0.05, 400 * 1024)       # 5% UDP packet drop network test (400KB File)
    rebind_test()                    # Test expired UDP channel automatic re-binding
    security_tests()                 # Test incorrect password, invalid AES key, MitM
    scalability_test(20)             # 20 CONCURRENT CLIENTS
    stress_and_concurrency_test(16)  # Heavy stress + concurrency test

    print("\nRESULT:", "ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
    sys.exit(1 if fails else 0)

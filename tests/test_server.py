# tests/test_server.py
# Hand-written test runner for Person 2's module (server / auth / sessions / discovery).
# No pytest / unittest — plain functions + assert, per the project library policy.
#
# Run from the project root:
#   python tests/test_server.py            (all tests)
#   python tests/test_server.py s2-01      (only tests whose name contains "s2-01")
#
# Maps to test_spec.md. Person 2 owns: Step 2, 3, 4, 5, 7, plus S1-05 (TCP framing,
# exercised implicitly by every test here) and S10-05 (stress — see scripts/stress_clients.py).
# Steps 1 (rest), 6, 8, 9 belong to teammates.

import sys
sys.path.insert(0, "src")   # so `import server`, `import config`, ... resolve

import socket
import threading
import time

import config
import protocol
import server

HOST = "127.0.0.1"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def recv_exact(sock, n):
    # Read exactly n bytes, mirroring server.recv_exact so the test client respects
    # the same length-prefixed framing the server uses.
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if chunk == b"":
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def recv_packet(sock, timeout=5.0):
    # Read one framed VCP/1 packet; returns (mtype, seq, payload_dict).
    sock.settimeout(timeout)
    header = recv_exact(sock, protocol.HEADER_SIZE)
    mtype, _flags, _stream, seq, length = protocol.unpack_header(header)
    body = recv_exact(sock, length)
    return mtype, seq, protocol.decode_json(body)


def drain(sock, timeout=0.2):
    # Discard any packets already queued on this socket (e.g. USER_IN backlog from login).
    sock.settimeout(timeout)
    while True:
        try:
            header = recv_exact(sock, protocol.HEADER_SIZE)
            _, _, _, _, length = protocol.unpack_header(header)
            recv_exact(sock, length)
        except (socket.timeout, ConnectionError):
            return


def drain_all(*socks):
    # Let in-flight USER_IN broadcasts arrive, then clear every socket's backlog.
    time.sleep(0.2)
    for s in socks:
        drain(s)


def connect_handshake():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((HOST, config.PORT))
    s.send(protocol.pack_packet(protocol.MSG_CONNECT, 1, {"client": "test"}))
    mtype, _, _ = recv_packet(s)
    assert mtype == protocol.MSG_CONN_OK, f"expected CONN_OK, got {mtype}"
    return s


def login(s, name):
    s.send(protocol.pack_packet(protocol.MSG_LOGIN, 2, {"username": name}))
    mtype, _, payload = recv_packet(s)
    assert mtype == protocol.MSG_LOGIN_OK, f"login {name} got {mtype}: {payload}"
    return payload


def connect_login(name):
    s = connect_handshake()
    payload = login(s, name)
    return s, payload


_seq = [0]
def uname(prefix="u"):
    _seq[0] += 1
    return f"{prefix}{_seq[0]}"


def start_server():
    # High ports so tests never clash with a manually-run server on 5000/5001.
    # Shorten the heartbeat timeout so the reap tests finish in seconds, not 15s.
    config.PORT = 5500
    config.UDP_PORT = 5501
    config.HEARTBEAT_INTERVAL = 1.0
    config.HEARTBEAT_TIMEOUT = 3.0
    threading.Thread(target=server.main, daemon=True).start()
    # Wait until the TCP listener accepts connections.
    for _ in range(100):
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.connect((HOST, config.PORT))
            probe.close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start in time")


# ---------------------------------------------------------------------------
# Step 2 — handshake
# ---------------------------------------------------------------------------

def test_s2_01_handshake_conn_ok():
    # S2-01: CONNECT yields CONN_OK with the advertised UDP port.
    s = connect_handshake()
    s.close()


def test_s2_04_abrupt_close_after_connect_survives():
    # S2-04: a client that disconnects right after connect must not crash the server.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((HOST, config.PORT))
    s.send(protocol.pack_packet(protocol.MSG_CONNECT, 1, {"client": "test"}))
    s.close()   # hang up before reading CONN_OK
    time.sleep(0.2)
    ok, _ = connect_login(uname("s204"))   # server still accepts a full client
    ok.close()


# ---------------------------------------------------------------------------
# Step 3 — authentication & state
# ---------------------------------------------------------------------------

def test_s3_01_login_ok_and_users_list():
    # S3-01: a valid login succeeds and the second client's LOGIN_OK lists the first.
    a_name = uname("s301a")
    b_name = uname("s301b")
    a, _ = connect_login(a_name)
    b, b_payload = connect_login(b_name)
    names = [u["name"] for u in b_payload.get("users", [])]
    assert a_name in names, f"{a_name} not in LOGIN_OK users {names}"
    a.close(); b.close()


def test_s3_02_invalid_username_rejected():
    # S3-02: empty, whitespace-only and too-long usernames are rejected.
    s = connect_handshake()
    for bad in ("", "   ", "a" * (config.MAX_USERNAME + 1)):   # 3 attempts — server closes after MAX_FAILED_LOGINS
        s.send(protocol.pack_packet(protocol.MSG_LOGIN, 2, {"username": bad}))
        mtype, _, payload = recv_packet(s)
        assert mtype == protocol.MSG_LOGIN_FAIL, f"{bad!r} should fail, got {mtype} {payload}"
    s.close()


def test_s3_03_duplicate_username_rejected():
    # S3-03: a second login with the same name (case-insensitive) is refused.
    name = uname("Dup")
    a, _ = connect_login(name)
    b = connect_handshake()
    b.send(protocol.pack_packet(protocol.MSG_LOGIN, 2, {"username": name.lower()}))
    mtype, _, payload = recv_packet(b)
    assert mtype == protocol.MSG_LOGIN_FAIL, f"expected LOGIN_FAIL, got {mtype} {payload}"
    assert payload.get("reason") == "username already online"
    a.close(); b.close()


def test_s3_04_abrupt_disconnect_user_out_once():
    # S3-04: when a user vanishes without QUIT, others get exactly one USER_OUT.
    a_name = uname("s304a"); b_name = uname("s304b")
    a, _ = connect_login(a_name)
    b, _ = connect_login(b_name)
    drain_all(a, b)
    a.close()   # abrupt kill
    mtype, _, payload = recv_packet(b, timeout=3)
    assert mtype == protocol.MSG_USER_OUT, f"expected USER_OUT, got {mtype}"
    assert payload.get("name") == a_name
    try:
        recv_packet(b, timeout=1.0)
        assert False, "received a second USER_OUT"
    except socket.timeout:
        pass
    b.close()


def test_s3_05_relogin_after_logout():
    # S3-05: after a clean QUIT, the same username can log in again (no stale entry).
    name = uname("s305")
    a, _ = connect_login(name)
    a.send(protocol.pack_packet(protocol.MSG_QUIT, 0))
    a.close()
    time.sleep(0.2)
    b, payload = connect_login(name)
    assert payload.get("username") == name
    b.close()


# ---------------------------------------------------------------------------
# Step 4 — concurrency
# ---------------------------------------------------------------------------

def test_s4_01_many_concurrent_clients():
    # S4-01: 10 clients can connect and log in; the server stays responsive.
    socks = []
    try:
        for _ in range(10):
            s, _ = connect_login(uname("s401"))
            socks.append(s)
        assert len(socks) == 10
    finally:
        for s in socks:
            s.close()


def test_s4_03_dead_client_does_not_break_others():
    # S4-03: one client dying mid-session must not stop the others from chatting.
    a_name = uname("s403a"); b_name = uname("s403b"); c_name = uname("s403c")
    a, _ = connect_login(a_name)
    b, _ = connect_login(b_name)
    c, _ = connect_login(c_name)
    drain_all(a, b, c)
    c.close()
    # clear the USER_OUT(c) delivered to a and b
    for s in (a, b):
        mtype, _, _ = recv_packet(s, timeout=3)
        assert mtype == protocol.MSG_USER_OUT
    a.send(protocol.pack_packet(protocol.MSG_CHAT, 0, {"text": "still alive"}))
    mtype, _, payload = recv_packet(b, timeout=3)
    assert mtype == protocol.MSG_CHAT and payload.get("text") == "still alive"
    a.close(); b.close()


# ---------------------------------------------------------------------------
# Step 5 — routing
# ---------------------------------------------------------------------------

def test_s5_01_chat_broadcast():
    # S5-01: a CHAT reaches another online client, with the server-stamped sender.
    a_name = uname("s501a"); b_name = uname("s501b")
    a, _ = connect_login(a_name)
    b, _ = connect_login(b_name)
    drain_all(a, b)
    a.send(protocol.pack_packet(protocol.MSG_CHAT, 0, {"text": "hello all"}))
    mtype, _, payload = recv_packet(b, timeout=3)
    assert mtype == protocol.MSG_CHAT, f"expected CHAT, got {mtype}"
    assert payload.get("text") == "hello all"
    assert payload.get("from") == a_name
    a.close(); b.close()


def test_s5_02_dm_only_target():
    # S5-02: a DM reaches the target but not a third online client.
    a_name = uname("s502a"); b_name = uname("s502b"); c_name = uname("s502c")
    a, _ = connect_login(a_name)
    b, _ = connect_login(b_name)
    c, _ = connect_login(c_name)
    drain_all(a, b, c)
    a.send(protocol.pack_packet(protocol.MSG_DM, 0, {"to": b_name, "text": "secret"}))
    mtype, _, payload = recv_packet(b, timeout=3)
    assert mtype == protocol.MSG_DM, f"expected DM, got {mtype}"
    assert payload.get("text") == "secret" and payload.get("from") == a_name
    try:
        recv_packet(c, timeout=1.0)
        assert False, "third client received the private DM"
    except socket.timeout:
        pass
    a.close(); b.close(); c.close()


def test_s5_03_dm_unknown_target_error():
    # S5-03: a DM to an unknown/offline user returns ERROR, server stays up.
    a, _ = connect_login(uname("s503a"))
    a.send(protocol.pack_packet(protocol.MSG_DM, 0, {"to": "no_such_user", "text": "hi"}))
    mtype, _, payload = recv_packet(a, timeout=3)
    assert mtype == protocol.MSG_ERROR, f"expected ERROR, got {mtype}"
    assert payload.get("code") == "not_found"
    a.close()


def test_s5_04_chat_before_login_rejected():
    # S5-04: an unauthenticated client may not send CHAT.
    s = connect_handshake()
    s.send(protocol.pack_packet(protocol.MSG_CHAT, 0, {"text": "sneaky"}))
    mtype, _, payload = recv_packet(s, timeout=3)
    assert mtype == protocol.MSG_ERROR, f"expected ERROR, got {mtype}"
    assert payload.get("code") == "not_allowed"
    s.close()


def test_s5_06_sender_cannot_be_spoofed():
    # S5-06: the server stamps the real sender; a forged "from" is ignored.
    a_name = uname("s506a"); b_name = uname("s506b")
    a, _ = connect_login(a_name)
    b, _ = connect_login(b_name)
    drain_all(a, b)
    a.send(protocol.pack_packet(protocol.MSG_CHAT, 0, {"text": "hi", "from": "mallory"}))
    mtype, _, payload = recv_packet(b, timeout=3)
    assert mtype == protocol.MSG_CHAT
    assert payload.get("from") == a_name, f"expected from={a_name}, got {payload.get('from')}"
    a.close(); b.close()


# ---------------------------------------------------------------------------
# Step 7 — resilience
# ---------------------------------------------------------------------------

def test_s7_03_malformed_packet_survives():
    # S7-03: garbage bytes (bad magic) must not crash the server.
    s = connect_handshake()
    s.send(b"\x00" * 20)
    time.sleep(0.2)
    ok, _ = connect_login(uname("s703"))   # server still accepts a fresh client
    ok.close()
    s.close()


# ---------------------------------------------------------------------------
# Discovery (Task F) — heartbeat liveness
# ---------------------------------------------------------------------------

def start_heartbeat(name):
    # Spawn a background thread that PINGs `name` every ~0.8s so an observer
    # client stays alive (and isn't reaped) while a peer is left silent.
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stop = threading.Event()
    def loop():
        while not stop.is_set():
            udp.sendto(protocol.pack_packet(protocol.MSG_PING, 0, {"username": name}),
                       (HOST, config.UDP_PORT))
            stop.wait(0.8)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return udp, stop


def test_heartbeat_keeps_online():
    # A client that stops TCP traffic but keeps PING-ing stays online.
    a_name = uname("hbkeep"); b_name = uname("hbobs")
    a, _ = connect_login(a_name)
    b, b_payload = connect_login(b_name)
    assert any(u["name"] == a_name for u in b_payload.get("users", []))
    drain_all(a, b)
    # Both clients heartbeat so neither is reaped; `a` sends no TCP traffic at all.
    a_udp, a_stop = start_heartbeat(a_name)
    b_udp, b_stop = start_heartbeat(b_name)
    try:
        time.sleep(4.0)   # > HEARTBEAT_TIMEOUT (3s)
        a.send(protocol.pack_packet(protocol.MSG_CHAT, 0, {"text": "still here"}))
        mtype, _, payload = recv_packet(b, timeout=3)
        assert mtype == protocol.MSG_CHAT and payload.get("text") == "still here"
    finally:
        a_stop.set(); b_stop.set()
        a_udp.close(); b_udp.close(); a.close(); b.close()


def test_heartbeat_timeout_reaps_user_out_once():
    # A fully silent client is reaped; the observer (which heartbeats) gets exactly one USER_OUT.
    a_name = uname("hbreap"); b_name = uname("hbobs2")
    a, _ = connect_login(a_name)
    b, _ = connect_login(b_name)
    drain_all(a, b)
    # a goes silent (no TCP, no PING). b keeps itself alive so it can observe the reap.
    b_udp, b_stop = start_heartbeat(b_name)
    try:
        mtype, _, payload = recv_packet(b, timeout=6)
        assert mtype == protocol.MSG_USER_OUT, f"expected USER_OUT, got {mtype}"
        assert payload.get("name") == a_name
        try:
            recv_packet(b, timeout=1.5)
            assert False, "received a second USER_OUT"
        except socket.timeout:
            pass
    finally:
        b_stop.set(); b_udp.close()
        b.close(); a.close()


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def main():
    start_server()
    filter_text = sys.argv[1].lower() if len(sys.argv) > 1 else None
    tests = [
        ("S2-01 handshake CONN_OK", test_s2_01_handshake_conn_ok),
        ("S2-04 abrupt close after connect", test_s2_04_abrupt_close_after_connect_survives),
        ("S3-01 login OK + users list", test_s3_01_login_ok_and_users_list),
        ("S3-02 invalid username rejected", test_s3_02_invalid_username_rejected),
        ("S3-03 duplicate username rejected", test_s3_03_duplicate_username_rejected),
        ("S3-04 abrupt disconnect USER_OUT once", test_s3_04_abrupt_disconnect_user_out_once),
        ("S3-05 relogin after logout", test_s3_05_relogin_after_logout),
        ("S4-01 many concurrent clients", test_s4_01_many_concurrent_clients),
        ("S4-03 dead client doesn't break others", test_s4_03_dead_client_does_not_break_others),
        ("S5-01 chat broadcast", test_s5_01_chat_broadcast),
        ("S5-02 DM only target", test_s5_02_dm_only_target),
        ("S5-03 DM unknown target ERROR", test_s5_03_dm_unknown_target_error),
        ("S5-04 chat before login rejected", test_s5_04_chat_before_login_rejected),
        ("S5-06 sender cannot be spoofed", test_s5_06_sender_cannot_be_spoofed),
        ("S7-03 malformed packet survives", test_s7_03_malformed_packet_survives),
        ("heartbeat keeps quiet client online", test_heartbeat_keeps_online),
        ("heartbeat timeout reaps + USER_OUT once", test_heartbeat_timeout_reaps_user_out_once),
    ]
    failed = 0
    ran = 0
    for name, fn in tests:
        if filter_text and filter_text not in name.lower():
            continue
        ran += 1
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:   # noqa: BLE001 — a test runner must catch everything
            failed += 1
            print(f"FAIL {name}: {e}")
    print(f"\n{ran - failed}/{ran} passed")
    sys.exit(failed)


if __name__ == "__main__":
    main()

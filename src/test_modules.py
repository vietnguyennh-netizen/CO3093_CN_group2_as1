#!/usr/bin/env python3
"""test_modules.py - Comprehensive module test suite using RAW SOCKETS (No urllib used)."""
import os
import socket
import struct
import tempfile
import threading
import time
import unittest

# Import main source files
import protocol as P
import crypto as C
import transport as T
from server import UserDB, USER_RE
from client_core import _safe_name
from webui import WebUI


# =====================================================================
# 1. PROTOCOL TESTS (protocol.py)
# =====================================================================
class Test1_Protocol(unittest.TestCase):
    """Test packet structure, 12-byte header, and data formatting."""

    def test_header_pack_unpack(self):
        """Header must be exactly 12 bytes and unpack all fields correctly."""
        mtype, seq, length, flags, stream = P.MSG_CHAT, 105, 500, P.FLAG_RELIABLE | P.FLAG_ENC, 2
        hdr = P.build_header(mtype, seq, length, flags, stream)
        self.assertEqual(len(hdr), P.HEADER_SIZE)
        self.assertEqual(P.HEADER_SIZE, 12, "Header must be exactly 12 bytes")

        up_mtype, up_flags, up_stream, up_seq, up_len = P.unpack_header(hdr)
        self.assertEqual(up_mtype, mtype)
        self.assertEqual(up_flags, flags)
        self.assertEqual(up_stream, stream)
        self.assertEqual(up_seq, seq)
        self.assertEqual(up_len, length)

    def test_encode_decode_body(self):
        """JSON serialization and deserialization."""
        data = {"user": "alice", "msg": "hello viet nam"}
        encoded = P.encode_body(data)
        decoded = P.decode_json(encoded)
        self.assertEqual(decoded["user"], "alice")
        self.assertEqual(decoded["msg"], "hello viet nam")

    def test_payload_over_limit(self):
        """Payload exceeding 1 MiB must raise an error to prevent buffer overflow."""
        huge_payload = b"A" * (P.MAX_PAYLOAD_SIZE + 1)
        with self.assertRaises(ValueError):
            P.encode_body(huge_payload)

    def test_sequence_wrap_around(self):
        """16-bit sequence number: 65536 must wrap around to 0."""
        hdr = P.build_header(P.MSG_CHAT, seq=65536, length=10)
        _, _, _, seq, _ = P.unpack_header(hdr)
        self.assertEqual(seq, 0, "Sequence must wrap around to 0")

    def test_decode_malformed_json(self):
        """Malformed JSON must not crash the process; it must safely raise a ValueError."""
        bad_json = b"{username: 'broken', without_quotes"
        with self.assertRaises(ValueError):
            P.decode_json(bad_json)


# =====================================================================
# 2. CRYPTO TESTS (crypto.py)
# =====================================================================
class Test2_Crypto(unittest.TestCase):
    """Test AES-256-GCM encryption, X25519 handshake, PSK signatures, and SHA-256 hash."""

    def test_aes_gcm_seal_open(self):
        """Standard encryption and decryption with bidirectional key."""
        cipher_sender = C.Cipher("my_secret_key", is_server=False)
        cipher_receiver = C.Cipher("my_secret_key", is_server=True)

        plaintext = b"This is a secret message that needs protection"
        aad = b"12bytes_header"

        ciphertext = cipher_sender.seal(plaintext, aad=aad)
        decrypted = cipher_receiver.open(ciphertext, aad=aad)
        self.assertEqual(plaintext, decrypted)

    def test_aes_gcm_tamper_detection(self):
        """Simulate Man-in-the-Middle tampering 1 encrypted byte -> Must raise CryptoError/InvalidTag."""
        cipher_tx = C.Cipher("passphrase", is_server=False)
        cipher_rx = C.Cipher("passphrase", is_server=True)

        original_plain = b"Secret Banking Transfer $1000"
        aad = b"header_data"
        ciphertext = bytearray(cipher_tx.seal(original_plain, aad=aad))

        ciphertext[-1] ^= 0xFF  # Tamper 1 byte
        with self.assertRaises(C.CryptoError):
            cipher_rx.open(bytes(ciphertext), aad=aad)

    def test_aes_gcm_aad_mismatch(self):
        """If Header (AAD) is modified/swapped, decryption must fail."""
        cipher_tx = C.Cipher("passphrase", is_server=False)
        cipher_rx = C.Cipher("passphrase", is_server=True)

        ciphertext = cipher_tx.seal(b"Hello", aad=b"header_valid")
        with self.assertRaises(C.CryptoError):
            cipher_rx.open(ciphertext, aad=b"header_forged")

    def test_x25519_key_exchange(self):
        """Diffie-Hellman key exchange (X25519) to derive Session Key."""
        c_priv, c_pub = C.generate_x25519_keypair()
        s_priv, s_pub = C.generate_x25519_keypair()

        ss_client = C.compute_x25519_shared_secret(c_priv, s_pub)
        ss_server = C.compute_x25519_shared_secret(s_priv, c_pub)
        self.assertEqual(ss_client, ss_server, "Both parties must compute the same Session Key")

    def test_psk_authentication_and_tamper(self):
        """PSK signature authentication against Man-in-the-Middle (MitM) attacks."""
        psk = "network_pre_shared_key"
        _, pub_bytes = C.generate_x25519_keypair()
        auth_tag = C.compute_psk_auth(psk, b"CLIENT:", pub_bytes)

        # Valid
        self.assertTrue(C.verify_psk_auth(psk, b"CLIENT:", pub_bytes, auth_tag))
        # Invalid prefix or key -> Reject
        self.assertFalse(C.verify_psk_auth(psk, b"SERVER:", pub_bytes, auth_tag))
        self.assertFalse(C.verify_psk_auth("wrong_key", b"CLIENT:", pub_bytes, auth_tag))

    def test_sha256_known_vector_and_tamper(self):
        """Test SHA-256 hash vector and detect file tampering."""
        expected_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.assertEqual(C.compute_sha256_bytes(b"abc"), expected_abc)

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"Original content at first")
            tmp_path = f.name
        try:
            digest = C.compute_sha256_file(tmp_path)
            self.assertTrue(C.verify_sha256_file(tmp_path, digest))
            self.assertTrue(C.verify_sha256_file(tmp_path, digest.upper()))

            with open(tmp_path, "wb") as f:
                f.write(b"TAMPERED CONTENT")
            self.assertFalse(C.verify_sha256_file(tmp_path, digest))
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


# =====================================================================
# 3. TRANSPORT TESTS (transport.py)
# =====================================================================
class Test3_Transport(unittest.TestCase):
    """Test TcpLink (TCP) and Endpoint/Channel (Reliable UDP)."""

    def test_tcplink_framed_transfer(self):
        """Send and receive packets via TcpLink using raw TCP sockets."""
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        port = srv_sock.getsockname()[1]

        cli_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli_sock.connect(("127.0.0.1", port))
        conn, _ = srv_sock.accept()

        c_sender = C.Cipher("pass", is_server=False)
        c_receiver = C.Cipher("pass", is_server=True)
        link_cli = T.TcpLink(cli_sock, c_sender)
        link_srv = T.TcpLink(conn, c_receiver)

        link_cli.send(P.MSG_CHAT, {"hello": "world"})
        mtype, raw = link_srv.recv()
        self.assertEqual(mtype, P.MSG_CHAT)
        self.assertEqual(P.decode_json(raw)["hello"], "world")

        link_cli.close()
        link_srv.close()
        srv_sock.close()

    def test_udp_reliable_channel(self):
        """Perform UDP CONNECT handshake first, then send reliable data."""
        received = threading.Event()
        rx_box = []

        def on_msg(ch, mtype, stream, body):
            if mtype == P.MSG_FILE_DATA:
                rx_box.append((mtype, body))
                received.set()

        ep1 = T.Endpoint("udp_key", ("127.0.0.1", 0), server=True, on_message=on_msg)
        ep2 = T.Endpoint("udp_key", ("127.0.0.1", 0), server=False)

        # 1. Establish session handshake first
        ch2 = ep2.connect(("127.0.0.1", ep1.port), "cid1")
        ch2.send(P.MSG_CONNECT, {"sid": "test_sid", "cid": "cid1"}, stream=0, reliable=True)
        time.sleep(0.05)

        # 2. After session is established, send reliable data
        ch2.send(P.MSG_FILE_DATA, b"data_chunk_12345", stream=1, reliable=True)

        received.wait(timeout=2.0)
        ep1.stop()
        ep2.stop()
        self.assertTrue(received.is_set(), "UDP endpoint must receive the data packet")
        self.assertEqual(rx_box[0][1], b"data_chunk_12345")


# =====================================================================
# 4. SERVER, USERDB & SECURITY TESTS (server.py, client_core.py)
# =====================================================================
class Test4_Server_And_Security(unittest.TestCase):
    """Test UserDB management and Path Traversal attack prevention."""

    def test_user_db_auth(self):
        """Register, verify PBKDF2 password hash, and compare digests."""
        tmp_db = tempfile.mktemp(prefix="test_users_", suffix=".json")
        db = UserDB(tmp_db)

        # New registration
        ok, created = db.verify_or_register("alice", "password123")
        self.assertTrue(ok)
        self.assertTrue(created)

        # Re-login with correct password
        ok, created = db.verify_or_register("alice", "password123")
        self.assertTrue(ok)
        self.assertFalse(created)

        # Login with wrong password
        ok, _ = db.verify_or_register("alice", "wrongpass")
        self.assertFalse(ok)

        if os.path.exists(tmp_db):
            os.remove(tmp_db)

    def test_safe_name_path_traversal(self):
        """Malicious file names (../../etc/passwd) must be sanitized."""
        self.assertEqual(_safe_name("../../etc/passwd"), "passwd")
        self.assertEqual(_safe_name("..\\..\\Windows\\System32\\cmd.exe"), "cmd.exe")
        self.assertEqual(_safe_name("../../../virus.sh"), "virus.sh")
        self.assertEqual(_safe_name("normal_document.pdf"), "normal_document.pdf")
        self.assertEqual(_safe_name(""), "file")

    def test_user_regex(self):
        """Validate Username format regex."""
        self.assertIsNotNone(USER_RE.match("alice"))
        self.assertIsNotNone(USER_RE.match("ung-V_99"))
        self.assertIsNone(USER_RE.match("a"))  # Too short (< 2 characters)
        self.assertIsNone(USER_RE.match("user name"))  # Contains whitespace
        self.assertIsNone(USER_RE.match("admin@#$%"))  # Contains forbidden characters


# =====================================================================
# 5. WEBUI TESTS USING RAW SOCKETS (100% no urllib)
# =====================================================================
class Test5_WebUI(unittest.TestCase):
    """Test HTTP server using pure Raw Sockets, validating DNS Rebinding and CSRF defenses."""

    @classmethod
    def setUpClass(cls):
        class DummyCore:
            def snapshot(self, since=0):
                return {"status": "online", "users": []}

        web_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
        if not os.path.isdir(web_dir):
            web_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")

        cls.port = 19999
        cls.ui = WebUI(DummyCore(), "127.0.0.1", cls.port, web_dir)
        threading.Thread(target=cls.ui.serve_forever, daemon=True).start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.ui.stop()

    def _raw_http(self, request_str: str) -> tuple[int, bytes]:
        """Helper function: Send raw HTTP string over pure TCP socket and parse status code."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("127.0.0.1", self.port))
        s.sendall(request_str.encode("latin-1"))
        
        buf = bytearray()
        while True:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except (socket.timeout, ConnectionError):
                break
        s.close()

        # Separate Header and Body
        header_part, _, body_part = bytes(buf).partition(b"\r\n\r\n")
        lines = header_part.decode("latin-1").split("\r\n")
        # First line e.g., "HTTP/1.1 200 OK" -> status = 200
        status_code = int(lines[0].split(" ")[1])
        return status_code, body_part

    def test_webui_http_server(self):
        """Send raw HTTP GET /api/state -> Expect HTTP 200 OK."""
        req = (
            "GET /api/state HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            "Connection: close\r\n\r\n"
        )
        status, body = self._raw_http(req)
        self.assertEqual(status, 200)
        self.assertIn(b"online", body)

    def test_dns_rebinding_defense(self):
        """Send malicious Host header (hacker.com) -> Expect HTTP 403 Forbidden."""
        req = (
            "GET /api/state HTTP/1.1\r\n"
            "Host: hacker.com\r\n"
            "Connection: close\r\n\r\n"
        )
        status, _ = self._raw_http(req)
        self.assertEqual(status, 403, "Unrecognized host must be blocked with 403")

    def test_csrf_defense_on_post(self):
        """Send POST missing header X-VC-Client: 1 -> Expect HTTP 403 Forbidden."""
        body = b"{}"
        req = (
            "POST /api/chat HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
            + body.decode("latin-1")
        )
        status, _ = self._raw_http(req)
        self.assertEqual(status, 403, "Missing X-VC-Client header must return 403")


if __name__ == "__main__":
    unittest.main(verbosity=2)
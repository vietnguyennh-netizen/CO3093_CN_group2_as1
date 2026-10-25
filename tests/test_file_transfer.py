"""
test_file_transfer.py — Automated unit tests for reliable UDP file transfer & security
Owner: Person 3 (Reliable File Transfer & Security)

Covers all scenarios required by the assignment (Task 8):
1. 16-bit Internet Checksum, SHA-256, payload encryption/decryption and Diffie-Hellman.
2. Empty file transfer (0 bytes).
3. Large file transfer (many chunks through the Sliding Window).
4. File transfer under PACKET LOSS (both FILE_DATA loss and FILE_ACK loss).
5. File transfer with DUPLICATE packets.
6. File transfer with OUT-OF-ORDER packets.
7. File transfer with CORRUPTED packets (bit errors detected by the 16-bit Internet Checksum).
8. Receiver rejects the file (sends MSG_FILE_NO).
9. Detection of a corrupted file / SHA-256 hash mismatch.
10. File transfer with payload encryption (FLAG_ENC = 0x02) using a Diffie-Hellman session key.
"""

import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

# Make sure the project root (CO3093_CN_group2_as1) is importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.crypto_utils import (
    compute_dh_shared_key,
    compute_internet_checksum,
    compute_sha256_bytes,
    compute_sha256_file,
    decrypt_payload,
    encrypt_payload,
    generate_dh_keypair,
    sign_dh_public_key,
    verify_dh_public_key,
    verify_internet_checksum,
    verify_sha256_bytes,
)
from src.file_transfer import (
    FileIntegrityError,
    FileMetadata,
    FileRejectedError,
    ReceiveSession,
    UDPFileReceiver,
    UDPFileSender,
    build_control_packet,
    build_file_data_packet,
    parse_file_data_packet,
    prepare_file_metadata,
    reassemble_chunks,
    split_bytes_into_chunks,
)
from src.protocol import MSG_FILE_NO


class TestCryptoAndChecksumUtils(unittest.TestCase):
    """Tests for src/crypto_utils.py (16-bit Checksum, SHA-256, Encryption, Diffie-Hellman)."""

    def test_internet_checksum_16bit_slide_example(self):
        """Verify the 16-bit Internet Checksum algorithm."""
        data = b"Hello VCP/1 Reliable UDP Checksum!"
        chk = compute_internet_checksum(data)
        self.assertTrue(0 <= chk <= 0xFFFF)
        self.assertTrue(verify_internet_checksum(data, chk))

        # Flip 1 bit in the data -> the checksum must detect the error!
        corrupted = bytearray(data)
        corrupted[5] ^= 0x01
        self.assertFalse(verify_internet_checksum(bytes(corrupted), chk))

    def test_sha256_integrity(self):
        """Verify SHA-256 digest computation and verification."""
        sample = b"Network Application Development - CO3093"
        digest = compute_sha256_bytes(sample)
        self.assertEqual(len(digest), 64)
        self.assertTrue(verify_sha256_bytes(sample, digest))
        self.assertFalse(verify_sha256_bytes(sample + b"!", digest))

    def test_encrypt_and_decrypt_payload_and_tamper_detection(self):
        """Verify SHA256-CTR + HMAC-SHA256 encryption and tamper detection."""
        secret_key = "nhom2_secret_key"
        plaintext = b"Confidential data sent over the LAN"
        encrypted = encrypt_payload(plaintext, key=secret_key)

        # Encrypting the same plaintext twice must give different ciphertexts (random 16-byte nonce)
        encrypted_2 = encrypt_payload(plaintext, key=secret_key)
        self.assertNotEqual(encrypted, encrypted_2)

        # Decrypt with the correct key
        decrypted = decrypt_payload(encrypted, key=secret_key)
        self.assertEqual(decrypted, plaintext)

        # Decrypt with a wrong key -> must raise ValueError
        with self.assertRaises(ValueError):
            decrypt_payload(encrypted, key="wrong_password")

        # Attacker flips bits in the ciphertext -> HMAC-SHA256 must detect it and raise ValueError
        tampered = bytearray(encrypted)
        tampered[20] ^= 0xFF
        with self.assertRaises(ValueError):
            decrypt_payload(bytes(tampered), key=secret_key)

    def test_diffie_hellman_and_mitm_protection(self):
        """Verify Diffie-Hellman key exchange and Man-in-the-Middle protection."""
        alice_priv, alice_pub = generate_dh_keypair()
        bob_priv, bob_pub = generate_dh_keypair()

        # Alice signs her own public key
        alice_sig = sign_dh_public_key(alice_pub, file_id=105, auth_key="lan_auth_key")
        self.assertTrue(verify_dh_public_key(alice_pub, alice_sig, file_id=105, auth_key="lan_auth_key"))

        # Man-in-the-middle Trudy tries to replace alice_pub with trudy_pub
        _, trudy_pub = generate_dh_keypair()
        self.assertFalse(verify_dh_public_key(trudy_pub, alice_sig, file_id=105, auth_key="lan_auth_key"))

        # Both sides derive the same session key K_S (32 bytes)
        k_alice = compute_dh_shared_key(alice_priv, bob_pub)
        k_bob = compute_dh_shared_key(bob_priv, alice_pub)
        self.assertEqual(k_alice, k_bob)


class TestReliableFileTransferUDP(unittest.TestCase):
    """End-to-end tests of UDP file transfer with Sliding Window, ACK, Retransmission & Security."""

    def _run_udp_transfer(
        self,
        data: bytes,
        chunk_size: int = 4096,
        window_size: int = 8,
        encrypt: bool = False,
        key: str | bytes = "test_shared_key",
        sender_hook=None,
        receiver_hook=None,
        expected_sha256_override: str | None = None,
    ) -> tuple[bytes, object]:
        """Helper: open 2 real UDP sockets on localhost and run Sender and Receiver in parallel."""
        file_id = 105
        sha256_hex = expected_sha256_override or compute_sha256_bytes(data)
        metadata = FileMetadata(
            file_id=file_id,
            name="test_file.bin",
            size=len(data),
            sha256=sha256_hex,
            chunk_size=chunk_size,
            from_user="alice",
            to_user="bob",
        )

        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv_sock.bind(("127.0.0.1", 0))
        recv_addr = recv_sock.getsockname()

        receiver = UDPFileReceiver(
            encrypt=encrypt,
            key=key,
            sendto_hook=receiver_hook,
        )
        sender = UDPFileSender(
            window_size=window_size,
            timeout=0.08,
            max_retries=15,
            encrypt=encrypt,
            key=key,
            sendto_hook=sender_hook,
        )

        recv_result = {}

        def receiver_worker():
            try:
                recv_result["data"] = receiver.receive_file_bytes(
                    metadata=metadata,
                    sock=recv_sock,
                    overall_timeout=5.0,
                )
            except Exception as exc:
                recv_result["error"] = exc
            finally:
                recv_sock.close()

        t = threading.Thread(target=receiver_worker, daemon=True)
        t.start()

        stats = sender.send_file_bytes(
            data=data,
            file_id=file_id,
            target_addr=recv_addr,
            chunk_size=chunk_size,
            wait_for_done=True,
        )
        t.join(timeout=5.0)

        if "error" in recv_result:
            raise recv_result["error"]
        return recv_result.get("data", b""), stats

    def test_1_empty_file_transfer(self):
        """1. Transfer an empty file (0 bytes)."""
        received, stats = self._run_udp_transfer(b"")
        self.assertEqual(received, b"")
        self.assertEqual(stats.total_chunks, 1)
        self.assertEqual(stats.acks_received, 1)

    def test_2_large_file_transfer_sliding_window(self):
        """2. Transfer a large file (256 KB ~ 65 chunks) over UDP with the Sliding Window."""
        large_data = os.urandom(256 * 1024 + 321)  # 256 KB + 321 extra bytes
        received, stats = self._run_udp_transfer(
            large_data,
            chunk_size=4096,
            window_size=8,
        )
        self.assertEqual(received, large_data)
        self.assertEqual(stats.total_chunks, 65)
        self.assertEqual(stats.acks_received, 65)

    def test_3_packet_loss_and_retransmission(self):
        """3. Packet loss: drop FILE_DATA packets (every 4th) and FILE_ACK packets (every 5th)."""
        data = os.urandom(64 * 1024)  # 16 chunks (4 KB / chunk)
        send_counter = {"count": 0}
        ack_counter = {"count": 0}

        def drop_every_4th_data_packet(sock, pkt, addr):
            send_counter["count"] += 1
            # Deliberately drop every 4th packet sent (within the first 20 packets)
            if send_counter["count"] % 4 == 0 and send_counter["count"] <= 20:
                return
            sock.sendto(pkt, addr)

        def drop_every_5th_ack_packet(sock, pkt, addr):
            ack_counter["count"] += 1
            if ack_counter["count"] % 5 == 0 and ack_counter["count"] <= 15:
                return
            sock.sendto(pkt, addr)

        received, stats = self._run_udp_transfer(
            data,
            chunk_size=4096,
            window_size=6,
            sender_hook=drop_every_4th_data_packet,
            receiver_hook=drop_every_5th_ack_packet,
        )
        self.assertEqual(received, data)
        self.assertGreater(stats.retransmissions, 0)

    def test_4_duplicate_packets_handling(self):
        """4. Duplicate packets: every FILE_DATA packet is sent twice."""
        data = b"Duplicate packet test payload - " * 500

        def duplicate_every_packet(sock, pkt, addr):
            sock.sendto(pkt, addr)
            sock.sendto(pkt, addr)  # Send the duplicate immediately

        received, stats = self._run_udp_transfer(
            data,
            chunk_size=2048,
            sender_hook=duplicate_every_packet,
        )
        self.assertEqual(received, data)

    def test_5_out_of_order_packets_reassembly(self):
        """5. Out-of-order packets: chunks are delivered in a shuffled order."""
        data = b"".join(f"[CHUNK-{i:02d}]".encode() * 100 for i in range(10))
        chunks = split_bytes_into_chunks(data, chunk_size=1000)
        meta = FileMetadata(
            file_id=202,
            name="shuffled.txt",
            size=len(data),
            sha256=compute_sha256_bytes(data),
            chunk_size=1000,
        )

        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv_sock.bind(("127.0.0.1", 0))
        send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        send_sock.bind(("127.0.0.1", 0))

        try:
            receiver = UDPFileReceiver()
            session = ReceiveSession(metadata=meta)

            # Deliberately deliver the chunks in a shuffled order: 9, 7, 5, 3, 1, 8, 6, 4, 2, 0
            shuffled_order = [9, 7, 5, 3, 1, 8, 6, 4, 2, 0]
            reconstructed = None
            for seq_idx in shuffled_order:
                pkt = build_file_data_packet(
                    file_id=meta.file_id,
                    chunk_seq=seq_idx,
                    chunk_bytes=chunks[seq_idx],
                    is_last_chunk=(seq_idx == len(chunks) - 1),
                )
                res = receiver.process_incoming_datagram(
                    session=session,
                    datagram=pkt,
                    sender_addr=send_sock.getsockname(),
                    sock=recv_sock,
                )
                if res is not None:
                    reconstructed = res

            self.assertIsNotNone(reconstructed)
            self.assertEqual(reconstructed, data)
        finally:
            recv_sock.close()
            send_sock.close()

    def test_6_corrupted_packet_detected_by_internet_checksum(self):
        """6. Corrupted packet: bit error on the wire detected by the 16-bit Internet Checksum."""
        data = b"Corrupted packet recovery test " * 400
        corrupted_once = {"done": False}

        def corrupt_first_packet_hook(sock, pkt, addr):
            if not corrupted_once["done"]:
                corrupted_once["done"] = True
                bad_pkt = bytearray(pkt)
                # Flip 1 bit in the last byte of chunk_bytes -> the 16-bit Internet Checksum will catch it!
                bad_pkt[-1] ^= 0x04
                sock.sendto(bytes(bad_pkt), addr)
                return
            sock.sendto(pkt, addr)

        received, stats = self._run_udp_transfer(
            data,
            chunk_size=2048,
            sender_hook=corrupt_first_packet_hook,
        )
        self.assertEqual(received, data)
        self.assertGreaterEqual(stats.retransmissions, 1)

    def test_7_receiver_rejection_file_no(self):
        """7. Receiver rejects the file (sends MSG_FILE_NO)."""
        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv_sock.bind(("127.0.0.1", 0))
        recv_addr = recv_sock.getsockname()

        def reject_worker():
            try:
                _, sender_addr = recv_sock.recvfrom(65535)
                no_pkt = build_control_packet(
                    MSG_FILE_NO,
                    seq=0,
                    body_dict={"to": "alice", "file_id": 999, "reason": "storage full"},
                )
                recv_sock.sendto(no_pkt, sender_addr)
            finally:
                recv_sock.close()

        t = threading.Thread(target=reject_worker, daemon=True)
        t.start()

        sender = UDPFileSender(timeout=0.1, max_retries=5)
        with self.assertRaises(FileRejectedError):
            sender.send_file_bytes(
                data=b"Some file content",
                file_id=999,
                target_addr=recv_addr,
            )
        t.join(timeout=2.0)

    def test_8_sha256_hash_mismatch_rejected(self):
        """8. SHA-256 hash mismatch: the received file must be rejected."""
        wrong_sha256 = "0" * 64
        with self.assertRaises(FileIntegrityError):
            self._run_udp_transfer(
                data=b"Valid chunks but wrong expected file hash",
                expected_sha256_override=wrong_sha256,
            )

    def test_9_encrypted_file_transfer_with_dh_session_key(self):
        """9. Encrypted file transfer (FLAG_ENC) using a Diffie-Hellman session key."""
        alice_priv, alice_pub = generate_dh_keypair()
        bob_priv, bob_pub = generate_dh_keypair()
        session_key = compute_dh_shared_key(alice_priv, bob_pub)
        self.assertEqual(session_key, compute_dh_shared_key(bob_priv, alice_pub))

        with tempfile.TemporaryDirectory() as tmpdir:
            src_file = Path(tmpdir) / "secret_document.bin"
            out_dir = Path(tmpdir) / "received"
            original_bytes = os.urandom(50 * 1024)
            src_file.write_bytes(original_bytes)

            meta = prepare_file_metadata(src_file, file_id=777, from_user="alice", to_user="bob", chunk_size=4096)

            recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            recv_sock.bind(("127.0.0.1", 0))
            recv_addr = recv_sock.getsockname()

            progress_events = []

            def track_progress(fid, done_b, total_b, status):
                progress_events.append((fid, done_b, total_b, status))

            receiver = UDPFileReceiver(encrypt=True, key=session_key, on_progress=track_progress)
            sender = UDPFileSender(encrypt=True, key=session_key, timeout=0.08)

            saved_path_box = {}

            def recv_thread():
                try:
                    saved_path_box["path"] = receiver.receive_file(meta, output_dir=out_dir, sock=recv_sock)
                finally:
                    recv_sock.close()

            t = threading.Thread(target=recv_thread, daemon=True)
            t.start()

            sender.send_file(src_file, file_id=777, target_addr=recv_addr, chunk_size=4096)
            t.join(timeout=5.0)

            self.assertIn("path", saved_path_box)
            self.assertEqual(saved_path_box["path"].read_bytes(), original_bytes)
            self.assertEqual(compute_sha256_file(saved_path_box["path"]), meta.sha256)
            self.assertTrue(any(status == "completed" for _, _, _, status in progress_events))


if __name__ == "__main__":
    unittest.main(verbosity=2)

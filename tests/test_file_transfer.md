# Test Suite: `tests/test_file_transfer.py`

**Run the tests** (from the project root directory):

```powershell
python -m unittest tests.test_file_transfer -v
```

Tick the `[x]` box once a test PASSES.

**Overview:** 13 tests in 2 groups.

| Group | Test class | Tests |
| :--- | :--- | :---: |
| A | `TestCryptoAndChecksumUtils` (Checksum, SHA-256, encryption, DH) | 4 |
| B | `TestReliableFileTransferUDP` (reliable UDP file transfer) | 9 |

---

## Group A — `TestCryptoAndChecksumUtils`

### A1. `test_internet_checksum_16bit_slide_example`
- [ ] **PASS**
- **Purpose:** Verify the 16-bit Internet Checksum algorithm (Slides 3-32, 3-33).
- **Description:**
  1. Compute the checksum of `b"Hello VCP/1 Reliable UDP Checksum!"`.
  2. Check the checksum is within `[0, 0xFFFF]` and `verify_internet_checksum` returns `True`.
  3. Flip 1 bit at byte index 5 of the data and verify again with the original checksum.
- **Expected output:** Valid 16-bit checksum. Original data verifies `True`. Bit-flipped data verifies `False`.

### A2. `test_sha256_integrity`
- [ ] **PASS**
- **Purpose:** Verify SHA-256 digest computation and verification.
- **Description:**
  1. Hash a sample string and check the digest is 64 hex characters long.
  2. Verify against the original data.
  3. Verify against the data with an extra `!` appended.
- **Expected output:** `len(digest) == 64`. Original data `True`. Modified data `False`.

### A3. `test_encrypt_and_decrypt_payload_and_tamper_detection`
- [ ] **PASS**
- **Purpose:** Verify `SHA256-CTR + HMAC-SHA256` encryption and tamper detection.
- **Description:**
  1. Encrypt the same plaintext twice.
  2. Decrypt with the correct key.
  3. Decrypt with a wrong key.
  4. Modify 1 byte of the ciphertext (`tampered[20] ^= 0xFF`) and decrypt.
- **Expected output:**
  - The two ciphertexts differ thanks to the random 16-byte nonce.
  - Decrypting with the correct key returns the original plaintext.
  - A wrong key raises `ValueError`.
  - A tampered ciphertext is detected by the HMAC and raises `ValueError`.

### A4. `test_diffie_hellman_and_mitm_protection`
- [ ] **PASS**
- **Purpose:** Verify Diffie-Hellman key exchange and Man-in-the-Middle protection.
- **Description:**
  1. Alice and Bob generate DH key pairs.
  2. Alice signs her public key and the signature is verified.
  3. Trudy's public key is verified against Alice's signature.
  4. Both sides derive the shared session key.
- **Expected output:** Alice's signature verifies `True`. Trudy's key verifies `False`. `k_alice == k_bob`.

---

## Group B — `TestReliableFileTransferUDP`

> Most tests use the helper `_run_udp_transfer`, which opens 2 real UDP sockets on `127.0.0.1` and runs the Sender and Receiver in parallel threads. B5, B7 and B9 set up their own sockets.

### B1. `test_1_empty_file_transfer`
- [ ] **PASS**
- **Purpose:** Transfer an empty file (0 bytes).
- **Description:** Send `b""` over UDP. An empty file is still sent as 1 empty chunk with the EOM flag.
- **Expected output:** `received == b""`, `stats.total_chunks == 1`, `stats.acks_received == 1`.

### B2. `test_2_large_file_transfer_sliding_window`
- [ ] **PASS**
- **Purpose:** Transfer a large file through the Sliding Window.
- **Description:** Send `256 KB + 321 bytes` of random data with `chunk_size=4096` and `window_size=8`.
- **Expected output:** Received data is identical to the original. `stats.total_chunks == 65` and `stats.acks_received == 65`.

### B3. `test_3_packet_loss_and_retransmission`
- [ ] **PASS**
- **Purpose:** Verify retransmission when `FILE_DATA` and `FILE_ACK` packets are lost.
- **Description:** Send 64 KB (16 chunks) with `window_size=6`.
  - The sender hook drops every 4th packet (within the first 20 packets).
  - The receiver hook drops every 5th ACK (within the first 15 ACKs).
- **Expected output:** Received data is complete and correct. `stats.retransmissions > 0` (Selective Repeat resent the lost packets).

### B4. `test_4_duplicate_packets_handling`
- [ ] **PASS**
- **Purpose:** Handle duplicate packets.
- **Description:** The hook sends every `FILE_DATA` packet twice in a row, with `chunk_size=2048`.
- **Expected output:** Received data is correct, with no overwriting or double counting. The receiver still ACKs duplicates.

### B5. `test_5_out_of_order_packets_reassembly`
- [ ] **PASS**
- **Purpose:** Reassemble the file correctly when packets arrive out of order.
- **Description:** Split the data into 10 chunks and feed them directly into `process_incoming_datagram` in the order `9, 7, 5, 3, 1, 8, 6, 4, 2, 0`.
- **Expected output:** The function returns the full data only once all chunks are received. The reassembled data is identical to the original.

### B6. `test_6_corrupted_packet_detected_by_internet_checksum`
- [ ] **PASS**
- **Purpose:** Detect a bit-corrupted packet using the 16-bit Internet Checksum (Slide 3-59).
- **Description:** The hook flips 1 bit in the last byte of the first packet. The receiver must detect the error, drop the packet and send no ACK. The sender then times out and retransmits.
- **Expected output:** Received data is correct. `stats.retransmissions >= 1`.

### B7. `test_7_receiver_rejection_file_no`
- [ ] **PASS**
- **Purpose:** The receiver rejects the file (`MSG_FILE_NO`).
- **Description:** A thread simulating the receiver replies with `MSG_FILE_NO` (reason `"storage full"`) as soon as it gets the first packet.
- **Expected output:** `send_file_bytes` raises `FileRejectedError`.

### B8. `test_8_sha256_hash_mismatch_rejected`
- [ ] **PASS**
- **Purpose:** Reject the file when the SHA-256 hash does not match.
- **Description:** All chunks arrive intact, but the expected `sha256` is overridden with `"0" * 64`.
- **Expected output:** The receiver raises `FileIntegrityError` and sends `FILE_DONE ok=False` to the sender.

### B9. `test_9_encrypted_file_transfer_with_dh_session_key`
- [ ] **PASS**
- **Purpose:** Transfer a file with `FLAG_ENC` encryption using a Diffie-Hellman session key.
- **Description:**
  1. Alice and Bob derive a shared session key via DH.
  2. Create a 50 KB random file in a temporary directory.
  3. Send with `send_file` and receive with `receive_file`, both using `encrypt=True` and the same session key.
  4. Record the progress events.
- **Expected output:**
  - The file is saved to disk and its content is identical to the original.
  - The SHA-256 of the received file matches `meta.sha256`.
  - A progress event with status `"completed"` is emitted.

---

## Summary Table

| # | Test | Expected result | PASS |
| :-: | :--- | :--- | :-: |
| A1 | `test_internet_checksum_16bit_slide_example` | Bit flip detected | [ ] |
| A2 | `test_sha256_integrity` | 64-hex digest, data modification detected | [ ] |
| A3 | `test_encrypt_and_decrypt_payload_and_tamper_detection` | Correct decryption, wrong key/tampering rejected | [ ] |
| A4 | `test_diffie_hellman_and_mitm_protection` | Same session key, MITM blocked | [ ] |
| B1 | `test_1_empty_file_transfer` | Receive `b""`, 1 chunk | [ ] |
| B2 | `test_2_large_file_transfer_sliding_window` | 65 chunks, correct data | [ ] |
| B3 | `test_3_packet_loss_and_retransmission` | `retransmissions > 0`, correct data | [ ] |
| B4 | `test_4_duplicate_packets_handling` | Correct data despite duplicates | [ ] |
| B5 | `test_5_out_of_order_packets_reassembly` | Correct reassembly out of order | [ ] |
| B6 | `test_6_corrupted_packet_detected_by_internet_checksum` | `retransmissions >= 1`, correct data | [ ] |
| B7 | `test_7_receiver_rejection_file_no` | `FileRejectedError` | [ ] |
| B8 | `test_8_sha256_hash_mismatch_rejected` | `FileIntegrityError` | [ ] |
| B9 | `test_9_encrypted_file_transfer_with_dh_session_key` | File saved correctly, status `completed` | [ ] |

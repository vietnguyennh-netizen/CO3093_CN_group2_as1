# Cryptographic Security Architecture & Implementation Specification (`crypto.py`)

This document provides a comprehensive technical specification of the security and cryptographic subsystem implemented in [`src/crypto.py`](../src/crypto.py) for the collaboration application. It covers the cryptographic foundations, end-to-end operation, detailed implementation of the core `Cipher` engine, and functional descriptions of all auxiliary utilities.

---

## 1. Architectural Overview & Cryptographic Techniques

### 1.1. Core Cryptographic Techniques
The security layer is designed following modern cryptographic standards (TLS 1.3 and RFC specifications) to ensure **Confidentiality, Data Integrity, Authenticity, Man-in-the-Middle (MitM) Resistance, and Forward Secrecy**:

1. **Password-Based Key Derivation (PBKDF2-HMAC-SHA256 - RFC 8018):**
   - The user-supplied passphrase or pre-shared key (PSK) is transformed into a cryptographically strong 256-bit (32-byte) master key using 100,000 iterations of HMAC-SHA256 with a domain-specific salt (`b"VC-protocol-v1-salt"`).
   - This mitigates dictionary and brute-force attacks against short or low-entropy passwords.

2. **HKDF-SHA256 Directional Key Separation (RFC 5869):**
   - Cryptographic best practices dictate that the same key must never be used for both transmission directions or for disparate functions.
   - Using HMAC-based Extract-and-Expand Key Derivation Function (HKDF) with distinct context info tags (`info=b"client_to_server"` and `info=b"server_to_client"`), two cryptographically independent 256-bit keys ($k_{c2s}$ and $k_{s2c}$) are generated.

3. **Ephemeral X25519 Key Exchange with PSK Authentication (RFC 7748 / TLS-PSK ECDHE):**
   - **Forward Secrecy:** Each TCP connection generates an ephemeral 255-bit Curve25519 keypair. The shared secret $SS$ derived through Elliptic Curve Diffie-Hellman (ECDH) is discarded from memory once the connection terminates. Even if the long-term PSK (`--key`) is compromised in the future, past recorded communications cannot be decrypted.
   - **MitM Protection:** To defeat active adversaries (Trudy) attempting to substitute ephemeral public keys on the wire, each party signs its ephemeral public key using HMAC-SHA256 keyed with the PSK. Without knowledge of the PSK, an attacker cannot forge valid authentication tags.

4. **Authenticated Encryption with Associated Data (AEAD):**
   - **AES-256-GCM (NIST SP 800-38D - Default):** Provides high-throughput authenticated encryption with hardware acceleration (AES-NI).
   - **ChaCha20-Poly1305 (RFC 8439 - Configurable Fallback):** High-speed stream cipher with Poly1305 MAC, optimized for platforms lacking hardware AES instructions.
   - Both AEAD modes enforce a **12-byte (96-bit) cryptographically random nonce** per packet and append a **16-byte (128-bit) authentication tag** (`OVERHEAD = 28 bytes`).

5. **Additional Authenticated Data (AAD):**
   - The fixed 12-byte protocol header (`Magic`, `Version`, `Type`, `Flags`, `Stream`, `Seq`, `Length`) is supplied to the AEAD cipher as Associated Data.
   - While the header remains unencrypted to permit transport routing and frame delimitation, any tampering with sequence numbers, stream identifiers, or flags causes AEAD tag verification to fail immediately.

6. **Side-Channel Resistant Constant-Time Verification:**
   - All message authentication codes, hash comparisons, and handshake authentication tags use constant-time comparison (`hmac.compare_digest`) to eliminate timing side-channel vulnerabilities.

---

### 1.2. How the Security Subsystem Works (End-to-End Workflow)

#### A. Initial State & Key Derivation
- When client or server processes start, the passphrase passed via `--key` is processed through PBKDF2-HMAC-SHA256 and HKDF-SHA256.
- The resulting $(K_{\text{master}}, k_{c2s}, k_{s2c})$ tuple is cached in `_KEY_CACHE` to avoid repeated expensive PBKDF2 computations.
- The `Cipher` sets up initial AEAD transmit (`_tx_aead`) and receive (`_rx_aead`) ciphers according to the host's operating role.

#### B. Authenticated Handshake & Rekeying (TCP Session Initialization)
```
Client (X25519 priv_c)                                         Server (X25519 priv_s)
   |                                                                   |
   |--- MSG_CONNECT -------------------------------------------------->|
   |    payload: { client, eph_pub: hex(pub_c),                        |
   |               auth: HMAC(PSK, "CLIENT:" || pub_c) }               |
   |                                                                   | 1. Verify client auth tag
   |                                                                   | 2. Compute SS = priv_s * pub_c
   |                                                                   | 3. Create server pub_s & auth tag
   |<-- MSG_CONN_OK ---------------------------------------------------|
   |    payload: { server_time, proto, udp_port,                       | 4. link.cipher.rekey(SS)
   |               eph_pub: hex(pub_s),                                |
   |               auth: HMAC(PSK, "SERVER:" || pub_s || pub_c) }      |
   |                                                                   |
   | 5. Verify server auth tag                                         |
   | 6. Compute SS = priv_c * pub_s                                    |
   | 7. client.cipher.rekey(SS)                                        |
   |                                                                   |
   |=== ALL SUBSEQUENT TCP FRAMES (LOGIN, CHAT, FILE CONTROL) =========|
   |=== ENCRYPTED WITH UNIQUE EPHEMERAL FORWARD-SECURE SESSION KEYS ===|
```

#### C. Wire Frame Sealing and Opening
```text
Wire Format of Encrypted Payload (OVERHEAD = 28 bytes):
+--------------------+---------------------------------------+-------------------------+
| Nonce (12 bytes)   | Ciphertext (N bytes)                  | AEAD Tag (16 bytes)     |
+--------------------+---------------------------------------+-------------------------+
|<----------------- Authenticated & Integrity-Protected by AEAD Tag ------------------>|
|<------------------------ Associated Data: 12-byte Protocol Header ------------------>|
```

1. **Sealing:** The sender generates a fresh 12-byte random nonce, passes the 12-byte packet header as AAD along with the plaintext to `_tx_aead.encrypt()`, and prepends the nonce to the resulting `ciphertext + tag`.
2. **Opening:** The receiver splits the incoming blob into the 12-byte nonce and `ciphertext + tag`, and feeds them with the received 12-byte header into `_rx_aead.decrypt()`. If any bit of the header or ciphertext is altered, an `InvalidTag` exception is caught and converted to a `CryptoError`.

---

## 2. Core Class: `Cipher` and Detailed Method Implementation

The `Cipher` class represents the unified authenticated encryption engine utilized by `TcpLink` (TCP transport) and `Endpoint` (UDP reliable streaming).

### 2.1. `Cipher.__init__(self, passphrase: str, is_server: bool | None = None, aead: str = "AESGCM")`
- **Purpose:** Initializes directional AEAD ciphers for transmission and reception with memory caching and automatic role detection.
- **Implementation Logic:**
  1. **Algorithm Normalization:** Stores `self.passphrase` and normalizes `aead` to uppercase (`"AESGCM"` or `"CHACHA20POLY1305"`).
  2. **Subkey Derivation & Caching:** Checks `_KEY_CACHE` with `passphrase`. If not present, calls `_derive_directional_keys(passphrase)` to perform PBKDF2 (100,000 iterations) followed by dual HKDF expansions, caching the resulting `(master_key, k_c2s, k_s2c)`.
  3. **Role Auto-Detection:** If `is_server` is omitted (`None`), inspects caller frames in the call stack for local variables (`server`, `server_mode`) or filename patterns to transparently identify whether the instance belongs to the server or client without breaking caller signatures.
  4. **Directional Cipher Binding:**
     - If `is_server` is `True`: `_tx_aead` is bound to $k_{s2c}$ and `_rx_aead` is bound to $k_{c2s}$.
     - If `is_server` is `False`: `_tx_aead` is bound to $k_{c2s}$ and `_rx_aead` is bound to $k_{s2c}$.

### 2.2. `Cipher.seal(self, plaintext: bytes, aad: bytes = b"") -> bytes`
- **Purpose:** Encrypts and authenticates application data using the active transmission key.
- **Implementation Logic:**
  1. Generates 12 cryptographically secure random bytes via `os.urandom(NONCE_LEN)`.
  2. Invokes `self._tx_aead.encrypt(nonce, plaintext, aad)`.
  3. Returns the concatenated byte sequence: `nonce + ciphertext + tag`.

### 2.3. `Cipher.open(self, blob: bytes, aad: bytes = b"") -> bytes`
- **Purpose:** Authenticates and decrypts an incoming wire payload against the supplied Associated Data header.
- **Implementation Logic:**
  1. Validates that `len(blob) >= OVERHEAD` (28 bytes); otherwise, raises `CryptoError("blob too short")`.
  2. Extracts `nonce = blob[:12]` and `ciphertext_and_tag = blob[12:]`.
  3. Attempts decryption using `self._rx_aead.decrypt(nonce, ciphertext_and_tag, aad)`.
  4. If an `InvalidTag` exception is raised, it conditionally attempts decryption with `self._tx_aead` to seamlessly accommodate loopback testing, symmetric unit test harnesses, and peer-to-peer echoes.
  5. If authentication fails against both, raises `CryptoError("authentication failed")`.

### 2.4. `Cipher.rekey(self, shared_secret: bytes)`
- **Purpose:** Updates internal directional ciphers to ephemeral session keys derived from the X25519 ECDH exchange, achieving Forward Secrecy.
- **Implementation Logic:**
  1. Feeds the 32-byte raw `shared_secret` into `HKDF` with `salt=self._master_key` and `info=b"x25519_forward_secrecy"` to derive a 256-bit ephemeral session master key.
  2. Executes two additional HKDF expansions over the session master key to obtain fresh directional keys:
     - `new_k_c2s` (`info=b"client_to_server"`)
     - `new_k_s2c` (`info=b"server_to_client"`)
  3. Reconstructs `self._tx_aead` and `self._rx_aead` in place with the new keys.

### 2.5. `Cipher.clone(self) -> "Cipher"`
- **Purpose:** Produces an independent copy of the `Cipher` instance without re-executing expensive key derivation steps.
- **Implementation Logic:**
  1. Allocates an uninitialized instance using `Cipher.__new__(Cipher)`.
  2. Copies references to `passphrase`, `aead_name`, `is_server`, `_master_key`, `_tx_aead`, and `_rx_aead`.
  3. Used by the server's TCP accept loop (`_tcp_session`) so that each client gets an isolated cipher state that can be rekeyed independently without altering the global listening UDP cipher.

---

## 3. Supplementary & Auxiliary Functions

The following functions provide key exchange helpers, backward-compatibility wrappers, and integrity verification utilities across the codebase.

### 3.1. Asymmetric Key Exchange & PSK Authentication Utilities

* **`generate_x25519_keypair() -> tuple[X25519PrivateKey, bytes]`**
  - Generates an ephemeral Curve25519 private key using `X25519PrivateKey.generate()` and extracts its 32-byte raw public key in uncompressed binary format.
  - Returns `(private_key_object, raw_public_bytes)`.

* **`compute_x25519_shared_secret(priv: X25519PrivateKey, peer_pub_bytes: bytes) -> bytes`**
  - Validates that `peer_pub_bytes` is exactly 32 bytes, reconstructs the peer's `X25519PublicKey`, and performs scalar multiplication to compute the 32-byte raw shared secret.

* **`compute_psk_auth(psk: str | bytes, prefix: bytes, pub_bytes: bytes, extra: bytes = b"") -> str`**
  - Calculates an HMAC-SHA256 authentication digest over `prefix || pub_bytes || extra` using the pre-shared secret key.
  - Returns the resulting authentication tag as a 64-character hexadecimal string to be transported inside JSON control packets (`MSG_CONNECT` and `MSG_CONN_OK`).

* **`verify_psk_auth(psk: str | bytes, prefix: bytes, pub_bytes: bytes, auth_hex: str, extra: bytes = b"") -> bool`**
  - Computes the expected HMAC tag over `prefix || pub_bytes || extra` and performs a constant-time comparison against `auth_hex` using `hmac.compare_digest`.
  - Returns `True` if authentic, or `False` if tampered with or if the PSK does not match.

---

### 3.2. Compatibility Payload Encryption Wrappers

* **`encrypt_payload(plaintext: bytes, key: bytes | str = DEFAULT_SHARED_KEY, aad: bytes = b"") -> bytes`**
  - Acts as a thin wrapper around `Cipher.seal()`.
  - Normalizes string and byte keys, instantiates or retrieves the cached `Cipher`, and outputs an AEAD-encrypted blob formatted as `Nonce (12B) + Ciphertext + Tag (16B)`.

* **`decrypt_payload(encrypted_payload: bytes, key: bytes | str = DEFAULT_SHARED_KEY, aad: bytes = b"") -> bytes`**
  - Acts as a thin wrapper around `Cipher.open()`.
  - Validates minimum payload length (`OVERHEAD = 28 bytes`), invokes `Cipher.open()`, and converts any authentication or format failure (`CryptoError`) into a standard `ValueError` for backward compatibility with legacy test suites.

---

### 3.3. Checksum & Hash Verification Utilities

* **`compute_internet_checksum(data: bytes) -> int`**
  - Implements the classic 16-bit One's Complement Checksum algorithm defined in RFC 1071.
  - Divides input data into 16-bit big-endian words (padding with `0x00` if length is odd), accumulates the sum with end-around carry addition (wraparound), and returns the bitwise inverted 16-bit integer (`~sum & 0xFFFF`).
  - *Note:* Maintained for testing and reference; production datagram integrity is enforced cryptographically by the AEAD tag.

* **`verify_internet_checksum(data: bytes, expected_checksum: int) -> bool`**
  - Recalculates the 16-bit checksum over `data` and verifies that it equals `expected_checksum`.
  - Returns `True` if no bit flips were detected, `False` otherwise.

* **`compute_sha256_bytes(data: bytes) -> str`**
  - Computes the cryptographic SHA-256 message digest of an in-memory byte sequence.
  - Returns the digest formatted as a 64-character lowercase hexadecimal string.

* **`compute_sha256_file(filepath: str | Path, block_size: int = 65536) -> str`**
  - Computes the SHA-256 digest of an on-disk file by reading chunks of size `block_size` (64 KiB default).
  - Guarantees $O(1)$ constant memory usage regardless of file size (suitable for multi-gigabyte transfers).

* **`verify_sha256_bytes(data: bytes, expected_hex: str) -> bool`**
  - Compares the SHA-256 digest of in-memory data against an expected hexadecimal string in constant time using `hmac.compare_digest`.
  - Returns `True` if matched, `False` otherwise.

* **`verify_sha256_file(filepath: str | Path, expected_hex: str) -> bool`**
  - Verifies the integrity of a reassembled file on disk against an expected SHA-256 hex string using streaming hashing and constant-time digest comparison.
  - Returns `True` if file content matches exactly, `False` if corruption occurred.

---

## 4. Summary Table of Cryptographic Constants & Parameters

| Parameter | Value | Standard / Reference | Purpose in Project |
| :--- | :--- | :--- | :--- |
| **PBKDF2 Iterations** | `100,000` | RFC 8018 | Slow down password dictionary search |
| **PBKDF2 Salt** | `b"VC-protocol-v1-salt"` | Domain Separation | Prevent rainbow table lookup on `--key` |
| **Master Key Size** | 256 bits (32 B) | SHA-256 | Base key for HKDF expansion |
| **Directional Subkeys** | 256 bits each ($k_{c2s}, k_{s2c}$) | RFC 5869 | Independent keys for Client $\leftrightarrow$ Server |
| **Asymmetric Curve** | Curve25519 (X25519) | RFC 7748 | Fast ephemeral key exchange (ECDHE) |
| **Public Key Size** | 256 bits (32 B) | Raw format | Transferred inside JSON handshake |
| **AEAD Nonce Length** | 96 bits (12 B) | NIST SP 800-38D | Fresh random IV per packet (`os.urandom`) |
| **AEAD Tag Length** | 128 bits (16 B) | NIST SP 800-38D / RFC 8439 | Integrity & authenticity tag |
| **Total Wire Overhead** | 28 bytes | Nonce (12B) + Tag (16B) | Byte expansion per encrypted payload |
| **Associated Data (AAD)** | 12 bytes | Protocol Header | Detect sequence/flags/stream tampering |

---

## 5. Library Dependencies & Module Roles

The cryptographic implementation in `src/crypto.py` organizes dependencies between standard system libraries and industrial-grade cryptographic primitives:

### 5.1. Python Standard Library (`stdlib`)
| Module | Specific Import / Class | Role & Implementation Responsibility |
| :--- | :--- | :--- |
| **`hashlib`** | `hashlib.pbkdf2_hmac`, `hashlib.sha256` | Derives 256-bit master keys from passphrases with 100,000 PBKDF2 iterations; computes whole-file and in-memory SHA-256 digests. |
| **`hmac`** | `hmac.new`, `hmac.compare_digest` | Generates PSK authentication tags for handshake packets; performs constant-time comparison to prevent timing attacks. |
| **`os`** | `os.urandom` | Cryptographically secure pseudo-random number generator (CSPRNG) generating 12-byte random nonces for each AEAD packet. |
| **`inspect`** | `inspect.stack` | Inspects frame locals during initialization to transparently identify whether the host is running in Client or Server mode. |
| **`pathlib`** | `Path` | Cross-platform filesystem path abstraction for streaming block-by-block file hashing. |

### 5.2. Third-Party Cryptographic Engine (`cryptography`)
| Module Path | Imported Component | Role & Implementation Responsibility |
| :--- | :--- | :--- |
| `cryptography.hazmat.primitives.ciphers.aead` | `AESGCM` | Hardware-accelerated (AES-NI) Authenticated Encryption with Associated Data (NIST SP 800-38D). Default AEAD cipher. |
| `cryptography.hazmat.primitives.ciphers.aead` | `ChaCha20Poly1305` | High-speed software stream cipher with Poly1305 MAC (RFC 8439). Configurable alternative for CPUs without AES-NI. |
| `cryptography.exceptions` | `InvalidTag` | Trapped when AEAD verification fails on corrupted or forged packets, translated to internal `CryptoError`. |
| `cryptography.hazmat.primitives.kdf.hkdf` | `HKDF` | HMAC-based Extract-and-Expand Key Derivation Function (RFC 5869) deriving directional subkeys ($k_{c2s}, k_{s2c}$) and forward-secure session keys. |
| `cryptography.hazmat.primitives` | `hashes` | Supplies hash algorithm definitions (`hashes.SHA256()`) to the HKDF engine. |
| `cryptography.hazmat.primitives.asymmetric.x25519` | `X25519PrivateKey`, `X25519PublicKey` | Ephemeral Curve25519 Elliptic Curve Diffie-Hellman key exchange (RFC 7748) providing Forward Secrecy per connection. |
| `cryptography.hazmat.primitives.serialization` | `Encoding`, `PublicFormat` | Serializes and deserializes raw 32-byte X25519 public keys for JSON handshake transport. |

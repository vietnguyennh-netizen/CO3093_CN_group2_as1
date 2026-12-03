"""crypto.py - AES-256-GCM payload encryption (step 8: Security Layer).

* Key: derived from a shared passphrase (``--key``) with PBKDF2-HMAC-SHA256 (stdlib).
* Cipher: AES-256-GCM from the standard ``cryptography`` library (authenticated encryption:
  confidentiality + integrity, so forged / corrupted / replayed-with-modification packets
  are rejected).
* Every packet gets a fresh random 96-bit nonce which is sent in front of the ciphertext.
* The 12-byte protocol header is passed as AAD (authenticated, not encrypted).
"""
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12
TAG_LEN = 16
OVERHEAD = NONCE_LEN + TAG_LEN  # bytes added to every payload

_KEY_CACHE = {}


class CryptoError(Exception):
    pass


class Cipher:
    def __init__(self, passphrase: str):
        key = _KEY_CACHE.get(passphrase)
        if key is None:
            key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"),
                                      b"VC-protocol-v1-salt", 100_000, dklen=32)
            _KEY_CACHE[passphrase] = key
        self._aes = AESGCM(key)

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(NONCE_LEN)
        return nonce + self._aes.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < OVERHEAD:
            raise CryptoError("blob too short")
        try:
            return self._aes.decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
        except InvalidTag as e:
            raise CryptoError("authentication failed") from e

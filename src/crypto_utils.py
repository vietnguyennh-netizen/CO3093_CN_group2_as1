"""
crypto_utils.py — Module Bảo mật & Kiểm tra tính toàn vẹn dữ liệu cho giao thức VCP/1
Phụ trách: Person 3 (Reliable File Transfer & Security)

Chỉ sử dụng 100% thư viện chuẩn (Standard Library) của Python: `hashlib`, `hmac`, `os`, `pathlib`, `secrets`.

Bao gồm 4 thành phần bám sát Bài giảng Chapter 3 (Transport Layer) & Chapter 8 (Security):
1. Internet Checksum 16-bit (Cộng bù 1 có nhớ vòng quanh - Chapter 3 Slide 3-32 & 3-33):
   Phát hiện lỗi bit (flipped bits / corrupted packet) cho từng gói UDP ở tầng ứng dụng.
2. Kiểm tra tính toàn vẹn toàn bộ file/dữ liệu bằng hàm băm SHA-256 (Message Digests - Slide 8-44 đến 8-47).
3. Trao đổi khóa Authenticated Diffie-Hellman (DH Key Exchange + Chống Man-in-the-Middle - Slide 8-16, 8-40, 8-68, 8-87):
   Giúp bên gửi và bên nhận tự thỏa thuận Khóa Phiên Đối Xứng (Session Key K_S) mới cho mỗi lần truyền file
   và phát hiện nếu có kẻ đứng giữa (Trudy) tráo đổi khóa công khai.
4. Mã hóa đối xứng có xác thực (Authenticated Symmetric Encryption: SHA256-CTR + HMAC-SHA256)
   theo mô hình Encrypt-then-MAC (Slide 8-62 đến 8-65) cho payload của gói tin VCP/1 khi bật cờ FLAG_ENC (0x02).
"""

import hashlib
import hmac
import os
import secrets
from pathlib import Path

# Độ dài cố định của các thành phần mật mã (tính bằng byte)
KEY_SIZE = 32    # 256-bit symmetric key
NONCE_SIZE = 16  # 128-bit random nonce cho mỗi gói tin
MAC_SIZE = 32    # 256-bit HMAC-SHA256 authentication tag

# Khóa đối xứng mặc định (Pre-Shared Key - PSK dùng khi cấu hình sẵn trong mạng LAN)
DEFAULT_SHARED_KEY: bytes = hashlib.sha256(b"VCP1_DEFAULT_SHARED_SECRET_KEY_2026").digest()

# =====================================================================
# 0. INTERNET CHECKSUM 16-BIT (CHAPTER 3 - SLIDE 3-32 & 3-33)
# =====================================================================

def compute_internet_checksum(data: bytes) -> int:
    """
    Tính Internet Checksum 16-bit (One's complement sum) theo đúng thuật toán Bài giảng Chapter 3 (Slide 3-32 & 3-33):
    1. Chia chuỗi byte `data` thành các số nguyên 16-bit (2 bytes, big-endian).
       Nếu độ dài lẻ, đệm thêm 1 byte 0x00 ở cuối.
    2. Cộng dồn tất cả các số 16-bit. Nếu có bit nhớ tràn qua bit thứ 16 (carryout > 0xFFFF),
       cộng vòng bit nhớ đó quay lại vào kết quả (wraparound).
    3. Lấy đảo bit (one's complement: `~total & 0xFFFF`) để ra giá trị checksum 16-bit.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")

    if len(data) % 2 == 1:
        data = bytes(data) + b"\x00"

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) | data[i + 1]
        total += word
        # Wraparound carryout from the most significant bit (Slide 3-33)
        total = (total & 0xFFFF) + (total >> 16)

    # Làm thêm 1 lần wraparound phòng trường hợp phép cộng bit nhớ vừa rồi lại sinh carry
    total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    return checksum


def verify_internet_checksum(data: bytes, expected_checksum: int) -> bool:
    """
    Kiểm tra dữ liệu nhận được có bị lỗi bit (corrupted) hay không bằng Internet Checksum 16-bit.
    Trả về `True` nếu không phát hiện lỗi bit, `False` nếu dữ liệu đã bị hỏng trên đường truyền.
    """
    if not (0 <= expected_checksum <= 0xFFFF):
        return False
    return compute_internet_checksum(data) == expected_checksum


# =====================================================================
# THAM SỐ CHUẨN DIFFIE-HELLMAN (RFC 3526 - 2048-bit MODP Group 14)
# Dùng cho trao đổi khóa phiên (Session Key Exchange)
# =====================================================================
DH_PRIME_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_GENERATOR_G = 2


def generate_dh_keypair() -> tuple[int, int]:
    """
    Sinh cặp khóa Diffie-Hellman (private_key, public_key) cho một bên (Alice hoặc Bob):
    - `private_key` (a): Số nguyên ngẫu nhiên 256-bit giữ bí mật tuyệt đối trên máy.
    - `public_key` (A = g^a mod p): Giá trị công khai gửi qua mạng (trong gói FILE_SEND / FILE_OK).
    """
    private_key = secrets.randbits(256)
    if private_key < 2:
        private_key = 2
    public_key = pow(DH_GENERATOR_G, private_key, DH_PRIME_P)
    return private_key, public_key


def compute_dh_shared_key(my_private_key: int, peer_public_key: int) -> bytes:
    """
    Tính khóa phiên đối xứng 32 bytes (Session Key K_S) từ `my_private_key` và `peer_public_key`:
    - Alice tính: S = (B ^ a) mod p = g^(a*b) mod p
    - Bob tính:   S = (A ^ b) mod p = g^(a*b) mod p
    Cả hai bên thu được cùng một số S mà không cần gửi khóa bí mật qua mạng,
    sau đó băm SHA-256(S) để ra khóa đối xứng 32 bytes.
    """
    if not (1 < peer_public_key < DH_PRIME_P - 1):
        raise ValueError("Invalid peer Diffie-Hellman public key")
    shared_secret_int = pow(peer_public_key, my_private_key, DH_PRIME_P)
    shared_secret_bytes = shared_secret_int.to_bytes(256, "big")
    return hashlib.sha256(b"VCP1_DH_SESSION_KEY:" + shared_secret_bytes).digest()


def sign_dh_public_key(
    public_key: int,
    file_id: int = 0,
    auth_key: bytes | str = DEFAULT_SHARED_KEY,
) -> str:
    """
    Ký xác thực khóa công khai Diffie-Hellman bằng HMAC-SHA256 để chống tấn công Man-in-the-Middle (Slide 8-40 & 8-87).
    Nếu kẻ đứng giữa (Trudy) tráo `public_key` A thành C, chữ ký sẽ không còn khớp.
    """
    master = derive_key(auth_key)
    msg = f"DH_AUTH:{file_id}:{public_key:x}".encode("utf-8")
    return hmac.new(master, msg, hashlib.sha256).hexdigest()


def verify_dh_public_key(
    public_key: int,
    signature_hex: str,
    file_id: int = 0,
    auth_key: bytes | str = DEFAULT_SHARED_KEY,
) -> bool:
    """
    Kiểm tra chữ ký của khóa công khai Diffie-Hellman.
    Trả về `False` nếu khóa công khai đã bị Trudy đánh tráo trên đường truyền (Man-in-the-Middle).
    """
    if not signature_hex:
        return False
    expected_sig = sign_dh_public_key(public_key, file_id=file_id, auth_key=auth_key)
    return hmac.compare_digest(expected_sig.lower(), signature_hex.strip().lower())


def derive_key(secret: str | bytes) -> bytes:
    """
    Chuyển đổi mật khẩu hoặc chuỗi khóa bất kỳ thành khóa đối xứng 32 bytes (256-bit) bằng SHA-256.
    Nếu đầu vào đã là `bytes` dài đúng 32 bytes thì giữ nguyên.
    """
    if isinstance(secret, (bytes, bytearray)) and len(secret) == KEY_SIZE:
        return bytes(secret)
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    elif not isinstance(secret, (bytes, bytearray)):
        raise TypeError("Key must be str or bytes")
    return hashlib.sha256(secret).digest()


def _derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    """
    Tách khóa gốc thành 2 khóa độc lập (Chapter 8 Slide 8-62 - Key Derivation):
    - `enc_key`: Chuyên dùng để sinh dòng khóa mã hóa dữ liệu (Confidentiality).
    - `mac_key`: Chuyên dùng để tính chữ ký HMAC-SHA256 chống sửa đổi (Integrity).
    """
    enc_key = hashlib.sha256(b"VCP1_ENC_KEY:" + master_key).digest()
    mac_key = hashlib.sha256(b"VCP1_MAC_KEY:" + master_key).digest()
    return enc_key, mac_key


# =====================================================================
# 1. KIỂM TRA TÍNH TOÀN VẸN BẰNG SHA-256 (MESSAGE DIGEST)
# =====================================================================

def compute_sha256_bytes(data: bytes) -> str:
    """Tính mã băm SHA-256 (chuỗi 64 ký tự hex) cho một chuỗi bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(filepath: str | Path, block_size: int = 65536) -> str:
    """
    Tính mã băm SHA-256 (chuỗi 64 ký tự hex) cho một file trên đĩa.
    Đọc từng block 64 KB để tiết kiệm bộ nhớ RAM khi xử lý file lớn.
    """
    h = hashlib.sha256()
    path = Path(filepath)
    with path.open("rb") as f:
        while True:
            chunk = f.read(block_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_sha256_bytes(data: bytes, expected_hex: str) -> bool:
    """Kiểm tra mã băm SHA-256 của chuỗi `data` có khớp với `expected_hex` hay không."""
    if not expected_hex or not isinstance(expected_hex, str):
        return False
    actual_hex = compute_sha256_bytes(data)
    return hmac.compare_digest(actual_hex.lower(), expected_hex.strip().lower())


def verify_sha256_file(filepath: str | Path, expected_hex: str) -> bool:
    """Kiểm tra mã băm SHA-256 của file trên đĩa có khớp với `expected_hex` hay không."""
    if not expected_hex or not isinstance(expected_hex, str):
        return False
    actual_hex = compute_sha256_file(filepath)
    return hmac.compare_digest(actual_hex.lower(), expected_hex.strip().lower())


# =====================================================================
# 2. MÃ HÓA & GIẢI MÃ PAYLOAD (SHA256-CTR + HMAC-SHA256)
# =====================================================================

def _keystream_xor(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """
    Mã hóa / Giải mã dòng (Stream Cipher) ở chế độ Bộ đếm (Counter Mode - CTR):
    - Sinh dòng khóa (Keystream) từ các khối 32 bytes: `SHA256(enc_key || nonce || counter)`
    - Thực hiện phép toán XOR giữa `data` và `keystream`.
    """
    data_len = len(data)
    if data_len == 0:
        return b""

    num_blocks = (data_len + 31) // 32
    prefix = enc_key + nonce
    keystream = b"".join(
        hashlib.sha256(prefix + counter.to_bytes(4, "big")).digest()
        for counter in range(num_blocks)
    )[:data_len]

    # Phép XOR nguyên khối bằng int.from_bytes giúp tốc độ xử lý nhanh gấp ~100 lần vòng lặp từng byte
    xor_int = int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")
    return xor_int.to_bytes(data_len, "big")


def encrypt_payload(plaintext: bytes, key: bytes | str = DEFAULT_SHARED_KEY) -> bytes:
    """
    Mã hóa `plaintext` theo chuẩn Encrypt-then-MAC (SHA256-CTR + HMAC-SHA256):

    Cấu trúc gói đầu ra:
    +--------------------+--------------------------+-------------------------+
    | Nonce (16 bytes)   | Ciphertext (N bytes)     | HMAC-SHA256 (32 bytes)  |
    +--------------------+--------------------------+-------------------------+
    Tổng độ dài tăng thêm = 16 + 32 = 48 bytes.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")

    master_key = derive_key(key)
    enc_key, mac_key = _derive_subkeys(master_key)

    # 1. Sinh Nonce ngẫu nhiên 16 bytes cho gói tin này (chống tấn công phát lại / lặp mẫu bản mã)
    nonce = os.urandom(NONCE_SIZE)

    # 2. Mã hóa dữ liệu bằng SHA256-CTR
    ciphertext = _keystream_xor(bytes(plaintext), enc_key, nonce)

    # 3. Tính chữ ký xác thực HMAC-SHA256 trên toàn bộ (nonce + ciphertext)
    nonce_and_ciphertext = nonce + ciphertext
    mac = hmac.new(mac_key, nonce_and_ciphertext, hashlib.sha256).digest()

    return nonce_and_ciphertext + mac


def decrypt_payload(encrypted_payload: bytes, key: bytes | str = DEFAULT_SHARED_KEY) -> bytes:
    """
    Xác thực HMAC-SHA256 và giải mã `encrypted_payload` về lại `plaintext` ban đầu.
    Ném `ValueError` nếu gói tin quá ngắn, sai khóa hoặc bị sửa đổi trên đường truyền.
    """
    if not isinstance(encrypted_payload, (bytes, bytearray)):
        raise TypeError("encrypted_payload must be bytes")

    if len(encrypted_payload) < NONCE_SIZE + MAC_SIZE:
        raise ValueError(
            f"Encrypted payload too short: minimum {NONCE_SIZE + MAC_SIZE} bytes required, "
            f"got {len(encrypted_payload)} bytes"
        )

    master_key = derive_key(key)
    enc_key, mac_key = _derive_subkeys(master_key)

    # 1. Tách phần (nonce + ciphertext) ở đầu và 32 bytes MAC ở đuôi gói tin
    nonce_and_ciphertext = bytes(encrypted_payload[:-MAC_SIZE])
    received_mac = bytes(encrypted_payload[-MAC_SIZE:])

    # 2. Tự tính lại expected_mac bằng mac_key và kiểm tra tính toàn vẹn trước khi giải mã
    expected_mac = hmac.new(mac_key, nonce_and_ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(received_mac, expected_mac):
        raise ValueError("Integrity check failed: HMAC mismatch (wrong key or tampered packet)")

    # 3. Nếu HMAC hợp lệ 100%, tiến hành tách Nonce và giải mã Ciphertext bằng SHA256-CTR
    nonce = nonce_and_ciphertext[:NONCE_SIZE]
    ciphertext = nonce_and_ciphertext[NONCE_SIZE:]
    return _keystream_xor(ciphertext, enc_key, nonce)

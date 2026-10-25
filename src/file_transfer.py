"""
file_transfer.py — Module Truyền File Đáng Tin Cậy qua UDP (Reliable UDP File Transfer)
Phụ trách: Person 3 (Reliable File Transfer & Security)

Áp dụng lý thuyết bài giảng:
- Chapter 2 (Application Layer): Giao thức tầng ứng dụng VCP/1, UDP Socket Programming (SOCK_DGRAM).
- Chapter 3 (Transport Layer - Internet Checksum, rdt3.0 & Selective Repeat, Slide 3-32 -> 3-75):
  + Internet Checksum 16-bit (Slide 3-32 & 3-33): Kiểm tra lỗi bit (`corrupt(rcvpkt)`) cho từng gói UDP.
    Nếu gói bị lỗi bit (`corrupt`), bên nhận bỏ qua không gửi ACK (Slide 3-59) để bên gửi tự timeout và gửi lại.
  + Sequence Number (Seq): Đánh số thứ tự từng mảnh dữ liệu (chunk 0, 1, 2, ...).
  + Sliding Window (Cửa sổ trượt `[send_base, send_base + window_size - 1]`): Cho phép gửi nhiều gói
    liên tiếp (pipelining) mà không cần chờ từng gói như Stop-and-Wait.
  + Selective Repeat ACK & Buffering: Bên nhận lưu đệm (buffer) các gói đến sai thứ tự (out-of-order),
    bỏ qua dữ liệu trùng lặp (duplicate) nhưng gửi lại ACK, và chỉ yêu cầu bên gửi truyền lại (retransmit)
    đúng những gói bị quá hạn (timeout).
- Chapter 8 (Security): Kiểm tra tính toàn vẹn toàn bộ file bằng SHA-256 và mã hóa payload với cờ FLAG_ENC.
"""

from __future__ import annotations

import json
import math
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from src.crypto_utils import (
    DEFAULT_SHARED_KEY,
    compute_internet_checksum,
    compute_sha256_bytes,
    compute_sha256_file,
    decrypt_payload,
    encrypt_payload,
    verify_internet_checksum,
    verify_sha256_bytes,
)
from src.protocol import (
    FLAG_BIN,
    FLAG_ENC,
    FLAG_EOM,
    MSG_FILE_ACK,
    MSG_FILE_DATA,
    MSG_FILE_DONE,
    MSG_FILE_NO,
    MSG_FILE_OK,
    MSG_FILE_SEND,
    pack_file_data_payload,
    pack_packet,
    unpack_file_data_payload,
    unpack_packet,
)

# Cờ mở rộng (Bit 3 trong trường Flags): báo hiệu gói FILE_DATA có đính kèm 2-byte Internet Checksum (Slide 3-32)
FLAG_CHK = 0x08
CHECKSUM_FORMAT = "!H"
CHECKSUM_SIZE = struct.calcsize(CHECKSUM_FORMAT)  # 2 bytes (16-bit Internet Checksum)

# Kích thước chunk mặc định cho UDP (8 KiB giúp tránh phân mảnh IP quá lớn và không vượt giới hạn UDP 64KB)
DEFAULT_CHUNK_SIZE = 8192
MAX_UDP_CHUNK_SIZE = 32768
DEFAULT_WINDOW_SIZE = 8
DEFAULT_TIMEOUT_SEC = 0.3
DEFAULT_MAX_RETRIES = 10

# Kiểu hàm callback báo cáo tiến độ cho UI (Person 4):
# on_progress(file_id, transferred_bytes, total_bytes, status)
ProgressCallback = Callable[[int, int, int, str], None]


class FileTransferError(Exception):
    """Ngoại lệ chung cho các lỗi trong quá trình truyền file."""


class FileRejectedError(FileTransferError):
    """Ngoại lệ khi người nhận từ chối nhận file (gửi MSG_FILE_NO)."""


class FileIntegrityError(FileTransferError):
    """Ngoại lệ khi file ghép xong bị sai kích thước hoặc lệch mã băm SHA-256."""


@dataclass
class FileMetadata:
    """Thông tin mô tả một phiên truyền file (tương ứng với JSON của MSG_FILE_SEND)."""
    file_id: int
    name: str
    size: int
    sha256: str
    chunk_size: int = DEFAULT_CHUNK_SIZE
    to_user: str = ""
    from_user: str = ""
    udp_port: Optional[int] = None

    @property
    def total_chunks(self) -> int:
        """Tổng số chunk cần truyền. File rỗng (0 bytes) vẫn dùng 1 chunk rỗng (b'') kèm cờ EOM."""
        if self.size == 0:
            return 1
        return math.ceil(self.size / self.chunk_size)

    def to_file_send_dict(self) -> dict:
        data = {
            "to": self.to_user,
            "file_id": self.file_id,
            "name": self.name,
            "size": self.size,
            "chunk_size": self.chunk_size,
            "sha256": self.sha256,
        }
        if self.from_user:
            data["from"] = self.from_user
        if self.udp_port is not None:
            data["udp_port"] = self.udp_port
        return data

    @classmethod
    def from_file_send_dict(cls, payload_dict: dict) -> "FileMetadata":
        required = ("file_id", "name", "size", "chunk_size", "sha256")
        for k in required:
            if k not in payload_dict:
                raise ValueError(f"Missing required field '{k}' in FILE_SEND payload")
        size = int(payload_dict["size"])
        chunk_size = int(payload_dict["chunk_size"])
        if size < 0 or chunk_size <= 0:
            raise ValueError("Invalid 'size' or 'chunk_size' in FILE_SEND payload")
        return cls(
            file_id=int(payload_dict["file_id"]),
            name=str(payload_dict["name"]),
            size=size,
            sha256=str(payload_dict["sha256"]),
            chunk_size=chunk_size,
            to_user=str(payload_dict.get("to", "")),
            from_user=str(payload_dict.get("from", "")),
            udp_port=int(payload_dict["udp_port"]) if "udp_port" in payload_dict and payload_dict["udp_port"] is not None else None,
        )


# =====================================================================
# 1. CÁC HÀM CHIA CHUNK, GHÉP FILE & ĐÓNG GÓI BẢN TIN ĐIỀU KHIỂN
# =====================================================================

def prepare_file_metadata(
    filepath: str | Path,
    file_id: int,
    to_user: str = "",
    from_user: str = "",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    udp_port: Optional[int] = None,
) -> FileMetadata:
    """Đọc thông tin file từ đĩa, tính SHA-256 và tạo đối tượng FileMetadata."""
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    if chunk_size <= 0 or chunk_size > MAX_UDP_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be between 1 and {MAX_UDP_CHUNK_SIZE}")

    size = path.stat().st_size
    sha256_hex = compute_sha256_file(path)
    return FileMetadata(
        file_id=file_id,
        name=path.name,
        size=size,
        sha256=sha256_hex,
        chunk_size=chunk_size,
        to_user=to_user,
        from_user=from_user,
        udp_port=udp_port,
    )


def split_bytes_into_chunks(data: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[bytes]:
    """
    Chia một chuỗi bytes thành danh sách các chunk có độ dài tối đa `chunk_size`.
    - Nếu dữ liệu rỗng (0 bytes): trả về `[b""]` (1 chunk rỗng) để vẫn gửi gói EOM xác nhận.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be > 0")
    if len(data) == 0:
        return [b""]
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


def split_file_into_chunks(filepath: str | Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[bytes]:
    """Đọc file nhị phân và chia thành danh sách các chunk bytes."""
    path = Path(filepath)
    data = path.read_bytes()
    return split_bytes_into_chunks(data, chunk_size)


def reassemble_chunks(
    received_chunks: dict[int, bytes],
    total_chunks: int,
    expected_size: int,
    expected_sha256: str,
) -> bytes:
    """
    Ghép các mảnh dữ liệu (chunk 0 .. total_chunks - 1) lại thành dữ liệu file hoàn chỉnh,
    sau đó kiểm tra kích thước (size) và mã băm toàn vẹn SHA-256.
    """
    if len(received_chunks) < total_chunks:
        missing = [seq for seq in range(total_chunks) if seq not in received_chunks]
        raise FileIntegrityError(f"Incomplete file: missing {len(missing)} chunks (e.g. {missing[:5]})")

    ordered_parts = []
    for seq in range(total_chunks):
        if seq not in received_chunks:
            raise FileIntegrityError(f"Missing chunk seq={seq}")
        ordered_parts.append(received_chunks[seq])

    full_data = b"".join(ordered_parts)

    if len(full_data) != expected_size:
        raise FileIntegrityError(
            f"File size mismatch: expected {expected_size} bytes, got {len(full_data)} bytes"
        )

    if not verify_sha256_bytes(full_data, expected_sha256):
        actual_hash = compute_sha256_bytes(full_data)
        raise FileIntegrityError(
            f"SHA-256 integrity check failed: expected {expected_sha256}, got {actual_hash}"
        )

    return full_data


def build_control_packet(
    mtype: int,
    seq: int,
    body_dict: dict,
    encrypt: bool = False,
    key: bytes | str = DEFAULT_SHARED_KEY,
) -> bytes:
    """Đóng gói các bản tin điều khiển JSON (FILE_SEND, FILE_OK, FILE_NO, FILE_DONE, FILE_ACK)."""
    raw_json = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")
    flags = 0
    if encrypt:
        raw_json = encrypt_payload(raw_json, key=key)
        flags |= FLAG_ENC
    return pack_packet(mtype, seq, body=raw_json, flags=flags)


def parse_control_packet(
    packet_bytes: bytes,
    key: bytes | str = DEFAULT_SHARED_KEY,
) -> tuple[int, int, int, dict]:
    """Giải nén gói điều khiển JSON: trả về (mtype, flags, seq, payload_dict)."""
    mtype, flags, seq, payload = unpack_packet(packet_bytes)
    if flags & FLAG_ENC:
        payload = decrypt_payload(payload, key=key)
    body_dict = json.loads(payload.decode("utf-8")) if payload else {}
    return mtype, flags, seq, body_dict


def build_file_data_packet(
    file_id: int,
    chunk_seq: int,
    chunk_bytes: bytes,
    is_last_chunk: bool = False,
    encrypt: bool = False,
    key: bytes | str = DEFAULT_SHARED_KEY,
    use_checksum: bool = True,
) -> bytes:
    """
    Đóng gói bản tin MSG_FILE_DATA (0x43):
    - Nếu `use_checksum=True` (mặc định): tính 2-byte Internet Checksum (Chapter 3 Slide 3-32)
      của `chunk_bytes`, bật cờ `FLAG_CHK (0x08)` và ghép `[checksum (2B)] + [chunk_bytes]` sau `file_id (4B)`.
    - Nếu `encrypt=True`: mã hóa toàn bộ Payload và bật cờ `FLAG_ENC (0x02)`.
    - Luôn bật cờ `FLAG_BIN (0x04)`, và bật thêm `FLAG_EOM (0x01)` nếu là chunk cuối cùng.
    """
    flags = FLAG_BIN
    if is_last_chunk:
        flags |= FLAG_EOM

    if use_checksum:
        chk = compute_internet_checksum(chunk_bytes)
        body_after_file_id = struct.pack(CHECKSUM_FORMAT, chk) + chunk_bytes
        flags |= FLAG_CHK
    else:
        body_after_file_id = chunk_bytes

    payload = pack_file_data_payload(file_id, body_after_file_id)
    if encrypt:
        payload = encrypt_payload(payload, key=key)
        flags |= FLAG_ENC
    return pack_packet(MSG_FILE_DATA, seq=chunk_seq, body=payload, flags=flags)


def parse_file_data_packet(
    packet_bytes: bytes,
    key: bytes | str = DEFAULT_SHARED_KEY,
) -> tuple[int, int, int, bytes, bool]:
    """
    Giải nén và kiểm tra tính toàn vẹn của gói MSG_FILE_DATA (0x43):
    - Giải mã nếu có cờ `FLAG_ENC`.
    - Kiểm tra Internet Checksum 16-bit nếu có cờ `FLAG_CHK` (ném `ValueError` nếu phát hiện lỗi bit).
    - Trả về `(file_id, chunk_seq, flags, chunk_bytes, is_last_chunk)`.
    """
    mtype, flags, seq, payload = unpack_packet(packet_bytes)
    if mtype != MSG_FILE_DATA:
        raise ValueError(f"Expected MSG_FILE_DATA (0x43), got 0x{mtype:02x}")
    if not (flags & FLAG_BIN):
        raise ValueError("MSG_FILE_DATA packet must have FLAG_BIN set")
    if flags & FLAG_ENC:
        payload = decrypt_payload(payload, key=key)

    file_id, body_after_file_id = unpack_file_data_payload(payload)
    if flags & FLAG_CHK:
        if len(body_after_file_id) < CHECKSUM_SIZE:
            raise ValueError("FILE_DATA payload too short for 16-bit Internet Checksum")
        (expected_chk,) = struct.unpack(CHECKSUM_FORMAT, body_after_file_id[:CHECKSUM_SIZE])
        chunk_bytes = body_after_file_id[CHECKSUM_SIZE:]
        if not verify_internet_checksum(chunk_bytes, expected_chk):
            raise ValueError(f"Internet Checksum mismatch on chunk seq={seq} (corrupted packet)")
    else:
        chunk_bytes = body_after_file_id

    is_last_chunk = bool(flags & FLAG_EOM)
    return file_id, seq, flags, chunk_bytes, is_last_chunk


def build_file_ack_packet(
    file_id: int,
    chunk_seq: int,
    encrypt: bool = False,
    key: bytes | str = DEFAULT_SHARED_KEY,
) -> bytes:
    """Đóng gói bản tin MSG_FILE_ACK (0x45) xác nhận đã nhận thành công mảnh `chunk_seq`."""
    return build_control_packet(
        MSG_FILE_ACK,
        seq=chunk_seq,
        body_dict={"file_id": file_id},
        encrypt=encrypt,
        key=key,
    )


def build_file_done_packet(
    file_id: int,
    to_user: str,
    ok: bool,
    seq: int = 0,
    reason: str = "",
    encrypt: bool = False,
    key: bytes | str = DEFAULT_SHARED_KEY,
) -> bytes:
    """Đóng gói bản tin MSG_FILE_DONE (0x44) báo kết quả kiểm tra toàn vẹn file."""
    body = {
        "to": to_user,
        "file_id": file_id,
        "ok": bool(ok),
    }
    if reason:
        body["reason"] = reason
    return build_control_packet(MSG_FILE_DONE, seq=seq, body_dict=body, encrypt=encrypt, key=key)


# =====================================================================
# 2. RELIABLE UDP SENDER — SLIDING WINDOW & SELECTIVE REPEAT (CHAPTER 3)
# =====================================================================

@dataclass
class TransferStats:
    """Thống kê quá trình truyền file để debug và báo cáo."""
    total_chunks: int = 0
    packets_sent: int = 0
    retransmissions: int = 0
    acks_received: int = 0
    duplicate_acks: int = 0
    corrupted_packets_ignored: int = 0
    elapsed_sec: float = 0.0


class UDPFileSender:
    """
    Bộ gửi file đáng tin cậy qua UDP sử dụng Cửa sổ trượt (Sliding Window - Selective Repeat).

    Nguyên lý hoạt động (Chapter 3 - Slide 3-59 & 3-70 đến 3-73):
    - Cửa sổ trượt có kích thước `window_size` (N): `[send_base, send_base + N - 1]`.
    - Cho phép gửi liên tiếp các chunk từ `next_seq` miễn là `next_seq < send_base + N`.
    - Mỗi chunk đang bay trên mạng (in-flight) có bộ đếm thời gian riêng `send_times[seq]`.
    - Khi nhận được `MSG_FILE_ACK` cho `seq`:
      + Đánh dấu `seq` vào tập `acked`.
      + Nếu `seq == send_base`, trượt `send_base` lên vị trí chunk nhỏ nhất chưa được ACK.
    - Nếu nhận được gói ACK bị hỏng bit (`corrupt(rcvpkt)`): bỏ qua gói đó (Slide 3-59).
    - Nếu một chunk `seq` chưa được ACK sau khoảng thời gian `timeout`:
      + Chỉ gửi lại (retransmit) đúng chunk `seq` đó (Selective Repeat), không gửi lại các chunk đã ACK!
      + Nếu số lần gửi lại của 1 chunk vượt quá `max_retries`, ném lỗi `TimeoutError`.
    """

    def __init__(
        self,
        window_size: int = DEFAULT_WINDOW_SIZE,
        timeout: float = DEFAULT_TIMEOUT_SEC,
        max_retries: int = DEFAULT_MAX_RETRIES,
        encrypt: bool = False,
        key: bytes | str = DEFAULT_SHARED_KEY,
        use_checksum: bool = True,
        on_progress: Optional[ProgressCallback] = None,
        sendto_hook: Optional[Callable[[socket.socket, bytes, tuple[str, int]], None]] = None,
    ):
        if window_size <= 0:
            raise ValueError("window_size must be > 0")
        self.window_size = window_size
        self.timeout = timeout
        self.max_retries = max_retries
        self.encrypt = encrypt
        self.key = key
        self.use_checksum = use_checksum
        self.on_progress = on_progress
        self.sendto_hook = sendto_hook
        self.stats = TransferStats()

    def _send_datagram(self, sock: socket.socket, data: bytes, addr: tuple[str, int]) -> None:
        if self.sendto_hook is not None:
            self.sendto_hook(sock, data, addr)
        else:
            sock.sendto(data, addr)

    def send_file_bytes(
        self,
        data: bytes,
        file_id: int,
        target_addr: tuple[str, int],
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        sock: Optional[socket.socket] = None,
        wait_for_done: bool = True,
    ) -> TransferStats:
        """
        Chia `data` thành các chunk và truyền tin cậy qua UDP tới `target_addr`.
        Nếu `wait_for_done=True`, chờ thêm gói `MSG_FILE_DONE` từ bên nhận để xác nhận SHA-256 khớp.
        """
        chunks = split_bytes_into_chunks(data, chunk_size)
        total_chunks = len(chunks)
        total_bytes = len(data)
        self.stats = TransferStats(total_chunks=total_chunks)

        own_socket = sock is None
        udp_sock = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        start_time = time.monotonic()

        try:
            # Thiết lập timeout ngắn cho recvfrom để vòng lặp vừa nhận ACK vừa kiểm tra timer
            poll_interval = min(0.02, self.timeout / 4.0)
            udp_sock.settimeout(poll_interval)

            send_base = 0
            next_seq = 0
            acked: set[int] = set()
            send_times: dict[int, float] = {}
            retries: dict[int, int] = {}
            done_packet_data: Optional[dict] = None

            def make_chunk_pkt(seq_idx: int) -> bytes:
                return build_file_data_packet(
                    file_id=file_id,
                    chunk_seq=seq_idx,
                    chunk_bytes=chunks[seq_idx],
                    is_last_chunk=(seq_idx == total_chunks - 1),
                    encrypt=self.encrypt,
                    key=self.key,
                    use_checksum=self.use_checksum,
                )

            if self.on_progress:
                self.on_progress(file_id, 0, total_bytes, "transferring")

            while len(acked) < total_chunks:
                # 1. Gửi các gói mới nằm trong phạm vi cửa sổ trượt [send_base, send_base + window_size)
                while next_seq < total_chunks and next_seq < send_base + self.window_size:
                    pkt = make_chunk_pkt(next_seq)
                    self._send_datagram(udp_sock, pkt, target_addr)
                    send_times[next_seq] = time.monotonic()
                    retries[next_seq] = 0
                    self.stats.packets_sent += 1
                    next_seq += 1

                # 2. Lắng nghe các gói ACK (hoặc FILE_NO / FILE_DONE) trả về từ bên nhận
                try:
                    datagram, _ = udp_sock.recvfrom(65535)
                    try:
                        mtype, _, rcv_seq, body_dict = parse_control_packet(datagram, key=self.key)
                    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
                        # Slide 3-59 (rdt3.0): rdt_rcv(rcvpkt) && corrupt(rcvpkt) -> Bỏ qua gói hỏng
                        self.stats.corrupted_packets_ignored += 1
                        mtype = -1
                        rcv_seq = -1
                        body_dict = {}

                    if mtype == MSG_FILE_NO and body_dict.get("file_id") == file_id:
                        reason = body_dict.get("reason", "declined by receiver")
                        if self.on_progress:
                            self.on_progress(file_id, 0, total_bytes, "rejected")
                        raise FileRejectedError(f"Receiver rejected file {file_id}: {reason}")

                    elif mtype == MSG_FILE_ACK and body_dict.get("file_id") == file_id:
                        if 0 <= rcv_seq < total_chunks:
                            if rcv_seq not in acked:
                                acked.add(rcv_seq)
                                self.stats.acks_received += 1
                                # Tính số byte đã được xác nhận để cập nhật thanh tiến trình (UI)
                                acked_bytes = sum(len(chunks[i]) for i in acked)
                                if self.on_progress:
                                    self.on_progress(file_id, acked_bytes, total_bytes, "transferring")
                                # Trượt cửa sổ send_base lên chunk nhỏ nhất chưa được ACK
                                while send_base < total_chunks and send_base in acked:
                                    send_base += 1
                            else:
                                self.stats.duplicate_acks += 1

                    elif mtype == MSG_FILE_DONE and body_dict.get("file_id") == file_id:
                        done_packet_data = body_dict

                except socket.timeout:
                    pass

                # 3. Kiểm tra Timeout cho các gói đang bay (in-flight) chưa được ACK trong cửa sổ
                now = time.monotonic()
                for seq_idx in range(send_base, next_seq):
                    if seq_idx not in acked:
                        elapsed = now - send_times.get(seq_idx, 0.0)
                        if elapsed >= self.timeout:
                            if retries.get(seq_idx, 0) >= self.max_retries:
                                if self.on_progress:
                                    self.on_progress(file_id, 0, total_bytes, "failed")
                                raise TimeoutError(
                                    f"Chunk seq={seq_idx} exceeded max_retries ({self.max_retries})"
                                )
                            pkt = make_chunk_pkt(seq_idx)
                            self._send_datagram(udp_sock, pkt, target_addr)
                            send_times[seq_idx] = time.monotonic()
                            retries[seq_idx] = retries.get(seq_idx, 0) + 1
                            self.stats.packets_sent += 1
                            self.stats.retransmissions += 1

            # 4. Nếu yêu cầu chờ gói MSG_FILE_DONE xác nhận SHA-256 từ bên nhận
            if wait_for_done and done_packet_data is None:
                deadline = time.monotonic() + self.timeout * self.max_retries
                while time.monotonic() < deadline:
                    try:
                        datagram, _ = udp_sock.recvfrom(65535)
                        try:
                            mtype, _, _, body_dict = parse_control_packet(datagram, key=self.key)
                        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
                            self.stats.corrupted_packets_ignored += 1
                            continue
                        if mtype == MSG_FILE_DONE and body_dict.get("file_id") == file_id:
                            done_packet_data = body_dict
                            break
                    except socket.timeout:
                        continue

            if wait_for_done and done_packet_data is not None:
                if not done_packet_data.get("ok", False):
                    reason = done_packet_data.get("reason", "integrity check failed on receiver")
                    if self.on_progress:
                        self.on_progress(file_id, total_bytes, total_bytes, "failed")
                    raise FileIntegrityError(f"Receiver reported FILE_DONE ok=False: {reason}")

            if self.on_progress:
                self.on_progress(file_id, total_bytes, total_bytes, "completed")

            self.stats.elapsed_sec = time.monotonic() - start_time
            return self.stats

        finally:
            if own_socket:
                udp_sock.close()

    def send_file(
        self,
        filepath: str | Path,
        file_id: int,
        target_addr: tuple[str, int],
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        sock: Optional[socket.socket] = None,
        wait_for_done: bool = True,
    ) -> TransferStats:
        """Đọc file từ `filepath` và truyền tin cậy qua UDP tới `target_addr`."""
        data = Path(filepath).read_bytes()
        return self.send_file_bytes(
            data=data,
            file_id=file_id,
            target_addr=target_addr,
            chunk_size=chunk_size,
            sock=sock,
            wait_for_done=wait_for_done,
        )


# =====================================================================
# 3. RELIABLE UDP RECEIVER — BUFFERING, DEDUP & SHA-256 VERIFICATION
# =====================================================================

@dataclass
class ReceiveSession:
    """Trạng thái nhận của một file đang truyền qua UDP."""
    metadata: FileMetadata
    received_chunks: dict[int, bytes] = field(default_factory=dict)
    received_bytes: int = 0
    corrupted_packets_ignored: int = 0
    completed: bool = False
    ok: bool = False
    error_reason: str = ""


class UDPFileReceiver:
    """
    Bộ nhận file đáng tin cậy qua UDP:
    - Nhận từng gói `MSG_FILE_DATA` (0x43), kiểm tra Internet Checksum 16-bit (`FLAG_CHK`) và HMAC (`FLAG_ENC`).
    - Nếu gói bị lỗi bit (`corrupt(rcvpkt)`): bỏ qua gói hỏng và KHÔNG gửi ACK (Slide 3-59 `rdt3.0`),
      để timer của bên gửi tự động hết giờ và truyền lại gói đó.
    - Nếu gói bị trùng lặp (`seq` đã có trong `received_chunks`): không ghi đè, gửi lại `MSG_FILE_ACK(seq)`.
    - Nếu gói đến sai thứ tự (out-of-order): lưu vào bộ đệm `received_chunks[seq]` và gửi `MSG_FILE_ACK(seq)`.
    - Khi nhận đủ `total_chunks`: ghép các chunk theo đúng thứ tự `0 .. total_chunks - 1`,
      kiểm tra kích thước file và xác minh mã băm `SHA-256`, sau đó gửi `MSG_FILE_DONE` (0x44).
    """

    def __init__(
        self,
        encrypt: bool = False,
        key: bytes | str = DEFAULT_SHARED_KEY,
        on_progress: Optional[ProgressCallback] = None,
        sendto_hook: Optional[Callable[[socket.socket, bytes, tuple[str, int]], None]] = None,
    ):
        self.encrypt = encrypt
        self.key = key
        self.on_progress = on_progress
        self.sendto_hook = sendto_hook

    def _send_datagram(self, sock: socket.socket, data: bytes, addr: tuple[str, int]) -> None:
        if self.sendto_hook is not None:
            self.sendto_hook(sock, data, addr)
        else:
            sock.sendto(data, addr)

    def process_incoming_datagram(
        self,
        session: ReceiveSession,
        datagram: bytes,
        sender_addr: tuple[str, int],
        sock: socket.socket,
    ) -> Optional[bytes]:
        """
        Xử lý 1 datagram UDP vừa nhận được:
        - Nếu gói bị lỗi bit (sai Header, sai Checksum 16-bit hoặc sai HMAC): bỏ qua không gửi ACK (Slide 3-59).
        - Gửi trả `MSG_FILE_ACK` cho chunk hợp lệ (kể cả chunk trùng lặp).
        - Nếu đã nhận đủ tất cả các chunk, thực hiện ghép file, kiểm tra SHA-256,
          gửi `MSG_FILE_DONE` và trả về toàn bộ chuỗi bytes của file (hoặc ném `FileIntegrityError`).
        """
        try:
            file_id, seq, _, chunk_bytes, _ = parse_file_data_packet(datagram, key=self.key)
        except ValueError:
            # Slide 3-59 (rdt3.0): Khi gói nhận vào bị lỗi (corrupt), bỏ qua và không gửi ACK
            session.corrupted_packets_ignored += 1
            return None

        meta = session.metadata

        if file_id != meta.file_id:
            return None

        if not (0 <= seq < meta.total_chunks):
            session.corrupted_packets_ignored += 1
            return None

        # Nếu là chunk mới (chưa từng nhận trước đó): lưu vào buffer
        if seq not in session.received_chunks:
            session.received_chunks[seq] = chunk_bytes
            session.received_bytes += len(chunk_bytes)
            if self.on_progress:
                self.on_progress(meta.file_id, session.received_bytes, meta.size, "transferring")

        # Luôn gửi lại ACK cho seq vừa nhận (kể cả khi seq là gói trùng lặp do mất ACK trước đó)
        ack_pkt = build_file_ack_packet(
            file_id=meta.file_id,
            chunk_seq=seq,
            encrypt=self.encrypt,
            key=self.key,
        )
        self._send_datagram(sock, ack_pkt, sender_addr)

        # Kiểm tra xem đã nhận đủ tất cả các chunk chưa
        if len(session.received_chunks) == meta.total_chunks and not session.completed:
            session.completed = True
            if self.on_progress:
                self.on_progress(meta.file_id, session.received_bytes, meta.size, "verifying")
            try:
                full_data = reassemble_chunks(
                    received_chunks=session.received_chunks,
                    total_chunks=meta.total_chunks,
                    expected_size=meta.size,
                    expected_sha256=meta.sha256,
                )
                session.ok = True
                done_pkt = build_file_done_packet(
                    file_id=meta.file_id,
                    to_user=meta.from_user,
                    ok=True,
                    encrypt=self.encrypt,
                    key=self.key,
                )
                self._send_datagram(sock, done_pkt, sender_addr)
                if self.on_progress:
                    self.on_progress(meta.file_id, meta.size, meta.size, "completed")
                return full_data

            except FileIntegrityError as exc:
                session.ok = False
                session.error_reason = str(exc)
                done_pkt = build_file_done_packet(
                    file_id=meta.file_id,
                    to_user=meta.from_user,
                    ok=False,
                    reason=str(exc),
                    encrypt=self.encrypt,
                    key=self.key,
                )
                self._send_datagram(sock, done_pkt, sender_addr)
                if self.on_progress:
                    self.on_progress(meta.file_id, session.received_bytes, meta.size, "failed")
                raise

        return None

    def receive_file_bytes(
        self,
        metadata: FileMetadata,
        sock: socket.socket,
        overall_timeout: float = 10.0,
    ) -> bytes:
        """
        Vòng lặp lắng nghe trên `sock` cho đến khi nhận đủ toàn bộ các chunk của `metadata`,
        kiểm tra toàn vẹn SHA-256 và trả về dữ liệu file đã ghép.
        """
        session = ReceiveSession(metadata=metadata)
        deadline = time.monotonic() + overall_timeout
        sock.settimeout(0.1)

        while time.monotonic() < deadline:
            try:
                datagram, sender_addr = sock.recvfrom(65535)
            except socket.timeout:
                continue

            result = self.process_incoming_datagram(session, datagram, sender_addr, sock)
            if result is not None:
                return result

        if self.on_progress:
            self.on_progress(metadata.file_id, session.received_bytes, metadata.size, "failed")
        raise TimeoutError(
            f"Timed out waiting for file_id={metadata.file_id}: "
            f"received {len(session.received_chunks)}/{metadata.total_chunks} chunks"
        )

    def receive_file(
        self,
        metadata: FileMetadata,
        output_dir: str | Path,
        sock: socket.socket,
        overall_timeout: float = 10.0,
    ) -> Path:
        """
        Nhận toàn bộ file qua UDP, xác minh kích thước & SHA-256,
        và chỉ lưu ra đĩa tại `output_dir / metadata.name` khi dữ liệu hợp lệ 100%.
        """
        full_data = self.receive_file_bytes(metadata, sock=sock, overall_timeout=overall_timeout)
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        # Dùng Path(metadata.name).name để chống lỗi Path Traversal (ví dụ "../../etc/passwd")
        safe_name = Path(metadata.name).name
        out_path = out_dir / safe_name
        out_path.write_bytes(full_data)
        return out_path

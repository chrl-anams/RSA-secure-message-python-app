# Modul penyimpanan pesan terenkripsi ke JSON secara aman, kontrol akses penerima, dan riwayat metadata

from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping
import json
import os
import re
import tempfile

BASE_DIR = Path(__file__).resolve().parent.parent
MESSAGES_FILE = BASE_DIR / "storage" / "messages.json"

STATUS_UNREAD = "unread"
STATUS_READ = "read"
REQUIRED_ENCRYPTED_FIELDS = ("encrypted_message", "encrypted_aes_key", "nonce", "algorithm")
_MSG_ID_PATTERN = re.compile(r"^MSG(\d+)$")


class MessageManagerError(Exception):
    """Kesalahan dasar pengelolaan pesan."""


class MessageStorageError(MessageManagerError):
    """File penyimpanan pesan JSON tidak dapat dibaca, rusak, atau gagal ditulis."""


class MessageNotFoundError(MessageManagerError):
    """Pesan dengan ID yang diminta tidak ditemukan."""


class MessageAccessError(MessageManagerError):
    """Pengguna mencoba mengakses pesan yang bukan miliknya."""


class MessageValidationError(MessageManagerError):
    """Data pesan atau pengirim/penerima tidak valid."""


def _atomic_write_json(target_path: Path, payload: Any) -> None:
    """Menulis data JSON secara atomik menggunakan temporary file + os.replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    fd, temp_name = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(temp_name, target_path)
    except OSError as exc:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
        raise MessageStorageError(
            "Gagal menyimpan data pesan ke storage/messages.json."
        ) from exc


def _generate_next_message_id(messages: list[dict[str, Any]]) -> str:
    """Membuat ID pesan berurutan unik dengan format MSG001, MSG002, dst."""
    max_number = 0
    for msg in messages:
        msg_id = str(msg.get("message_id", ""))
        match = _MSG_ID_PATTERN.match(msg_id)
        if match:
            max_number = max(max_number, int(match.group(1)))
    return f"MSG{max_number + 1:03d}"


def load_messages(messages_file: Path | None = None) -> list[dict[str, Any]]:
    # Baca semua pesan dari JSON; lempar error jika rusak tanpa menimpa isi file asli
    path = messages_file or MESSAGES_FILE
    if not path.exists():
        return []

    try:
        raw_content = path.read_text(encoding="utf-8")
        if not raw_content.strip():
            return []
        data = json.loads(raw_content)
    except OSError as exc:
        raise MessageStorageError(
            "Gagal membaca file penyimpanan pesan (storage/messages.json)."
        ) from exc
    except json.JSONDecodeError as exc:
        raise MessageStorageError(
            "File penyimpanan pesan (storage/messages.json) rusak atau bukan format JSON yang valid."
        ) from exc

    if not isinstance(data, list):
        raise MessageStorageError(
            "Struktur data pada storage/messages.json tidak valid (harus berupa daftar/array JSON)."
        )

    validated: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            raise MessageStorageError(
                "Ditemukan entri pesan yang tidak valid pada storage/messages.json."
            )
        validated.append(entry)

    return validated


def save_message(
    sender_id: str,
    receiver_id: str,
    encrypted_package: Mapping[str, Any],
    valid_user_ids: Iterable[str] | None = None,
    messages_file: Path | None = None,
) -> dict[str, Any]:
    # Simpan hanya paket terenkripsi dan metadata (tanpa plaintext maupun password)
    sender = str(sender_id).strip().lower()
    receiver = str(receiver_id).strip().lower()

    if not sender or not receiver:
        raise MessageValidationError("Pengirim dan penerima pesan tidak boleh kosong.")
    if sender == receiver:
        raise MessageValidationError("Anda tidak dapat mengirim pesan kepada diri sendiri.")

    if valid_user_ids is not None:
        allowed = {uid.strip().lower() for uid in valid_user_ids}
        if sender not in allowed:
            raise MessageValidationError("Pengirim pesan tidak terdaftar dalam sistem.")
        if receiver not in allowed:
            raise MessageValidationError("Penerima pesan tidak terdaftar dalam sistem.")

    if not isinstance(encrypted_package, Mapping):
        raise MessageValidationError("Paket pesan terenkripsi tidak valid.")

    missing = [field for field in REQUIRED_ENCRYPTED_FIELDS if not encrypted_package.get(field)]
    if missing:
        raise MessageValidationError(
            "Paket pesan terenkripsi tidak lengkap dan tidak dapat disimpan."
        )

    path = messages_file or MESSAGES_FILE
    messages = load_messages(path)

    record = {
        "message_id": _generate_next_message_id(messages),
        "sender": sender,
        "receiver": receiver,
        "encrypted_message": str(encrypted_package["encrypted_message"]),
        "encrypted_aes_key": str(encrypted_package["encrypted_aes_key"]),
        "nonce": str(encrypted_package["nonce"]),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": STATUS_UNREAD,
        "algorithm": str(encrypted_package["algorithm"]),
    }

    messages.append(record)
    _atomic_write_json(path, messages)
    return record


def get_inbox_messages(
    user_id: str,
    messages_file: Path | None = None,
) -> list[dict[str, Any]]:
    """Mengambil seluruh pesan yang ditujukan kepada user_id (terbaru di atas)."""
    target = user_id.strip().lower()
    messages = load_messages(messages_file)
    inbox = [msg for msg in messages if str(msg.get("receiver", "")).lower() == target]
    inbox.reverse()
    return inbox


def get_sent_messages(
    user_id: str,
    messages_file: Path | None = None,
) -> list[dict[str, Any]]:
    """Mengambil seluruh pesan yang dikirim oleh user_id (terbaru di atas)."""
    target = user_id.strip().lower()
    messages = load_messages(messages_file)
    sent = [msg for msg in messages if str(msg.get("sender", "")).lower() == target]
    sent.reverse()
    return sent


def get_message_for_receiver(
    message_id: str,
    user_id: str,
    messages_file: Path | None = None,
) -> dict[str, Any]:
    """Mengambil satu pesan sambil memastikan user_id adalah penerimanya yang sah."""
    target_id = message_id.strip()
    target_user = user_id.strip().lower()
    messages = load_messages(messages_file)

    for msg in messages:
        if msg.get("message_id") == target_id:
            if str(msg.get("receiver", "")).lower() != target_user:
                raise MessageAccessError(
                    "Akses ditolak. Pesan ini bukan ditujukan untuk akun aktif saat ini."
                )
            return msg

    raise MessageNotFoundError("Pesan yang diminta tidak ditemukan.")


def mark_message_as_read(
    message_id: str,
    user_id: str,
    messages_file: Path | None = None,
) -> dict[str, Any]:
    """Mengubah status pesan menjadi 'read' hanya jika diakses oleh penerima sah."""
    path = messages_file or MESSAGES_FILE
    target_id = message_id.strip()
    target_user = user_id.strip().lower()
    messages = load_messages(path)

    for msg in messages:
        if msg.get("message_id") == target_id:
            if str(msg.get("receiver", "")).lower() != target_user:
                raise MessageAccessError(
                    "Akses ditolak. Hanya penerima pesan yang dapat mengubah status pesan."
                )
            if msg.get("status") != STATUS_READ:
                msg["status"] = STATUS_READ
                _atomic_write_json(path, messages)
            return msg

    raise MessageNotFoundError("Pesan yang diminta tidak ditemukan.")


def get_message_history(
    sender_filter: str | None = None,
    receiver_filter: str | None = None,
    messages_file: Path | None = None,
) -> list[dict[str, str]]:
    """Mengambil metadata riwayat pesan (tanpa plaintext maupun ciphertext)."""
    messages = load_messages(messages_file)
    s_filter = sender_filter.strip().lower() if sender_filter else ""
    r_filter = receiver_filter.strip().lower() if receiver_filter else ""

    history: list[dict[str, str]] = []
    for msg in reversed(messages):
        sender = str(msg.get("sender", "")).lower()
        receiver = str(msg.get("receiver", "")).lower()
        if s_filter and sender != s_filter:
            continue
        if r_filter and receiver != r_filter:
            continue
        history.append(
            {
                "message_id": str(msg.get("message_id", "-")),
                "sender": sender,
                "receiver": receiver,
                "timestamp": str(msg.get("timestamp", "-")),
                "status": str(msg.get("status", STATUS_UNREAD)).lower(),
                "algorithm": str(msg.get("algorithm", "-")),
            }
        )
    return history


def get_message_stats(
    active_user_id: str,
    messages_file: Path | None = None,
) -> dict[str, int]:
    """Menghitung statistik ringkas pesan untuk Dashboard."""
    target = active_user_id.strip().lower()
    messages = load_messages(messages_file)
    sent = sum(1 for msg in messages if str(msg.get("sender", "")).lower() == target)
    received_msgs = [
        msg for msg in messages if str(msg.get("receiver", "")).lower() == target
    ]
    unread = sum(
        1 for msg in received_msgs if str(msg.get("status", "")).lower() == STATUS_UNREAD
    )
    return {
        "total": len(messages),
        "sent": sent,
        "received": len(received_msgs),
        "unread": unread,
    }

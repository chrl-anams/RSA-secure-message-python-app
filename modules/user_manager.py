# Modul untuk membaca akun tetap (Panji & Ridho) dari JSON dan mengatur pengguna aktif di session_state

from pathlib import Path
from typing import MutableMapping, Any
import json

BASE_DIR = Path(__file__).resolve().parent.parent
USERS_FILE = BASE_DIR / "storage" / "users.json"

DEFAULT_USERS = [
    {"id": "panji", "name": "Panji"},
    {"id": "ridho", "name": "Ridho"},
]


class UserDataError(Exception):
    # Dilempar saat file users.json hilang, rusak, atau ID pengguna tidak valid
    pass


def load_users(users_file: Path | None = None) -> list[dict[str, str]]:
    # Baca dan validasi daftar pengguna tetap dari storage/users.json
    path = users_file or USERS_FILE
    if not path.exists():
        raise UserDataError(
            "File data pengguna (storage/users.json) tidak ditemukan."
        )

    try:
        raw_content = path.read_text(encoding="utf-8")
        data = json.loads(raw_content)
    except OSError as exc:
        raise UserDataError(
            "Gagal membaca file data pengguna (storage/users.json)."
        ) from exc
    except json.JSONDecodeError as exc:
        raise UserDataError(
            "Format file data pengguna (storage/users.json) tidak valid atau rusak."
        ) from exc

    users = data.get("users")
    if not isinstance(users, list) or not users:
        raise UserDataError(
            "Daftar pengguna pada storage/users.json kosong atau tidak sesuai format."
        )

    validated_users: list[dict[str, str]] = []
    for entry in users:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("id"), str)
            or not isinstance(entry.get("name"), str)
        ):
            raise UserDataError(
                "Entri pengguna pada storage/users.json tidak memiliki id/name yang valid."
            )
        user_id = entry["id"].strip().lower()
        name = entry["name"].strip()
        if not user_id or not name:
            raise UserDataError(
                "ID dan nama pengguna tidak boleh kosong."
            )
        validated_users.append({"id": user_id, "name": name})

    return validated_users


def get_valid_user_ids(users_file: Path | None = None) -> set[str]:
    # Ambil kumpulan ID pengguna yang terdaftar
    return {user["id"] for user in load_users(users_file)}


def get_user_by_id(
    user_id: str,
    users: list[dict[str, str]] | None = None,
) -> dict[str, str] | None:
    # Cari data pengguna berdasarkan ID (tidak sensitif huruf besar/kecil)
    target_id = user_id.strip().lower()
    user_list = users if users is not None else load_users()
    for user in user_list:
        if user["id"] == target_id:
            return user
    return None


def get_other_users(
    active_user_id: str,
    users: list[dict[str, str]] | None = None,
) -> list[dict[str, str]]:
    # Kembalikan daftar pengguna selain pengirim aktif untuk pilihan penerima
    target_id = active_user_id.strip().lower()
    user_list = users if users is not None else load_users()
    return [user for user in user_list if user["id"] != target_id]


def init_active_user(
    session_state: MutableMapping[str, Any],
    users: list[dict[str, str]],
) -> None:
    # Set pengguna pertama (Panji) jika belum ada akun aktif yang valid di sesi
    if not users:
        raise UserDataError("Tidak ada pengguna yang tersedia.")

    valid_ids = {user["id"] for user in users}
    current_id = session_state.get("active_user_id")
    if current_id not in valid_ids:
        session_state["active_user_id"] = users[0]["id"]


def get_active_user(
    session_state: MutableMapping[str, Any],
    users: list[dict[str, str]],
) -> dict[str, str]:
    # Ambil objek pengguna yang sedang aktif pada sesi ini
    init_active_user(session_state, users)
    active_id = session_state["active_user_id"]
    user = get_user_by_id(active_id, users)
    return user if user is not None else users[0]


def set_active_user(
    session_state: MutableMapping[str, Any],
    user_id: str,
    users: list[dict[str, str]],
) -> dict[str, str]:
    # Ganti akun aktif setelah memastikan ID ada di daftar pengguna
    user = get_user_by_id(user_id, users)
    if user is None:
        raise UserDataError("Pengguna yang dipilih tidak ditemukan.")
    session_state["active_user_id"] = user["id"]
    return user

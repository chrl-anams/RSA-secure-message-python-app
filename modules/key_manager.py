# Modul simpan/baca kunci RSA format PEM (Private Key selalu terenkripsi password, password tak disimpan)

from datetime import datetime
from pathlib import Path
import os
import re
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BASE_DIR = Path(__file__).resolve().parent.parent
KEYS_DIR = BASE_DIR / "keys"

PUBLIC_KEY_FILENAME = "public_key.pem"
PRIVATE_KEY_FILENAME = "private_key.pem"
MIN_PASSWORD_LENGTH = 6

# Pola ketat untuk mencegah path traversal pada nama folder pengguna
_SAFE_USER_ID_PATTERN = re.compile(r"^[a-z0-9_-]+$")


class KeyManagerError(Exception):
    """Kesalahan dasar pengelolaan kunci RSA."""


class KeyNotFoundError(KeyManagerError):
    """File kunci RSA tidak ditemukan."""


class KeyAlreadyExistsError(KeyManagerError):
    """Pasangan kunci sudah ada dan penimpaan tidak diizinkan."""


class InvalidPasswordError(KeyManagerError):
    """Password Private Key tidak valid atau salah."""


class InvalidKeyFormatError(KeyManagerError):
    """Isi file kunci PEM tidak valid atau rusak."""


def _validate_user_id(user_id: str) -> str:
    # Bersihkan dan cek format user_id agar tidak bisa dipakai untuk path traversal
    cleaned = user_id.strip().lower()
    if not cleaned or not _SAFE_USER_ID_PATTERN.match(cleaned):
        raise KeyManagerError("ID pengguna tidak valid untuk direktori kunci.")
    return cleaned


def _atomic_write_bytes(target_path: Path, data: bytes) -> None:
    # Tulis ke file sementara dulu lalu ganti file tujuan supaya file tidak korup kalau gagal di tengah
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(temp_name, target_path)
    except Exception:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
        raise


def get_user_key_dir(user_id: str, keys_dir: Path | None = None) -> Path:
    """Mengembalikan path folder kunci milik pengguna."""
    safe_id = _validate_user_id(user_id)
    base = keys_dir or KEYS_DIR
    return base / safe_id


def get_key_paths(user_id: str, keys_dir: Path | None = None) -> tuple[Path, Path]:
    """Mengembalikan tuple (public_key_path, private_key_path) milik pengguna."""
    user_dir = get_user_key_dir(user_id, keys_dir)
    return user_dir / PUBLIC_KEY_FILENAME, user_dir / PRIVATE_KEY_FILENAME


def has_public_key(user_id: str, keys_dir: Path | None = None) -> bool:
    """Memeriksa apakah file Public Key tersedia."""
    pub_path, _ = get_key_paths(user_id, keys_dir)
    return pub_path.is_file()


def has_private_key(user_id: str, keys_dir: Path | None = None) -> bool:
    """Memeriksa apakah file Private Key tersedia."""
    _, priv_path = get_key_paths(user_id, keys_dir)
    return priv_path.is_file()


def has_key_pair(user_id: str, keys_dir: Path | None = None) -> bool:
    """Memeriksa apakah pasangan Public Key dan Private Key lengkap tersedia."""
    return has_public_key(user_id, keys_dir) and has_private_key(user_id, keys_dir)


def get_key_status(user_id: str, keys_dir: Path | None = None) -> dict[str, object]:
    """Mengambil ringkasan status pasangan kunci pengguna tanpa membuka Private Key."""
    pub_path, priv_path = get_key_paths(user_id, keys_dir)
    pub_exists = pub_path.is_file()
    priv_exists = priv_path.is_file()

    created_at: str | None = None
    if priv_exists:
        mtime = priv_path.stat().st_mtime
        created_at = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")
    elif pub_exists:
        mtime = pub_path.stat().st_mtime
        created_at = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")

    return {
        "user_id": _validate_user_id(user_id),
        "public_exists": pub_exists,
        "private_exists": priv_exists,
        "pair_complete": pub_exists and priv_exists,
        "created_at": created_at,
        "algorithm": "RSA 2048-bit (OAEP-SHA256)",
    }


def validate_password_input(password: str, confirm_password: str | None = None) -> None:
    """Memvalidasi input password untuk enkripsi Private Key."""
    if not password or not password.strip():
        raise InvalidPasswordError("Password Private Key tidak boleh kosong.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password Private Key minimal {MIN_PASSWORD_LENGTH} karakter."
        )
    if confirm_password is not None and password != confirm_password:
        raise InvalidPasswordError("Konfirmasi password tidak cocok.")


def save_key_pair(
    user_id: str,
    private_key: rsa.RSAPrivateKey,
    public_key: rsa.RSAPublicKey,
    password: str,
    overwrite: bool = False,
    keys_dir: Path | None = None,
) -> dict[str, object]:
    # Simpan Public Key (terbuka) dan Private Key (PKCS#8 terenkripsi password) ke folder keys/
    validate_password_input(password)
    pub_path, priv_path = get_key_paths(user_id, keys_dir)

    if not overwrite and (pub_path.exists() or priv_path.exists()):
        raise KeyAlreadyExistsError(
            "Pasangan kunci sudah tersedia. Gunakan konfirmasi penggantian jika "
            "Anda benar-benar ingin membuat pasangan kunci baru."
        )

    # Serialisasi Public Key (aman dibagikan)
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Serialisasi Private Key (dienkripsi dengan password pengguna)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        ),
    )

    try:
        _atomic_write_bytes(pub_path, public_pem)
        _atomic_write_bytes(priv_path, private_pem)
    except OSError as exc:
        raise KeyManagerError(
            "Gagal menyimpan file pasangan kunci RSA ke folder keys/."
        ) from exc

    return get_key_status(user_id, keys_dir)


def read_public_key_pem(user_id: str, keys_dir: Path | None = None) -> str:
    """Membaca teks Public Key dalam format PEM untuk ditampilkan atau diunduh."""
    pub_path, _ = get_key_paths(user_id, keys_dir)
    if not pub_path.is_file():
        raise KeyNotFoundError("Public Key pengguna tidak ditemukan.")

    try:
        pem_text = pub_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InvalidKeyFormatError("File Public Key tidak dapat dibaca atau rusak.") from exc

    # Pastikan benar-benar Public Key RSA yang valid sebelum ditampilkan
    load_public_key(user_id, keys_dir)
    return pem_text


def load_public_key(
    user_id: str,
    keys_dir: Path | None = None,
) -> rsa.RSAPublicKey:
    """Memuat objek RSAPublicKey dari file public_key.pem."""
    pub_path, _ = get_key_paths(user_id, keys_dir)
    if not pub_path.is_file():
        raise KeyNotFoundError("Public Key pengguna tidak ditemukan.")

    try:
        pem_bytes = pub_path.read_bytes()
        public_key = serialization.load_pem_public_key(pem_bytes)
    except OSError as exc:
        raise KeyManagerError("Gagal membaca file Public Key.") from exc
    except (ValueError, TypeError) as exc:
        raise InvalidKeyFormatError(
            "Format file Public Key tidak valid atau telah berubah."
        ) from exc

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise InvalidKeyFormatError("File kunci bukan merupakan Public Key RSA yang valid.")

    return public_key


def load_private_key(
    user_id: str,
    password: str,
    keys_dir: Path | None = None,
) -> rsa.RSAPrivateKey:
    # Buka file private_key.pem terenkripsi menggunakan password (tidak pernah return teks PEM)
    if not password:
        raise InvalidPasswordError("Masukkan password Private Key terlebih dahulu.")

    _, priv_path = get_key_paths(user_id, keys_dir)
    if not priv_path.is_file():
        raise KeyNotFoundError("Private Key pengguna tidak ditemukan.")

    try:
        pem_bytes = priv_path.read_bytes()
    except OSError as exc:
        raise KeyManagerError("Gagal membaca file Private Key.") from exc

    # Periksa sekilas apakah header PEM masih ada
    if b"PRIVATE KEY" not in pem_bytes:
        raise InvalidKeyFormatError(
            "Format file Private Key tidak valid atau rusak."
        )

    try:
        private_key = serialization.load_pem_private_key(
            pem_bytes,
            password=password.encode("utf-8"),
        )
    except TypeError as exc:
        raise InvalidPasswordError(
            "Private Key ini memerlukan password yang valid."
        ) from exc
    except ValueError as exc:
        # Cryptography melempar ValueError baik untuk password salah maupun PEM rusak
        message = str(exc).lower()
        if "password" in message or "decrypt" in message or "bad decrypt" in message:
            raise InvalidPasswordError(
                "Password Private Key salah. Akses ditolak."
            ) from exc
        raise InvalidKeyFormatError(
            "File Private Key tidak valid atau password yang dimasukkan salah."
        ) from exc

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise InvalidKeyFormatError("File kunci bukan merupakan Private Key RSA yang valid.")

    return private_key


def is_private_key_encrypted(user_id: str, keys_dir: Path | None = None) -> bool:
    """Memeriksa apakah file private_key.pem tersimpan dalam bentuk terenkripsi."""
    _, priv_path = get_key_paths(user_id, keys_dir)
    if not priv_path.is_file():
        return False
    try:
        content = priv_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return "BEGIN ENCRYPTED PRIVATE KEY" in content


def delete_key_pair(user_id: str, keys_dir: Path | None = None) -> None:
    """Menghapus file Public Key dan Private Key milik pengguna."""
    pub_path, priv_path = get_key_paths(user_id, keys_dir)
    try:
        if pub_path.exists():
            pub_path.unlink()
        if priv_path.exists():
            priv_path.unlink()
    except OSError as exc:
        raise KeyManagerError("Gagal menghapus file pasangan kunci RSA.") from exc

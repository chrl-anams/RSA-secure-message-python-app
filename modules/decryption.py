# Modul dekripsi hybrid: buka kunci AES dengan RSA-OAEP lalu validasi dan dekripsi pesan AES-256-GCM

import base64
import binascii
from pathlib import Path
from typing import Mapping, Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from modules.encryption import AES_KEY_BIT_LENGTH, GCM_NONCE_LENGTH
from modules.key_manager import (
    InvalidKeyFormatError,
    InvalidPasswordError,
    KeyManagerError,
    KeyNotFoundError,
    load_private_key,
)

REQUIRED_PACKAGE_FIELDS = ("encrypted_message", "encrypted_aes_key", "nonce")
EXPECTED_AES_KEY_LENGTH = AES_KEY_BIT_LENGTH // 8  # 32 byte


class DecryptionError(Exception):
    """Kesalahan dasar saat proses dekripsi pesan berlangsung."""


class MessageIntegrityError(DecryptionError):
    """Ciphertext, nonce, atau authentication tag tidak valid / telah berubah."""


def _build_oaep_padding() -> padding.OAEP:
    """Membuat konfigurasi padding RSA-OAEP yang identik dengan proses enkripsi."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _from_base64(value: Any, field_name: str) -> bytes:
    """Mendekode string Base64 secara ketat (menolak karakter tidak valid)."""
    if not isinstance(value, str) or not value.strip():
        raise DecryptionError(f"Data '{field_name}' pada paket pesan kosong atau tidak valid.")
    try:
        return base64.b64decode(value.encode("utf-8"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise MessageIntegrityError(
            f"Format Base64 pada data '{field_name}' rusak atau telah berubah."
        ) from exc


def decrypt_message(
    encrypted_package: Mapping[str, Any],
    recipient_private_key: rsa.RSAPrivateKey,
) -> str:
    # Kembalikan teks asli hanya jika RSA decrypt dan cek integritas AES-GCM berhasil semua
    if not isinstance(encrypted_package, Mapping):
        raise DecryptionError("Format paket pesan terenkripsi tidak valid.")

    if not isinstance(recipient_private_key, rsa.RSAPrivateKey):
        raise DecryptionError("Private Key penerima tidak valid atau bukan kunci RSA.")

    # 1. Validasi keberadaan dan decode Base64 setiap komponen paket
    missing = [field for field in REQUIRED_PACKAGE_FIELDS if field not in encrypted_package]
    if missing:
        raise DecryptionError(
            "Paket pesan terenkripsi tidak lengkap (data yang dibutuhkan hilang)."
        )

    ciphertext_bytes = _from_base64(encrypted_package["encrypted_message"], "encrypted_message")
    encrypted_aes_key_bytes = _from_base64(encrypted_package["encrypted_aes_key"], "encrypted_aes_key")
    nonce_bytes = _from_base64(encrypted_package["nonce"], "nonce")

    if len(nonce_bytes) != GCM_NONCE_LENGTH:
        raise MessageIntegrityError(
            "Panjang nonce tidak sesuai standar AES-256-GCM (data mungkin telah diubah)."
        )

    # 2. Dekripsi kunci AES menggunakan RSA-OAEP-SHA256
    try:
        aes_key = recipient_private_key.decrypt(
            encrypted_aes_key_bytes,
            _build_oaep_padding(),
        )
    except ValueError as exc:
        raise DecryptionError(
            "Gagal mendekripsi kunci AES. Private Key mungkin tidak cocok atau data kunci telah berubah."
        ) from exc
    except Exception as exc:
        raise DecryptionError(
            "Terjadi kesalahan saat mendekripsi kunci AES dengan RSA-OAEP."
        ) from exc

    if len(aes_key) != EXPECTED_AES_KEY_LENGTH:
        raise MessageIntegrityError(
            "Ukuran kunci AES hasil dekripsi tidak valid."
        )

    # 3. Dekripsi ciphertext dan validasi autentikasi AES-256-GCM
    try:
        aesgcm = AESGCM(aes_key)
        plaintext_bytes = aesgcm.decrypt(nonce_bytes, ciphertext_bytes, None)
    except InvalidTag as exc:
        raise MessageIntegrityError(
            "Verifikasi integritas AES-GCM gagal! Ciphertext, nonce, atau tag autentikasi "
            "telah mengalami perubahan atau tidak cocok dengan kunci."
        ) from exc
    except Exception as exc:
        raise DecryptionError("Proses dekripsi isi pesan gagal dilakukan.") from exc

    # 4. Konversi byte hasil dekripsi menjadi teks UTF-8
    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MessageIntegrityError(
            "Hasil dekripsi bukan teks UTF-8 yang valid."
        ) from exc


def decrypt_message_for_user(
    encrypted_package: Mapping[str, Any],
    receiver_id: str,
    password: str,
    keys_dir: Path | None = None,
) -> str:
    """Memuat Private Key penerima dengan password lalu mendekripsi paket pesan."""
    try:
        private_key = load_private_key(receiver_id, password, keys_dir=keys_dir)
    except (InvalidPasswordError, KeyNotFoundError, InvalidKeyFormatError, KeyManagerError) as exc:
        raise DecryptionError(str(exc)) from exc

    return decrypt_message(encrypted_package, private_key)

# Modul enkripsi hybrid: pesan dienkripsi AES-256-GCM, kunci AES dibungkus RSA-OAEP-SHA256, output Base64

import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from modules.key_manager import (
    InvalidKeyFormatError,
    KeyManagerError,
    KeyNotFoundError,
    load_public_key,
)

ALGORITHM_NAME = "AES-256-GCM + RSA-OAEP-SHA256"
AES_KEY_BIT_LENGTH = 256
GCM_NONCE_LENGTH = 12  # 96-bit sesuai rekomendasi standar NIST untuk AES-GCM


class EncryptionError(Exception):
    """Kesalahan saat proses enkripsi hybrid berlangsung."""


def _build_oaep_padding() -> padding.OAEP:
    """Membuat konfigurasi padding RSA-OAEP dengan SHA-256 dan MGF1-SHA-256."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _to_base64(data: bytes) -> str:
    """Mengubah byte menjadi string Base64 UTF-8."""
    return base64.b64encode(data).decode("utf-8")


def encrypt_message(
    plaintext: str,
    recipient_public_key: rsa.RSAPublicKey,
) -> dict[str, str]:
    # Enkripsi plaintext dengan hybrid encryption; kunci AES mentah dan plaintext tidak dikembalikan
    if not isinstance(plaintext, str) or not plaintext.strip():
        raise EncryptionError("Isi pesan tidak boleh kosong.")

    if not isinstance(recipient_public_key, rsa.RSAPublicKey):
        raise EncryptionError("Public Key penerima tidak valid atau bukan kunci RSA.")

    try:
        # 1. Buat kunci AES-256 secara acak (32 byte) dan nonce unik (12 byte)
        aes_key = AESGCM.generate_key(bit_length=AES_KEY_BIT_LENGTH)
        nonce = os.urandom(GCM_NONCE_LENGTH)

        # Enkripsi pesan pakai AES-256-GCM (tag autentikasi otomatis ditempel di akhir ciphertext)
        aesgcm = AESGCM(aes_key)
        plaintext_bytes = plaintext.encode("utf-8")
        encrypted_message_bytes = aesgcm.encrypt(nonce, plaintext_bytes, None)

        # 3. Enkripsi kunci AES menggunakan RSA-OAEP-SHA256 dengan Public Key penerima
        encrypted_aes_key_bytes = recipient_public_key.encrypt(
            aes_key,
            _build_oaep_padding(),
        )

        # 4. Konversi seluruh keluaran biner ke format Base64 untuk penyimpanan JSON
        return {
            "encrypted_message": _to_base64(encrypted_message_bytes),
            "encrypted_aes_key": _to_base64(encrypted_aes_key_bytes),
            "nonce": _to_base64(nonce),
            "algorithm": ALGORITHM_NAME,
        }
    except EncryptionError:
        raise
    except Exception as exc:
        raise EncryptionError(
            "Proses enkripsi pesan gagal dilakukan. Pastikan Public Key penerima valid."
        ) from exc


def encrypt_message_for_user(
    plaintext: str,
    receiver_id: str,
    keys_dir: Path | None = None,
) -> dict[str, str]:
    """Memuat Public Key penerima lalu mengenkripsi pesan untuk pengguna tersebut."""
    try:
        recipient_public_key = load_public_key(receiver_id, keys_dir=keys_dir)
    except KeyNotFoundError as exc:
        raise EncryptionError(
            f"Public Key milik penerima ({receiver_id}) tidak ditemukan. "
            "Minta penerima membuat pasangan kunci terlebih dahulu."
        ) from exc
    except (InvalidKeyFormatError, KeyManagerError) as exc:
        raise EncryptionError(str(exc)) from exc

    return encrypt_message(plaintext, recipient_public_key)

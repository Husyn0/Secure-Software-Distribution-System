"""AES-256-GCM package encryption."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_KEY_SIZE = 32
GCM_NONCE_SIZE = 12


def encrypt(plaintext: bytes, associated_data: bytes) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(GCM_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return key, nonce, ciphertext


def decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes
) -> bytes:
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError("AES-GCM requires a 12-byte nonce")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as error:
        raise InvalidTag("AES-GCM authentication failed") from error
"""RSA-OAEP wrapping for the per-update AES key."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .keys import validate_rsa_key


def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def wrap_key(public_key: rsa.RSAPublicKey, aes_key: bytes) -> bytes:
    validate_rsa_key(public_key)
    if len(aes_key) != 32:
        raise ValueError("Only a 32-byte AES-256 key can be wrapped")
    return public_key.encrypt(aes_key, _oaep_padding())


def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped_key: bytes) -> bytes:
    validate_rsa_key(private_key)
    aes_key = private_key.decrypt(wrapped_key, _oaep_padding())
    if len(aes_key) != 32:
        raise ValueError("The recovered key is not a valid AES-256 key")
    return aes_key
"""RSA key generation, serialization, and loading."""

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_rsa_key_pair(key_size: int = 3072) -> rsa.RSAPrivateKey:
    if key_size not in {2048, 3072}:
        raise ValueError("RSA key size must be 2048 or 3072 bits")
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def validate_rsa_key(key: rsa.RSAPrivateKey | rsa.RSAPublicKey) -> None:
    public_key = key.public_key() if isinstance(key, rsa.RSAPrivateKey) else key
    if public_key.key_size < 2048 or public_key.public_numbers().e != 65537:
        raise ValueError("RSA keys must be at least 2048 bits with public exponent 65537")


def serialize_private_key(
    private_key: rsa.RSAPrivateKey, password: bytes
) -> bytes:
    validate_rsa_key(private_key)
    if not password:
        raise ValueError("A non-empty passphrase is required for private keys")
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )


def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    validate_rsa_key(public_key)
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(
    path: str | Path, password: bytes | None = None
) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError(f"{path} does not contain an RSA private key")
    validate_rsa_key(key)
    return key


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError(f"{path} does not contain an RSA public key")
    validate_rsa_key(key)
    return key


def _write_new_file(path: Path, contents: bytes, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as file:
        file.write(contents)


def save_key_pair(
    private_key: rsa.RSAPrivateKey,
    directory: str | Path,
    private_filename: str,
    public_filename: str,
    password: bytes,
) -> tuple[Path, Path]:
    output_dir = Path(directory)
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_path = output_dir / private_filename
    public_path = output_dir / public_filename
    _write_new_file(private_path, serialize_private_key(private_key, password), 0o600)
    _write_new_file(public_path, serialize_public_key(private_key.public_key()), 0o644)
    return private_path, public_path


def generate_and_save_keys(
    directory: str | Path, password: bytes, key_size: int = 3072
) -> dict[str, tuple[Path, Path]]:
    recipient = generate_rsa_key_pair(key_size)
    publisher = generate_rsa_key_pair(key_size)
    return {
        "recipient": save_key_pair(
            recipient,
            directory,
            "recipient_private.pem",
            "recipient_public.pem",
            password,
        ),
        "publisher": save_key_pair(
            publisher,
            directory,
            "publisher_signing_private.pem",
            "publisher_signing_public.pem",
            password,
        ),
    }
"""RSA key generation, serialization, and loading."""

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Generate an RSA key pair with the specified key size (2048 or 3072 bits).
# It raises a ValueError if the key size is not one of the allowed values.
def generate_rsa_key_pair(key_size: int = 3072) -> rsa.RSAPrivateKey:
    if key_size not in {2048, 3072}:
        raise ValueError("RSA key size must be 2048 or 3072 bits")
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)

# Validate an RSA key to ensure it meets security requirements.
# It checks that the key size is at least 2048 bits and that the public exponent is 65537, which are common security standards for RSA keys. 
# If the key does not meet these requirements, it raises a ValueError.
def validate_rsa_key(key: rsa.RSAPrivateKey | rsa.RSAPublicKey) -> None:
    public_key = key.public_key() if isinstance(key, rsa.RSAPrivateKey) else key
    if public_key.key_size < 2048 or public_key.public_numbers().e != 65537:
        raise ValueError("RSA keys must be at least 2048 bits with public exponent 65537")

# Serialize an RSA private key to PEM format with password-based encryption.
# It first validates the RSA private key and checks that a non-empty password is provided.
# The private key is then serialized to PEM format using the PKCS8 format and encrypted with the provided password using the best available encryption algorithm.
# The resulting bytes can be saved to a file or transmitted as needed.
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

# Serialize an RSA public key to PEM format.
# It first validates the RSA public key and then serializes it to PEM format using the SubjectPublicKeyInfo format.
# The resulting bytes can be saved to a file or transmitted as needed.
def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    validate_rsa_key(public_key)
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

# Load an RSA private key from a PEM file at the specified path, optionally using a password for decryption.
# It reads the contents of the file, deserializes it into a private key object, and checks that it is indeed an RSA private key.
# If the key is valid, it returns the RSA private key object; otherwise, it raises a ValueError.
def load_private_key(
    path: str | Path, password: bytes | None = None
) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError(f"{path} does not contain an RSA private key")
    validate_rsa_key(key)
    return key

# Load an RSA public key from a PEM file at the specified path.
# It reads the contents of the file, deserializes it into a public key object, and checks that it is indeed an RSA public key. 
# If the key is valid, it returns the RSA public key object; otherwise, it raises a ValueError.
def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError(f"{path} does not contain an RSA public key")
    validate_rsa_key(key)
    return key

# Write a new file at the specified path with the given contents and mode.
def _write_new_file(path: Path, contents: bytes, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as file:
        file.write(contents)

# Generate a new RSA key pair, save the private and public keys to files in the specified directory, and return their paths.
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

# Generate a new RSA key pair for the recipient and publisher, save them to the specified directory, and return their paths.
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
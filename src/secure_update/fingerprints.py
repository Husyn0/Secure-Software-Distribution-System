"""Trusted public-key fingerprint helpers."""

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Calculate the SHA-256 fingerprint of a public key
def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # Calculate the SHA-256 hash of the DER-encoded public key
    return hashlib.sha256(der).hexdigest()
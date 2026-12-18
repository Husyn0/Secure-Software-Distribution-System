"""Recipient workflow: verify, unwrap, decrypt, and stage an update."""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from .bundle import read_bundle
from .encryption import decrypt
from .fingerprints import public_key_fingerprint
from .key_wrap import unwrap_key
from .manifest import associated_data, decode_base64_field
from .signatures import verify


def receive_update(
    bundle_path: str | Path,
    publisher_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
    output_directory: str | Path,
) -> Path:
    manifest, encrypted_payload, signature, manifest_bytes = read_bundle(bundle_path)

    verify(manifest_bytes, signature, publisher_public_key)
    actual_digest = hashlib.sha256(encrypted_payload).hexdigest()
    if actual_digest != manifest["encrypted_payload_sha256"]:
        raise ValueError("Encrypted payload digest does not match signed manifest")

    expected_fingerprint = public_key_fingerprint(recipient_private_key.public_key())
    if expected_fingerprint != manifest["recipient_key_fingerprint"]:
        raise ValueError("Update bundle targets a different recipient key")

    aes_key = unwrap_key(
        recipient_private_key, decode_base64_field(manifest, "wrapped_key")
    )
    plaintext = decrypt(
        aes_key,
        decode_base64_field(manifest, "nonce"),
        encrypted_payload,
        associated_data(manifest),
    )

    staging_directory = Path(output_directory)
    staging_directory.mkdir(parents=True, exist_ok=True)
    staged_path = staging_directory / manifest["package_name"]
    with staged_path.open("xb") as staged_file:
        staged_file.write(plaintext)
    return staged_path
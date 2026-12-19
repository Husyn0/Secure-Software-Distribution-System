"""Publisher workflow: encrypt, wrap, sign, and package an update."""

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from .bundle import write_bundle
from .encryption import encrypt
from .fingerprints import public_key_fingerprint
from .key_wrap import wrap_key
from .manifest import (
    FORMAT_VERSION,
    ENCRYPTION,
    KEY_WRAPPING,
    SIGNATURE,
    associated_data,
    build_manifest,
    canonical_json_bytes,
)
from .signatures import sign

# Encrypt, wrap, sign, and package an update into a bundle for distribution
def publish_update(
    input_path: str | Path,
    recipient_public_key: rsa.RSAPublicKey,
    signing_private_key: rsa.RSAPrivateKey,
    output_path: str | Path,
    update_id: str | None = None,
) -> Path:
    package_path = Path(input_path)
    if not package_path.is_file():
        raise FileNotFoundError(f"Update archive does not exist: {package_path}")
    package_name = package_path.name
    selected_update_id = update_id or package_path.stem
    metadata = {
        "format_version": FORMAT_VERSION,
        "update_id": selected_update_id,
        "package_name": package_name,
        "encryption": ENCRYPTION,
        "key_wrapping": KEY_WRAPPING,
        "signature": SIGNATURE,
    }
    associated = associated_data(metadata)
    # Encrypt the update archive with a random AES key and nonce
    aes_key, nonce, encrypted_payload = encrypt(package_path.read_bytes(), associated)
    # Wrap the AES key with the recipient's RSA public key
    wrapped_key = wrap_key(recipient_public_key, aes_key)
    # Build the manifest with the encrypted update and associated data
    manifest = build_manifest(
        update_id=selected_update_id,
        package_name=package_name,
        nonce=nonce,
        wrapped_key=wrapped_key,
        recipient_key_fingerprint=public_key_fingerprint(recipient_public_key),
        encrypted_payload=encrypted_payload,
    )
    # Sign the manifest with the signing private key
    signature = sign(canonical_json_bytes(manifest), signing_private_key)
    # Write the final bundle to the output path
    return write_bundle(output_path, manifest, encrypted_payload, signature)
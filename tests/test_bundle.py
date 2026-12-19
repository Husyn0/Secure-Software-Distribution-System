import zipfile

import pytest

from secure_update.bundle import read_bundle, write_bundle
from secure_update.fingerprints import public_key_fingerprint
from secure_update.manifest import build_manifest, canonical_json_bytes

# Helper function to create a test manifest with a given public key and payload
def _test_manifest(public_key, payload):
    return build_manifest(
        update_id="test-update-1",
        package_name="test-update.zip",
        nonce=b"n" * 12,
        wrapped_key=b"wrapped-key",
        recipient_key_fingerprint=public_key_fingerprint(public_key),
        encrypted_payload=payload,
    )

# Test that a bundle can be written and read back correctly, 
# preserving the manifest, payload, signature, and canonical JSON representation of the manifest.
def test_bundle_round_trip_and_exact_members(tmp_path, key_pair):
    payload = b"encrypted package"
    manifest = _test_manifest(key_pair.public_key(), payload)
    bundle_path = write_bundle(tmp_path / "bundle.zip", manifest, payload, b"signature")

    loaded_manifest, loaded_payload, signature, manifest_bytes = read_bundle(bundle_path)

    assert loaded_manifest == manifest
    assert loaded_payload == payload
    assert signature == b"signature"
    assert manifest_bytes == canonical_json_bytes(manifest)

# Test that the bundle reader rejects a manifest that is not in canonical JSON format, 
# even if it has the same content as a valid manifest.
def test_bundle_rejects_unexpected_member(tmp_path, key_pair):
    payload = b"encrypted package"
    manifest = _test_manifest(key_pair.public_key(), payload)
    bundle_path = write_bundle(tmp_path / "bundle.zip", manifest, payload, b"signature")
    with zipfile.ZipFile(bundle_path, "a") as archive:
        archive.writestr("extra.txt", b"unexpected")

    with pytest.raises(ValueError, match="exactly one copy"):
        read_bundle(bundle_path)

# Test that the bundle reader rejects a manifest that is not in canonical JSON format
def test_bundle_rejects_noncanonical_manifest(tmp_path, key_pair):
    payload = b"encrypted package"
    manifest = _test_manifest(key_pair.public_key(), payload)
    bundle_path = write_bundle(tmp_path / "bundle.zip", manifest, payload, b"signature")
    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("manifest.json", b' { "format_version": 1 } ')
        archive.writestr("payload.enc", payload)
        archive.writestr("signature.bin", b"signature")

    with pytest.raises(ValueError, match="missing or unsupported fields"):
        read_bundle(bundle_path)
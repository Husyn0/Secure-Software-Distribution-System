import json

import pytest

from secure_update.manifest import (
    associated_data,
    build_manifest,
    canonical_json_bytes,
    validate_manifest,
)


def _manifest():
    return build_manifest(
        update_id="update-1",
        package_name="update.zip",
        nonce=b"n" * 12,
        wrapped_key=b"wrapped",
        recipient_key_fingerprint="a" * 64,
        encrypted_payload=b"ciphertext",
    )


def test_canonical_json_and_aad_are_deterministic():
    manifest = _manifest()

    assert canonical_json_bytes(manifest) == canonical_json_bytes(
        json.loads(canonical_json_bytes(manifest))
    )
    changed_after_encryption = dict(manifest, wrapped_key="different")
    assert associated_data(manifest) == associated_data(changed_after_encryption)
    assert b"encrypted_payload_sha256" not in associated_data(manifest)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("format_version", 2),
        ("encryption", "AES-128-CBC"),
        ("package_name", "../update.zip"),
    ],
)
def test_manifest_rejects_unsupported_or_unsafe_values(field, value):
    manifest = _manifest()
    manifest[field] = value

    with pytest.raises(ValueError):
        validate_manifest(manifest)

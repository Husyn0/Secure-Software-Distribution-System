import hashlib
import zipfile

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from secure_update.bundle import read_bundle, write_bundle
from secure_update.client import receive_update
from secure_update.manifest import canonical_json_bytes
from secure_update.publisher import publish_update
from secure_update.signatures import sign

# The following tests are end-to-end tests that verify the entire update process, including publishing, verifying, decrypting, and staging updates. 
# They ensure that the system behaves correctly under various scenarios, including tampering with the payload or manifest, using untrusted publishers, and using incorrect recipient keys.
def _create_archive(path):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("app.txt", "example update contents")
    return path.read_bytes()

# Helper function to publish an update and return the bundle path, recipient key, publisher key, and expected archive contents.
def _published_update(tmp_path, key_factory):
    recipient_key = key_factory()
    publisher_key = key_factory()
    archive_path = tmp_path / "sample-app-1.0.1.zip"
    expected_archive = _create_archive(archive_path)
    bundle_path = publish_update(
        archive_path,
        recipient_key.public_key(),
        publisher_key,
        tmp_path / "update_bundle.zip",
        update_id="sample-app-1.0.1",
    )
    return bundle_path, recipient_key, publisher_key, expected_archive

# Helper function to replace the contents of a bundle with a modified manifest, payload, and signature. 
# This is used to simulate tampering with the bundle for testing purposes.
def _replace_bundle(tmp_path, manifest, payload, signature):
    return write_bundle(tmp_path / "modified_bundle.zip", manifest, payload, signature)

# Test that a valid update can be published, verified, decrypted, and staged correctly.
def test_publish_verify_decrypt_and_stage(tmp_path, key_factory):
    bundle, recipient, publisher, expected_archive = _published_update(tmp_path, key_factory)

    staged = receive_update(
        bundle, publisher.public_key(), recipient, tmp_path / "staging"
    )

    assert staged.name == "sample-app-1.0.1.zip"
    assert staged.read_bytes() == expected_archive

# Test that a modified payload is rejected before decryption, ensuring that tampering with the payload is detected and prevented.
def test_modified_payload_rejected_before_decryption(tmp_path, key_factory):
    bundle, recipient, publisher, _ = _published_update(tmp_path, key_factory)
    manifest, payload, signature, _ = read_bundle(bundle)
    changed = payload[:-1] + bytes([payload[-1] ^ 1])
    tampered_bundle = _replace_bundle(tmp_path, manifest, changed, signature)

    with pytest.raises(ValueError, match="payload digest"):
        receive_update(
            tampered_bundle,
            publisher.public_key(),
            recipient,
            tmp_path / "staging",
        )
    assert not (tmp_path / "staging").exists()

# Test that a modified manifest or an untrusted publisher is rejected, ensuring that only updates from trusted publishers with valid manifests are accepted.
def test_modified_manifest_and_untrusted_publisher_are_rejected(tmp_path, key_factory):
    bundle, recipient, publisher, _ = _published_update(tmp_path, key_factory)
    manifest, payload, signature, _ = read_bundle(bundle)
    manifest["update_id"] = "forged-update"
    tampered_bundle = _replace_bundle(tmp_path, manifest, payload, signature)

    with pytest.raises(InvalidSignature):
        receive_update(
            tampered_bundle,
            publisher.public_key(),
            recipient,
            tmp_path / "manifest-staging",
        )
    assert not (tmp_path / "manifest-staging").exists()

    with pytest.raises(InvalidSignature):
        receive_update(
            bundle,
            key_factory().public_key(),
            recipient,
            tmp_path / "untrusted-staging",
        )
    assert not (tmp_path / "untrusted-staging").exists()

# Test that using the wrong recipient key is rejected, ensuring that updates can only be decrypted by the intended recipient.
def test_wrong_recipient_key_is_rejected(tmp_path, key_factory):
    bundle, _, publisher, _ = _published_update(tmp_path, key_factory)

    with pytest.raises(ValueError, match="different recipient key"):
        receive_update(
            bundle,
            publisher.public_key(),
            key_factory(),
            tmp_path / "staging",
        )
    assert not (tmp_path / "staging").exists()

# Test that a valid signature still requires GCM authentication, ensuring that even if the signature is valid, tampering with the payload will result in a failure during decryption due to GCM authentication failure.
def test_valid_signature_still_requires_gcm_authentication(tmp_path, key_factory):
    bundle, recipient, publisher, _ = _published_update(tmp_path, key_factory)
    manifest, payload, _, _ = read_bundle(bundle)
    modified_payload = payload[:-1] + bytes([payload[-1] ^ 1])
    manifest["encrypted_payload_sha256"] = hashlib.sha256(modified_payload).hexdigest()
    signature = sign(canonical_json_bytes(manifest), publisher)
    modified_bundle = _replace_bundle(
        tmp_path,
        manifest,
        modified_payload,
        signature,
    )

    with pytest.raises(InvalidTag):
        receive_update(
            modified_bundle,
            publisher.public_key(),
            recipient,
            tmp_path / "staging",
        )
    assert not (tmp_path / "staging").exists()
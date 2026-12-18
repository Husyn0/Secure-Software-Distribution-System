import pytest

from secure_update.fingerprints import public_key_fingerprint
from secure_update.keys import generate_rsa_key_pair
from secure_update.manifest import build_manifest


@pytest.fixture(scope="session")
def key_factory():
    def create():
        return generate_rsa_key_pair(2048)

    return create


@pytest.fixture
def key_pair(key_factory):
    return key_factory()


def create_test_manifest(recipient_public_key, payload=b"encrypted payload"):
    return build_manifest(
        update_id="test-update-1",
        package_name="test-update.zip",
        nonce=b"n" * 12,
        wrapped_key=b"wrapped-key",
        recipient_key_fingerprint=public_key_fingerprint(recipient_public_key),
        encrypted_payload=payload,
    )

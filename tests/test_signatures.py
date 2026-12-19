import pytest
from cryptography.exceptions import InvalidSignature

from secure_update.signatures import sign, verify

# Test that signing and verifying a message works correctly
def test_sign_and_verify_manifest(key_pair):
    message = b'{"format_version":1}'
    signature = sign(message, key_pair)

    assert verify(message, signature, key_pair.public_key()) is None

# Test that signatures are rejected when the message is tampered with or when an untrusted key is used
def test_signature_rejects_tampering_and_untrusted_key(key_pair, key_factory):
    signature = sign(b"original", key_pair)

    with pytest.raises(InvalidSignature):
        verify(b"modified", signature, key_pair.public_key())
    with pytest.raises(InvalidSignature):
        verify(b"original", signature, key_factory().public_key())
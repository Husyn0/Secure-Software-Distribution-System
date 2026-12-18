import pytest

from secure_update.key_wrap import unwrap_key, wrap_key


def test_wrap_and_unwrap_aes_key(key_factory):
    key_pair = key_factory()
    aes_key = b"a" * 32
    wrapped = wrap_key(key_pair.public_key(), aes_key)

    assert unwrap_key(key_pair, wrapped) == aes_key


def test_unwrap_rejects_wrong_recipient(key_factory):
    recipient = key_factory()
    unrelated = key_factory()
    wrapped = wrap_key(recipient.public_key(), b"a" * 32)

    with pytest.raises(ValueError):
        unwrap_key(unrelated, wrapped)
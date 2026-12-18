import stat

import pytest

from secure_update.keys import (
    generate_rsa_key_pair,
    load_private_key,
    load_public_key,
    save_key_pair,
)


def test_private_key_is_encrypted_and_saved_restrictively(tmp_path):
    key = generate_rsa_key_pair(2048)
    private_path, public_path = save_key_pair(
        key,
        tmp_path / "keys",
        "private.pem",
        "public.pem",
        b"test passphrase",
    )

    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    with pytest.raises(ValueError):
        load_private_key(private_path, b"wrong passphrase")
    assert load_private_key(private_path, b"test passphrase").public_key().public_numbers() == (
        key.public_key().public_numbers()
    )
    assert load_public_key(public_path).public_numbers() == key.public_key().public_numbers()


def test_key_save_does_not_overwrite_existing_private_key(tmp_path):
    first_key = generate_rsa_key_pair(2048)
    second_key = generate_rsa_key_pair(2048)
    private_path, _ = save_key_pair(
        first_key, tmp_path, "private.pem", "public.pem", b"passphrase"
    )

    with pytest.raises(FileExistsError):
        save_key_pair(
            second_key, tmp_path, "private.pem", "other_public.pem", b"passphrase"
        )
    assert load_private_key(private_path, b"passphrase").public_key().public_numbers() == (
        first_key.public_key().public_numbers()
    )


def test_key_generation_rejects_rsa_below_supported_minimum():
    with pytest.raises(ValueError, match="2048 or 3072"):
        generate_rsa_key_pair(1024)

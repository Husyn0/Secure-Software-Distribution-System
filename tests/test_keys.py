import stat

import pytest

from secure_update.keys import (
    generate_rsa_key_pair,
    load_private_key,
    load_public_key,
    save_key_pair,
)

# Test that a generated RSA key pair can be saved to disk with the private key encrypted and file permissions set restrictively,
# and that loading the private key with the correct passphrase works while using the wrong passphrase raises a ValueError.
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

# Test that attempting to save a new key pair to a path where a private key already exists raises a FileExistsError,
# and that the existing private key remains unchanged and can still be loaded with the correct passphrase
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

# Test that generating an RSA key pair with a size below the supported minimum raises a ValueError,
# ensuring that only key sizes of 2048 or 3072 bits are allowed for security reasons.
def test_key_generation_rejects_rsa_below_supported_minimum():
    with pytest.raises(ValueError, match="2048 or 3072"):
        generate_rsa_key_pair(1024)

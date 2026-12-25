"""Adapters that connect the desktop interface to existing update workflows."""

from pathlib import Path

from .client import receive_update
from .fingerprints import public_key_fingerprint
from .keys import generate_and_save_keys, load_private_key, load_public_key
from .publisher import publish_update


_KEY_FILENAMES = (
    "recipient_private.pem",
    "recipient_public.pem",
    "publisher_signing_private.pem",
    "publisher_signing_public.pem",
)


def _encode_passphrase(passphrase: str) -> bytes:
    if not passphrase:
        raise ValueError("Passphrase must not be empty")
    return passphrase.encode("utf-8")


def generate_keys(
    output_directory: str | Path, passphrase: str, confirmation: str
) -> dict[str, tuple[Path, Path]]:
    password = _encode_passphrase(passphrase)
    if password != _encode_passphrase(confirmation):
        raise ValueError("Passphrases do not match")

    directory = Path(output_directory)
    existing_files = [directory / name for name in _KEY_FILENAMES if (directory / name).exists()]
    if existing_files:
        names = ", ".join(path.name for path in existing_files)
        raise FileExistsError(f"Key files already exist: {names}. Select another directory.")
    return generate_and_save_keys(directory, password)


def public_key_fingerprint_from_file(public_key_path: str | Path) -> str:
    return public_key_fingerprint(load_public_key(public_key_path))


def publish_from_files(
    input_path: str | Path,
    recipient_public_key_path: str | Path,
    signing_private_key_path: str | Path,
    passphrase: str,
    output_path: str | Path,
    update_id: str | None = None,
) -> Path:
    password = _encode_passphrase(passphrase)
    recipient_public_key = load_public_key(recipient_public_key_path)
    signing_private_key = load_private_key(signing_private_key_path, password)
    return publish_update(
        input_path,
        recipient_public_key,
        signing_private_key,
        output_path,
        update_id,
    )


def receive_from_files(
    bundle_path: str | Path,
    publisher_public_key_path: str | Path,
    recipient_private_key_path: str | Path,
    passphrase: str,
    output_directory: str | Path,
) -> Path:
    password = _encode_passphrase(passphrase)
    publisher_public_key = load_public_key(publisher_public_key_path)
    recipient_private_key = load_private_key(recipient_private_key_path, password)
    return receive_update(
        bundle_path,
        publisher_public_key,
        recipient_private_key,
        output_directory,
    )

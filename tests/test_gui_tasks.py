import zipfile

import pytest

from secure_update import gui_tasks
from secure_update.fingerprints import public_key_fingerprint
from secure_update.keys import serialize_private_key, serialize_public_key


def _write_key_files(tmp_path, recipient_key, publisher_key, password):
    recipient_public = tmp_path / "recipient_public.pem"
    recipient_private = tmp_path / "recipient_private.pem"
    publisher_public = tmp_path / "publisher_public.pem"
    publisher_private = tmp_path / "publisher_private.pem"
    recipient_public.write_bytes(serialize_public_key(recipient_key.public_key()))
    recipient_private.write_bytes(serialize_private_key(recipient_key, password))
    publisher_public.write_bytes(serialize_public_key(publisher_key.public_key()))
    publisher_private.write_bytes(serialize_private_key(publisher_key, password))
    return recipient_public, recipient_private, publisher_public, publisher_private


def test_generate_keys_requires_matching_nonempty_passphrases(tmp_path):
    with pytest.raises(ValueError, match="must not be empty"):
        gui_tasks.generate_keys(tmp_path / "empty", "", "")
    with pytest.raises(ValueError, match="do not match"):
        gui_tasks.generate_keys(tmp_path / "mismatch", "first", "second")


def test_generate_keys_refuses_existing_key_files(tmp_path, monkeypatch):
    output = tmp_path / "keys"
    output.mkdir()
    existing_key = output / "recipient_private.pem"
    existing_key.write_text("keep this file")
    generator_called = False

    def unexpected_generation(*args):
        nonlocal generator_called
        generator_called = True

    monkeypatch.setattr(gui_tasks, "generate_and_save_keys", unexpected_generation)

    with pytest.raises(FileExistsError, match="already exist"):
        gui_tasks.generate_keys(output, "passphrase", "passphrase")

    assert existing_key.read_text() == "keep this file"
    assert not generator_called


def test_fingerprint_adapter_uses_existing_public_key_fingerprint(tmp_path, key_pair):
    key_path = tmp_path / "publisher.pem"
    key_path.write_bytes(serialize_public_key(key_pair.public_key()))

    assert gui_tasks.public_key_fingerprint_from_file(key_path) == (
        public_key_fingerprint(key_pair.public_key())
    )


def test_publish_and_receive_adapters_round_trip(tmp_path, key_factory):
    password = b"adapter test passphrase"
    recipient_key = key_factory()
    publisher_key = key_factory()
    recipient_public, recipient_private, publisher_public, publisher_private = (
        _write_key_files(tmp_path, recipient_key, publisher_key, password)
    )
    archive_path = tmp_path / "update.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("app.txt", "GUI adapter update")

    bundle_path = gui_tasks.publish_from_files(
        archive_path,
        recipient_public,
        publisher_private,
        password.decode(),
        tmp_path / "bundle.zip",
        "gui-adapter-update",
    )
    staged_path = gui_tasks.receive_from_files(
        bundle_path,
        publisher_public,
        recipient_private,
        password.decode(),
        tmp_path / "staging",
    )

    assert bundle_path.is_file()
    assert staged_path.read_bytes() == archive_path.read_bytes()


def test_private_key_adapters_reject_wrong_passphrase(tmp_path, key_pair):
    key_path = tmp_path / "private.pem"
    public_key_path = tmp_path / "public.pem"
    key_path.write_bytes(serialize_private_key(key_pair, b"correct passphrase"))
    public_key_path.write_bytes(serialize_public_key(key_pair.public_key()))

    with pytest.raises(ValueError):
        gui_tasks.publish_from_files(
            tmp_path / "missing.zip",
            public_key_path,
            key_path,
            "wrong passphrase",
            tmp_path / "bundle.zip",
        )

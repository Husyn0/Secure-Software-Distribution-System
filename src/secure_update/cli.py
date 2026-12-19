"""Command-line interface for secure update publication and receipt."""

import argparse
import getpass
import sys
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

from .client import receive_update
from .fingerprints import public_key_fingerprint
from .keys import generate_and_save_keys, load_private_key, load_public_key
from .publisher import publish_update


def _password(prompt: str) -> bytes:
    value = getpass.getpass(prompt)
    if not value:
        raise ValueError("Passphrase must not be empty")
    return value.encode("utf-8")


def _confirm_password() -> bytes:
    password = _password("New private-key passphrase: ")
    confirmation = _password("Confirm passphrase: ")
    if password != confirmation:
        raise ValueError("Passphrases do not match")
    return password

# Build the command-line parser
def build_parser() -> argparse.ArgumentParser:
    # Create the top-level parser with program name and description
    parser = argparse.ArgumentParser(
        prog="secure-update",
        description="Publish and verify encrypted software update bundles.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="Generate recipient and publisher RSA keys")
    keygen.add_argument("--out", type=Path, default=Path("keys"))

    fingerprint = commands.add_parser("fingerprint", help="Show a public-key fingerprint")
    fingerprint.add_argument("--key", type=Path, required=True)

    publish = commands.add_parser("publish", help="Encrypt, sign, and bundle an update archive")
    publish.add_argument("--input", type=Path, required=True)
    publish.add_argument("--recipient-public-key", type=Path, required=True)
    publish.add_argument("--signing-private-key", type=Path, required=True)
    publish.add_argument("--output", type=Path, required=True)
    publish.add_argument("--update-id")

    receive = commands.add_parser("receive", help="Verify and decrypt an update into staging")
    receive.add_argument("--bundle", type=Path, required=True)
    receive.add_argument("--publisher-public-key", type=Path, required=True)
    receive.add_argument("--recipient-private-key", type=Path, required=True)
    receive.add_argument("--output", type=Path, required=True)
    return parser

# Main entry point for the command-line interface
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            keys = generate_and_save_keys(args.out, _confirm_password())
            print(f"Recipient private key: {keys['recipient'][0]}")
            print(f"Recipient public key: {keys['recipient'][1]}")
            print(f"Publisher signing private key: {keys['publisher'][0]}")
            print(f"Publisher signing public key: {keys['publisher'][1]}")
            print(
                "Publisher public-key fingerprint: "
                f"{public_key_fingerprint(load_public_key(keys['publisher'][1]))}"
            )
        elif args.command == "fingerprint":
            print(public_key_fingerprint(load_public_key(args.key)))
        elif args.command == "publish":
            recipient_key = load_public_key(args.recipient_public_key)
            signing_key = load_private_key(
                args.signing_private_key, _password("Publisher private-key passphrase: ")
            )
            bundle = publish_update(
                args.input, recipient_key, signing_key, args.output, args.update_id
            )
            print(f"Published update bundle: {bundle}")
        elif args.command == "receive":
            publisher_key = load_public_key(args.publisher_public_key)
            recipient_key = load_private_key(
                args.recipient_private_key, _password("Recipient private-key passphrase: ")
            )
            staged = receive_update(
                args.bundle, publisher_key, recipient_key, args.output
            )
            print(f"Signature verified; update staged at: {staged}")
        return 0
    except (OSError, ValueError, InvalidSignature, InvalidTag, zipfile.BadZipFile) as error:
        print(f"secure-update: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
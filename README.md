# Secure Software Update Distribution System

A Python coursework prototype for protecting software update archives with
AES-256-GCM, recipient-specific RSA-OAEP key wrapping, and publisher RSA-PSS
signatures. The recipient verifies the publisher and signed payload digest
before recovering the AES key or decrypting anything. Received ZIP archives
are staged, never extracted or executed.

## Setup

```bash
python3 -m venv .venv
```
```bash
source .venv/bin/activate
```
```bash
python -m pip install -r requirements.txt
```

The project uses a `src/` layout. Set `PYTHONPATH=src` when invoking the CLI or
tests from the repository root.

## Desktop GUI

The Tkinter interface provides Keys, Publisher, and Recipient tabs while using
the same cryptographic workflows as the CLI. Launch it from the repository
root:

```bash
PYTHONPATH=src python -m secure_update.gui
```

Tkinter is part of the Python standard library. On Ubuntu, if it is missing,
install the operating-system package `python3-tk`. The GUI keeps private
passphrases masked and out of its activity log; received updates are staged
only and are never extracted or executed.

## Quick start

Create separate RSA-3072 key pairs for the recipient's key transport and the
publisher's signing identity. The CLI prompts for a passphrase; private keys
are saved as encrypted PEM files with owner-only permissions.

```bash
PYTHONPATH=src python -m secure_update.cli keygen --out keys/
PYTHONPATH=src python -m secure_update.cli fingerprint \
  --key keys/publisher_signing_public.pem
```

Share the publisher public-key fingerprint with recipients through a trusted,
independent channel. The publisher public key must itself be distributed and
authenticated independently of the update bundle.

Supply a ZIP update archive and publish a bundle:

```bash
python -m zipfile -c examples/sample_update.zip examples/sample_update/
PYTHONPATH=src python -m secure_update.cli publish \
  --input examples/sample_update.zip \
  --recipient-public-key keys/recipient_public.pem \
  --signing-private-key keys/publisher_signing_private.pem \
  --output output/update_bundle.zip
```

On the recipient, verify and decrypt to a staging directory:

```bash
PYTHONPATH=src python -m secure_update.cli receive \
  --bundle output/update_bundle.zip \
  --publisher-public-key keys/publisher_signing_public.pem \
  --recipient-private-key keys/recipient_private.pem \
  --output output/verified/
```

Successful receipt writes the decrypted ZIP archive into the staging directory.
The application does not install, extract, or run its contents.

## Cryptographic and bundle format

Each update uses a fresh 32-byte AES key and 12-byte nonce with AES-GCM. The
AES key is wrapped with the recipient's RSA-OAEP/SHA-256 public key. The
publisher signs canonical UTF-8 JSON for `manifest.json` using RSA-PSS/SHA-256
and `PSS.MAX_LENGTH`; this manifest includes the encrypted-payload SHA-256,
wrapped key, nonce, update metadata, and recipient public-key fingerprint.
AES-GCM associated data is canonical JSON containing the format version,
update ID, package name, and algorithm identifiers.

The bundle is a ZIP containing exactly `manifest.json`, `payload.enc`, and
`signature.bin`. Public-key fingerprints are SHA-256 over DER-encoded
SubjectPublicKeyInfo. Verification uses the locally trusted publisher public
key, verifies the signature and payload digest, checks the recipient-key
fingerprint, and only then unwraps and decrypts.

## Tests

```bash
PYTHONPATH=src .venv/bin/python -m pytest
```

The tests cover successful primitive and end-to-end flows, ciphertext and
manifest tampering, untrusted publisher keys, wrong recipient keys, and
malformed bundles.

## Security scope

This is an educational prototype, not a production updater. Protect and back
up private keys, distribute the publisher verification key out of band, and
never put private keys or passphrases in a bundle or source control. The
prototype does not provide key revocation, rollback protection, secure
installation, or production key lifecycle management.
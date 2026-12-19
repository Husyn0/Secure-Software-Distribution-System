# Using the Secure Update Prototype

Run commands from the repository root. The CLI uses the `src/` layout, so
prefix CLI and test commands with `PYTHONPATH=src`.

## 1. Set up Python

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## 2. Generate keys

Generate separate recipient-encryption and publisher-signing RSA-3072 key
pairs. The CLI asks for a passphrase to encrypt the private-key PEM files.
Use a new output directory so existing key files are not overwritten:

```bash
PYTHONPATH=src python -m secure_update.cli keygen --out keys/demo/
```

The directory contains:

```text
keys/demo/
├── recipient_private.pem
├── recipient_public.pem
├── publisher_signing_private.pem
└── publisher_signing_public.pem
```

Keep each private key secret and with its owner. Give the publisher public key
to recipients through a trusted, independent channel. Never distribute a
private key or passphrase with an update.

Display the publisher public-key fingerprint and compare it with the value
communicated through that trusted channel:

```bash
PYTHONPATH=src python -m secure_update.cli fingerprint \
  --key keys/demo/publisher_signing_public.pem
```

## 3. Create and publish an update

The publisher input must be a ZIP archive. Create a small example archive:

```bash
python -m zipfile -c examples/sample_update.zip examples/sample_update/
```

Publish it for the intended recipient. The command prompts for the publisher
private-key passphrase:

```bash
PYTHONPATH=src python -m secure_update.cli publish \
  --input examples/sample_update.zip \
  --recipient-public-key keys/demo/recipient_public.pem \
  --signing-private-key keys/demo/publisher_signing_private.pem \
  --output output/update_bundle.zip \
  --update-id sample-update-1
```

The output is a bundle containing `manifest.json`, `payload.enc`, and
`signature.bin`. Distribute the bundle through any desired channel; security
still depends on the recipient verifying it locally.

## 4. Verify and stage the update

On the recipient, supply the independently trusted publisher public key and
the recipient's private key. The command prompts for the recipient private
key's passphrase:

```bash
PYTHONPATH=src python -m secure_update.cli receive \
  --bundle output/update_bundle.zip \
  --publisher-public-key keys/demo/publisher_signing_public.pem \
  --recipient-private-key keys/demo/recipient_private.pem \
  --output output/verified/
```

On success, the decrypted ZIP is written to
`output/verified/sample_update.zip`. This is only a staging result: inspect
it separately. The prototype does not extract, install, or execute it.

## 5. Run tests

```bash
PYTHONPATH=src python -m pytest
```

The tests cover successful publish/receive, payload and manifest tampering,
untrusted publisher keys, wrong recipient keys, AES-GCM authentication
failures, and malformed bundles.

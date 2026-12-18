# Secure Software Update Distribution System
## Technical Design and Implementation Guide

**Project type:** Hybrid cryptography application  
**Recommended implementation:** Python command-line application  
**Primary objective:** Protect software update packages using symmetric encryption, asymmetric key protection, and publisher authentication.

---

## 1. Project scope

Build a small prototype with two logical roles:

- **Publisher:** prepares an update package, encrypts it, protects its AES key for the intended recipient, and signs the resulting update bundle.
- **Update client:** verifies the publisher's signature, recovers the AES key, decrypts the package, checks authenticated integrity, and writes the verified update into a staging directory.

A GitHub Release can be used as an untrusted distribution location. The application must perform its own cryptographic verification after downloading the bundle.

The prototype focuses on cryptographic implementation, integration, and testing. It is not a production auto-updater or a complete CI/CD platform.

## 2. Cryptographic design

Use **separate RSA key pairs** for key wrapping and signing.

| Key | Purpose |
|---|---|
| Recipient RSA-OAEP public key | Wraps the randomly generated AES key |
| Recipient RSA-OAEP private key | Recovers the AES key |
| Publisher RSA-PSS private key | Signs the update bundle |
| Publisher RSA-PSS public key | Verifies the publisher's signature |
| AES-256 key | Encrypts and decrypts the update archive |

For the prototype, use RSA-3072 with public exponent 65537. Use SHA-256 with both RSA-OAEP and RSA-PSS. RSA-2048 is an acceptable alternative if implementation constraints require it.

**Trust assumption:** The recipient must obtain the publisher's verification public key independently and trust it—for example, by installing it in advance or checking its fingerprint through a trusted channel. Do not trust a public key merely because it arrived inside the update bundle.

### AES-256-GCM

For every update:
1. Generate a fresh random 32-byte AES key.
2. Generate a fresh 12-byte nonce.
3. Encrypt the update archive using AES-256-GCM.
4. Store the nonce and ciphertext/authentication tag in the bundle.
5. Never reuse a nonce with the same AES key.

AES-GCM provides confidentiality and authenticated encryption. Decryption fails if the ciphertext, nonce, tag, or associated authenticated data is invalid. Python's `cryptography` `AESGCM` API appends the authentication tag to its ciphertext output.

### RSA-OAEP

Use RSA-OAEP to encrypt (wrap) the 32-byte AES key with the recipient's public key. Configure OAEP with MGF1-SHA256 and SHA-256. The recipient uses the matching private key and identical parameters to recover the AES key. RSA does not encrypt the update archive itself.

### RSA-PSS

The publisher signs the completed update manifest using its RSA-PSS private key, with MGF1-SHA256, SHA-256, and `PSS.MAX_LENGTH` salt length. The recipient verifies the signature with the publisher public key **before attempting decryption**.

RSA-PSS authenticates the publisher and detects changes to the signed bundle. AES-GCM separately authenticates the encrypted content during decryption.

## 3. System architecture and workflow

### Publisher

1. Read the selected update archive (for example, a ZIP containing a small sample application).
2. Load the recipient's RSA-OAEP public key.
3. Generate a fresh AES-256 key and 12-byte nonce.
4. Encrypt the archive using AES-GCM.
5. Wrap the AES key using RSA-OAEP.
6. Build a manifest containing the update ID, package name, format version, algorithm identifiers, nonce, wrapped AES key, recipient-key fingerprint, and encrypted-payload digest.
7. Sign the canonical manifest using the publisher's RSA-PSS private key.
8. Package the manifest, encrypted payload, and signature into one distributable bundle.

### Recipient

1. Parse the received bundle.
2. Load the publisher verification public key from a trusted local location.
3. Recompute the encrypted-payload digest and verify the RSA-PSS signature.
4. Check the recipient-key fingerprint and supported format/algorithms.
5. Load the recipient's RSA-OAEP private key and recover the AES key.
6. Decrypt the update using AES-GCM and the matching nonce/AAD.
7. Reject the update if authentication fails.
8. Write the recovered archive to a staging directory for inspection.

Do not automatically execute or install the received update in this coursework prototype.

## 4. Bundle format

Use a ZIP container such as `update_bundle.zip`:

```text
update_bundle.zip
├── manifest.json
├── payload.enc
└── signature.bin
```

Example manifest structure (values are illustrative):

```json
{
  "format_version": 1,
  "update_id": "sample-app-1.0.1",
  "package_name": "sample-app-1.0.1.zip",
  "encryption": "AES-256-GCM",
  "key_wrapping": "RSA-OAEP-SHA256",
  "signature": "RSA-PSS-SHA256",
  "nonce": "<base64 nonce>",
  "wrapped_key": "<base64 RSA ciphertext>",
  "recipient_key_fingerprint": "<SHA-256 fingerprint>",
  "encrypted_payload_sha256": "<hex digest>"
}
```

### What is signed?

Define one deterministic byte sequence used identically by publisher and recipient:

1. Serialize the manifest as canonical JSON (sorted keys, fixed separators, UTF-8).
2. Calculate SHA-256 over the exact `payload.enc` bytes.
3. Include that digest in the manifest.
4. Sign the canonical manifest bytes using RSA-PSS.

The signature therefore covers the ciphertext digest and all manifest fields, including the wrapped key, nonce, algorithm identifiers, update ID, and recipient fingerprint. The recipient must recompute the ciphertext digest and compare it with the signed manifest value.

Put canonical serialization in one shared function and test it. Do not parse and reserialize metadata differently on the two sides.

### AES-GCM associated data (AAD)

Use a precisely defined canonical representation of metadata known before encryption as AAD—for example, format version, update ID, package name, and algorithm identifiers. Do not include fields that only exist after encryption, such as the wrapped key or ciphertext digest. The recipient must reconstruct exactly the same AAD before decryption. The completed manifest is protected by the RSA-PSS signature afterward.

## 5. Key storage and fingerprints

Suggested local development layout:

```text
project/
├── src/
├── tests/
├── examples/
├── keys/       # local only; never commit private keys
└── output/
```

Suggested key files:
- `recipient_private.pem`
- `recipient_public.pem`
- `publisher_signing_private.pem`
- `publisher_signing_public.pem`

For the prototype:
- Protect private-key files with filesystem permissions.
- Prefer encrypted PEM serialization with a passphrase supplied interactively; do not hard-code the passphrase.
- Never include private keys or passphrases in the update bundle or Git repository.
- Keep the publisher public key separate from the bundle.
- Display its SHA-256 fingerprint so it can be checked through a trusted, independent channel.

Calculate the fingerprint from the DER-encoded SubjectPublicKeyInfo representation and document the exact method.

## 6. Technologies

| Component | Technology | Purpose |
|---|---|---|
| Language | Python 3 | Implementation |
| Cryptography | `cryptography` | AES-GCM, RSA-OAEP, RSA-PSS, serialization |
| Bundle | ZIP | Package manifest, ciphertext, signature |
| Metadata | JSON | Update metadata |
| Hashing | SHA-256 | Payload digest and public-key fingerprint |
| Interface | `argparse` CLI | Keep effort focused on cryptography |
| Testing | `pytest` or `unittest` | Positive and negative security tests |
| Distribution demo | GitHub Releases (optional) | Demonstrate distribution separately from verification |

Set up the environment on Ubuntu:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install cryptography pytest
```

Once the prototype works, record dependencies in `requirements.txt`.

## 7. Suggested source structure

```text
SSUD-System/
├── src/
│   └── secure_update/
│       ├── __init__.py
│       ├── keys.py           # RSA key generation/loading/serialization
│       ├── fingerprints.py  # Public-key fingerprint
│       ├── encryption.py    # AES-256-GCM
│       ├── key_wrap.py       # RSA-OAEP
│       ├── signatures.py     # RSA-PSS
│       ├── manifest.py       # Canonical JSON and AAD
│       ├── bundle.py         # ZIP bundle creation/parsing
│       ├── publisher.py      # Publisher workflow
│       ├── client.py         # Recipient workflow
│       └── cli.py            # CLI commands
├── tests/
│   ├── test_encryption.py
│   ├── test_key_wrap.py
│   ├── test_signatures.py
│   ├── test_bundle.py
│   └── test_end_to_end.py
├── examples/
├── keys/                     # ignored by Git
├── output/                   # ignored by Git
├── .gitignore
├── requirements.txt
└── README.md
```

Keep each cryptographic operation in a small independently tested function. Publisher and client modules should orchestrate these functions rather than duplicate cryptographic code.

## 8. Proposed CLI

Example command design:

```bash
# Generate recipient encryption keys and publisher signing keys
python -m secure_update.cli keygen --out keys/

# Display a publisher public-key fingerprint
python -m secure_update.cli fingerprint --key keys/publisher_signing_public.pem

# Encrypt, wrap the AES key, sign, and create the bundle
python -m secure_update.cli publish   --input examples/sample_update.zip   --recipient-public-key keys/recipient_public.pem   --signing-private-key keys/publisher_signing_private.pem   --output output/update_bundle.zip

# Verify, decrypt, and stage the update
python -m secure_update.cli receive   --bundle output/update_bundle.zip   --publisher-public-key keys/publisher_signing_public.pem   --recipient-private-key keys/recipient_private.pem   --output output/verified/
```

These are proposed commands and arguments; implement them as the project develops.

## 9. Testing plan

| Test | Expected result |
|---|---|
| Valid bundle, correct recipient private key and trusted publisher public key | Signature verifies, AES key unwraps, decryption succeeds |
| Modify one byte in `payload.enc` | Digest/signature check fails; reject |
| Modify a manifest field | Signature verification fails; reject |
| Replace signature with random bytes | Signature verification fails; reject |
| Verify using an unrelated publisher public key | Signature verification fails; reject |
| Use an unrelated recipient private key | RSA-OAEP key recovery fails; reject |
| Modify nonce or wrapped key | Signature verification fails; reject |
| Corrupt ciphertext/tag in a unit test that directly exercises AES-GCM | AES-GCM authentication fails |
| Unsupported format or algorithm identifier | Reject safely |
| Bundle targets a different recipient key | Recipient-key fingerprint check fails |

Capture terminal output for:
1. Successful publication.
2. Successful verification and decryption.
3. Rejection after ciphertext modification.
4. Rejection with an untrusted publisher key.
5. Rejection with the wrong recipient private key.

Keep the failure cases distinct: signature verification and AES-GCM authentication are separate checks.

## 10. Development milestones

### Milestone 1 — Cryptographic primitives
- Create the Python environment.
- Generate and serialize the two RSA key pairs.
- Implement and test AES-GCM encryption/decryption.
- Implement and test RSA-OAEP wrapping/unwrapping.
- Implement and test RSA-PSS signing/verification.

### Milestone 2 — Bundle construction
- Define manifest fields, canonical JSON, and AAD.
- Encrypt a sample ZIP archive.
- Wrap the AES key.
- Calculate the encrypted-payload digest.
- Sign the completed manifest.
- Create the ZIP bundle.

### Milestone 3 — Recipient client
- Parse the bundle safely.
- Recompute the payload digest.
- Verify the publisher signature before decryption.
- Check the recipient-key fingerprint.
- Unwrap the AES key and decrypt the payload.
- Write the verified archive to a staging directory.

### Milestone 4 — Testing and demonstration
- Run positive and negative tests.
- Capture terminal output for the report and presentation.
- Document key management, trust assumptions, and limitations.
- Optionally upload a sample bundle to a GitHub Release, download it, and verify it locally.

## 11. Security considerations and limitations

1. **Publisher-key trust:** The publisher public key must be trusted independently. A key downloaded from the same untrusted location as the update is not sufficient by itself.
2. **Separate keys:** Use different RSA key pairs for OAEP key transport and PSS signatures.
3. **Fresh AES material:** Generate a new random AES key and nonce for every update.
4. **Verify before decrypting:** Verify the signature and signed ciphertext digest before key recovery and decryption.
5. **No automatic execution:** Do not execute the received package as part of verification.
6. **Rollback protection:** A valid old update can still have a valid signature. A future extension can store the highest accepted version locally and reject older versions. Production rollback protection must also protect that local state against tampering.
7. **Recipient model:** RSA-OAEP encryption to one recipient means only that recipient's private key can recover the AES key. Supporting multiple recipients requires wrapping the same AES key separately for each authorized recipient or adopting another key-management design.
8. **Transport is not the security boundary:** GitHub or HTTPS may protect transport, but the application must still verify the signed bundle independently.

This is an educational prototype, not a production secure-update framework. Production systems need stronger key lifecycle management, revocation, recovery, rollback resistance, secure installation, and operational controls.

## 12. Official references

- Python `cryptography`: https://cryptography.io/en/latest/
- RSA: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/
- AES-GCM: https://cryptography.io/en/latest/hazmat/primitives/aead/
- Key serialization: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/
- Python `zipfile`: https://docs.python.org/3/library/zipfile.html
- Python `argparse`: https://docs.python.org/3/library/argparse.html
- Pytest: https://docs.pytest.org/

## 13. Definition of completion

The first complete version is ready when:
- Publisher and recipient RSA keys can be generated and loaded.
- An update archive can be encrypted using AES-256-GCM.
- The AES key can be wrapped and recovered using RSA-OAEP.
- The publisher can sign the completed bundle using RSA-PSS.
- The recipient verifies the publisher signature before decrypting.
- A valid update is recovered into a staging directory.
- Tampered bundles, invalid signatures, and wrong keys are rejected.
- The project includes source code, setup/run instructions, tests, a report, and a demonstration.

**Core demonstration:** The publisher encrypts and signs an update. The recipient verifies the publisher, recovers the AES key, and decrypts the update. If an attacker modifies the bundle or substitutes an untrusted publisher key, the client rejects it.

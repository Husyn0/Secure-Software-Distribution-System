# Secure Update Workflow

This prototype has two roles:

- **Publisher:** encrypts a ZIP update, protects its AES key for one recipient,
  signs the update metadata, and creates a distributable bundle.
- **Recipient:** verifies the publisher and bundle, decrypts the update, and
  places the recovered ZIP in a staging directory. The recipient does not
  install, extract, or run the update.

## Publishing

1. The publisher selects a ZIP archive and loads the recipient's RSA public
   key and the publisher's RSA signing private key.
2. The application generates a new 256-bit AES key and 12-byte nonce for this
   update.
3. AES-256-GCM encrypts the archive. Canonical metadata (format version,
   update ID, package name, and algorithm identifiers) is authenticated as
   associated data.
4. RSA-OAEP with SHA-256 wraps the AES key for the intended recipient. The
   archive itself is encrypted with AES, not RSA.
5. The manifest records the update metadata, nonce, wrapped AES key,
   recipient-key fingerprint, and SHA-256 digest of the encrypted payload.
6. The publisher signs the canonical UTF-8 JSON manifest with RSA-PSS and
   SHA-256. The signature therefore covers the payload digest and all
   manifest fields.
7. The manifest, encrypted payload, and signature are written into one ZIP
   bundle.

## Receiving

1. The recipient opens the bundle and the locally trusted publisher public
   key. The public key must have been obtained and trusted independently of
   the bundle.
2. The application checks the bundle structure and manifest, then verifies
   the publisher's RSA-PSS signature.
3. It recomputes the encrypted-payload digest and compares it with the
   signed manifest. Any mismatch rejects the bundle.
4. It checks that the bundle names the recipient's key, then uses that
   recipient's RSA private key to unwrap the AES key.
5. AES-256-GCM decrypts the payload using the nonce and the same canonical
   associated data. Authentication failure rejects the update.
6. Only after these checks succeed is the decrypted ZIP written to the
   requested staging directory. Existing files are not overwritten.

## Bundle contents

```text
update_bundle.zip
├── manifest.json
├── payload.enc
└── signature.bin
```

The bundle is a transport container, not a source of trust. In particular,
the recipient must not trust a publisher key merely because it was included
with a bundle. The prototype also does not provide rollback protection,
revocation, secure installation, or production key lifecycle management.

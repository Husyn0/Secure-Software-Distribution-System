"""Manifest serialization, validation, and AES-GCM associated data."""

import base64
import binascii
import hashlib
import json
import re
from typing import Any


FORMAT_VERSION = 1
ENCRYPTION = "AES-256-GCM"
KEY_WRAPPING = "RSA-OAEP-SHA256"
SIGNATURE = "RSA-PSS-SHA256"
# The manifest is a JSON object with the following fields:
_MANIFEST_FIELDS = {
    "format_version",
    "update_id",
    "package_name",
    "encryption",
    "key_wrapping",
    "signature",
    "nonce",
    "wrapped_key",
    "recipient_key_fingerprint",
    "encrypted_payload_sha256",
}
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")

# The manifest is a JSON object with the following fields:
def canonical_json_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

# The associated data for AES-GCM is the canonical JSON serialization of the manifest fields that are not encrypted.
def associated_data(manifest: dict[str, Any]) -> bytes:
    fields = {
        "format_version": manifest["format_version"],
        "update_id": manifest["update_id"],
        "package_name": manifest["package_name"],
        "encryption": manifest["encryption"],
        "key_wrapping": manifest["key_wrapping"],
        "signature": manifest["signature"],
    }
    return canonical_json_bytes(fields)

# Build a manifest dictionary with the specified fields, validate it, and return it.
def build_manifest(
    *,
    update_id: str,
    package_name: str,
    nonce: bytes,
    wrapped_key: bytes,
    recipient_key_fingerprint: str,
    encrypted_payload: bytes,
) -> dict[str, Any]:
    manifest = {
        "format_version": FORMAT_VERSION,
        "update_id": update_id,
        "package_name": package_name,
        "encryption": ENCRYPTION,
        "key_wrapping": KEY_WRAPPING,
        "signature": SIGNATURE,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "recipient_key_fingerprint": recipient_key_fingerprint,
        "encrypted_payload_sha256": hashlib.sha256(encrypted_payload).hexdigest(),
    }
    validate_manifest(manifest)
    return manifest

# Decode a base64-encoded field from the manifest dictionary and return the resulting bytes.
def decode_base64_field(manifest: dict[str, Any], field: str) -> bytes:
    try:
        return base64.b64decode(manifest[field], validate=True)
    except (binascii.Error, ValueError, TypeError) as error:
        raise ValueError(f"Manifest field {field!r} is not valid base64") from error

# Validate the manifest dictionary to ensure it has the correct structure and values.
# It checks that the manifest is a dictionary with the expected fields, 
# that the format version is supported, that the algorithms are as expected, 
# and that the update ID, package name, nonce, wrapped key, recipient key fingerprint, 
# and encrypted payload digest are valid. 
# If any of these checks fail, it raises a ValueError with an appropriate message.
def validate_manifest(manifest: dict[str, Any]) -> None:
    if not isinstance(manifest, dict) or set(manifest) != _MANIFEST_FIELDS:
        raise ValueError("Manifest has missing or unsupported fields")
    if type(manifest["format_version"]) is not int or manifest["format_version"] != FORMAT_VERSION:
        raise ValueError("Unsupported update format version")
    expected_algorithms = {
        "encryption": ENCRYPTION,
        "key_wrapping": KEY_WRAPPING,
        "signature": SIGNATURE,
    }
    for field, expected in expected_algorithms.items():
        if manifest[field] != expected:
            raise ValueError(f"Unsupported {field} algorithm")

    update_id = manifest["update_id"]
    package_name = manifest["package_name"]
    if not isinstance(update_id, str) or not update_id or len(update_id) > 128:
        raise ValueError("Manifest update_id must be a non-empty string of at most 128 characters")
    if not isinstance(package_name, str) or not package_name or len(package_name) > 255:
        raise ValueError("Manifest package_name must be a non-empty filename")
    if (
        package_name in {".", ".."}
        or "\x00" in package_name
        or "/" in package_name
        or "\\" in package_name
    ):
        raise ValueError("Manifest package_name must not contain a path")
    if not package_name.lower().endswith(".zip"):
        raise ValueError("Manifest package_name must identify a ZIP archive")

    nonce = decode_base64_field(manifest, "nonce")
    if len(nonce) != 12:
        raise ValueError("Manifest nonce must contain exactly 12 bytes")
    if not decode_base64_field(manifest, "wrapped_key"):
        raise ValueError("Manifest wrapped_key must not be empty")

    fingerprint = manifest["recipient_key_fingerprint"]
    digest = manifest["encrypted_payload_sha256"]
    if not isinstance(fingerprint, str) or not _HEX_SHA256.fullmatch(fingerprint):
        raise ValueError("Manifest recipient fingerprint must be a SHA-256 hex digest")
    if not isinstance(digest, str) or not _HEX_SHA256.fullmatch(digest):
        raise ValueError("Manifest payload digest must be a SHA-256 hex digest")
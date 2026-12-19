"""Strict ZIP-container handling for update bundles."""

import json
import stat
import zipfile
from pathlib import Path
from typing import Any

from .manifest import canonical_json_bytes, validate_manifest


MANIFEST_NAME = "manifest.json"
PAYLOAD_NAME = "payload.enc"
SIGNATURE_NAME = "signature.bin"
_BUNDLE_MEMBERS = {MANIFEST_NAME, PAYLOAD_NAME, SIGNATURE_NAME}

# The following function is used as the `object_pairs_hook` argument to `json.loads()`. 
# It rejects duplicate keys in the manifest JSON, which is important for security and correctness.
#  If a duplicate key is found, it raises a `ValueError`. 
# Otherwise, it returns a dictionary with the unique keys and their corresponding values.
def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate manifest field: {key}")
        result[key] = value
    return result

# Write an update bundle to a ZIP file
def write_bundle(
    output_path: str | Path,
    manifest: dict[str, Any],
    encrypted_payload: bytes,
    signature: bytes,
) -> Path:
    validate_manifest(manifest)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(MANIFEST_NAME, canonical_json_bytes(manifest))
        archive.writestr(PAYLOAD_NAME, encrypted_payload)
        archive.writestr(SIGNATURE_NAME, signature)
    return path

# Read an update bundle from a ZIP file
def read_bundle(path: str | Path) -> tuple[dict[str, Any], bytes, bytes, bytes]:
    with zipfile.ZipFile(path, "r") as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if len(names) != len(set(names)) or set(names) != _BUNDLE_MEMBERS:
            raise ValueError("Update bundle must contain exactly one copy of each required file")
        for entry in entries:
            file_type = stat.S_IFMT(entry.external_attr >> 16)
            if (
                entry.is_dir()
                or entry.flag_bits & 0x1
                or entry.compress_type != zipfile.ZIP_STORED
                or (file_type and file_type != stat.S_IFREG)
            ):
                raise ValueError("Update bundle contains an unsupported ZIP member")

        manifest_bytes = archive.read(MANIFEST_NAME)
        try:
            manifest = json.loads(
                manifest_bytes.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Update bundle manifest is not valid UTF-8 JSON") from error
        validate_manifest(manifest)
        if canonical_json_bytes(manifest) != manifest_bytes:
            raise ValueError("Update bundle manifest is not canonical JSON")
        encrypted_payload = archive.read(PAYLOAD_NAME)
        signature = archive.read(SIGNATURE_NAME)
    if not signature:
        raise ValueError("Update bundle signature must not be empty")
    return manifest, encrypted_payload, signature, manifest_bytes
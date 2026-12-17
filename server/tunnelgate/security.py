import base64
import binascii
import hashlib
import os
import re
import secrets
import struct
from pathlib import Path

ED25519_BLOB_PREFIX = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32)


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_public_key(value: object) -> str | None:
    """Return canonical 'ssh-ed25519 <base64>' without a comment, or None."""
    if not isinstance(value, str):
        return None
    match = re.fullmatch(
        r"ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?", value.strip()
    )
    if not match:
        return None
    try:
        blob = base64.b64decode(match.group(1), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(blob) != len(ED25519_BLOB_PREFIX) + 32:
        return None
    if not blob.startswith(ED25519_BLOB_PREFIX):
        return None
    return "ssh-ed25519 " + match.group(1)


def load_admin_key(data_dir: Path) -> str:
    path = data_dir / "admin-key"
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            _ = handle.write(secrets.token_urlsafe(32))
    os.chmod(path, 0o600)
    key = path.read_text(encoding="utf-8").strip()
    if not key:
        raise RuntimeError("Admin key file is empty: %s" % path)
    return key

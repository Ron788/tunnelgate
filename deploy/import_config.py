#!/usr/bin/env python3
"""Validate a Tunnelgate export archive and unpack it for install.sh.

Usage: import_config.py ARCHIVE DEST_DIR

Checks the manifest, verifies the checksum of every file, extracts the
data files into DEST_DIR and prints the instance parameters as KEY=VALUE
lines on stdout; deploy/install.sh --import consumes those lines and
continues like a normal install.

Standalone on purpose: it mirrors the constants of
server/tunnelgate/backup.py, which is not importable here because
deploy/ runs on the target server before the application is installed.
Keep the two lists in sync when the archive format changes.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
import tarfile
from pathlib import Path
from typing import NoReturn, cast

EXPORT_FORMAT = "tunnelgate-export"
EXPORT_VERSION = 1
EXPECTED_FILES = (
    "state.db",
    "admin-key",
    "ssh_host_ed25519_key",
    "ssh_host_ed25519_key.pub",
)
REQUIRED_TABLES = ("devices", "sessions", "allocation")
INSTANCE_RE = re.compile(r"[a-z][a-z0-9-]*")
DOMAIN_RE = re.compile(r"[a-z0-9][a-z0-9.-]*")
USER_RE = re.compile(r"[a-z0-9_][a-z0-9_-]*")
HOST_KEY_RE = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
RESERVED_INSTANCES = ("tunnelgate-tlsgate", "tunnelgate-instances")


def fail(message: str) -> NoReturn:
    print(f"import_config: {message}", file=sys.stderr)
    raise SystemExit(1)


def string_field(data: dict[str, object], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        fail(f"manifest field {key} is missing or invalid")
    return value


def port_field(data: dict[str, object], key: str, low: int, high: int) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        fail(f"manifest field {key} is missing or invalid")
    if not low <= value <= high:
        fail(f"manifest field {key} is out of range")
    return value


def _load_manifest(raw: bytes) -> dict[str, object]:
    try:
        value = cast(object, json.loads(raw.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"manifest.json is not valid JSON: {exc}")
    if not isinstance(value, dict):
        fail("manifest.json must be a JSON object")
    data = cast(dict[object, object], value)
    result: dict[str, object] = {}
    for key, item in data.items():
        if not isinstance(key, str):
            fail("manifest.json must be a JSON object")
        result[key] = item
    if result.get("format") != EXPORT_FORMAT:
        fail("not a Tunnelgate export archive")
    version = result.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        fail("manifest has no integer version")
    if version != EXPORT_VERSION:
        fail(f"unsupported export version: {version}")
    return result


def _digest_map(data: dict[str, object]) -> dict[str, str]:
    value = data.get("files")
    if not isinstance(value, dict):
        fail("manifest field files is missing or invalid")
    digests = cast(dict[object, object], value)
    result: dict[str, str] = {}
    for name, digest in digests.items():
        if not isinstance(name, str) or not isinstance(digest, str):
            fail("manifest field files is invalid")
        if DIGEST_RE.fullmatch(digest) is None:
            fail(f"invalid checksum in manifest for {name}")
        result[name] = digest
    if set(result) != set(EXPECTED_FILES):
        fail("manifest file list does not match this format version")
    return result


def _read_members(
    archive: tarfile.TarFile, digests: dict[str, str]
) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    for name in EXPECTED_FILES:
        try:
            member = archive.getmember(name)
        except KeyError:
            fail(f"archive member is missing: {name}")
        if not member.isfile():
            fail(f"archive member is not a regular file: {name}")
        handle = archive.extractfile(member)
        if handle is None:
            fail(f"archive member is not a regular file: {name}")
        content = handle.read()
        if hashlib.sha256(content).hexdigest() != digests[name]:
            fail(f"checksum mismatch for {name}")
        extracted[name] = content
    return extracted


def _validate_host_keys(extracted: dict[str, bytes], manifest_key: list[str]) -> None:
    if HOST_KEY_RE.fullmatch(" ".join(manifest_key)) is None:
        fail("invalid host public key in manifest")
    public = (
        extracted["ssh_host_ed25519_key.pub"].decode("utf-8", "replace").split()[:2]
    )
    if public != manifest_key:
        fail("host public key does not match the manifest")
    private = extracted["ssh_host_ed25519_key"]
    if not private.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
        fail("ssh_host_ed25519_key does not look like an OpenSSH private key")


def _validate_admin_key(extracted: dict[str, bytes]) -> None:
    try:
        admin_key = extracted["admin-key"].decode("utf-8")
    except UnicodeDecodeError:
        fail("admin-key is not valid UTF-8")
    if not admin_key.strip():
        fail("admin-key is empty")


def _validate_database(database: Path) -> None:
    try:
        connection = sqlite3.connect(database)
    except sqlite3.Error as exc:
        fail(f"state.db cannot be opened: {exc}")
    try:
        check = cast(
            sqlite3.Row | None,
            connection.execute("PRAGMA quick_check").fetchone(),
        )
        if check is None or cast(str, check[0]) != "ok":
            result = "no result" if check is None else cast(str, check[0])
            fail(f"state.db failed the integrity check: {result}")
        for table in REQUIRED_TABLES:
            row = cast(
                sqlite3.Row | None,
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone(),
            )
            if row is None:
                fail(f"state.db is missing table: {table}")
    except sqlite3.Error as exc:
        fail(f"state.db is not a valid database: {exc}")
    finally:
        connection.close()


def _validate_instance_fields(data: dict[str, object]) -> dict[str, str]:
    """Check the manifest fields and return the parameters for install.sh."""
    instance = string_field(data, "instance")
    if INSTANCE_RE.fullmatch(instance) is None:
        fail(f"invalid instance name in manifest: {instance}")
    if instance in RESERVED_INSTANCES:
        fail(f"reserved instance name in manifest: {instance}")
    domain = string_field(data, "domain")
    if (
        DOMAIN_RE.fullmatch(domain) is None
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        fail(f"invalid domain in manifest: {domain}")
    ssh_user = string_field(data, "ssh_user")
    if len(ssh_user) > 32 or USER_RE.fullmatch(ssh_user) is None:
        fail(f"invalid ssh_user in manifest: {ssh_user}")
    _ = string_field(data, "created")
    ssh_port = port_field(data, "ssh_port", 1, 65535)
    panel_port = port_field(data, "panel_port", 1, 65535)
    first = port_field(data, "tunnel_port_first", 1024, 65534)
    last = port_field(data, "tunnel_port_last", 1024, 65534)
    if first > last:
        fail("tunnel port range is inverted in manifest")
    return {
        "INSTANCE": instance,
        "DOMAIN": domain,
        "SSH_USER": ssh_user,
        "PANEL_PORT": str(panel_port),
        "SSH_PORT": str(ssh_port),
        "TUNNEL_PORT_FIRST": str(first),
        "TUNNEL_PORT_LAST": str(last),
    }


def _extract_files(
    archive: tarfile.TarFile, data: dict[str, object], destination: Path
) -> None:
    manifest_key = string_field(data, "host_public_key").split()[:2]
    extracted = _read_members(archive, _digest_map(data))
    _validate_host_keys(extracted, manifest_key)
    _validate_admin_key(extracted)
    destination.mkdir(parents=True, exist_ok=True)
    database = destination / "state.db"
    _ = database.write_bytes(extracted["state.db"])
    _validate_database(database)
    _ = (destination / "admin-key").write_bytes(extracted["admin-key"])
    _ = (destination / "ssh_host_ed25519_key").write_bytes(
        extracted["ssh_host_ed25519_key"]
    )
    _ = (destination / "ssh_host_ed25519_key.pub").write_bytes(
        extracted["ssh_host_ed25519_key.pub"]
    )
    for name in ("state.db", "admin-key", "ssh_host_ed25519_key"):
        _ = (destination / name).chmod(0o600)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: import_config.py ARCHIVE DEST_DIR", file=sys.stderr)
        return 2
    archive_path = Path(argv[0])
    destination = Path(argv[1])
    if not archive_path.is_file():
        fail(f"archive not found: {archive_path}")
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            names = [member.name for member in archive.getmembers()]
            expected = {"manifest.json", *EXPECTED_FILES}
            if len(names) != len(set(names)) or set(names) != expected:
                fail("unexpected archive contents")
            manifest_raw = archive.extractfile("manifest.json")
            if manifest_raw is None:
                fail("manifest.json is not a regular file")
            data = _load_manifest(manifest_raw.read())
            params = _validate_instance_fields(data)
            _extract_files(archive, data, destination)
    except (OSError, tarfile.TarError, EOFError) as exc:
        fail(f"invalid or damaged archive: {exc}")
    for key, value in params.items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

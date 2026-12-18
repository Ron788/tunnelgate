"""Migration and backup archive for one server instance.

build_archive() packs everything the devices and the administrator depend
on when the panel moves to another server: the device database (records,
public keys, allocated ports), the admin key and the SSH host key pair
pinned by every enrolled device. deploy/install.sh --import restores an
archive on a fresh server; authorized_keys, sshd_config, systemd units
and Caddy fragments are derived from the archive and the installer
templates instead of being carried.

The module doubles as a command-line tool for an installed server, for
the case when the panel itself is unreachable:

    cd /opt/<INSTANCE> && python3 -m server.tunnelgate.backup <INSTANCE> \
        > tunnelgate-export.tar.gz
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from .config import Settings, read_env_file
from .security import load_admin_key

EXPORT_FORMAT = "tunnelgate-export"
EXPORT_VERSION = 1
# Data files inside the archive, with the tar member mode.
# deploy/import_config.py validates against the same names; keep both
# lists in sync when bumping EXPORT_VERSION.
DATA_FILES: dict[str, int] = {
    "state.db": 0o600,
    "admin-key": 0o600,
    "ssh_host_ed25519_key": 0o600,
    "ssh_host_ed25519_key.pub": 0o644,
}
ETC_DIR = Path("/etc")
USAGE = (
    "usage: cd /opt/<INSTANCE> && python3 -m server.tunnelgate.backup"
    " <INSTANCE> > tunnelgate-export.tar.gz"
)


class ExportError(Exception):
    """A migration archive could not be produced."""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _add(archive: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = int(time.time())
    _ = archive.addfile(info, io.BytesIO(data))


def snapshot_database(db_path: Path, target: Path) -> None:
    """Copy a live SQLite database into target; sessions are not carried.

    The online backup API keeps the copy consistent while the panel keeps
    serving requests, so tunnels do not have to be interrupted.
    """
    if not db_path.is_file():
        raise ExportError(f"база данных не найдена: {db_path}")
    source = sqlite3.connect(db_path, timeout=30)
    try:
        destination = sqlite3.connect(target)
        try:
            source.backup(destination)
            _ = destination.execute("DELETE FROM sessions")
            _ = destination.commit()
        finally:
            destination.close()
    finally:
        source.close()


def build_archive(settings: Settings, db_path: Path, admin_key: str) -> bytes:
    """Return the migration archive for one instance as tar.gz bytes."""
    if not settings.host_key_file:
        raise ExportError(
            "экспорт недоступен: в конфигурации нет SSH_HOST_KEY_FILE; "
            + "переустановите экземпляр текущей версией install.sh"
        )
    host_private_path = Path(settings.host_key_file)
    host_public_path = host_private_path.with_name(host_private_path.name + ".pub")
    try:
        private_key = host_private_path.read_bytes()
        public_key = host_public_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ExportError(
            f"экспорт недоступен: ключ сервера не прочитан ({exc})"
        ) from exc
    if not private_key:
        raise ExportError(f"экспорт недоступен: пустой файл ключа {host_private_path}")
    # Devices pinned SSH_HOST_KEY from their enrollment response, so the
    # archive must carry exactly this key pair and nothing else.
    if public_key.split()[:2] != settings.host_key.split()[:2]:
        raise ExportError(
            "экспорт недоступен: SSH_HOST_KEY не совпадает с файлом ключа сервера"
        )
    with tempfile.TemporaryDirectory(prefix="tunnelgate-export-") as temporary:
        snapshot = Path(temporary) / "state.db"
        try:
            snapshot_database(db_path, snapshot)
        except sqlite3.Error as exc:
            raise ExportError(
                f"экспорт недоступен: ошибка базы данных ({exc})"
            ) from exc
        contents: dict[str, bytes] = {
            "state.db": snapshot.read_bytes(),
            "admin-key": admin_key.encode("utf-8") + b"\n",
            "ssh_host_ed25519_key": private_key,
            "ssh_host_ed25519_key.pub": (public_key + "\n").encode("utf-8"),
        }
    manifest = {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "instance": settings.instance,
        "domain": settings.domain,
        "ssh_user": settings.ssh_user,
        "ssh_port": settings.ssh_port,
        "panel_port": settings.port,
        "tunnel_port_first": settings.tunnel_port_first,
        "tunnel_port_last": settings.tunnel_port_last,
        "host_public_key": " ".join(settings.host_key.split()[:2]),
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "files": {name: _digest(data) for name, data in sorted(contents.items())},
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        _add(
            archive,
            "manifest.json",
            json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"),
            0o644,
        )
        for name, mode in DATA_FILES.items():
            _add(archive, name, contents[name], mode)
    return buffer.getvalue()


def load_settings(instance: str, etc_dir: Path = ETC_DIR) -> Settings:
    """Build Settings from the server.env file of an installed instance."""
    values = read_env_file(etc_dir / instance / "server.env")
    if not values:
        raise ExportError(
            f"не найден {etc_dir / instance / 'server.env'}; "
            + "укажите имя установленного экземпляра"
        )
    for key, value in values.items():
        os.environ[key] = value
    os.environ["INSTANCE"] = instance
    return Settings.from_env()


def main(argv: list[str], etc_dir: Path = ETC_DIR) -> int:
    if len(argv) != 1:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        settings = load_settings(argv[0], etc_dir)
        admin_key = load_admin_key(settings.data_dir)
        data = build_archive(settings, settings.data_dir / "state.db", admin_key)
    except (ExportError, OSError, RuntimeError, ValueError) as exc:
        print(f"tunnelgate-export: {exc}", file=sys.stderr)
        return 1
    _ = sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

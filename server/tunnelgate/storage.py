import logging
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import cast

from .security import hash_token

FIRST_PORT = 20000
LAST_PORT = 29999
logger = logging.getLogger(__name__)


class PortPoolExhausted(Exception):
    pass


@dataclass(frozen=True)
class Device:
    id: str
    name: str
    token: str | None
    expires: int
    pubkey: str | None
    sshport: int
    luciport: int
    client_version: str | None = None


def _to_device(row: sqlite3.Row) -> Device:
    return Device(
        id=cast(str, row["id"]),
        name=cast(str, row["name"]),
        token=cast(str | None, row["token"]),
        expires=cast(int, row["expires"]),
        pubkey=cast(str | None, row["pubkey"]),
        sshport=cast(int, row["sshport"]),
        luciport=cast(int, row["luciport"]),
        client_version=cast(str | None, row["client_version"]),
    )


def _fetchone(
    connection: sqlite3.Connection, sql: str, parameters: tuple[object, ...] = ()
) -> sqlite3.Row | None:
    return cast(sqlite3.Row | None, connection.execute(sql, parameters).fetchone())


def _fetchall(
    connection: sqlite3.Connection, sql: str, parameters: tuple[object, ...] = ()
) -> list[sqlite3.Row]:
    return cast(list[sqlite3.Row], connection.execute(sql, parameters).fetchall())


class Store:
    """SQLite state, sessions, port allocation and authorized_keys."""

    data_dir: Path
    db_path: Path
    authorized_keys_path: Path
    first_port: int
    last_port: int
    _lock: threading.Lock

    def __init__(
        self,
        data_dir: Path,
        first_port: int = FIRST_PORT,
        last_port: int = LAST_PORT,
    ) -> None:
        if not 1024 <= first_port <= last_port <= 65534:
            raise ValueError("Invalid tunnel port range")
        self.data_dir = data_dir
        self.db_path = data_dir / "state.db"
        self.authorized_keys_path = data_dir / "authorized_keys"
        self.first_port = first_port
        self.last_port = last_port
        self._lock = threading.Lock()
        self._init_schema()
        self.db_path.chmod(0o600)
        self._rewrite_authorized_keys()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        _ = connection.execute("PRAGMA busy_timeout = 30000")
        return connection

    @contextmanager
    def db(self) -> Generator[sqlite3.Connection]:
        connection = self.connect()
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self.db() as connection:
            _ = connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices(
                    id TEXT PRIMARY KEY,
                    name TEXT,
                    token TEXT,
                    expires INTEGER,
                    pubkey TEXT,
                    sshport INTEGER,
                    luciport INTEGER,
                    client_version TEXT
                );
                CREATE TABLE IF NOT EXISTS sessions(
                    token TEXT PRIMARY KEY,
                    expires INTEGER,
                    scope TEXT
                );
                CREATE TABLE IF NOT EXISTS allocation(port INTEGER);
                """
            )
            _ = connection.execute("BEGIN IMMEDIATE")
            columns = _fetchall(connection, "PRAGMA table_info(devices)")
            if not any(column["name"] == "client_version" for column in columns):
                _ = connection.execute(
                    "ALTER TABLE devices ADD COLUMN client_version TEXT"
                )
            _ = connection.execute(
                "DELETE FROM sessions WHERE expires <= ?", (int(time.time()),)
            )

    def _rewrite_authorized_keys(
        self, connection: sqlite3.Connection | None = None
    ) -> None:
        if connection is None:
            with self.db() as owned_connection:
                self._rewrite_authorized_keys(owned_connection)
            return
        rows = _fetchall(
            connection,
            "SELECT sshport, luciport, pubkey FROM devices "
            + "WHERE pubkey IS NOT NULL",
        )
        lines = [
            (
                'restrict,port-forwarding,permitlisten="127.0.0.1:%s",'
                + 'permitlisten="127.0.0.1:%s" %s'
            )
            % (
                cast(int, row["sshport"]),
                cast(int, row["luciport"]),
                cast(str, row["pubkey"]),
            )
            for row in rows
        ]
        self._write_authorized_keys("".join(line + "\n" for line in lines))

    def _write_authorized_keys(self, content: str) -> None:
        temporary = self.data_dir / "authorized_keys.tmp"
        _ = temporary.write_text(content, encoding="utf-8")
        temporary.chmod(0o644)
        os.replace(temporary, self.authorized_keys_path)

    def _restore_authorized_keys(self, content: str) -> None:
        try:
            self._write_authorized_keys(content)
        except OSError:
            logger.exception("Could not restore authorized_keys after database error")

    # Sessions

    def issue_session(self, scope: str, ttl: int) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.db() as connection:
            _ = connection.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
            _ = connection.execute(
                "INSERT INTO sessions(token, expires, scope) VALUES(?,?,?)",
                (hash_token(token), now + ttl, scope),
            )
        return token

    def session_valid(self, token: str, scope: str) -> bool:
        if not token:
            return False
        with self.db() as connection:
            row = _fetchone(
                connection,
                "SELECT 1 FROM sessions WHERE token=? AND expires>? AND scope=?",
                (hash_token(token), int(time.time()), scope),
            )
        return row is not None

    def consume_session(self, token: str, scope: str) -> bool:
        """Delete and validate a one-time token atomically."""
        if not token:
            return False
        with self.db() as connection:
            cursor = connection.execute(
                "DELETE FROM sessions WHERE token=? AND expires>? AND scope=?",
                (hash_token(token), int(time.time()), scope),
            )
            consumed = cursor.rowcount > 0
        return consumed

    def drop_session(self, token: str) -> None:
        if not token:
            return
        with self.db() as connection:
            _ = connection.execute(
                "DELETE FROM sessions WHERE token=?", (hash_token(token),)
            )

    # Devices

    def create_device(
        self,
        name: str,
        token_hash: str,
        expires: int,
        unavailable_ports: set[int],
    ) -> Device:
        device_id = secrets.token_hex(6)
        with self._lock, self.db() as connection:
            row = _fetchone(
                connection,
                "SELECT COALESCE(MAX(port), ?) FROM ("
                + "SELECT port FROM allocation "
                + "UNION ALL SELECT sshport AS port FROM devices)",
                (self.first_port - 2,),
            )
            last = self.first_port - 2 if row is None else cast(int, row[0])
            port = last + 2
            while port in unavailable_ports or port + 1 in unavailable_ports:
                port += 2
            if port > self.last_port:
                raise PortPoolExhausted()
            _ = connection.execute("INSERT INTO allocation(port) VALUES(?)", (port,))
            _ = connection.execute(
                "INSERT INTO devices(id, name, token, expires, pubkey, "
                + "sshport, luciport) VALUES(?,?,?,?,NULL,?,?)",
                (device_id, name, token_hash, expires, port, port + 1),
            )
        return Device(
            id=device_id,
            name=name,
            token=token_hash,
            expires=expires,
            pubkey=None,
            sshport=port,
            luciport=port + 1,
        )

    def enroll_device(
        self, token_hash: str, pubkey: str, now: int, client_version: str | None = None
    ) -> Device | None:
        with self._lock:
            previous = self.authorized_keys_path.read_text(encoding="utf-8")
            rewritten = False
            try:
                with self.db() as connection:
                    row = _fetchone(
                        connection,
                        "SELECT * FROM devices "
                        + "WHERE token=? AND expires>? AND pubkey IS NULL",
                        (token_hash, now),
                    )
                    if row is None:
                        return None
                    device = _to_device(row)
                    _ = connection.execute(
                        "UPDATE devices SET pubkey=?, token=NULL, client_version=? "
                        + "WHERE id=?",
                        (pubkey, client_version, device.id),
                    )
                    self._rewrite_authorized_keys(connection)
                    rewritten = True
            except BaseException:
                if rewritten:
                    self._restore_authorized_keys(previous)
                raise
        return replace(device, pubkey=pubkey, token=None, client_version=client_version)

    def get_device(self, device_id: str) -> Device | None:
        with self.db() as connection:
            row = _fetchone(
                connection, "SELECT * FROM devices WHERE id=?", (device_id,)
            )
        return _to_device(row) if row is not None else None

    def list_devices(self) -> list[Device]:
        with self.db() as connection:
            rows = _fetchall(connection, "SELECT * FROM devices ORDER BY name")
        return [_to_device(row) for row in rows]

    def delete_device(self, device_id: str) -> Device | None:
        with self._lock:
            previous = self.authorized_keys_path.read_text(encoding="utf-8")
            rewritten = False
            try:
                with self.db() as connection:
                    row = _fetchone(
                        connection, "SELECT * FROM devices WHERE id=?", (device_id,)
                    )
                    removed = _to_device(row) if row is not None else None
                    _ = connection.execute(
                        "DELETE FROM devices WHERE id=?", (device_id,)
                    )
                    _ = connection.execute(
                        "DELETE FROM sessions WHERE scope=?", (device_id,)
                    )
                    self._rewrite_authorized_keys(connection)
                    rewritten = True
            except BaseException:
                if rewritten:
                    self._restore_authorized_keys(previous)
                raise
        return removed

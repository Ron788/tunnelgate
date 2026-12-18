from __future__ import annotations

import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar, cast
from unittest import mock

SERVER_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SERVER_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from server.tunnelgate.app import App, create_app
from server.tunnelgate.config import Settings
from server.tunnelgate.storage import (
    Device,
    PortPoolExhausted,
    Store,
)
from server.tunnelgate.tlsgate import (
    GateServer,
    domain_allowed,
    load_instances,
)
from server.tunnelgate.tunnels import (
    listening_inodes,
    terminate_tunnels,
)
from server.tunnelgate.web import PanelHandler, PanelServer


class FakeLuCI(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    requests: ClassVar[list[tuple[str, str, dict[str, str], bytes]]] = []

    def _record(self, body: bytes = b"") -> None:
        self.requests.append(
            (
                self.command,
                self.path,
                {key.lower(): value for key, value in self.headers.items()},
                body,
            )
        )

    def do_GET(self) -> None:
        self._record()
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"one", b"two"):
                _ = self.wfile.write(f"{len(part):X}\r\n".encode("ascii"))
                _ = self.wfile.write(part + b"\r\n")
            _ = self.wfile.write(b"0\r\n\r\n")
            return
        body = b"LuCI test"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Set-Cookie", "sysauth=test; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        _ = self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self._record(body)
        reply = b"posted:" + body
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        _ = self.wfile.write(reply)

    def log_message(  # pyright: ignore[reportImplicitOverride]
        self, format: str, *args: object
    ) -> None:
        pass


class PanelIntegration(unittest.TestCase):
    keydir: ClassVar[tempfile.TemporaryDirectory[str]]
    public_key: ClassVar[str]
    upstream: ClassVar[ThreadingHTTPServer]
    upstream_thread: ClassVar[threading.Thread]

    tempdir: tempfile.TemporaryDirectory[str]  # pyright: ignore[reportUninitializedInstanceVariable]
    settings: Settings  # pyright: ignore[reportUninitializedInstanceVariable]
    app: App  # pyright: ignore[reportUninitializedInstanceVariable]
    server: PanelServer  # pyright: ignore[reportUninitializedInstanceVariable]
    thread: threading.Thread  # pyright: ignore[reportUninitializedInstanceVariable]

    @classmethod
    def setUpClass(cls) -> None:  # pyright: ignore[reportImplicitOverride]
        cls.keydir = tempfile.TemporaryDirectory()
        _ = subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                cls.keydir.name + "/key",
            ],
            check=True,
        )
        cls.public_key = Path(cls.keydir.name + "/key.pub").read_text().strip()
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeLuCI)
        cls.upstream_thread = threading.Thread(
            target=cls.upstream.serve_forever, daemon=True
        )
        cls.upstream_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:  # pyright: ignore[reportImplicitOverride]
        cls.upstream.shutdown()
        cls.upstream.server_close()
        cls.upstream_thread.join()
        cls.keydir.cleanup()

    def setUp(self) -> None:  # pyright: ignore[reportImplicitOverride]
        FakeLuCI.requests.clear()
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.settings = Settings(
            data_dir=Path(self.tempdir.name),
            domain="panel.example.test",
            ssh_host="panel.example.test",
            ssh_port=2222,
            ssh_user="tunnel",
            host_key="ssh-ed25519 TEST",
            port=8080,
        )
        self.app = create_app(self.settings)
        self.server = PanelServer(("127.0.0.1", 0), self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(
        self,
        path: str,
        method: str = "GET",
        body: str | None = None,
        cookie: str = "",
        host: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        host = host or self.settings.domain
        request_headers = {
            "Host": host,
            "Origin": "https://" + host,
            "Cookie": cookie,
        }
        if headers:
            request_headers.update(headers)
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=5
        )
        connection.request(method, path, body, request_headers)
        response = connection.getresponse()
        data = response.read()
        result = response.status, dict(response.getheaders()), data.decode()
        connection.close()
        return result

    def login(self) -> str:
        status, headers, _ = self.request(
            "/login",
            "POST",
            urllib.parse.urlencode({"key": self.app.admin_key}),
        )
        self.assertEqual(status, 303)
        return headers["Set-Cookie"]

    def add_device(
        self,
        cookie: str,
        name: str = "Test",
        unavailable_ports: set[int] | None = None,
    ) -> tuple[str, Device]:
        with mock.patch(
            "server.tunnelgate.web.active_ports",
            return_value=unavailable_ports or set(),
        ):
            status, _, body = self.request(
                "/add", "POST", urllib.parse.urlencode({"name": name}), cookie
            )
        self.assertEqual(status, 200)
        match = re.search(r"sh install.sh .*?&#x27;([A-Za-z0-9_-]+)&#x27;", body)
        if match is None:
            raise AssertionError("enrollment token not found in panel response")
        token = match.group(1)
        with self.app.store.db() as connection:
            row = cast(
                sqlite3.Row | None,
                connection.execute(
                    "SELECT * FROM devices " + "ORDER BY rowid DESC LIMIT 1"
                ).fetchone(),
            )
        if row is None:
            raise AssertionError("device row not found in database")
        device = Device(
            id=cast(str, row["id"]),
            name=cast(str, row["name"]),
            token=cast(str | None, row["token"]),
            expires=cast(int, row["expires"]),
            pubkey=cast(str | None, row["pubkey"]),
            sshport=cast(int, row["sshport"]),
            luciport=cast(int, row["luciport"]),
        )
        return token, device

    def enroll(self, token: str, public_key: str | None = None) -> tuple[int, str]:
        payload = json.dumps(
            {"token": token, "public_key": public_key or self.public_key}
        )
        status, _, body = self.request("/api/enroll", "POST", payload)
        return status, body

    def test_login_session_and_panel_requests(self) -> None:
        status, headers, body = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn("Ключ администратора", body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "strict-origin-when-cross-origin")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.app.store.db_path.stat().st_mode & 0o777, 0o600)
        status, _, body = self.request("/healthz")
        self.assertEqual((status, body), (200, "ok"))
        status, _, body = self.request("/healthz", "HEAD")
        self.assertEqual((status, body), (200, ""))
        self.assertEqual(self.request("/", host="unknown.example")[0], 404)
        self.assertEqual(self.request("/login", "POST", "key=wrong")[0], 403)
        non_ascii = urllib.parse.urlencode({"key": "ключ"})
        self.assertEqual(self.request("/login", "POST", non_ascii)[0], 403)

        status, login_headers, _ = self.request(
            "/login", "POST", urllib.parse.urlencode({"key": self.app.admin_key})
        )
        self.assertEqual(status, 303)
        self_cookie = login_headers["Set-Cookie"]
        for attribute in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(attribute, self_cookie)
        cookie = self_cookie.split(";")[0]
        self.assertIn("Добавить", self.request("/", cookie=cookie)[2])
        self.assertEqual(self.request("/missing", cookie=cookie)[0], 404)
        self.assertEqual(self.request("/open/not-a-device", cookie=cookie)[0], 404)
        self.assertEqual(
            self.request(
                "/add",
                "POST",
                "name=x",
                cookie,
                headers={"Origin": "https://evil.example"},
            )[0],
            403,
        )

        status, _, _ = self.request("/logout", "POST", "", cookie)
        self.assertEqual(status, 303)
        self.assertIn("Ключ администратора", self.request("/", cookie=cookie)[2])

        cookie = self.login()
        with self.app.store.db() as connection:
            _ = connection.execute("UPDATE sessions SET expires=0")
        self.assertIn("Ключ администратора", self.request("/", cookie=cookie)[2])

    def test_enrollment_luci_proxy_and_delete(self) -> None:
        cookie = self.login()
        token, device = self.add_device(cookie)
        rid = device.id
        domain = self.settings.domain
        host = rid + ".luci." + domain

        self.assertEqual(self.request("/", host=host)[0], 403)
        self.assertEqual(self.request("/tls-allow?domain=" + domain)[0], 200)
        self.assertEqual(self.request("/tls-allow?domain=" + host)[0], 200)
        self.assertEqual(self.request("/tls-allow?domain=other.luci." + domain)[0], 403)
        self.assertEqual(self.request("/tls-allow?domain=other.example")[0], 403)

        status, body = self.enroll(token)
        self.assertEqual(status, 200)
        enrolled = cast(dict[str, object], json.loads(body))
        self.assertEqual(enrolled["id"], rid)
        self.assertEqual(enrolled["host"], self.settings.ssh_host)
        self.assertEqual(enrolled["port"], self.settings.ssh_port)
        self.assertEqual(enrolled["user"], self.settings.ssh_user)
        self.assertEqual(enrolled["ssh_port"], device.sshport)
        self.assertEqual(enrolled["luci_port"], device.luciport)
        self.assertEqual(enrolled["host_key"], self.settings.host_key)

        keys = (Path(self.tempdir.name) / "authorized_keys").read_text()
        expected_key = " ".join(self.public_key.split()[:2])
        self.assertTrue(keys.endswith(expected_key + "\n"))
        self.assertIn(f'permitlisten="127.0.0.1:{device.sshport}"', keys)
        self.assertIn(f'permitlisten="127.0.0.1:{device.luciport}"', keys)
        self.assertEqual(self.enroll(token)[0], 403)

        other_token, other = self.add_device(cookie, "Other")
        self.assertEqual(self.enroll(other_token, public_key="ssh-rsa AAAA")[0], 400)
        self.assertEqual(self.enroll(other_token, public_key="garbage")[0], 400)
        with self.app.store.db() as connection:
            _ = connection.execute(
                "UPDATE devices SET expires=0 WHERE id=?", (other.id,)
            )
        self.assertEqual(self.enroll(other_token)[0], 403)

        status, headers, _ = self.request("/open/" + rid, cookie=cookie)
        self.assertEqual(status, 303)
        location = headers["Location"]
        self.assertTrue(location.startswith("https://" + host + "/_grant?token="))
        grant = location.split(host, 1)[1]
        status, headers, _ = self.request(grant, host=host)
        self.assertEqual(status, 303)
        luci_cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertEqual(self.request(grant, host=host)[0], 403)

        with self.app.store.db() as connection:
            _ = connection.execute(
                "UPDATE devices SET luciport=? WHERE id=?",
                (self.upstream.server_port, rid),
            )

        status, headers, body = self.request(
            "/",
            host=host,
            cookie=luci_cookie + "; sysauth=browser",
        )
        self.assertEqual((status, body), (200, "LuCI test"))
        self.assertIn("sysauth=test", headers["Set-Cookie"])
        upstream_request = FakeLuCI.requests[-1]
        self.assertEqual(upstream_request[0], "GET")
        self.assertEqual(upstream_request[2]["host"], host)
        self.assertEqual(upstream_request[2]["cookie"], "sysauth=browser")

        status, _, body = self.request("/chunked", host=host, cookie=luci_cookie)
        self.assertEqual((status, body), (200, "onetwo"))

        FakeLuCI.requests.clear()
        status, _, _ = self.request(
            "/cgi-bin/luci",
            "POST",
            "a=1",
            cookie=luci_cookie,
            host=host,
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(FakeLuCI.requests, [])

        status, _, body = self.request(
            "/cgi-bin/luci", "POST", "a=1", cookie=luci_cookie, host=host
        )
        self.assertEqual((status, body), (200, "posted:a=1"))
        self.assertEqual(FakeLuCI.requests[-1][3], b"a=1")

        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = cast(int, closed.getsockname()[1])
        closed.close()
        with self.app.store.db() as connection:
            _ = connection.execute(
                "UPDATE devices SET luciport=? WHERE id=?", (closed_port, rid)
            )
        status, _, body = self.request("/", host=host, cookie=luci_cookie)
        self.assertEqual(status, 502)
        self.assertIn("недоступен", body)

        status, _, _ = self.request(
            "/delete", "POST", urllib.parse.urlencode({"id": rid}), cookie
        )
        self.assertEqual(status, 200)
        keys = (Path(self.tempdir.name) / "authorized_keys").read_text()
        self.assertEqual(keys, "")
        self.assertEqual(self.request("/", host=host, cookie=luci_cookie)[0], 404)
        with self.app.store.db() as connection:
            count = cast(
                tuple[int],
                connection.execute(
                    "SELECT COUNT(*) FROM sessions WHERE scope=?", (rid,)
                ).fetchone(),
            )[0]
        self.assertEqual(count, 0)

    def test_port_allocation_is_monotonic(self) -> None:
        cookie = self.login()
        _, first = self.add_device(cookie, "First")
        _, second = self.add_device(cookie, "Second")
        self.assertEqual(first.sshport, 20000)
        self.assertEqual(first.luciport, 20001)
        self.assertEqual(second.sshport, 20002)
        self.assertEqual(second.luciport, 20003)
        _ = self.request(
            "/delete",
            "POST",
            urllib.parse.urlencode({"id": first.id}),
            cookie,
        )
        _, third = self.add_device(cookie, "Third")
        self.assertEqual(third.sshport, 20004)
        self.assertEqual(third.luciport, 20005)

    def test_port_allocation_includes_preexisting_devices(self) -> None:
        with self.app.store.db() as connection:
            _ = connection.execute(
                "INSERT INTO devices VALUES(?,?,?,?,?,?,?)",
                ("legacy", "Legacy", None, 0, "ssh-ed25519 TEST", 20010, 20011),
            )
        cookie = self.login()
        _, device = self.add_device(cookie)
        self.assertEqual(device.sshport, 20012)
        self.assertEqual(device.luciport, 20013)

    def test_port_allocation_skips_listeners_and_status_needs_both(self) -> None:
        cookie = self.login()
        _, device = self.add_device(cookie, unavailable_ports={20000, 20003})
        self.assertEqual(device.sshport, 20004)
        self.assertEqual(device.luciport, 20005)
        with mock.patch(
            "server.tunnelgate.web.active_ports",
            return_value={device.sshport},
        ):
            body = self.request("/", cookie=cookie)[2]
        self.assertIn("Недоступен", body)
        self.assertNotIn("Подключён", body)

    def test_custom_tunnel_port_range(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory), 30000, 30002)
            first = store.create_device("First", "one", 0, set())
            second = store.create_device("Second", "two", 0, set())
            self.assertEqual((first.sshport, first.luciport), (30000, 30001))
            self.assertEqual((second.sshport, second.luciport), (30002, 30003))
            with self.assertRaises(PortPoolExhausted):
                _ = store.create_device("Third", "three", 0, set())

    def test_settings_read_tunnel_port_range(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "TUNNEL_PORT_FIRST": "10000",
                "TUNNEL_PORT_LAST": "19999",
            },
            clear=False,
        ):
            settings = Settings.from_env()
        self.assertEqual(settings.tunnel_port_first, 10000)
        self.assertEqual(settings.tunnel_port_last, 19999)
        with mock.patch.dict(os.environ, {}, clear=True):
            defaults = Settings.from_env()
        self.assertEqual(defaults.tunnel_port_first, 20000)
        self.assertEqual(defaults.tunnel_port_last, 29999)
        with (
            mock.patch.dict(
                os.environ,
                {
                    "TUNNEL_PORT_FIRST": "20000",
                    "TUNNEL_PORT_LAST": "10000",
                },
                clear=False,
            ),
            self.assertRaises(ValueError),
        ):
            _ = Settings.from_env()

    def test_tls_gate_validates_against_matching_panel(self) -> None:
        cookie = self.login()
        _, device = self.add_device(cookie)
        host = device.id + ".luci." + self.settings.domain
        registry = Path(self.tempdir.name) / "instances"
        registry.mkdir()
        _ = (registry / "tunnelgate.env").write_text(
            f"DOMAIN={self.settings.domain}\nPORT={self.server.server_port}\n",
            encoding="utf-8",
        )
        instances = load_instances(registry)
        self.assertEqual(len(instances), 1)
        self.assertEqual(instances[0].domain, self.settings.domain)
        self.assertTrue(domain_allowed(self.settings.domain, registry))
        self.assertTrue(domain_allowed(host, registry))
        self.assertFalse(domain_allowed("other.luci." + self.settings.domain, registry))
        self.assertFalse(domain_allowed("other.example", registry))

        gate = GateServer(("127.0.0.1", 0), registry)
        thread = threading.Thread(target=gate.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (gate.shutdown(), gate.server_close(), thread.join()))
        connection = http.client.HTTPConnection(
            "127.0.0.1", gate.server_port, timeout=5
        )
        try:
            connection.request(
                "GET",
                "/tls-allow?" + urllib.parse.urlencode({"domain": host}),
            )
            response = connection.getresponse()
            _ = response.read()
            self.assertEqual(response.status, 200)
            connection.request(
                "GET",
                "/tls-allow?" + urllib.parse.urlencode({"domain": "other.example"}),
            )
            response = connection.getresponse()
            _ = response.read()
            self.assertEqual(response.status, 403)
        finally:
            connection.close()

    def test_enrollment_io_failure_does_not_consume_token(self) -> None:
        cookie = self.login()
        token, device = self.add_device(cookie)
        temporary = Path(self.tempdir.name) / "authorized_keys.tmp"
        temporary.mkdir()
        self.addCleanup(lambda: temporary.rmdir() if temporary.exists() else None)
        with self.assertLogs(level="ERROR"):
            status, _ = self.enroll(token)
        self.assertEqual(status, 500)
        current = self.app.store.get_device(device.id)
        self.assertIsNotNone(current)
        assert current is not None
        self.assertIsNone(current.pubkey)
        self.assertEqual(current.token, device.token)
        temporary.rmdir()
        self.assertEqual(self.enroll(token)[0], 200)

    def test_delete_io_failure_preserves_device_and_key(self) -> None:
        cookie = self.login()
        token, device = self.add_device(cookie)
        self.assertEqual(self.enroll(token)[0], 200)
        keys_path = Path(self.tempdir.name) / "authorized_keys"
        previous_keys = keys_path.read_text()
        temporary = Path(self.tempdir.name) / "authorized_keys.tmp"
        temporary.mkdir()
        self.addCleanup(lambda: temporary.rmdir() if temporary.exists() else None)
        with self.assertLogs(level="ERROR"):
            status, _, _ = self.request(
                "/delete",
                "POST",
                urllib.parse.urlencode({"id": device.id}),
                cookie,
            )
        self.assertEqual(status, 500)
        self.assertIsNotNone(self.app.store.get_device(device.id))
        self.assertEqual(keys_path.read_text(), previous_keys)
        temporary.rmdir()
        status, _, _ = self.request(
            "/delete",
            "POST",
            urllib.parse.urlencode({"id": device.id}),
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertIsNone(self.app.store.get_device(device.id))
        self.assertEqual(keys_path.read_text(), "")

    def test_empty_admin_key_fails_closed(self) -> None:
        _ = (Path(self.tempdir.name) / "admin-key").write_text("")
        with self.assertRaisesRegex(RuntimeError, "Admin key file is empty"):
            _ = create_app(self.settings)

    def test_expect_continue_still_returns_final_error(self) -> None:
        request = (
            "POST /api/enroll HTTP/1.1\r\n"
            + f"Host: {self.settings.domain}\r\n"
            + "Expect: 100-continue\r\n"
            + "Content-Length: 65537\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(
            ("127.0.0.1", self.server.server_port), timeout=5
        ) as client:
            client.sendall(request)
            chunks: list[bytes] = []
            while chunk := client.recv(65536):
                chunks.append(chunk)
        response = b"".join(chunks).decode("iso-8859-1")
        self.assertTrue(response.startswith("HTTP/1.1 100 Continue\r\n\r\n"))
        self.assertIn("HTTP/1.1 413 ", response)

    def test_incomplete_request_body_times_out(self) -> None:
        request = (
            "POST /login HTTP/1.1\r\n"
            + f"Host: {self.settings.domain}\r\n"
            + "Content-Length: 10\r\n\r\n"
        ).encode("ascii")
        with (
            mock.patch.object(PanelHandler, "timeout", 0.05),
            socket.create_connection(
                ("127.0.0.1", self.server.server_port), timeout=5
            ) as client,
        ):
            client.sendall(request + b"a")
            chunks: list[bytes] = []
            while chunk := client.recv(65536):
                chunks.append(chunk)
        response = b"".join(chunks).decode("iso-8859-1")
        self.assertTrue(response.startswith("HTTP/1.1 408 "))

    def test_tunnel_lookup_and_kill_safety(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        self.addCleanup(listener.close)
        port = cast(int, listener.getsockname()[1])
        self.assertTrue(listening_inodes({port}))
        # This test process is not sshd, so terminate_tunnels must not kill it.
        terminate_tunnels([port])
        self.assertTrue(listening_inodes({port}))


if __name__ == "__main__":
    _ = unittest.main()

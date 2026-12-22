import http.client
import json
import logging
import re
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar, cast

from . import pages
from .app import App
from .backup import ExportError, build_archive
from .security import hash_token, normalize_public_key
from .storage import Device, PortPoolExhausted
from .tunnels import active_ports, terminate_tunnels

SESSION_TTL = 8 * 3600
GRANT_TTL = 60
ENROLL_TTL = 3600
MAX_FORM_BODY = 64 * 1024
MAX_JSON_BODY = 64 * 1024
MAX_PROXY_BODY = 16 * 1024 * 1024
UPSTREAM_TIMEOUT = 30
REQUEST_TIMEOUT = 30
RELEASE_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
logger = logging.getLogger(__name__)


class PanelServer(ThreadingHTTPServer):
    """HTTP server that carries the shared application context."""

    app: App

    def __init__(self, address: tuple[str, int], app: App) -> None:
        self.app = app
        super().__init__(address, PanelHandler)


class HttpError(Exception):
    status: int
    message: str

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class PanelHandler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    timeout: ClassVar[float | None] = REQUEST_TIMEOUT
    server_version: str = "tunnelgate"
    sys_version: str = ""
    HOP_BY_HOP: frozenset[str] = frozenset(
        {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "trailers",
            "transfer-encoding",
            "upgrade",
        }
    )
    close_connection: bool = False
    _headers_sent: bool = False

    @property
    def app(self) -> App:
        server = self.server
        assert isinstance(server, PanelServer)
        return server.app

    def log_message(  # pyright: ignore[reportImplicitOverride]
        self, format: str, *args: object
    ) -> None:
        # Request lines contain registration tokens and grant URLs.
        pass

    def send(
        self,
        status: int,
        body: str | bytes = "",
        content: str = "text/html; charset=utf-8",
        headers: dict[str, str] | None = None,
    ) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.close_connection = True
        self.end_headers()
        self._headers_sent = True
        if self.command != "HEAD":
            _ = self.wfile.write(data)

    def redirect(self, location: str, cookie: str | None = None) -> None:
        headers = {"Location": location}
        if cookie:
            headers["Set-Cookie"] = cookie
        self.send(303, headers=headers)

    def cookie(self, name: str) -> str:
        for item in self.headers.get("Cookie", "").split(";"):
            key, _, value = item.strip().partition("=")
            if key == name:
                return value
        return ""

    def read_body(self, limit: int) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise HttpError(400, "Unsupported encoding")
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except ValueError as exc:
            raise HttpError(400, "Invalid request size") from exc
        if length < 0:
            raise HttpError(400, "Invalid request size")
        if length > limit:
            raise HttpError(413, "Request too large")
        return self.rfile.read(length)

    def form(self) -> dict[str, str]:
        raw = self.read_body(MAX_FORM_BODY)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HttpError(400, "Invalid form encoding") from exc
        return {
            key: values[0]
            for key, values in urllib.parse.parse_qs(
                text, keep_blank_values=True
            ).items()
        }

    def json_body(self) -> dict[str, object]:
        raw = self.read_body(MAX_JSON_BODY)
        try:
            data = cast(object, json.loads(raw.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HttpError(400, "Invalid JSON") from exc
        if not isinstance(data, dict):
            raise HttpError(400, "Expected JSON object")
        mapping = cast(dict[object, object], data)
        result: dict[str, object] = {}
        for key, value in mapping.items():
            if not isinstance(key, str):
                raise HttpError(400, "Expected JSON object")
            result[key] = value
        return result

    def do_GET(self) -> None:
        self.dispatch()

    def do_HEAD(self) -> None:
        self.dispatch()

    def do_POST(self) -> None:
        self.dispatch()

    def dispatch(self) -> None:
        try:
            self.route()
        except HttpError as exc:
            self.fail(exc.status, exc.message)
        except TimeoutError:
            self.fail(408, "Request timeout")
        except Exception:
            logger.exception("Unhandled error while handling a request")
            self.fail(500, "Internal server error")

    def fail(self, status: int, message: str) -> None:
        if self._headers_sent:
            self.close_connection = True
            return
        try:
            self.send(status, message, "text/plain; charset=utf-8")
        except OSError:
            self.close_connection = True

    def route(self) -> None:
        settings = self.app.settings
        parsed = urllib.parse.urlsplit(self.path)
        host = self.headers.get("Host", "").split(":", 1)[0].strip().lower().rstrip(".")
        if parsed.path == "/healthz":
            return self.send(200, "ok", "text/plain; charset=utf-8")
        if parsed.path == "/tls-allow":
            return self.tls_allow(parsed)
        if host == settings.domain:
            return self.panel(parsed.path)
        rid = self.luci_subdomain(host)
        if rid:
            return self.luci(rid, parsed)
        return self.send(404, "Unknown host")

    def luci_subdomain(self, host: str) -> str:
        suffix = ".luci." + self.app.settings.domain
        if not host.endswith(suffix):
            return ""
        rid = host[: -len(suffix)]
        return rid if re.fullmatch(r"[0-9a-f]{1,64}", rid) else ""

    def tls_allow(self, parsed: urllib.parse.SplitResult) -> None:
        settings = self.app.settings
        name = (
            urllib.parse.parse_qs(parsed.query)
            .get("domain", [""])[0]
            .strip()
            .lower()
            .rstrip(".")
        )
        if name == settings.domain:
            allowed = True
        else:
            rid = self.luci_subdomain(name)
            allowed = bool(rid) and self.app.store.get_device(rid) is not None
        return self.send(200 if allowed else 403, "", "text/plain; charset=utf-8")

    def panel(self, path: str) -> None:
        if path == "/api/enroll" and self.command == "POST":
            return self.enroll()
        if path == "/login" and self.command == "POST":
            return self.login()
        if not self.app.store.session_valid(self.cookie("tg_session"), "admin"):
            if self.command == "POST":
                return self.redirect("/")
            return self.send(200, pages.login_page())
        if self.command == "POST":
            if self.headers.get("Origin") != self.app.settings.public_url:
                return self.send(403, "Invalid origin")
            if path == "/add":
                return self.add_device()
            if path == "/delete":
                return self.delete_device()
            if path == "/logout":
                return self.logout()
            return self.send(404, "Not found")
        if path == "/export":
            return self.export_config()
        if path.startswith("/open/"):
            return self.open_luci(path)
        if path != "/":
            return self.send(404, "Not found")
        return self.dashboard()

    def login(self) -> None:
        key = self.form().get("key", "")
        if secrets.compare_digest(
            key.encode("utf-8"), self.app.admin_key.encode("utf-8")
        ):
            token = self.app.store.issue_session("admin", SESSION_TTL)
            return self.redirect(
                "/",
                f"tg_session={token}; Secure; HttpOnly; SameSite=Strict; Path=/",
            )
        time.sleep(1)
        return self.send(403, pages.message_page("Invalid admin key"))

    def add_device(self) -> None:
        name = " ".join(self.form().get("name", "").split())[:100] or "Device"
        token = secrets.token_urlsafe(32)
        expires = int(time.time()) + ENROLL_TTL
        try:
            _ = self.app.store.create_device(
                name, hash_token(token), expires, active_ports()
            )
        except PortPoolExhausted:
            raise HttpError(409, "Port pool exhausted")
        body = pages.enrolled_page(self.app.settings.public_url, token)
        return self.send(200, body)

    def delete_device(self) -> None:
        rid = self.form().get("id", "")
        removed = self.app.store.delete_device(rid)
        if removed is not None:
            terminate_tunnels([removed.sshport, removed.luciport])
        return self.send(200, pages.deleted_page())

    def logout(self) -> None:
        self.app.store.drop_session(self.cookie("tg_session"))
        return self.redirect("/")

    def open_luci(self, path: str) -> None:
        match = re.fullmatch(r"/open/([0-9a-f]{1,64})", path)
        if not match:
            return self.send(404, "Not found")
        rid = match.group(1)
        if self.app.store.get_device(rid) is None:
            return self.send(404, "Not found")
        grant = self.app.store.issue_session(rid, GRANT_TTL)
        return self.redirect(
            f"https://{rid}.luci.{self.app.settings.domain}/_grant?token={grant}"
        )

    def dashboard(self) -> None:
        body = pages.dashboard_page(self.app.store.list_devices(), active_ports())
        return self.send(200, body)

    def export_config(self) -> None:
        """Send the migration archive; backup.py documents its contents."""
        settings = self.app.settings
        try:
            data = build_archive(settings, self.app.store.db_path, self.app.admin_key)
        except ExportError as exc:
            raise HttpError(500, str(exc))
        name = f"{settings.instance}-export-{time.strftime('%Y%m%d')}.tar.gz"
        return self.send(
            200,
            data,
            "application/gzip",
            {"Content-Disposition": f'attachment; filename="{name}"'},
        )

    def enroll(self) -> None:
        data = self.json_body()
        pubkey = normalize_public_key(data.get("public_key", ""))
        if not pubkey:
            return self.send(400, "Expected ed25519 public key")
        if not self.app.settings.host_key:
            return self.send(503, "SSH_HOST_KEY is not configured")
        token = data.get("token", "")
        if not isinstance(token, str):
            token = ""
        version = data.get("client_version")
        client_version = (
            version
            if isinstance(version, str) and RELEASE_NUMBER.fullmatch(version)
            else None
        )
        device = self.app.store.enroll_device(
            hash_token(token), pubkey, int(time.time()), client_version
        )
        if device is None:
            return self.send(403, "Invalid enrollment token")
        settings = self.app.settings
        payload = {
            "id": device.id,
            "host": settings.ssh_host,
            "port": settings.ssh_port,
            "user": settings.ssh_user,
            "ssh_port": device.sshport,
            "luci_port": device.luciport,
            "host_key": settings.host_key,
        }
        return self.send(200, json.dumps(payload), "application/json")

    def luci(self, rid: str, parsed: urllib.parse.SplitResult) -> None:
        device = self.app.store.get_device(rid)
        if device is None:
            return self.send(404, "Not found")
        if parsed.path == "/_grant":
            token = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
            if not self.app.store.consume_session(token, rid):
                return self.send(403, "Invalid grant")
            session = self.app.store.issue_session(rid, SESSION_TTL)
            cookie = f"tg_luci={session}; Secure; HttpOnly; SameSite=Strict; Path=/"
            return self.redirect("/", cookie)
        if not self.app.store.session_valid(self.cookie("tg_luci"), rid):
            return self.send(403, "Open LuCI from the dashboard")
        if self.command == "POST" and self.headers.get("Origin") != (
            f"https://{rid}.luci.{self.app.settings.domain}"
        ):
            return self.send(403, "Invalid origin")
        return self.proxy(device)

    def proxy(self, device: Device) -> None:
        settings = self.app.settings
        body = self.read_body(MAX_PROXY_BODY)
        headers: dict[str, str] = {}
        for name, value in self.headers.items():
            key = name.lower()
            if key in self.HOP_BY_HOP or key in (
                "host",
                "cookie",
                "authorization",
                "content-length",
                "expect",
            ):
                continue
            headers[name] = value
        headers["Host"] = f"{device.id}.luci.{settings.domain}"
        cookies = [
            part.strip()
            for part in self.headers.get("Cookie", "").split(";")
            if part.strip() and not part.strip().startswith("tg_luci=")
        ]
        if cookies:
            headers["Cookie"] = "; ".join(cookies)

        connection = http.client.HTTPConnection(
            "127.0.0.1", device.luciport, timeout=UPSTREAM_TIMEOUT
        )
        try:
            connection.request(self.command, self.path, body if body else None, headers)
            response = connection.getresponse()
            self.relay(response)
        except (OSError, http.client.HTTPException) as exc:
            raise HttpError(502, "Device unavailable") from exc
        finally:
            connection.close()

    def relay(self, response: http.client.HTTPResponse) -> None:
        no_body = (
            self.command == "HEAD"
            or response.status in (204, 304)
            or 100 <= response.status < 200
        )
        content_length = response.getheader("Content-Length")
        chunked = False
        self.send_response(response.status, response.reason)
        for name, value in response.getheaders():
            key = name.lower()
            if key in self.HOP_BY_HOP or key in (
                "content-length",
                "server",
                "date",
            ):
                continue
            self.send_header(name, value)
        if no_body:
            if content_length is not None:
                self.send_header("Content-Length", content_length)
        elif content_length is not None and not response.chunked:
            self.send_header("Content-Length", content_length)
        else:
            chunked = True
            self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self._headers_sent = True
        if no_body:
            return
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            if chunked:
                _ = self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
                _ = self.wfile.write(chunk)
                _ = self.wfile.write(b"\r\n")
            else:
                _ = self.wfile.write(chunk)
        if chunked:
            _ = self.wfile.write(b"0\r\n\r\n")

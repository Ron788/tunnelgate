"""Shared TLS allow gate for all Tunnelgate instances on the server.

Each panel instance validates only its own domain and its own devices.
Caddy has a single global on-demand TLS `ask` endpoint, so with more than
one instance it points here. The gate reads the instance registry and asks
the matching panel over loopback.
"""

from __future__ import annotations

import http.client
import re
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

GATE_PORT = 8099
REGISTRY_DIR = Path("/etc/tunnelgate-instances")
DOMAIN_RE = re.compile(r"[a-z0-9][a-z0-9.-]*")
UPSTREAM_TIMEOUT = 2.0


@dataclass(frozen=True)
class Instance:
    domain: str
    port: int


def _read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for line in text.splitlines():
        key, separator, value = line.strip().partition("=")
        if separator:
            values[key] = value.strip()
    return values


def load_instances(registry_dir: Path = REGISTRY_DIR) -> list[Instance]:
    instances: list[Instance] = []
    try:
        paths = sorted(registry_dir.glob("*.env"))
    except OSError:
        return instances
    for path in paths:
        values = _read_env(path)
        domain = values.get("DOMAIN", "").lower().rstrip(".")
        port = values.get("PORT", "")
        if not domain or DOMAIN_RE.fullmatch(domain) is None:
            continue
        if not port.isdigit():
            continue
        port_number = int(port)
        if not 1 <= port_number <= 65535:
            continue
        instances.append(Instance(domain=domain, port=port_number))
    return instances


def panel_allows(instance: Instance, domain: str) -> bool:
    query = urllib.parse.urlencode({"domain": domain})
    connection = http.client.HTTPConnection(
        "127.0.0.1", instance.port, timeout=UPSTREAM_TIMEOUT
    )
    try:
        connection.request("GET", "/tls-allow?" + query)
        response = connection.getresponse()
        _ = response.read()
        return response.status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def domain_allowed(domain: str, registry_dir: Path = REGISTRY_DIR) -> bool:
    name = domain.strip().lower().rstrip(".")
    if not name:
        return False
    for instance in load_instances(registry_dir):
        suffix = ".luci." + instance.domain
        if name != instance.domain and not name.endswith(suffix):
            continue
        if panel_allows(instance, name):
            return True
    return False


class GateServer(ThreadingHTTPServer):
    registry_dir: Path

    def __init__(
        self, address: tuple[str, int], registry_dir: Path = REGISTRY_DIR
    ) -> None:
        self.registry_dir = registry_dir
        super().__init__(address, GateHandler)


class GateHandler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    server_version: str = "tunnelgate-tlsgate"
    sys_version: str = ""
    timeout: ClassVar[float | None] = 10
    close_connection: bool = False

    @property
    def gate(self) -> GateServer:
        server = self.server
        assert isinstance(server, GateServer)
        return server

    def log_message(  # pyright: ignore[reportImplicitOverride]
        self, format: str, *args: object
    ) -> None:
        pass

    def send_text(self, status: int, body: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.close_connection = True
        self.end_headers()
        _ = self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/healthz":
            return self.send_text(200, "ok")
        if parsed.path != "/tls-allow":
            return self.send_text(404)
        domain = urllib.parse.parse_qs(parsed.query).get("domain", [""])[0]
        allowed = domain_allowed(domain, self.gate.registry_dir)
        return self.send_text(200 if allowed else 403)


def main() -> None:
    server = GateServer(("127.0.0.1", GATE_PORT), REGISTRY_DIR)
    print(
        f"TLS gate listening on 127.0.0.1:{GATE_PORT}, registry {REGISTRY_DIR}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()

import os
import re
from dataclasses import dataclass
from pathlib import Path

INSTANCE_RE = re.compile(r"[a-z][a-z0-9-]*")


def read_env_file(path: Path) -> dict[str, str]:
    """Read a simple KEY=VALUE environment file, ignoring comments.

    Quoting is not preserved: the installer writes SSH_HOST_KEY wrapped in
    double quotes because the key contains spaces.
    """
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        key, separator, value = entry.partition("=")
        if not separator or not key:
            continue
        values[key] = value.strip().strip('"').strip("'")
    return values


@dataclass(frozen=True)
class Settings:
    """Runtime configuration loaded from environment variables."""

    data_dir: Path
    domain: str
    ssh_host: str
    ssh_port: int
    ssh_user: str
    host_key: str
    port: int
    tunnel_port_first: int = 20000
    tunnel_port_last: int = 29999
    instance: str = "tunnelgate"
    host_key_file: str = ""

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65535:
            raise ValueError("Invalid panel port")
        if not 1 <= self.ssh_port <= 65535:
            raise ValueError("Invalid SSH port")
        if not (1024 <= self.tunnel_port_first <= self.tunnel_port_last <= 65534):
            raise ValueError("Invalid tunnel port range")
        if INSTANCE_RE.fullmatch(self.instance) is None:
            raise ValueError("Invalid instance name")

    @property
    def public_url(self) -> str:
        return "https://" + self.domain

    @classmethod
    def from_env(cls) -> "Settings":
        domain = os.environ.get("DOMAIN", "localhost").strip().lower().rstrip(".")
        return cls(
            data_dir=Path(os.environ.get("DATA_DIR", "./data")),
            domain=domain,
            ssh_host=os.environ.get("SSH_HOST", domain),
            ssh_port=int(os.environ.get("SSH_PORT", "2222")),
            ssh_user=os.environ.get("SSH_USER", "tunnel"),
            host_key=os.environ.get("SSH_HOST_KEY", "").strip(),
            port=int(os.environ.get("PORT", "8080")),
            tunnel_port_first=int(os.environ.get("TUNNEL_PORT_FIRST", "20000")),
            tunnel_port_last=int(os.environ.get("TUNNEL_PORT_LAST", "29999")),
            instance=os.environ.get("INSTANCE", "tunnelgate").strip() or "tunnelgate",
            host_key_file=os.environ.get("SSH_HOST_KEY_FILE", "").strip(),
        )

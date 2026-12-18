from dataclasses import dataclass
import os
from pathlib import Path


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
    tunnel_port_last: int = 60000

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65535:
            raise ValueError("Invalid panel port")
        if not 1 <= self.ssh_port <= 65535:
            raise ValueError("Invalid SSH port")
        if not (
            1024
            <= self.tunnel_port_first
            <= self.tunnel_port_last
            <= 65534
        ):
            raise ValueError("Invalid tunnel port range")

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
            tunnel_port_first=int(
                os.environ.get("TUNNEL_PORT_FIRST", "20000")
            ),
            tunnel_port_last=int(
                os.environ.get("TUNNEL_PORT_LAST", "60000")
            ),
        )

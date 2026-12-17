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
        )

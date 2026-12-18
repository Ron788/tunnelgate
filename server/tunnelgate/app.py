from dataclasses import dataclass
import os

from .config import Settings
from .security import load_admin_key
from .storage import Store


@dataclass(frozen=True)
class App:
    settings: Settings
    store: Store
    admin_key: str


def create_app(settings: Settings) -> App:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    # 711: sshd checks authorized_keys as the tunnel user and must be able
    # to traverse the directory, while the files inside stay private to root.
    os.chmod(settings.data_dir, 0o711)
    store = Store(
        settings.data_dir,
        settings.tunnel_port_first,
        settings.tunnel_port_last,
    )
    return App(
        settings=settings,
        store=store,
        admin_key=load_admin_key(settings.data_dir),
    )

#!/usr/bin/env python3
"""Entry point for the Tunnelgate panel server."""

from pathlib import Path
import sys

if __package__ in (None, ""):
    # Support both `python3 server/main.py` and `python3 -m server.main`.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server.tunnelgate.app import create_app
from server.tunnelgate.config import Settings
from server.tunnelgate.web import PanelServer


def main() -> None:
    settings = Settings.from_env()
    app = create_app(settings)
    server = PanelServer(("127.0.0.1", settings.port), app)
    print("Admin key file:", settings.data_dir / "admin-key", flush=True)
    print("Listening on 127.0.0.1:%d" % settings.port, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Entry point for the Tunnelgate panel server."""

import argparse
import sys
from pathlib import Path

if __package__ in (None, ""):
    # Support both `python3 server/main.py` and `python3 -m server.main`.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server.tunnelgate import __version__
from server.tunnelgate.app import create_app
from server.tunnelgate.config import Settings
from server.tunnelgate.web import PanelServer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument(
        "--version", action="version", version=f"Tunnelgate server {__version__}"
    )
    _ = parser.parse_args()
    settings = Settings.from_env()
    app = create_app(settings)
    server = PanelServer(("127.0.0.1", settings.port), app)
    print("Admin key file:", settings.data_dir / "admin-key", flush=True)
    print(f"Listening on 127.0.0.1:{settings.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

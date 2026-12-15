"""Tor runtime path helpers and non-default port allocation."""

from __future__ import annotations

import os
import socket
import sys
import tempfile
from pathlib import Path

# Share the runtime Tor Expert Bundle directory with OnionAggregate if present
TOR_RUNTIME_APP_NAME = "OnionAggregate"

# Never use default Tor ports (9050/9051) or Tor Browser ports (9150/9151)
PREFERRED_TOR_SOCKS_PORT_START = 19450
PREFERRED_TOR_SOCKS_PORT_END = 19550


def get_tor_runtime_dir() -> Path:
    """Directory where the runtime-downloaded Tor Expert Bundle is stored."""
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(local_app_data) / TOR_RUNTIME_APP_NAME / "tor-runtime"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / TOR_RUNTIME_APP_NAME / "tor-runtime"
    xdg_data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg_data) / TOR_RUNTIME_APP_NAME / "tor-runtime"


def find_free_tor_port() -> int:
    """Find an available localhost TCP port outside Tor's default 9050/9051/9150/9151."""
    forbidden = {9050, 9051, 9150, 9151}
    for port in range(PREFERRED_TOR_SOCKS_PORT_START, PREFERRED_TOR_SOCKS_PORT_END):
        if port in forbidden:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue

    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            if port not in forbidden:
                return port


def create_ephemeral_tor_data_dir() -> Path:
    """Create a temporary directory for Tor's ephemeral runtime state."""
    return Path(tempfile.mkdtemp(prefix="oa_mcp_tor_"))

"""Tests for Tor configuration and TorManager helpers."""

from __future__ import annotations

import shutil

from onion_aggregate_mcp.tor.config import create_ephemeral_tor_data_dir, find_free_tor_port
from onion_aggregate_mcp.tor.manager import TorManager, detect_tor_platform


def test_find_free_tor_port_avoids_defaults() -> None:
    port = find_free_tor_port()
    assert isinstance(port, int)
    assert port not in {9050, 9051, 9150, 9151}
    assert 1024 <= port <= 65535


def test_detect_tor_platform() -> None:
    tag, exe = detect_tor_platform()
    assert tag in {
        "windows-x86_64",
        "windows-i686",
        "macos-aarch64",
        "macos-x86_64",
        "linux-aarch64",
        "linux-i686",
        "linux-x86_64",
    }
    assert exe in {"tor", "tor.exe"}


def test_ephemeral_data_dir_cleanup() -> None:
    d = create_ephemeral_tor_data_dir()
    assert d.is_dir()
    shutil.rmtree(d)
    assert not d.exists()


def test_tor_manager_initial_state(tmp_path) -> None:
    mgr = TorManager(runtime_dir=tmp_path)
    assert not mgr.is_tor_installed()
    assert not mgr.is_running()
    assert mgr.socks_port is None

"""Runtime Tor Expert Bundle downloader and isolated Tor process manager."""

from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import requests

from onion_aggregate_mcp.tor.config import (
    create_ephemeral_tor_data_dir,
    find_free_tor_port,
    get_tor_runtime_dir,
)

TOR_DIST_BASE = "https://dist.torproject.org/torbrowser/"
FALLBACK_VERSIONS = ["14.5.2", "14.5.1", "14.5", "14.0.9", "14.0.8", "14.0.7"]


def detect_tor_platform() -> tuple[str, str]:
    """Return (tor_os_arch_tag, tor_executable_name) for the current platform."""
    sys_name = sys.platform
    machine = platform.machine().lower()

    if sys_name == "win32":
        arch = "windows-x86_64" if machine in ("amd64", "x86_64", "arm64") else "windows-i686"
        return arch, "tor.exe"
    if sys_name == "darwin":
        arch = "macos-aarch64" if machine in ("arm64", "aarch64") else "macos-x86_64"
        return arch, "tor"
    if machine in ("aarch64", "arm64"):
        return "linux-aarch64", "tor"
    if machine in ("i386", "i686", "x86"):
        return "linux-i686", "tor"
    return "linux-x86_64", "tor"


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    parts: list[int] = []
    for p in ver.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return tuple(parts)


class TorManager:
    """Downloads Tor Expert Bundle at runtime and manages an isolated Tor subprocess."""

    def __init__(self, runtime_dir: Optional[Path] = None) -> None:
        self.runtime_dir = runtime_dir or get_tor_runtime_dir()
        self.platform_tag, self.exe_name = detect_tor_platform()
        self.socks_port: Optional[int] = None
        self.bootstrap_pct: int = 0
        self.bootstrap_phase: str = "Not started"
        self.last_error: Optional[str] = None
        self._process: Optional[subprocess.Popen[str]] = None
        self._ephemeral_data_dir: Optional[Path] = None
        self._lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._stop_requested = False

    @property
    def tor_executable(self) -> Path:
        return self.runtime_dir / "tor" / self.exe_name

    def is_tor_installed(self) -> bool:
        return self.tor_executable.is_file()

    def is_running(self) -> bool:
        with self._lock:
            return self._process is not None and self._process.poll() is None

    def _discover_download_url(self) -> tuple[str, str]:
        """Query dist.torproject.org for the latest stable Tor Expert Bundle URL."""
        versions: list[str] = []
        try:
            resp = requests.get(TOR_DIST_BASE, timeout=15)
            resp.raise_for_status()
            found = re.findall(r'href="(\d+\.\d+(?:\.\d+)?)/"', resp.text)
            unique = sorted(set(found), key=_parse_version_tuple, reverse=True)
            versions.extend(unique[:8])
        except Exception:
            pass

        for fb in FALLBACK_VERSIONS:
            if fb not in versions:
                versions.append(fb)

        for ver in versions:
            filename = f"tor-expert-bundle-{self.platform_tag}-{ver}.tar.gz"
            url = f"{TOR_DIST_BASE}{ver}/{filename}"
            try:
                head = requests.head(url, timeout=10, allow_redirects=True)
                if head.status_code == 200:
                    return url, ver
            except Exception:
                continue

        raise RuntimeError(
            f"Could not locate a Tor Expert Bundle for {self.platform_tag} at {TOR_DIST_BASE}"
        )

    def ensure_tor_downloaded(
        self,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
    ) -> Path:
        """Download and extract the Tor Expert Bundle for the current platform if missing."""
        if self.is_tor_installed():
            if progress_cb:
                progress_cb(100, 100, "Tor runtime ready")
            return self.tor_executable

        if progress_cb:
            progress_cb(0, 0, f"Locating Tor Expert Bundle ({self.platform_tag})...")

        url, version = self._discover_download_url()
        self.runtime_dir.mkdir(parents=True, exist_ok=True)

        tmp_fd, tmp_path_str = tempfile.mkstemp(prefix="tor_bundle_", suffix=".tar.gz")
        os.close(tmp_fd)
        tmp_archive = Path(tmp_path_str)

        try:
            if progress_cb:
                progress_cb(0, 0, f"Downloading Tor {version} ({self.platform_tag})...")

            with requests.get(url, stream=True, timeout=60) as resp:
                resp.raise_for_status()
                total = int(resp.headers.get("Content-Length") or 0)
                downloaded = 0
                with open(tmp_archive, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if self._stop_requested:
                            raise RuntimeError("Download cancelled")
                        if not chunk:
                            continue
                        f.write(chunk)
                        downloaded += len(chunk)
                        if progress_cb:
                            progress_cb(downloaded, total, f"Downloading Tor {version}...")

            if progress_cb:
                progress_cb(0, 0, "Extracting Tor runtime...")

            extract_tmp = Path(tempfile.mkdtemp(prefix="tor_extract_"))
            try:
                with tarfile.open(tmp_archive, "r:gz") as tar:
                    for member in tar.getmembers():
                        member_path = (extract_tmp / member.name).resolve()
                        if not str(member_path).startswith(str(extract_tmp.resolve())):
                            raise RuntimeError(f"Unsafe archive path: {member.name}")
                    tar.extractall(extract_tmp)

                for sub in ("tor", "data"):
                    src_sub = extract_tmp / sub
                    dst_sub = self.runtime_dir / sub
                    if src_sub.exists():
                        if dst_sub.exists():
                            shutil.rmtree(dst_sub, ignore_errors=True)
                        shutil.copytree(src_sub, dst_sub)

                if not self.is_tor_installed():
                    for candidate in extract_tmp.rglob(self.exe_name):
                        if candidate.is_file():
                            (self.runtime_dir / "tor").mkdir(parents=True, exist_ok=True)
                            shutil.copy2(candidate, self.tor_executable)
                            break

                if not self.is_tor_installed():
                    raise RuntimeError("Tor executable not found inside downloaded bundle")

                if sys.platform != "win32":
                    os.chmod(self.tor_executable, 0o755)
            finally:
                shutil.rmtree(extract_tmp, ignore_errors=True)
        finally:
            try:
                tmp_archive.unlink(missing_ok=True)
            except OSError:
                pass

        if progress_cb:
            progress_cb(100, 100, f"Tor {version} ready")
        return self.tor_executable

    def ensure_started(self, timeout_sec: float = 90.0) -> int:
        """Thread-safe helper that downloads Tor if needed and starts it."""
        with self._start_lock:
            if self.is_running() and self.socks_port is not None and self.bootstrap_pct >= 100:
                return self.socks_port
            try:
                self.last_error = None
                self.ensure_tor_downloaded()
                return self.start(timeout_sec=timeout_sec)
            except Exception as exc:
                self.last_error = str(exc)
                raise

    def start(
        self,
        bootstrap_cb: Optional[Callable[[int, str], None]] = None,
        timeout_sec: float = 90.0,
    ) -> int:
        """Start Tor on a non-default port with an ephemeral data directory."""
        if self.is_running() and self.socks_port is not None and self.bootstrap_pct >= 100:
            return self.socks_port

        if not self.is_tor_installed():
            raise FileNotFoundError(f"Tor executable missing at {self.tor_executable}")

        self._stop_requested = False
        self.bootstrap_pct = 0
        self.bootstrap_phase = "Starting"
        port = find_free_tor_port()
        data_dir = create_ephemeral_tor_data_dir()

        cmd = [
            str(self.tor_executable),
            "--SocksPort",
            f"127.0.0.1:{port}",
            "--ControlPort",
            "0",
            "--DataDirectory",
            str(data_dir),
            "--AvoidDiskWrites",
            "1",
            "--ClientOnly",
            "1",
            "--Log",
            "notice stdout",
        ]

        geoip = self.runtime_dir / "data" / "geoip"
        geoip6 = self.runtime_dir / "data" / "geoip6"
        if geoip.is_file():
            cmd.extend(["--GeoIPFile", str(geoip)])
        if geoip6.is_file():
            cmd.extend(["--GeoIPv6File", str(geoip6)])

        env = os.environ.copy()
        tor_dir = str(self.tor_executable.parent)
        if sys.platform == "linux":
            existing = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{tor_dir}:{existing}" if existing else tor_dir
        elif sys.platform == "darwin":
            existing = env.get("DYLD_LIBRARY_PATH", "")
            env["DYLD_LIBRARY_PATH"] = f"{tor_dir}:{existing}" if existing else tor_dir

        creationflags = 0
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NO_WINDOW

        with self._lock:
            self._ephemeral_data_dir = data_dir
            self.socks_port = port
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
                cwd=tor_dir,
                creationflags=creationflags,
            )

        if bootstrap_cb:
            bootstrap_cb(0, f"Starting Tor on 127.0.0.1:{port}...")

        bootstrapped = False
        deadline = time.monotonic() + timeout_sec
        proc = self._process

        while time.monotonic() < deadline:
            if self._stop_requested:
                self.stop()
                raise RuntimeError("Tor startup cancelled")

            if proc.poll() is not None:
                remaining = proc.stdout.read() if proc.stdout else ""
                self.stop()
                raise RuntimeError(
                    f"Tor exited unexpectedly (code {proc.returncode}): {remaining[-400:]}"
                )

            line = proc.stdout.readline() if proc.stdout else ""
            if not line:
                time.sleep(0.05)
                continue

            m = re.search(r"Bootstrapped\s+(\d+)%\s*(?:\(([^)]+)\))?:\s*(.*)", line)
            if m:
                pct = int(m.group(1))
                phase = m.group(3).strip()
                self.bootstrap_pct = pct
                self.bootstrap_phase = phase
                if bootstrap_cb:
                    bootstrap_cb(pct, f"Tor {pct}%: {phase}")
                if pct >= 100:
                    bootstrapped = True
                    break

        if not bootstrapped:
            self.stop()
            raise TimeoutError("Tor failed to bootstrap within timeout")

        for _ in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)

        def _drain_stdout(p: subprocess.Popen[str]) -> None:
            if not p.stdout:
                return
            try:
                for _ in p.stdout:
                    pass
            except Exception:
                pass

        threading.Thread(target=_drain_stdout, args=(proc,), daemon=True).start()
        return port

    def stop(self) -> None:
        """Terminate the managed Tor process and wipe its ephemeral data directory."""
        self._stop_requested = True
        with self._lock:
            proc = self._process
            self._process = None
            data_dir = self._ephemeral_data_dir
            self._ephemeral_data_dir = None
            self.socks_port = None
            self.bootstrap_pct = 0
            self.bootstrap_phase = "Stopped"

        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            except Exception:
                pass
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass

        if data_dir is not None and data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)

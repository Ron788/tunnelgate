import os
import signal
from collections.abc import Iterable
from pathlib import Path


def listening_sockets() -> list[tuple[int, str]]:
    """Return (local_port, inode) pairs for TCP sockets in LISTEN state."""
    sockets: list[tuple[int, str]] = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(path).read_text(encoding="ascii").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 10 or fields[3] != "0A":
                continue
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
            except ValueError:
                continue
            if fields[9] != "0":
                sockets.append((port, fields[9]))
    return sockets


def listening_inodes(ports: Iterable[int]) -> set[str]:
    """Inode numbers of TCP sockets listening on the given local ports."""
    wanted = set(ports)
    return {
        inode for port, inode in listening_sockets()
        if port in wanted
    }


def active_ports() -> set[int]:
    return {port for port, _ in listening_sockets()}


def terminate_tunnels(ports: Iterable[int]) -> None:
    """Terminate sshd sessions that own the forwarding listeners on ports."""
    inodes = listening_inodes(ports)
    if not inodes:
        return
    targets = {"socket:[%s]" % inode for inode in inodes}
    own_pid = os.getpid()
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit() or int(entry.name) == own_pid:
            continue
        try:
            cmdline = Path(entry.path, "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if not cmdline or b"sshd" not in cmdline[0].lower():
            continue
        found = False
        try:
            for descriptor in os.scandir(Path(entry.path, "fd")):
                try:
                    if os.readlink(descriptor.path) in targets:
                        found = True
                        break
                except OSError:
                    continue
        except OSError:
            continue
        if found:
            try:
                os.kill(int(entry.name), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass

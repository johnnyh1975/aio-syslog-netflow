"""Datagrams the kernel dropped before the process saw them (Linux only).

When a UDP socket's receive buffer is full, the kernel discards new
datagrams and counts them in the ``drops`` column of ``/proc/net/udp``
and ``/proc/net/udp6``, per socket. The process gets no other signal, so
without this the loss would be invisible. Read in an executor: it is
file I/O, if quick.
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

_TABLES = (Path("/proc/net/udp"), Path("/proc/net/udp6"))
_RMEM_MAX = Path("/proc/sys/net/core/rmem_max")
#: Columns: sl local rem st tx:rx tr:tm retrnsmt uid timeout inode ref pointer drops
_INODE, _DROPS = 9, 12


def counts_drops(tables: tuple[Path, ...] = _TABLES) -> bool:
    """Whether this system has the tables (Linux). Elsewhere, such as on
    macOS, kernel drops cannot be read and are reported as unknown, never
    as zero."""
    return any(table.exists() for table in tables)


def socket_inode(sock: socket.socket) -> int:
    """The inode that identifies ``sock`` in /proc."""
    return os.fstat(sock.fileno()).st_ino


def parse_drops(table: str, inode: int) -> int | None:
    """The drops of the socket with ``inode`` in one /proc table's text."""
    wanted = str(inode)
    for line in table.splitlines()[1:]:
        columns = line.split()
        if len(columns) > _DROPS and columns[_INODE] == wanted:
            try:
                return int(columns[_DROPS])
            except ValueError:
                return None
    return None


def read_drops(inode: int, tables: tuple[Path, ...] = _TABLES) -> int | None:
    """Kernel drops of the socket with ``inode``; ``None`` where unknown."""
    for table in tables:
        try:
            text = table.read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        drops = parse_drops(text, inode)
        if drops is not None:
            return drops
    return None


def read_rmem_max(path: Path = _RMEM_MAX) -> int | None:
    """The largest receive buffer a socket may ask for (Linux), in bytes;
    ``None`` where unknown. It bounds what DEFAULT_RCVBUF can get."""
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None

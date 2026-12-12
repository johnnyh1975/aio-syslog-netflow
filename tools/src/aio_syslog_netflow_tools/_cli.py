"""Small helpers the commands share. Deliberately not a framework: each
removes one piece of code that would otherwise be copied."""

from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aio_syslog_netflow as asnf

from ._report import Report

#: Seconds between progress lines while a command listens.
PROGRESS_EVERY = 10.0
#: Seconds between calls of a progress callback (a caller's own display).
CALLBACK_EVERY = 1.0


@dataclass(frozen=True, slots=True)
class Progress:
    """How far a listening check is, for a caller that shows it itself (a
    Home Assistant config flow, say) instead of the console lines.

    ``duration`` is 0 when the check listens until it is cancelled."""

    elapsed: float
    duration: float
    count: int
    unit: str
    extra: str | None = None

    @property
    def fraction(self) -> float | None:
        """Share of the listening time gone, 0 to 1; None without an end."""
        if not self.duration:
            return None
        return min(self.elapsed / self.duration, 1.0)


#: Receives a :class:`Progress` about once a second while a check listens.
ProgressCallback = Callable[[Progress], None]


def check_writable(parser: argparse.ArgumentParser, *paths: Path | None) -> None:
    """Stop before listening, not after, if an output file cannot be written,
    or if two outputs are the same file (the report would overwrite the
    capture)."""
    given = [path for path in paths if path is not None]
    if len({path.resolve() for path in given}) < len(given):
        parser.error("--dump and --report must be different files")
    for path in paths:
        if path is None:
            continue
        folder = path.parent if str(path.parent) else Path(".")
        if path.is_dir():
            parser.error(f"{path} is a folder, not a file")
        if not folder.is_dir():
            parser.error(f"folder {folder} does not exist")
        if not os.access(folder, os.W_OK) or (path.exists() and not os.access(path, os.W_OK)):
            parser.error(f"cannot write {path}")


def explain_bind_error(err: asnf.BindError, port: int) -> str:
    """What went wrong binding ``port``, and what to do about it."""
    if isinstance(err, asnf.PortInUseError):
        return (
            f"port {port} is already in use. Often that is Home Assistant itself (an "
            "integration receiving syslog) or a syslog daemon. Stop it for the test, or "
            "choose another port with --port"
        )
    if isinstance(err, asnf.PermissionDeniedError):
        return (
            f"no permission to bind port {port}. Ports below 1024 need root or "
            "CAP_NET_BIND_SERVICE; use a port such as 5140 and point the device there"
        )
    if isinstance(err, asnf.AddressNotAvailableError):
        return f"{err}. Check --bind: it must be an address of this machine"
    return str(err)


def free_port(kind: socket.SocketKind, host: str = "127.0.0.1") -> int:
    """A port that was free on ``host`` a moment ago."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, kind) as sock:
        sock.bind((host, 0))
        port: int = sock.getsockname()[1]
    return port


async def until(condition: Callable[[], bool], seconds: float) -> bool:
    """Wait until ``condition`` holds; ``False`` after ``seconds``."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    while not condition():
        if loop.time() > deadline:
            return False
        await asyncio.sleep(0.01)
    return True


async def settled(read: Callable[[], int], quiet: float = 0.3, seconds: float = 10.0) -> None:
    """Wait until ``read()`` has not changed for ``quiet`` seconds."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    last, since = read(), loop.time()
    while loop.time() < deadline:
        await asyncio.sleep(0.05)
        now = read()
        if now != last:
            last, since = now, loop.time()
        elif loop.time() - since >= quiet:
            return


async def listen(
    duration: float,
    count: Callable[[], int],
    unit: str,
    started: float,
    report: Report,
    extra: Callable[[], str] | None = None,
    progress: ProgressCallback | None = None,
) -> None:
    """Wait ``duration`` seconds (0: until Ctrl-C), showing how many
    ``unit`` arrived, and ``extra()`` after them if given. Ctrl-C ends the
    wait, not the command, so the report still comes.

    With ``progress``, the counts go to that callback about once a second
    and no progress line is written to the report."""
    every = PROGRESS_EVERY if progress is None else CALLBACK_EVERY
    try:
        while not duration or time.monotonic() - started < duration:
            left = duration - (time.monotonic() - started) if duration else every
            await asyncio.sleep(min(every, max(left, 0)))
            elapsed = time.monotonic() - started
            more = extra() if extra is not None else None
            if progress is not None:
                progress(Progress(elapsed, duration, count(), unit, more))
                continue
            tail = f"; {more}" if more is not None else ""
            report.out.write(f"      ... {count()} {unit} after {elapsed:.0f} s{tail}\n")
            report.out.flush()
    except asyncio.CancelledError:
        # Ctrl-C in a command cancels once and still wants the report. A
        # caller with its own progress display (Home Assistant closing the
        # dialog, or stopping) means it: the check ends without a report.
        task = asyncio.current_task()
        if progress is not None or task is None or task.uncancel() > 0:
            raise


def listening_for(duration: float, progress: ProgressCallback | None) -> str:
    """How long a check listens, as the tail of its "Listening" line. The
    Ctrl-C hint is for the console only: a caller with its own progress
    display ends the check its own way."""
    if progress is not None:
        return f" for {duration:.0f} s" if duration else ""
    return f" for {duration:.0f} s; Ctrl-C ends early" if duration else "; Ctrl-C ends"


def run(main: Callable[[], Coroutine[Any, Any, int]]) -> int:
    """Run a command's coroutine; Ctrl-C ends it with exit code 130."""
    try:
        return asyncio.run(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

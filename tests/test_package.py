"""The installed package: version, typing marker, public surface."""

from __future__ import annotations

from importlib import resources
from importlib.metadata import version

import aio_syslog_netflow as asnf


def test_version_matches_the_installed_distribution() -> None:
    assert asnf.__version__ == version("aio-syslog-netflow")


def test_ships_the_typing_marker() -> None:
    assert resources.files("aio_syslog_netflow").joinpath("py.typed").is_file()


def test_public_surface_is_what_all_lists() -> None:
    public = {name for name in dir(asnf) if not name.startswith("_")}
    assert public - {"annotations"} <= set(asnf.__all__)

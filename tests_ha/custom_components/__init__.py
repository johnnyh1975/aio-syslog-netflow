"""The shipped diagnose integration, found from the repository root.

A regular package here, because pytest-homeassistant-custom-component brings
a ``custom_components`` package of its own that would otherwise win; its
path is extended so Home Assistant finds ``asnf_diagnose``."""

from pathlib import Path

__path__.append(str(Path(__file__).resolve().parents[2] / "custom_components"))

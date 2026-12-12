"""Custom integrations for the Home Assistant tests: the probe here, and
the shipped diagnose integration from the repository root.

A regular package, because pytest-homeassistant-custom-component brings a
``custom_components`` package of its own that would otherwise win; its
path is extended so Home Assistant also finds ``asnf_diagnose``."""

from pathlib import Path

__path__.append(str(Path(__file__).resolve().parents[2] / "custom_components"))

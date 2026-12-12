"""Self-test and field-test commands for aio-syslog-netflow.

Installed as a distribution of its own, so that the library registers no
commands in the environments it is used in. Every command only receives;
none sends anything to a device. See README.md.
"""

from __future__ import annotations

from ._cli import Progress, ProgressCallback

#: What a caller other than the commands may rely on: the Home Assistant
#: diagnose integration passes a :data:`ProgressCallback` to
#: ``verify_syslog.receive`` and ``verify_netflow.receive``.
__all__ = ["Progress", "ProgressCallback"]

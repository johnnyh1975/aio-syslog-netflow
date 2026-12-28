"""Self-test and field-test commands for aio-syslog-netflow.

Installed as a distribution of its own, so that the library registers no
commands in the environments it is used in. Every command only receives;
none sends anything to a device. See README.md.
"""

from __future__ import annotations

from ._cli import Progress, ProgressCallback
from ._report import FAILED, OK, SKIPPED, WARN, CheckResult, Report, is_label
from ._throughput import check_throughput

#: What a caller other than the commands may rely on. The Home Assistant
#: diagnose integration runs ``validate.validate``, :func:`check_throughput`,
#: ``verify_syslog.receive`` and ``verify_netflow.receive`` on a
#: :class:`Report` of its own and asks :func:`is_label` what of a device's
#: words it may show, with a :data:`ProgressCallback` instead of
#: console lines (cancelling such a check ends it without a report).
__all__ = [
    "FAILED",
    "OK",
    "SKIPPED",
    "WARN",
    "CheckResult",
    "Progress",
    "ProgressCallback",
    "Report",
    "check_throughput",
    "is_label",
]

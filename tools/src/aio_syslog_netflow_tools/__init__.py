"""Self-test and field-test commands for aio-syslog-netflow.

Installed as a distribution of its own, so that the library registers no
commands in the environments it is used in. Every command only receives;
none sends anything to a device. See README.md.
"""

from __future__ import annotations

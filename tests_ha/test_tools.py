"""asnf-validate inside Home Assistant's own event loop.

Home Assistant runs its loop with its own settings (eager tasks, its own
executor, debug checks in tests). Every check of asnf-validate runs here
in that loop, as it would in an integration, and none may fail.
"""

from __future__ import annotations

import io

import pytest
from aio_syslog_netflow_tools import _throughput as throughput
from aio_syslog_netflow_tools import validate
from aio_syslog_netflow_tools._report import FAILED, WARN, Report
from homeassistant.core import HomeAssistant


async def test_every_validate_check_passes_in_home_assistants_loop(hass: HomeAssistant) -> None:
    out = io.StringIO()
    report = Report("asnf-validate in Home Assistant", out=out)
    await validate.validate(report, check_usual_ports=False)
    failed = [(r.name, r.detail) for r in report.results if r.status == FAILED]
    assert failed == [], out.getvalue()
    assert len(report.results) >= 12


async def test_the_throughput_check_runs_in_home_assistants_loop(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two low rates each, so that the job stays short: what is checked is
    that the sender process and the climb work in this loop."""
    monkeypatch.setattr(throughput, "SYSLOG_RATES", (200, 400))
    monkeypatch.setattr(throughput, "NETFLOW_RATES", (10, 20))
    out = io.StringIO()
    report = Report("asnf-validate --throughput in Home Assistant", out=out)
    await throughput.check_throughput(report, seconds=0.5)
    assert [r.status for r in report.results] == [WARN, WARN], out.getvalue()
    assert all("without loss (the highest rate tried)" in r.detail for r in report.results)

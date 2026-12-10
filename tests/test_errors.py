from __future__ import annotations

import aio_syslog_netflow as asnf
from aio_syslog_netflow.errors import FramingError, ParseError


def test_config_error_names_the_field() -> None:
    error = asnf.ConfigError("sources", "at least one address is required")
    assert error.field == "sources"
    assert error.message == "at least one address is required"
    assert str(error) == "sources: at least one address is required"
    assert isinstance(error, ValueError)


def test_bind_errors_carry_the_port_and_share_a_base() -> None:
    for cls in (asnf.PortInUseError, asnf.PermissionDeniedError, asnf.AddressNotAvailableError):
        error = cls("cannot bind", port=5140)
        assert error.port == 5140
        assert str(error) == "cannot bind"
        assert isinstance(error, asnf.BindError)
        assert isinstance(error, asnf.AioSyslogNetflowError)


def test_framing_is_a_parse_error() -> None:
    assert issubclass(FramingError, ParseError)
    assert issubclass(asnf.ListenerConflictError, asnf.AioSyslogNetflowError)

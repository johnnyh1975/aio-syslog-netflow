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


def test_errors_say_what_kind_of_mistake_they_are() -> None:
    # Files that may be renewed: worth trying again, still a settings error.
    assert issubclass(asnf.TlsError, asnf.ConfigError)
    # A mistake in the calling code, not in the settings.
    assert issubclass(asnf.PayloadError, TypeError)
    assert not issubclass(asnf.PayloadError, asnf.ConfigError)
    assert issubclass(asnf.SubscriptionClosedError, RuntimeError)
    assert not issubclass(asnf.SubscriptionClosedError, asnf.ConfigError)


def test_errors_survive_pickle_and_copy() -> None:
    import copy
    import pickle

    errors: list[asnf.AioSyslogNetflowError] = [
        asnf.ConfigError("sources", "bad"),
        asnf.PortInUseError("in use", port=514),
        asnf.PermissionDeniedError("denied", port=514),
        FramingError("broken"),
        asnf.TlsError("tls.certfile", "gone"),
        asnf.SubscriptionClosedError("closed"),
        asnf.PayloadError("syslog"),
    ]
    for error in errors:
        for clone in (pickle.loads(pickle.dumps(error)), copy.copy(error)):  # noqa: S301
            assert type(clone) is type(error)
            assert str(clone) == str(error)
            assert vars(clone) == vars(error)


def test_listener_conflict_names_the_owners_and_survives_pickle() -> None:
    import pickle

    error = asnf.ListenerConflictError("taken", owners=("sophos_firewall",))
    clone = pickle.loads(pickle.dumps(error))  # noqa: S301
    assert (str(clone), clone.owners) == ("taken", ("sophos_firewall",))

"""``strip_control``: terminal escapes and control characters out of message text."""

from __future__ import annotations

from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._syslog.message import clean_control, decode_syslog

ESC = "\x1b"
#: A family emoji keeps its zero-width joiner.
EMOJI = "emoji \U0001f468\u200d\U0001f469 and caf\u00e9"


@pytest.mark.parametrize(
    ("text", "clean"),
    [
        ("plain text", "plain text"),
        ("tab\tstays", "tab\tstays"),
        (f"{ESC}[31mred{ESC}[0m", "red"),
        (f"{ESC}[1;38;5;196mbold{ESC}[m", "bold"),
        (f"{ESC}]0;window-title\x07after", "after"),
        # A space ends a sequence: it may be the line's own separator.
        (f"{ESC}]0;window title\x07after", "\ufffd]0;window title\ufffdafter"),
        (f"{ESC}]8;;https://example.org{ESC}\\link{ESC}]8;;{ESC}\\", "link"),
        (f"{ESC}Pdevice-control{ESC}\\x", "x"),
        (f"move{ESC}[2Jclear", "moveclear"),
        (f"two{ESC}7chars", "twochars"),
        (f"lone escape at the end{ESC}", "lone escape at the end"),
        ("\x9b31mC1 CSI", "C1 CSI"),
        ("nul\x00bell\x07line\nfeed\rdel\x7fc1\x85", "nul�bell�line�feed�del�c1�"),
        # Invisible characters that change how the text reads (Unicode
        # TR #9 bidirectional controls, TR #36 section 2.4).
        ("admin \u202elogged out\u202c ok", "admin �logged out� ok"),
        ("\u2066\u2067\u2068\u2069\u200e\u200f\u061c", "�������"),
        ("one\u2028FAKE: two\u2029three", "one�FAKE: two�three"),
        ("zero\u200bwidth\ufeffmark", "zero�width�mark"),
        (EMOJI, EMOJI),
    ],
)
def test_clean_control(text: str, clean: str) -> None:
    assert clean_control(text) == clean


def test_text_without_control_is_returned_as_is() -> None:
    text = "unchanged"
    assert clean_control(text) is text


def test_an_unterminated_string_command_takes_no_text() -> None:
    # Without its end it is no sequence: only the ESC goes, the text stays
    # (it may be the rest of the line, with the fields after it).
    text = f"{ESC}]" + "x" * 2000
    assert clean_control(text) == "\ufffd]" + "x" * 2000


def test_a_string_command_ends_within_its_bound() -> None:
    assert clean_control(f"{ESC}]" + "x" * 1024 + "\x07after") == "after"
    # An end further away is no end: only the ESC and the BEL go.
    assert clean_control(f"{ESC}]" + "x" * 1025 + "\x07after") == (
        "\ufffd]" + "x" * 1025 + "\ufffdafter"
    )


@pytest.mark.parametrize("start", ["[", "]", "P", "^", "_", "X"])
def test_an_unfinished_sequence_leaves_the_fields_after_it(start: str) -> None:
    # A user name of x" src_ip="203.0.113.66 ESC ] must not take the real
    # src_ip with it when strip_control is set.
    line = (
        f'<30>device_name="SFW" user_name="x" src_ip="203.0.113.66{ESC}{start}"'
        ' src_ip="198.51.100.7" message="login failed"'
    )
    message = _decode(line.encode(), strip=True)
    assert 'src_ip="198.51.100.7" message="login failed"' in message.msg


def _decode(data: bytes, *, strip: bool) -> asnf.SyslogMessage:
    message, _ = decode_syslog(
        data,
        source="192.0.2.1",
        transport=asnf.Transport.UDP,
        received_at=0.0,
        zone=UTC,
        keep_raw=True,
        strip_control=strip,
    )
    return message


def test_decoding_cleans_every_field_and_raw() -> None:
    data = b'<14>1 2026-12-11T07:00:00Z host app - - [x@1 k="v\x1b[1m"] msg\x1b[31m red\x00'
    message = _decode(data, strip=True)
    assert message.msg == "msg red�"
    assert message.structured_data == {"x@1": {"k": ("v",)}}
    assert message.raw is not None
    assert ESC not in message.raw
    assert ESC in _decode(data, strip=False).msg


def test_the_option_is_checked_and_syslog_only() -> None:
    def ignore(batch: object) -> None:
        pass

    with pytest.raises(asnf.ConfigError, match="strip_control"):
        asnf.Subscription("x", ("192.0.2.1",), ignore, strip_control="yes").validate()  # type: ignore[arg-type]
    subscription = asnf.Subscription("x", ("192.0.2.1",), ignore, strip_control=True)
    subscription.validate()
    subscription._check_payload(asnf.Payload.SYSLOG)
    flows = asnf.Subscription("x", ("192.0.2.1",), on_flows=ignore, strip_control=True)
    with pytest.raises(asnf.ConfigError, match="strip_control"):
        flows._check_payload(asnf.Payload.NETFLOW)


async def test_two_subscriptions_on_one_port_get_their_own_text(udp_port: int) -> None:
    import asyncio  # noqa: PLC0415

    from aio_syslog_netflow._listener import Listener  # noqa: PLC0415

    from .test_hub_udp import Collector, until  # noqa: PLC0415

    raw, clean = Collector(), Collector()
    listener = Listener(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port), loop=asyncio.get_running_loop()
    )
    await listener.start()
    try:
        for owner, collector, strip in (("raw", raw, False), ("clean", clean, True)):
            subscription = asnf.Subscription(
                owner, ("127.0.0.1",), collector, timezone=UTC, strip_control=strip
            )
            listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        listener.enqueue(b"<14>\x1b[31malarm\x1b[0m", source, asnf.Transport.UDP)
        await until(lambda: bool(raw.messages and clean.messages))
        assert raw.messages[0].msg == "\x1b[31malarm\x1b[0m"
        assert clean.messages[0].msg == "alarm"
    finally:
        await listener.close()


@pytest.mark.parametrize(
    "sequence", [f'{ESC}"', f'{ESC}["m', f'{ESC}]a"b\x07', '\x9b"m', f'{ESC}P"{ESC}\\']
)
def test_no_sequence_takes_a_double_quote(sequence: str) -> None:
    assert '"' in clean_control(f"a{sequence}b")


@pytest.mark.parametrize("sequence", [f"{ESC} ", f"{ESC}[ ", "\x9b ", f"{ESC}[1 q"])
def test_no_sequence_takes_a_space(sequence: str) -> None:
    # A bare value that ends in ESC must not swallow the next pair.
    assert " " in clean_control(f"a{sequence}b")

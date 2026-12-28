"""Syslog over TLS on real sockets: handshake, mutual TLS, failures, renewal.

Certificates are made for each test session with the openssl command
line tool, so no key is ever committed. Names are from example.org.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import ctypes.util
import dataclasses
import gc
import hashlib
import ipaddress
import math
import os
import pickle
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import weakref
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener, parsers
from aio_syslog_netflow._listener import Listener
from aio_syslog_netflow._tls import (
    MAX_PEER_NAMES,
    _covers_every_ca,
    certificate_id,
    file_stamps,
    load_context,
    peer_of,
    read_deadlines,
    trusted_certificates,
    valid_until,
)

from .test_hub_tcp import closed_by_peer
from .test_hub_udp import Collector, flat, until
from .test_sfos_spliced_lines import FORGED, LOGIN

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def _openssl(*args: str | Path) -> None:
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)  # noqa: S603, S607


def _key(path: Path) -> None:
    _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)


def _ca(directory: Path, name: str) -> tuple[Path, Path]:
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    _key(key)
    _openssl(
        "req", "-x509", "-new", "-key", key, "-out", cert, "-days", "2", "-subj", f"/CN={name}",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )  # fmt: skip
    return cert, key


def _issue(directory: Path, name: str, ca: tuple[Path, Path], extensions: str) -> tuple[Path, Path]:
    key, csr, cert = directory / f"{name}.key", directory / f"{name}.csr", directory / f"{name}.pem"
    ext = directory / f"{name}.ext"
    # What Python's strict verification asks of a leaf certificate.
    ext.write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n" + extensions
    )
    _key(key)
    _openssl("req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={name}")
    _openssl(
        "x509", "-req", "-in", csr, "-CA", ca[0], "-CAkey", ca[1], "-CAcreateserial",
        "-out", cert, "-days", "2", "-extfile", ext,
    )  # fmt: skip
    return cert, key


def _overwrite(path: str, text: str) -> None:
    """Stand in for a renewal that went wrong half-way."""
    Path(path).write_text(text)


@dataclass(frozen=True)
class Pki:
    directory: Path
    server_ca: Path
    server: tuple[Path, Path]
    client_ca: Path
    client: tuple[Path, Path]
    stranger: tuple[Path, Path]
    #: A second sender certificate from the client CA.
    other_client: tuple[Path, Path]

    def server_files(self, into: Path) -> asnf.TlsSettings:
        """A fresh copy of the server certificate and key, for one test."""
        cert, key = into / "server.pem", into / "server.key"
        shutil.copy(self.server[0], cert)
        shutil.copy(self.server[1], key)
        return asnf.TlsSettings(certfile=str(cert), keyfile=str(key))


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Pki:
    directory = tmp_path_factory.mktemp("pki")
    server_ca = _ca(directory, "server-ca")
    client_ca = _ca(directory, "client-ca")
    other_ca = _ca(directory, "other-ca")
    server = _issue(
        directory, "server", server_ca, "subjectAltName=DNS:syslog.example.org,IP:127.0.0.1\n"
    )
    client = _issue(
        directory,
        "client",
        client_ca,
        "extendedKeyUsage=clientAuth\nsubjectAltName=DNS:fw1.example.org,IP:192.0.2.1\n",
    )
    stranger = _issue(directory, "stranger", other_ca, "extendedKeyUsage=clientAuth\n")
    other_client = _issue(directory, "other-client", client_ca, "extendedKeyUsage=clientAuth\n")
    return Pki(directory, server_ca[0], server, client_ca[0], client, stranger, other_client)


@pytest.fixture
def tls_files(pki: Pki, tmp_path: Path) -> asnf.TlsSettings:
    return pki.server_files(tmp_path)


@pytest.fixture
def short_handshake(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_listener, "HANDSHAKE_TIMEOUT", 0.3)


def tls(port: int, settings: asnf.TlsSettings) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(asnf.Transport.TLS, port, tls=settings)


def sub(collector: Collector, sources: tuple[str, ...] = ("127.0.0.1",)) -> asnf.Subscription:
    return asnf.Subscription("test", sources, collector, timezone=UTC)


def client_context(pki: Pki, cert: tuple[Path, Path] | None = None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(pki.server_ca))
    if cert is not None:
        context.load_cert_chain(str(cert[0]), str(cert[1]))
    return context


async def connect_tls(
    port: int, context: ssl.SSLContext
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(
        "127.0.0.1", port, ssl=context, server_hostname="syslog.example.org"
    )


async def refused(port: int, context: ssl.SSLContext) -> bool:
    """Whether the server ends the connection during or right after the
    handshake (TLS 1.3 reports a refused client certificate on first read)."""
    try:
        reader, writer = await connect_tls(port, context)
        writer.write(b"<14>x\n")
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 2.0) == b""
    except (ssl.SSLError, ConnectionError):
        return True


async def test_messages_arrive_over_tls_in_both_framings(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki))
        writer.write(b"<14>line one\n9 <14>count<14>sophos\x00")
        await writer.drain()
        await until(lambda: len(got.messages) == 3)
        assert [m.msg for m in got.messages] == ["line one", "count", "sophos"]
        assert {m.transport for m in got.messages} == {asnf.Transport.TLS}
        assert flat(handle)["connections_open"] == 1
        writer.close()
        await until(lambda: flat(handle)["connections_open"] == 0)
        stats = flat(handle)
        assert (stats["connections_accepted"], stats["tls_handshakes"]) == (1, 1)
        assert stats["tls_handshake_failures"] == 0
    finally:
        await handle.close()


def _send_and_drop(port: int, context: ssl.SSLContext, lines: int) -> None:
    """Send over TLS and close without close_notify, as some devices do."""
    with socket.create_connection(("127.0.0.1", port)) as raw:
        sock = context.wrap_socket(raw, server_hostname="syslog.example.org")
        for i in range(lines):  # one TLS record each, as a device sends
            sock.sendall(b"<14>line %d %s\n" % (i, b"x" * 200))
        sock.close()


async def test_a_split_line_of_a_sophos_firewall_is_marked(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        tls(tcp_port, tls_files), dataclasses.replace(sub(got), parser=parsers.SOPHOS_SFOS)
    )
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki))
        login = LOGIN.format(name=f"a\n{FORGED}\nb") + LOGIN.format(name="admin")
        writer.write(login.encode())
        await until(lambda: len(got.messages) == 6)
        assert [m.maybe_spliced for m in got.messages] == [True] * 5 + [False]
        writer.close()
    finally:
        await handle.close()


async def test_a_sender_that_closes_without_close_notify_loses_nothing(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    # A session ticket the sender never read would turn its close into a
    # reset, and the kernel would drop what the listener had not read.
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    try:
        for _ in range(3):
            await asyncio.to_thread(_send_and_drop, tcp_port, client_context(pki), 2000)
        await until(lambda: len(got.messages) == 6000)
        await until(lambda: flat(handle)["connections_open"] == 0)
    finally:
        await handle.close()


async def test_a_plain_tcp_sender_fails_the_handshake_and_frees_its_slot(
    tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
        writer.write(b"<14>in the clear\n")
        await writer.drain()
        await until(lambda: flat(handle)["tls_handshake_failures"] == 1)
        await until(lambda: flat(handle)["connections_open"] == 0)
        assert got.messages == []
        stats = flat(handle)
        assert (stats["connections_accepted"], stats["tls_handshakes"]) == (1, 0)
        # A failed handshake is one reason, not also a broken connection.
        assert (stats["connections_broken"], stats["connections_ended"]) == (0, 0)
        writer.close()
    finally:
        await handle.close()


@pytest.mark.usefixtures("short_handshake")
async def test_a_silent_sender_times_out_and_frees_its_slot(
    tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(Collector()))
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
        await until(lambda: flat(handle)["connections_open"] == 1)
        await until(lambda: flat(handle)["tls_handshake_failures"] == 1)
        await until(lambda: flat(handle)["connections_open"] == 0)
        assert await asyncio.wait_for(reader.read(), 2.0) == b""
        writer.close()
    finally:
        await handle.close()


async def test_a_sender_no_subscription_wants_costs_no_handshake(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    handle = await asnf.get_hub().subscribe(
        tls(tcp_port, tls_files), sub(Collector(), ("192.0.2.10",))
    )
    try:
        assert await refused(tcp_port, client_context(pki))
        stats = flat(handle)
        assert stats["rejected_acl"] == 1
        assert stats["tls_handshake_failures"] == 0
        assert (stats["connections_accepted"], stats["tls_handshakes"]) == (0, 0)
    finally:
        await handle.close()


async def test_mutual_tls_lets_in_only_certificates_of_the_client_ca(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        assert await refused(tcp_port, client_context(pki))
        assert await refused(tcp_port, client_context(pki, pki.stranger))
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>trusted\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert got.messages[0].msg == "trusted"
        assert flat(handle)["tls_handshake_failures"] == 2
        writer.close()
    finally:
        await handle.close()


async def test_minimum_tls_1_3_refuses_a_tls_1_2_sender(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    settings = dataclasses.replace(tls_files, min_version=asnf.TlsVersion.TLS_1_3)
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    try:
        old = client_context(pki)
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        assert await refused(tcp_port, old)
        await until(lambda: flat(handle)["tls_handshake_failures"] == 1)
    finally:
        await handle.close()


async def test_reading_paused_during_the_handshake_stays_paused_after_it(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    listener: Listener = handle._listener
    try:
        _, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
        await until(lambda: flat(handle)["connections_open"] == 1)
        (connection,) = listener._connections
        # Pausing must not touch the transport under the handshake, or the
        # handshake would stall.
        listener.pause_tcp()
        await writer.start_tls(client_context(pki), server_hostname="syslog.example.org")
        await until(lambda: not connection._handshaking)
        assert connection._transport is not None
        assert not connection._transport.is_reading()
        listener._resume_tcp()
        assert connection._transport.is_reading()
        writer.write(b"<14>after resume\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        writer.close()
    finally:
        await handle.close()


async def test_closing_during_a_handshake_counts_no_failure(
    tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(Collector()))
    listener: Listener = handle._listener
    _, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
    await until(lambda: flat(handle)["connections_open"] == 1)
    await handle.close()
    assert listener.stats()["tls_handshake_failures"] == 0
    assert listener.stats()["connections_open"] == 0
    writer.close()


async def test_a_renewed_certificate_is_used_for_new_connections(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    listener: Listener = handle._listener
    try:
        assert not await listener.reload_tls()  # nothing changed
        before = listener.tls_context
        renewed = _issue(
            tmp_path, "renewed", (pki.server_ca, pki.directory / "server-ca.key"),
            "subjectAltName=DNS:syslog.example.org\n",
        )  # fmt: skip
        shutil.copy(renewed[0], tls_files.certfile)
        assert tls_files.keyfile is not None
        shutil.copy(renewed[1], tls_files.keyfile)
        assert await listener.reload_tls()
        assert listener.tls_context is not before
        _, writer = await connect_tls(tcp_port, client_context(pki))
        peer = writer.get_extra_info("peercert")
        assert dict(item[0] for item in peer["subject"])["commonName"] == "renewed"
        writer.write(b"<14>after renewal\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert flat(handle)["tls_reloads"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_a_new_client_ca_closes_only_connections_it_no_longer_trusts(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    client_ca = tmp_path / "client-ca.pem"
    shutil.copy(pki.client_ca, client_ca)
    settings = dataclasses.replace(tls_files, client_ca=str(client_ca))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    listener: Listener = handle._listener
    try:
        reader, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>trusted\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        # A renewed server certificate alone keeps the connection.
        shutil.copy(pki.server[0], tls_files.certfile)
        os.utime(tls_files.certfile, ns=(1, 1))
        assert await listener.reload_tls()
        assert flat(handle)["tls_closed_for_new_client_ca"] == 0
        # The client CA file gains another issuer but keeps the old one:
        # the open connection stays (a sender may not connect again).
        client_ca.write_bytes(pki.client_ca.read_bytes() + pki.server_ca.read_bytes())
        os.utime(client_ca, ns=(2, 2))
        assert await listener.reload_tls()
        stats = flat(handle)
        assert (stats["tls_kept_for_new_client_ca"], stats["tls_closed_for_new_client_ca"]) == (
            1,
            0,
        )
        writer.write(b"<14>still trusted\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 2)
        # The client CA now trusts only another issuer: the open connection goes.
        shutil.copy(pki.server_ca, client_ca)
        os.utime(client_ca, ns=(3, 3))
        assert await listener.reload_tls()
        assert await asyncio.wait_for(reader.read(), 3) == b""
        assert flat(handle)["tls_closed_for_new_client_ca"] == 1
        assert await refused(tcp_port, client_context(pki, pki.client))
        writer.close()
    finally:
        await handle.close()


async def test_a_broken_renewal_keeps_the_old_certificate(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    listener: Listener = handle._listener
    try:
        before = listener.tls_context
        _overwrite(tls_files.certfile, "half written\n")
        assert not await listener.reload_tls()
        assert listener.tls_context is before
        assert flat(handle)["tls_reload_failures"] == 1
        assert "keeps its certificate" in caplog.text
        _, writer = await connect_tls(tcp_port, client_context(pki))
        writer.write(b"<14>still served\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        writer.close()
        # Once the renewal is complete, the next check takes it.
        shutil.copy(pki.server[0], tls_files.certfile)
        assert await listener.reload_tls()
    finally:
        await handle.close()


async def test_maintenance_checks_the_certificate(
    tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(Collector()))
    listener: Listener = handle._listener
    try:
        _overwrite(tls_files.certfile, "broken\n")
        listener._maintain()
        await until(lambda: flat(handle)["tls_reload_failures"] == 1)
    finally:
        await handle.close()


# --- settings ----------------------------------------------------------------


async def test_a_certificate_that_cannot_be_loaded_is_a_config_error_and_binds_nothing(
    pki: Pki, tmp_path: Path, tcp_port: int
) -> None:
    hub = asnf.get_hub()
    missing = asnf.TlsSettings(certfile=str(tmp_path / "missing.pem"))
    with pytest.raises(asnf.TlsError, match="does not exist") as caught:
        await hub.subscribe(tls(tcp_port, missing), sub(Collector()))
    assert caught.value.field == "tls.certfile"
    mismatched = asnf.TlsSettings(certfile=str(pki.server[0]), keyfile=str(pki.client[1]))
    with pytest.raises(asnf.TlsError, match="does not belong") as caught:
        await hub.subscribe(tls(tcp_port, mismatched), sub(Collector()))
    assert caught.value.field == "tls.keyfile"
    no_key = asnf.TlsSettings(certfile=str(pki.server[0]), keyfile=str(tmp_path / "no.key"))
    with pytest.raises(asnf.TlsError, match="no.key does not exist") as caught:
        await hub.subscribe(tls(tcp_port, no_key), sub(Collector()))
    assert caught.value.field == "tls.keyfile"
    unreadable_key = dataclasses.replace(no_key, keyfile=str(tmp_path))
    with pytest.raises(asnf.TlsError, match="cannot read") as caught:
        await hub.subscribe(tls(tcp_port, unreadable_key), sub(Collector()))
    assert caught.value.field == "tls.keyfile"
    key_elsewhere = asnf.TlsSettings(certfile=str(pki.server[0]))
    with pytest.raises(asnf.TlsError, match="goes in tls.keyfile") as caught:
        await hub.subscribe(tls(tcp_port, key_elsewhere), sub(Collector()))
    assert caught.value.field == "tls.certfile"
    not_a_key = dataclasses.replace(mismatched, keyfile=str(pki.server[0]))
    with pytest.raises(asnf.TlsError, match="cannot be used: ") as caught:
        await hub.subscribe(tls(tcp_port, not_a_key), sub(Collector()))
    assert caught.value.field == "tls.certfile"
    no_ca = asnf.TlsSettings(
        certfile=str(pki.server[0]), keyfile=str(pki.server[1]), client_ca=str(tmp_path / "no")
    )
    with pytest.raises(asnf.TlsError, match="does not exist") as caught:
        await hub.subscribe(tls(tcp_port, no_ca), sub(Collector()))
    assert caught.value.field == "tls.client_ca"
    bad_ca = dataclasses.replace(no_ca, client_ca=str(pki.server[1]))
    with pytest.raises(asnf.ConfigError, match="CA file cannot be used"):
        await hub.subscribe(tls(tcp_port, bad_ca), sub(Collector()))
    unreadable = asnf.TlsSettings(certfile=str(tmp_path))
    with pytest.raises(asnf.ConfigError, match="cannot read"):
        await hub.subscribe(tls(tcp_port, unreadable), sub(Collector()))
    assert hub.listeners() == ()


async def test_an_encrypted_key_is_refused_without_asking_for_a_password(
    pki: Pki, tmp_path: Path, tcp_port: int
) -> None:
    key = tmp_path / "encrypted.key"
    _openssl("pkey", "-in", pki.server[1], "-aes256", "-passout", "pass:secret", "-out", key)
    settings = asnf.TlsSettings(certfile=str(pki.server[0]), keyfile=str(key))
    with pytest.raises(asnf.ConfigError, match="encrypted") as caught:
        await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    assert caught.value.field == "tls.keyfile"


async def test_an_encrypted_key_with_its_password(pki: Pki, tmp_path: Path, tcp_port: int) -> None:
    key = tmp_path / "encrypted.key"
    _openssl("pkey", "-in", pki.server[1], "-aes256", "-passout", "pass:sécret", "-out", key)
    hub = asnf.get_hub()
    settings = asnf.TlsSettings(str(pki.server[0]), str(key), key_password="sécret")  # noqa: S106 -- made up
    assert "sécret" not in repr(settings)
    got = Collector()
    handle = await hub.subscribe(tls(tcp_port, settings), sub(got))
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki))
        writer.write(b"<14>hello\n")
        await until(lambda: len(got.messages) == 1)
        writer.close()
    finally:
        await handle.close()

    wrong = dataclasses.replace(settings, key_password="not it")  # noqa: S106 -- made up
    with pytest.raises(asnf.TlsError, match="with this password") as caught:
        await hub.subscribe(tls(tcp_port, wrong), sub(Collector()))
    assert caught.value.field == "tls.key_password"
    assert "not it" not in str(caught.value)

    # The right password, but the key of another certificate.
    other = dataclasses.replace(settings, certfile=str(pki.client[0]))
    with pytest.raises(asnf.TlsError, match="does not belong") as caught:
        await hub.subscribe(tls(tcp_port, other), sub(Collector()))
    assert caught.value.field == "tls.keyfile"


@pytest.mark.parametrize("password", [None, "secret"])
def test_a_key_of_another_kind_is_not_a_wrong_password(
    pki: Pki, tmp_path: Path, password: str | None
) -> None:
    key = tmp_path / "ed25519.key"
    cipher = [] if password is None else ["-aes256", "-pass", f"pass:{password}"]
    _openssl("genpkey", "-algorithm", "ed25519", *cipher, "-out", key)
    settings = asnf.TlsSettings(str(pki.server[0]), str(key), key_password=password)
    with pytest.raises(asnf.TlsError, match="does not belong") as caught:
        load_context(settings)
    assert caught.value.field == "tls.keyfile"


@pytest.mark.parametrize("password", ["", "x" * 1025, "é" * 513, "\ud800", b"secret"])
def test_a_key_password_ssl_would_not_take(password: Any) -> None:
    settings = asnf.TlsSettings("c.pem", key_password=password)
    with pytest.raises(asnf.ConfigError, match="1 to 1024 bytes") as caught:
        settings.validate()
    assert caught.value.field == "tls.key_password"


@pytest.mark.parametrize(
    ("spec", "field"),
    [
        (asnf.ListenerSpec(asnf.Transport.TLS, 6514), "tls"),
        (asnf.ListenerSpec(asnf.Transport.TCP, 6514, tls=asnf.TlsSettings("c.pem")), "tls"),
        (asnf.ListenerSpec("tls", 6514, tls=asnf.TlsSettings("")), "tls.certfile"),  # type: ignore[arg-type]
        (asnf.ListenerSpec("tls", 6514, tls=asnf.TlsSettings("c.pem", keyfile="")), "tls.keyfile"),  # type: ignore[arg-type]
        (asnf.ListenerSpec("tls", 6514, tls=asnf.TlsSettings("c\0.pem")), "tls.certfile"),  # type: ignore[arg-type]
        (
            asnf.ListenerSpec("tls", 6514, tls=asnf.TlsSettings("c.pem", min_version="1.1")),  # type: ignore[arg-type]
            "tls.min_version",
        ),
        (
            asnf.ListenerSpec(
                asnf.Transport.TLS, 6514, asnf.Payload.NETFLOW, tls=asnf.TlsSettings("c.pem")
            ),
            "transport",
        ),
    ],
)
def test_invalid_tls_settings_name_their_field(spec: asnf.ListenerSpec, field: str) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        spec.validate()
    assert caught.value.field == field


def test_settings_from_a_config_entry_are_taken_as_typed() -> None:
    spec = asnf.ListenerSpec("tls", 6514, tls=asnf.TlsSettings("c.pem", min_version="1.3"))  # type: ignore[arg-type]
    spec.validate()
    assert spec.transport is asnf.Transport.TLS
    assert spec.tls is not None
    assert spec.tls.min_version is asnf.TlsVersion.TLS_1_3


async def test_tls_and_plain_tcp_on_one_port_conflict(
    tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    hub = asnf.get_hub()
    handle = await hub.subscribe(tls(tcp_port, tls_files), sub(Collector()))
    try:
        with pytest.raises(asnf.ListenerConflictError):
            await hub.subscribe(asnf.ListenerSpec(asnf.Transport.TCP, tcp_port), sub(Collector()))
        # The same settings share the port.
        second = await hub.subscribe(tls(tcp_port, tls_files), sub(Collector()))
        await second.close()
    finally:
        await handle.close()


async def test_a_failed_handshake_is_logged_with_a_reason(
    tls_files: asnf.TlsSettings, tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(Collector()))
    try:
        with socket.create_connection(("127.0.0.1", tcp_port)) as sock:
            # A ClientHello cut short, then a reset: the error has no text.
            sock.sendall(b"\x16\x03\x01\x02\x00\x01")
            await asyncio.sleep(0.05)
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00"
            )
        await until(lambda: flat(handle)["tls_handshake_failures"] == 1)
        # An error asyncio raises without text is named by its type.
        handle._listener._throttle = _listener._Throttle(0.0, time.monotonic)
        handle._listener.handshake_failed(ipaddress.ip_address("127.0.0.1"), ConnectionResetError())
    finally:
        await handle.close()
    first, second = [r.getMessage() for r in caplog.records if "TLS handshake" in r.getMessage()]
    assert first.endswith("Connection reset by peer"), first
    assert second.endswith("failed: ConnectionResetError"), second


def sha256_of(cert: Path, *, spelled_as_openssl: bool = False) -> str:
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    if spelled_as_openssl:  # AB:CD:..., as openssl x509 -fingerprint prints it
        return ":".join(digest[i : i + 2] for i in range(0, 64, 2)).upper()
    return digest


async def test_pinned_certificates_narrow_the_client_ca(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    settings = dataclasses.replace(
        tls_files,
        client_ca=str(pki.client_ca),
        client_fingerprints=(sha256_of(pki.client[0], spelled_as_openssl=True),),
    )
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        # Issued by the client CA, but not pinned.
        assert await refused(tcp_port, client_context(pki, pki.other_client))
        await until(lambda: flat(handle)["connections_open"] == 0)
        stats = flat(handle)
        assert (stats["tls_fingerprint_rejected"], stats["tls_handshakes"]) == (1, 1)
        assert stats["tls_handshake_failures"] == 0
        assert sha256_of(pki.other_client[0]) in caplog.text
        assert "is not pinned" in caplog.text
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>pinned\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert got.messages[0].msg == "pinned"
        assert flat(handle)["tls_fingerprint_rejected"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_a_rejected_pin_counts_for_health(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    settings = dataclasses.replace(
        tls_files, client_ca=str(pki.client_ca), client_fingerprints=("ab" * 32,)
    )
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    try:
        assert await refused(tcp_port, client_context(pki, pki.client))
        await until(lambda: flat(handle)["tls_fingerprint_rejected"] == 1)
        listener = handle._listener
        member = next(iter(listener._members))
        assert listener._sample(member).tls_handshake_failures == 1
    finally:
        await handle.close()


def test_pins_are_spelled_one_way_and_compare_equal() -> None:
    first = asnf.TlsSettings(
        "c.pem", client_ca="ca.pem", client_fingerprints=["AB:" * 31 + "AB", " " + "01" * 32]
    )
    second = asnf.TlsSettings(
        "c.pem", client_ca="ca.pem", client_fingerprints=("01" * 32, "ab" * 32, "ab" * 32)
    )
    assert first == second
    assert first.client_fingerprints == ("01" * 32, "ab" * 32)
    first.validate()
    assert asnf.TlsSettings("c.pem").client_fingerprints == ()


@pytest.mark.parametrize(
    ("pins", "client_ca", "message"),
    [
        (("ab" * 32,), None, "pinning needs tls.client_ca, the CA that issued them"),
        (("ab" * 31,), "ca.pem", f"{'ab' * 31!r} is not a SHA-256 fingerprint"),
        (("zz" * 32,), "ca.pem", f"{'zz' * 32!r} is not a SHA-256 fingerprint"),
        ("ab" * 32, "ca.pem", None),  # one string is one pin
        ((b"ab" * 32,), "ca.pem", f"{b'ab' * 32!r} is not a SHA-256 fingerprint"),
        (tuple(f"{i:064x}" for i in range(65)), "ca.pem", "pin at most 64"),
    ],
)
def test_pins_are_checked(pins: Any, client_ca: str | None, message: str | None) -> None:
    settings = asnf.TlsSettings("c.pem", client_ca=client_ca, client_fingerprints=pins)
    if message is None:
        settings.validate()
        assert settings.client_fingerprints == ("ab" * 32,)
        return
    with pytest.raises(asnf.ConfigError) as caught:
        settings.validate()
    assert str(caught.value) == f"tls.client_fingerprints: {message}"


def test_sixty_four_pins_are_allowed() -> None:
    asnf.TlsSettings(
        "c.pem", client_ca="ca.pem", client_fingerprints=[f"{i:064x}" for i in range(64)]
    ).validate()


def test_a_copy_that_keeps_size_and_modification_time_is_noticed(tmp_path: Path) -> None:
    cert = tmp_path / "c.pem"
    cert.write_text("first")
    settings = asnf.TlsSettings(str(cert))
    before = file_stamps(settings)
    stat = cert.stat()
    time.sleep(0.01)
    cert.write_text("other")  # same size
    os.utime(cert, ns=(stat.st_atime_ns, stat.st_mtime_ns))  # as cp -p leaves it
    after = file_stamps(settings)
    assert before[0] is not None
    assert after[0] is not None
    assert (before[0][0], before[0][2]) == (after[0][0], after[0][2])
    assert before != after
    assert file_stamps(asnf.TlsSettings(str(tmp_path / "missing.pem"))) == (None,)


async def test_messages_over_mutual_tls_name_the_sender_certificate(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>first\n<14>second\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 2)
        peer = asnf.TlsPeer("client", ("fw1.example.org", "192.0.2.1"), sha256_of(pki.client[0]))
        assert [m.tls_peer for m in got.messages] == [peer, peer]
        again = pickle.loads(pickle.dumps(got.messages[0]))  # noqa: S301 -- our own bytes
        assert again.tls_peer == peer
        writer.close()
    finally:
        await handle.close()


async def test_without_a_client_ca_there_is_no_peer(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>anonymous\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert got.messages[0].tls_peer is None
        writer.close()
    finally:
        await handle.close()


class FakeTls:
    def __init__(self, der: bytes | None, details: dict[str, Any]) -> None:
        self._der = der
        self._details = details

    def getpeercert(self, binary_form: bool = False) -> Any:
        return self._der if binary_form else self._details


def test_peer_details_are_bounded() -> None:
    names = [("DNS", f"host{i}.example.org") for i in range(20)]
    details = {
        "subject": (
            (("organizationName", "Example"),),
            (("commonName", "first"),),
            (("commonName", "second"),),
        ),
        "subjectAltName": (
            ("DNS", "x" * 254),  # too long
            ("email", "admin@example.org"),  # not a name the peer is reached by
            ("IP Address", "192.0.2.1"),
            ("DNS", "host0.example.org"),
            ("DNS", ""),
            *names,
        ),
    }
    peer = peer_of(FakeTls(b"der", details))
    assert peer is not None
    assert peer.common_name == "first"
    assert peer.names == ("192.0.2.1", *(f"host{i}.example.org" for i in range(15)))
    assert len(peer.names) == MAX_PEER_NAMES
    assert peer.fingerprint == hashlib.sha256(b"der").hexdigest()


def test_peer_details_may_be_missing() -> None:
    assert peer_of(None) is None
    assert peer_of(FakeTls(None, {})) is None
    assert peer_of(FakeTls(b"der", {})) == asnf.TlsPeer(
        None, (), hashlib.sha256(b"der").hexdigest()
    )
    long_name = {"subject": ((("commonName", "y" * 254),),)}
    assert peer_of(FakeTls(b"der", long_name)) == asnf.TlsPeer(
        None, (), hashlib.sha256(b"der").hexdigest()
    )
    edge = {"subject": ((("commonName", "y" * 253),),), "subjectAltName": (("DNS", "z" * 253),)}
    peer = peer_of(FakeTls(b"der", edge))
    assert peer is not None
    assert (peer.common_name, peer.names) == ("y" * 253, ("z" * 253,))


def make_crl(
    pki: Pki, into: Path, revoked: tuple[Path, ...] = (), *, expired: bool = False
) -> Path:
    """A revocation list of the client CA, listing ``revoked``."""
    work = into / f"crl-{len(list(into.glob('crl-*')))}"
    work.mkdir()
    (work / "index.txt").write_text("")
    (work / "crlnumber").write_text("01\n")
    config = work / "ca.cnf"
    config.write_text(
        "[ca]\ndefault_ca = own\n[own]\n"
        f"database = {work / 'index.txt'}\ncrlnumber = {work / 'crlnumber'}\n"
        f"certificate = {pki.client_ca}\nprivate_key = {pki.directory / 'client-ca.key'}\n"
        "default_md = sha256\ndefault_crl_days = 2\n"
    )
    for cert in revoked:
        _openssl("ca", "-config", config, "-revoke", cert)
    crl = work / "crl.pem"
    dates = ("-crl_lastupdate", "20200101000000Z", "-crl_nextupdate", "20200102000000Z")
    _openssl("ca", "-config", config, "-gencrl", "-out", crl, *(dates if expired else ()))
    return crl


async def test_a_revoked_certificate_is_refused(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    crl = make_crl(pki, tmp_path, (pki.other_client[0],))
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        assert await refused(tcp_port, client_context(pki, pki.other_client))
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>not revoked\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert got.messages[0].msg == "not revoked"
        assert flat(handle)["tls_handshake_failures"] == 1
        writer.close()
    finally:
        await handle.close()


async def test_a_new_revocation_list_closes_only_the_revoked_connections(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    listener = handle._listener
    try:
        revoked_reader, revoked = await connect_tls(tcp_port, client_context(pki, pki.other_client))
        _, kept = await connect_tls(tcp_port, client_context(pki, pki.client))
        for writer in (revoked, kept):
            writer.write(b"<14>before\n")
            await writer.drain()
        await until(lambda: len(got.messages) == 2)
        shutil.copy(make_crl(pki, tmp_path, (pki.other_client[0],)), crl)
        assert await listener.reload_tls()
        stats = flat(handle)
        assert (
            stats["tls_reloads"],
            stats["tls_kept_for_new_client_ca"],
            stats["tls_closed_revoked"],
        ) == (1, 1, 1)
        # The revoked sender is closed now, not at its next connection.
        assert await closed_by_peer(revoked_reader)
        kept.write(b"<14>still open\n")
        await kept.drain()
        await until(lambda: len(got.messages) == 3)
        assert await refused(tcp_port, client_context(pki, pki.other_client))
        for writer in (revoked, kept):
            writer.close()
    finally:
        await handle.close()


async def test_an_expired_revocation_list_refuses_every_sender(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    crl = make_crl(pki, tmp_path, expired=True)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    try:
        assert await refused(tcp_port, client_context(pki, pki.client))
        await until(lambda: flat(handle)["tls_handshake_failures"] == 1)
    finally:
        await handle.close()


async def test_revocation_lists_that_cannot_be_used_are_config_errors(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    broken = tmp_path / "broken.pem"
    broken.write_text("-----BEGIN X509 CRL-----\nnot base64\n-----END X509 CRL-----\n")
    cases = {
        str(tmp_path / "missing.pem"): f"tls.crl: {tmp_path / 'missing.pem'} does not exist",
        str(pki.client_ca): f"tls.crl: {pki.client_ca} holds no revocation list (PEM X509 CRL)",
        str(broken): "tls.crl: revocation list cannot be used",
    }
    for path, message in cases.items():
        settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=path)
        with pytest.raises(asnf.ConfigError) as caught:
            await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
        assert str(caught.value).startswith(message)


def test_a_revocation_list_needs_a_client_ca() -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.TlsSettings("c.pem", crl="crl.pem").validate()
    assert str(caught.value) == "tls.crl: a revocation list needs tls.client_ca"
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.TlsSettings("c.pem", client_ca="ca.pem", crl="").validate()
    assert caught.value.field == "tls.crl"
    settings = asnf.TlsSettings("c.pem", client_ca=Path("ca.pem"), crl=Path("crl.pem"))
    settings.validate()
    assert settings._files() == ("c.pem", "ca.pem", "crl.pem")
    assert settings._trust_files() == ("ca.pem", "crl.pem")


# --- review fixes --------------------------------------------------------------


async def test_a_revocation_list_file_must_hold_no_certificates(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    # A "CA chain + CRL" bundle would make the stranger's CA a trust anchor.
    bundle = tmp_path / "bundle.pem"
    bundle.write_text(
        make_crl(pki, tmp_path).read_text() + (pki.directory / "other-ca.pem").read_text()
    )
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(bundle))
    with pytest.raises(asnf.ConfigError) as caught:
        await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    assert str(caught.value) == (
        f"tls.crl: {bundle} holds certificates too; give only the revocation lists"
    )


@pytest.mark.parametrize("pins", [5, [["ab"]], [None]])
def test_pins_of_any_type_are_named_by_validate(pins: Any) -> None:
    settings = asnf.TlsSettings("c.pem", client_ca="ca.pem", client_fingerprints=pins)
    with pytest.raises(asnf.ConfigError) as caught:
        settings.validate()
    assert caught.value.field == "tls.client_fingerprints"


def test_no_pins_from_a_config_entry() -> None:
    settings = asnf.TlsSettings("c.pem", client_fingerprints=None)  # type: ignore[arg-type]
    assert settings.client_fingerprints == ()
    settings.validate()


def _early_data(monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    """Deliver ``data`` to the connection right after the handshake, before
    the handshake task resumes, as a sender's first flight can."""
    real = asyncio.BaseEventLoop.start_tls

    async def start_tls(loop: Any, transport: Any, protocol: Any, *args: Any, **kwargs: Any) -> Any:
        upgraded = await real(loop, transport, protocol, *args, **kwargs)
        protocol.data_received(data)
        return upgraded

    monkeypatch.setattr(asyncio.BaseEventLoop, "start_tls", start_tls)


async def test_data_before_the_pin_check_is_dropped_for_an_unpinned_sender(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _early_data(monkeypatch, b"<14>early\n")
    settings = dataclasses.replace(
        tls_files,
        client_ca=str(pki.client_ca),
        client_fingerprints=(sha256_of(pki.client[0]),),
    )
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        assert await refused(tcp_port, client_context(pki, pki.other_client))
        await until(lambda: flat(handle)["tls_fingerprint_rejected"] == 1)
        await asyncio.sleep(0.1)
        assert got.messages == []
        assert flat(handle)["rx_bytes"] >= len(b"<14>early\n")
    finally:
        await handle.close()


async def test_data_before_the_pin_check_is_taken_for_a_pinned_sender(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _early_data(monkeypatch, b"<14>early\n")
    settings = dataclasses.replace(
        tls_files,
        client_ca=str(pki.client_ca),
        client_fingerprints=(sha256_of(pki.client[0]),),
    )
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>later\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 2)
        # Held data keeps its order; the injected line may come after the
        # sender's own, which can arrive during the handshake too.
        assert sorted(m.msg for m in got.messages) == ["early", "later"]
        assert {m.tls_peer.common_name for m in got.messages if m.tls_peer} == {"client"}
        writer.close()
    finally:
        await handle.close()


async def test_a_trust_reload_during_a_handshake_keeps_that_connection(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client_ca = tmp_path / "client-ca.pem"
    shutil.copy(pki.client_ca, client_ca)
    settings = dataclasses.replace(tls_files, client_ca=str(client_ca))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    listener = handle._listener
    real = asyncio.BaseEventLoop.start_tls
    reloaded: list[bool] = []

    async def start_tls(loop: Any, transport: Any, protocol: Any, *args: Any, **kwargs: Any) -> Any:
        # The CA file changes while this sender is in its handshake.
        client_ca.write_text(
            pki.client_ca.read_text() + (pki.directory / "other-ca.pem").read_text()
        )
        reloaded.append(await listener.reload_tls())
        return await real(loop, transport, protocol, *args, **kwargs)

    monkeypatch.setattr(asyncio.BaseEventLoop, "start_tls", start_tls)
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>kept\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        assert reloaded == [True]
        stats = flat(handle)
        assert stats["tls_closed_for_new_client_ca"] == 0
        assert stats["tls_handshake_failures"] == 0
        writer.close()
    finally:
        await handle.close()


# --- reading revocation lists for open connections ---------------------------


def _der(pem: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem.read_text())


def test_revoked_certificates_are_read_by_issuer_and_serial(pki: Pki, tmp_path: Path) -> None:
    from aio_syslog_netflow._tls import certificate_id, read_revoked  # noqa: PLC0415

    revoked = certificate_id(_der(pki.other_client[0]))
    kept = certificate_id(_der(pki.client[0]))
    assert revoked != kept
    assert read_revoked(str(make_crl(pki, tmp_path))) == frozenset()
    two = tmp_path / "two.pem"
    two.write_bytes(
        make_crl(pki, tmp_path).read_bytes()
        + make_crl(pki, tmp_path, (pki.other_client[0],)).read_bytes()
    )
    assert read_revoked(str(two)) == frozenset({revoked})


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"-----BEGIN X509 CRL-----\nnot base64!\n-----END X509 CRL-----\n",
        b"-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n",
        b"-----BEGIN X509 CRL-----\nMIQAAAAA\n-----END X509 CRL-----\n",
        b"-----BEGIN X509 CRL-----\nMAo=\n-----END X509 CRL-----\n",
        b"-----BEGIN X509 CRL-----\nMAoACg==\n",
    ],
)
def test_a_revocation_list_that_cannot_be_read_is_none(content: bytes, tmp_path: Path) -> None:
    from aio_syslog_netflow._tls import read_revoked  # noqa: PLC0415

    path = tmp_path / "crl.pem"
    path.write_bytes(content)
    assert read_revoked(str(path)) is None
    assert read_revoked(str(tmp_path / "missing.pem")) is None


def test_a_revocation_list_over_the_limit_is_none(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aio_syslog_netflow import _tls  # noqa: PLC0415

    crl = make_crl(pki, tmp_path, (pki.other_client[0], pki.client[0]))
    assert len(_tls.read_revoked(str(crl)) or ()) == 2
    monkeypatch.setattr(_tls, "MAX_REVOKED", 1)
    assert _tls.read_revoked(str(crl)) is None


def test_a_certificate_without_version_field_and_bad_ones() -> None:
    from aio_syslog_netflow._tls import certificate_id  # noqa: PLC0415

    name = bytes([0x30, 0x02, 0x31, 0x00])
    # tbsCertificate: serial, signature algorithm, issuer (v1, no [0] version).
    tbs = bytes([0x02, 0x01, 0x07, 0x30, 0x00]) + name
    cert = bytes([0x30, len(tbs) + 2, 0x30, len(tbs)]) + tbs
    assert certificate_id(cert) == ((frozenset(),), b"\x07")
    with pytest.raises(ValueError, match="not a certificate"):
        certificate_id(bytes([0x30, 0x0B, 0x30, 0x09, 0x04, 0x01, 0x07, 0x30, 0x00]) + name)
    with pytest.raises(ValueError, match="DER length"):
        certificate_id(bytes([0x30, 0x85, 0, 0, 0, 0, 1]))


def _send_and_stay_silent(port: int, context: ssl.SSLContext, release: threading.Event) -> None:
    """Send one line over TLS, then neither read nor answer close_notify."""
    with socket.create_connection(("127.0.0.1", port)) as raw:
        sock = context.wrap_socket(raw, server_hostname="syslog.example.org")
        sock.sendall(b"<14>one line\n")
        release.wait(10)


async def test_a_tls_connection_closed_here_counts_one_reason(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The TLS shutdown of a sender that never answers ends in a timeout
    # error: that is not a broken connection on top of the reason.
    monkeypatch.setattr("asyncio.constants.SSL_SHUTDOWN_TIMEOUT", 0.3)
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    release = threading.Event()
    sending = asyncio.create_task(
        asyncio.to_thread(_send_and_stay_silent, tcp_port, client_context(pki), release)
    )
    try:
        await until(lambda: len(got.messages) == 1)
        handle.update(sub(got, sources=("127.0.0.2",)))
        await until(lambda: flat(handle)["connections_open"] == 0)
        await asyncio.sleep(0.5)  # past the shutdown timeout
        stats = flat(handle)
        assert stats["connections_closed_acl"] == 1
        assert (stats["connections_broken"], stats["connections_ended"]) == (0, 0)
    finally:
        release.set()
        await sending
        await handle.close()


# --- revocation of an intermediate CA -------------------------------------------


@dataclass(frozen=True)
class Chain:
    root: tuple[Path, Path]
    intermediate: tuple[Path, Path]
    leaf: tuple[Path, Path]
    #: The root and the intermediate, as client_ca.
    bundle: Path


@pytest.fixture(scope="session")
def chain(tmp_path_factory: pytest.TempPathFactory) -> Chain:
    directory = tmp_path_factory.mktemp("chain")
    root = _ca(directory, "root-ca")
    key, csr = directory / "middle-ca.key", directory / "middle-ca.csr"
    cert, ext = directory / "middle-ca.pem", directory / "middle-ca.ext"
    ext.write_text(
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n"
    )
    _key(key)
    _openssl("req", "-new", "-key", key, "-out", csr, "-subj", "/CN=middle-ca")
    _openssl(
        "x509", "-req", "-in", csr, "-CA", root[0], "-CAkey", root[1], "-CAcreateserial",
        "-out", cert, "-days", "2", "-extfile", ext,
    )  # fmt: skip
    leaf = _issue(directory, "leaf", (cert, key), "extendedKeyUsage=clientAuth\n")
    bundle = directory / "bundle.pem"
    bundle.write_text(root[0].read_text() + cert.read_text())
    return Chain(root, (cert, key), leaf, bundle)


def crl_of(
    ca: tuple[Path, Path], into: Path, revoked: tuple[Path, ...] = (), *, expired: bool = False
) -> str:
    """A revocation list of ``ca`` as PEM text, listing ``revoked``."""
    work = into / f"crl-{len(list(into.glob('crl-*')))}"
    work.mkdir()
    (work / "index.txt").write_text("")
    (work / "crlnumber").write_text("01\n")
    config = work / "ca.cnf"
    config.write_text(
        "[ca]\ndefault_ca = own\n[own]\n"
        f"database = {work / 'index.txt'}\ncrlnumber = {work / 'crlnumber'}\n"
        f"certificate = {ca[0]}\nprivate_key = {ca[1]}\n"
        "default_md = sha256\ndefault_crl_days = 2\n"
    )
    for cert in revoked:
        _openssl("ca", "-config", config, "-revoke", cert)
    crl = work / "crl.pem"
    dates = ("-crl_lastupdate", "20200101000000Z", "-crl_nextupdate", "20200102000000Z")
    _openssl("ca", "-config", config, "-gencrl", "-out", crl, *(dates if expired else ()))
    return crl.read_text()


async def chain_refused(
    pki: Pki, chain: Chain, crl_text: str, tls_files: asnf.TlsSettings, port: int, into: Path
) -> bool:
    """Whether the chain's leaf is refused with ``crl_text`` as the list file."""
    crl = into / "chain-crl.pem"
    crl.write_text(crl_text)
    settings = dataclasses.replace(tls_files, client_ca=str(chain.bundle), crl=str(crl))
    handle = await asnf.get_hub().subscribe(tls(port, settings), sub(Collector()))
    try:
        # An accepted sender is kept open: the read waits out its 2 s.
        return await refused(port, client_context(pki, chain.leaf))
    except TimeoutError:
        return False
    finally:
        await handle.close()


async def test_a_revoked_intermediate_ca_is_refused(
    pki: Pki, chain: Chain, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    lists = crl_of(chain.root, tmp_path) + crl_of(chain.intermediate, tmp_path)
    assert not await chain_refused(pki, chain, lists, tls_files, tcp_port, tmp_path)
    lists = crl_of(chain.root, tmp_path, (chain.intermediate[0],)) + crl_of(
        chain.intermediate, tmp_path
    )
    assert await chain_refused(pki, chain, lists, tls_files, tcp_port, tmp_path)


async def test_without_a_list_from_every_ca_only_the_sender_is_checked(
    pki: Pki, chain: Chain, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    lists = crl_of(chain.intermediate, tmp_path)
    assert not await chain_refused(pki, chain, lists, tls_files, tcp_port, tmp_path)
    lists = crl_of(chain.intermediate, tmp_path, (chain.leaf[0],))
    assert await chain_refused(pki, chain, lists, tls_files, tcp_port, tmp_path)


def test_a_list_file_that_cannot_be_read_checks_the_sender_only() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    assert not _covers_every_ca(context, b"-----BEGIN X509 CRL-----\n!!\n-----END X509 CRL-----")


async def test_a_newly_revoked_intermediate_ca_closes_open_connections(
    pki: Pki, chain: Chain, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    crl = tmp_path / "chain-crl.pem"
    crl.write_text(crl_of(chain.root, tmp_path) + crl_of(chain.intermediate, tmp_path))
    settings = dataclasses.replace(tls_files, client_ca=str(chain.bundle), crl=str(crl))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        reader, writer = await connect_tls(tcp_port, client_context(pki, chain.leaf))
        writer.write(b"<14>before\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        crl.write_text(
            crl_of(chain.root, tmp_path, (chain.intermediate[0],))
            + crl_of(chain.intermediate, tmp_path)
        )
        assert await handle._listener.reload_tls()
        assert flat(handle)["tls_closed_revoked"] == 1
        assert await closed_by_peer(reader)
        writer.close()
    finally:
        await handle.close()


async def test_a_list_that_cannot_be_read_for_open_connections_closes_them(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aio_syslog_netflow import _tls  # noqa: PLC0415

    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        reader, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>before\n")
        await writer.drain()
        await until(lambda: len(got.messages) == 1)
        # ssl loads the new list, which revokes someone else; the library
        # cannot read it (over its limit), so it cannot tell who is revoked.
        shutil.copy(make_crl(pki, tmp_path, (pki.other_client[0],)), crl)
        monkeypatch.setattr(_tls, "MAX_REVOKED", 0)
        assert await handle._listener.reload_tls()
        stats = flat(handle)
        assert (stats["tls_crl_unreadable"], stats["tls_closed_revoked"]) == (1, 1)
        assert await closed_by_peer(reader)
        writer.close()
    finally:
        await handle.close()


# --- resumed sessions, senders in a hurry and senders that never read -----------


def _send_12(
    port: int, context: ssl.SSLContext, line: bytes, session: ssl.SSLSession | None = None
) -> tuple[bool, ssl.SSLSession | None]:
    """Send ``line`` over TLS 1.2, going on with ``session`` if given;
    whether the server took it up, and the session."""
    with socket.create_connection(("127.0.0.1", port)) as raw:
        raw.settimeout(5)
        with context.wrap_socket(
            raw, server_hostname="syslog.example.org", session=session
        ) as sock:
            reused, given = bool(sock.session_reused), sock.session
            with contextlib.suppress(OSError):  # refused
                sock.sendall(line)
                sock.unwrap()
            return reused, given


async def test_a_sender_that_resumes_its_sessions_loses_nothing(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    settings = dataclasses.replace(
        tls_files,
        client_ca=str(pki.client_ca),
        crl=str(crl),
        client_fingerprints=(sha256_of(pki.client[0]),),
    )
    context = client_context(pki, pki.client)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    # The certificate cannot be loaded any more: the sessions go on.
    _overwrite(settings.certfile, "half written")
    try:
        session, taken = None, []
        for number in range(5):
            line = b"<14>line %d\n" % number
            reused, session = await asyncio.to_thread(_send_12, tcp_port, context, line, session)
            taken.append(reused)
        await until(lambda: len(got.messages) == 5)
        assert taken == [False, True, True, True, True]
        assert sorted(m.msg for m in got.messages) == [f"line {n}" for n in range(5)]
        assert {m.tls_peer.common_name for m in got.messages if m.tls_peer} == {"client"}
        assert flat(handle)["tls_resumed_refused"] == 0
    finally:
        await handle.close()


@pytest.mark.parametrize("ended", ["certificate", "list"])
async def test_a_resumed_session_ends_with_the_certificate_and_the_list(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    ended: str,
) -> None:
    """OpenSSL checks neither the certificate nor the revocation list again
    when a TLS 1.2 session is resumed (RFC 5246, 7.3): one that has expired
    since would go on sending for as long as the session lasts."""
    settings = dataclasses.replace(
        tls_files,
        client_ca=str(pki.client_ca),
        # Pinned: the check comes before the pins are looked at.
        client_fingerprints=(sha256_of(pki.client[0]),),
        crl=str(make_crl(pki, tmp_path)) if ended == "list" else None,
    )
    context = client_context(pki, pki.client)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    listener = handle._listener
    before = listener.tls_context
    try:
        _, session = await asyncio.to_thread(_send_12, tcp_port, context, b"<14>first\n")
        await until(lambda: len(got.messages) == 1)
        # Both are good for two days. The listener's clock goes on by three;
        # OpenSSL has its own, so a full handshake still passes here.
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(listener, "_wall", lambda: time.time() + 3 * 86_400)
            reused, _ = await asyncio.to_thread(
                _send_12, tcp_port, context, b"<14>resumed\n", session
            )
            assert reused
            await until(lambda: flat(handle)["tls_resumed_refused"] == 1)
        await until(lambda: flat(handle)["connections_open"] == 0)
        # The sender ended the first; the second was refused, no second reason.
        stats = flat(handle)
        assert (stats["connections_ended"], stats["connections_broken"]) == (1, 0)
        assert "has expired since the session began" in caplog.text
        assert handle.health().problems == {asnf.HealthProblem.TLS_HANDSHAKE_FAILURES: 1}
        # The refusal ended the session: a renewed certificate gets in.
        await until(lambda: listener.tls_context is not before)
        reused, _ = await asyncio.to_thread(_send_12, tcp_port, context, b"<14>again\n", session)
        assert not reused
        await until(lambda: len(got.messages) == 2)
        assert [m.msg for m in got.messages] == ["first", "again"]
        stats = flat(handle)
        assert (stats["tls_resumed_refused"], stats["tls_reloads"]) == (1, 0)
    finally:
        await handle.close()


async def test_a_session_whose_checks_are_forgotten_is_refused(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_VERIFIED", 1)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca))
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    contexts = [client_context(pki, cert) for cert in (pki.client, pki.other_client)]
    sessions = []
    try:
        for context in contexts:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            sessions.append((await asyncio.to_thread(_send_12, tcp_port, context, b"<14>x\n"))[1])
        for context, session, refusals in zip(contexts[::-1], sessions[::-1], (0, 1), strict=True):
            await asyncio.to_thread(_send_12, tcp_port, context, b"<14>x\n", session)
            await until(lambda: flat(handle)["connections_open"] == 0)
            assert flat(handle)["tls_resumed_refused"] == refusals
    finally:
        await handle.close()


async def test_a_stale_list_of_a_ca_that_is_not_checked_stops_no_resumed_session(
    pki: Pki, chain: Chain, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    """Without a list from every CA, ssl looks for the sender's own
    certificate only: the lists of the CAs above it do not count."""
    ca, crl = tmp_path / "ca.pem", tmp_path / "lists.pem"
    ca.write_text(chain.bundle.read_text() + pki.client_ca.read_text())
    crl.write_text(
        crl_of(chain.root, tmp_path, expired=True) + crl_of(chain.intermediate, tmp_path)
    )
    settings = dataclasses.replace(tls_files, client_ca=str(ca), crl=str(crl))
    context = client_context(pki, chain.leaf)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        _, session = await asyncio.to_thread(_send_12, tcp_port, context, b"<14>first\n")
        reused, _ = await asyncio.to_thread(_send_12, tcp_port, context, b"<14>second\n", session)
        assert reused
        await until(lambda: len(got.messages) == 2)
        assert flat(handle)["tls_resumed_refused"] == 0
    finally:
        await handle.close()


async def test_a_renewed_list_counts_for_the_sessions_after_it(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    """What was checked goes with its context: neither an old deadline nor
    the memory of an old list stays."""
    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    context = client_context(pki, pki.client)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    listener = handle._listener
    old = listener.tls_context
    assert old is not None
    try:
        await asyncio.to_thread(_send_12, tcp_port, context, b"<14>first\n")
        await until(lambda: flat(handle)["connections_open"] == 0)
        fingerprint = sha256_of(pki.client[0])
        assert listener.resumed_chain(old, fingerprint)
        crl.write_bytes(_list_until(_tlv(0x17, b"200102000000Z")))
        with pytest.MonkeyPatch.context() as patched:
            # Reading the deadlines is enough here: ssl need not take the list.
            patched.setattr(_listener, "load_context", lambda _: load_context(tls_files))
            assert await listener.reload_tls()
        assert listener._tls_deadlines == read_deadlines(str(crl))
        new = listener.tls_context
        assert new is not None
        assert listener.resumed_chain(new, fingerprint) is None
        # A handshake that began before the reload ends after it.
        late: Any = SimpleNamespace(chain=lambda: (_der(pki.client[0]),))
        listener.remember_chain(old, late, fingerprint)
        assert listener.resumed_chain(new, fingerprint) is None
        gone = weakref.ref(old)
        del old
        gc.collect()
        assert gone() is None
        assert len(listener._verified) == 0
    finally:
        await handle.close()


def test_only_a_self_issued_certificate_is_trusted_as_it_is(
    pki: Pki, tls_files: asnf.TlsSettings, tmp_path: Path
) -> None:
    """ssl takes a sender's certificate that a CA issued only with that CA,
    also if it is listed in client_ca."""
    ca = tmp_path / "ca.pem"
    ca.write_text(pki.client_ca.read_text() + pki.client[0].read_text())
    settings = dataclasses.replace(tls_files, client_ca=str(ca))
    trusted = trusted_certificates(load_context(settings), settings)
    assert trusted == {_der(pki.client_ca)}


async def test_a_resumed_connection_is_checked_when_the_trust_changes(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    """ssl names no chain for a resumed session: the one checked when the
    session began counts."""
    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    context = client_context(pki, pki.client)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))

    def resume(session: ssl.SSLSession | None) -> ssl.SSLSocket:
        raw = socket.create_connection(("127.0.0.1", tcp_port))
        sock = context.wrap_socket(raw, server_hostname="syslog.example.org", session=session)
        sock.sendall(b"<14>open\n")
        return sock

    try:
        _, session = await asyncio.to_thread(_send_12, tcp_port, context, b"<14>first\n")
        with await asyncio.to_thread(resume, session) as sock:
            assert sock.session_reused
            await until(lambda: len(got.messages) == 2)
            shutil.copy(make_crl(pki, tmp_path, (pki.other_client[0],)), crl)
            assert await handle._listener.reload_tls()
            stats = flat(handle)
            assert (stats["tls_kept_for_new_client_ca"], stats["connections_open"]) == (1, 1)
            shutil.copy(make_crl(pki, tmp_path, (pki.client[0],)), crl)
            assert await handle._listener.reload_tls()
            assert flat(handle)["tls_closed_revoked"] == 1
            assert await asyncio.to_thread(sock.recv, 1) == b""
    finally:
        await handle.close()


def test_until_when_a_checked_chain_is_good(pki: Pki, tmp_path: Path) -> None:
    der = _der(pki.client[0])
    issuer = certificate_id(der)[0]
    expires = ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(str(pki.client[0]))["notAfter"])  # type: ignore[attr-defined]
    assert valid_until([der], {}, whole=True) == expires
    assert valid_until([der], {issuer: 5.0}, whole=False) == 5.0
    assert valid_until([der], {(): 5.0}, whole=True) == expires  # another CA's list
    assert valid_until([der], None, whole=True) == 0.0
    # Any certificate of the chain can be the first to expire; a list
    # counts for the sender's own only, unless ssl checks the whole chain.
    short = tmp_path / "short.pem"
    _openssl(
        "req", "-x509", "-new", "-key", pki.client[1], "-out", short, "-days", "1",
        "-subj", "/CN=short",
    )  # fmt: skip
    other = _der(short)
    assert valid_until([der, other], {}, whole=True) == valid_until([other], {}, whole=True)
    assert valid_until([der, other], {}, whole=True) < expires
    lists = {certificate_id(other)[0]: 5.0}
    assert valid_until([der, other], lists, whole=True) == 5.0
    assert valid_until([der, other], lists, whole=False) > 5.0
    # The latest list of a CA counts, as in OpenSSL.
    old, new = make_crl(pki, tmp_path, expired=True), make_crl(pki, tmp_path)
    both = tmp_path / "both.pem"
    both.write_bytes(new.read_bytes() + old.read_bytes())
    due = read_deadlines(str(old))
    assert due == {issuer: datetime(2020, 1, 2, tzinfo=UTC).timestamp()}
    assert read_deadlines(str(both)) == read_deadlines(str(new)) != due
    assert read_deadlines(None) == {}
    assert read_deadlines(str(tmp_path / "missing.pem")) is None


def _list_until(*fields: bytes) -> bytes:
    """A revocation list with these fields after its thisUpdate."""
    der = _tlv(
        0x30,
        _tlv(0x30, _tlv(0x30), _issuer(0x13, b"CA"), _tlv(0x17, b"260101000000Z"), *fields),
    )
    return b"-----BEGIN X509 CRL-----\n%s\n-----END X509 CRL-----\n" % base64.b64encode(der)


def test_the_times_of_a_revocation_list(tmp_path: Path) -> None:
    """RFC 5280, "Validity"."""
    path = tmp_path / "list.pem"

    def until_when(*fields: bytes) -> float | None:
        path.write_bytes(_list_until(*fields))
        found = read_deadlines(str(path))
        return None if found is None else next(iter(found.values()))

    assert until_when(_tlv(0x17, b"491231235959Z")) == datetime(
        2049, 12, 31, 23, 59, 59, tzinfo=UTC
    ).timestamp()  # fmt: skip
    assert until_when(_tlv(0x17, b"500101000000Z")) == datetime(1950, 1, 1, tzinfo=UTC).timestamp()
    assert (
        until_when(_tlv(0x18, b"20600101000000Z"))
        == datetime(2060, 1, 1, tzinfo=UTC).timestamp()  # fmt: skip
    )
    assert until_when() == until_when(_tlv(0x30)) == math.inf  # no next update
    assert until_when(_tlv(0x17, b"no time")) is None


async def test_a_resumed_session_is_taken_without_a_client_ca(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    # There is no certificate of the sender's to check again.
    context = client_context(pki)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    try:
        _, session = await asyncio.to_thread(_send_12, tcp_port, context, b"<14>first\n")
        await asyncio.to_thread(_send_12, tcp_port, context, b"<14>second\n", session)
        await until(lambda: len(got.messages) == 2)
        assert flat(handle)["tls_resumed_refused"] == 0
    finally:
        await handle.close()


def test_the_server_context_sends_no_tickets_and_refuses_renegotiation(
    tls_files: asnf.TlsSettings,
) -> None:
    context = load_context(tls_files)
    assert context.num_tickets == 0
    assert context.options & ssl.OP_NO_TICKET
    assert context.options & ssl.OP_NO_RENEGOTIATION


def _send_in_one_flight(port: int, context: ssl.SSLContext, lines: bytes) -> None:
    """Finish the handshake, send ``lines`` and close, all in one segment."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    session = context.wrap_bio(incoming, outgoing, server_hostname="syslog.example.org")
    with socket.create_connection(("127.0.0.1", port)) as sock:
        sock.settimeout(5)
        while True:
            try:
                session.do_handshake()
                break
            except ssl.SSLWantReadError:
                sock.sendall(outgoing.read())
                incoming.write(sock.recv(65536))
        session.write(lines)
        with contextlib.suppress(ssl.SSLError):
            session.unwrap()  # writes close_notify; the answer is not awaited
        sock.sendall(outgoing.read())
        sock.shutdown(socket.SHUT_WR)
        with contextlib.suppress(OSError):
            while sock.recv(4096):
                pass


@pytest.mark.parametrize("pinned", ["client", "other_client"])
async def test_a_sender_that_sends_and_closes_at_once_loses_nothing(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, pinned: str
) -> None:
    pin = sha256_of(getattr(pki, pinned)[0])
    settings = dataclasses.replace(
        tls_files, client_ca=str(pki.client_ca), client_fingerprints=(pin,)
    )
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        await asyncio.to_thread(
            _send_in_one_flight, tcp_port, client_context(pki, pki.client), b"<14>one\n<14>two"
        )
        if pinned == "client":
            await until(lambda: len(got.messages) == 2)
            assert [m.msg for m in got.messages] == ["one", "two"]
            assert {m.tls_peer.common_name for m in got.messages if m.tls_peer} == {"client"}
        else:
            await until(lambda: flat(handle)["tls_fingerprint_rejected"] == 1)
            await asyncio.sleep(0.1)
            assert got.messages == []
        await until(lambda: flat(handle)["connections_open"] == 0)
    finally:
        await handle.close()


async def test_a_sender_that_does_not_read_its_tls_answers_is_closed(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(got))
    try:
        reader, writer = await connect_tls(tcp_port, client_context(pki))
        writer.write(b"<14>line\n")
        await until(lambda: len(got.messages) == 1)
        (connection,) = handle._listener._connections
        assert connection._transport is not None
        limits: Any = connection._transport.get_write_buffer_limits()
        assert limits[1] == _listener.UNREAD_ANSWERS
        # What asyncio calls once more than UNREAD_ANSWERS wait.
        connection.pause_writing()
        connection.pause_writing()  # closed already: counted once
        assert await closed_by_peer(reader)
        assert flat(handle)["connections_not_reading"] == 1
        assert "asks for TLS answers and does not read them" in caplog.text
        writer.close()
    finally:
        await handle.close()


#: Asks for a new key over and over and never reads the answers (RFC 8446,
#: 4.6.3). Python's ssl cannot send a KeyUpdate, so this calls libssl.
_KEY_UPDATES = """
import ctypes as C, socket, sys
lib = C.CDLL(sys.argv[1]); P = C.c_void_p
for name in ("TLS_client_method", "SSL_CTX_new", "SSL_new"):
    getattr(lib, name).restype = P
lib.SSL_CTX_new.argtypes = lib.SSL_new.argtypes = [P]
lib.SSL_connect.argtypes = lib.SSL_do_handshake.argtypes = [P]
lib.SSL_set_fd.argtypes = lib.SSL_key_update.argtypes = [P, C.c_int]
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
sock.connect(("127.0.0.1", int(sys.argv[2])))
tls = lib.SSL_new(lib.SSL_CTX_new(lib.TLS_client_method()))
lib.SSL_set_fd(tls, sock.fileno())
assert lib.SSL_connect(tls) == 1
for _ in range(1_000_000):
    lib.SSL_key_update(tls, 1)
    if lib.SSL_do_handshake(tls) != 1:
        break
"""


@pytest.mark.skipif(sys.platform != "linux", reason="calls the system's libssl")
async def test_a_flood_of_key_updates_does_not_grow_the_memory(
    tls_files: asnf.TlsSettings, tcp_port: int
) -> None:
    library = ctypes.util.find_library("ssl")
    if library is None:
        pytest.skip("no libssl")
    handle = await asnf.get_hub().subscribe(tls(tcp_port, tls_files), sub(Collector()))
    sender = await asyncio.create_subprocess_exec(
        sys.executable, "-c", _KEY_UPDATES, library, str(tcp_port)
    )
    try:
        await until(lambda: flat(handle)["connections_not_reading"] == 1, seconds=30)
        await until(lambda: flat(handle)["connections_open"] == 0)
    finally:
        if sender.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                sender.kill()
        await sender.wait()
        await handle.close()


# --- a changed trust ---------------------------------------------------------------


async def test_a_self_signed_sender_stays_when_the_client_ca_file_changes(
    pki: Pki, tls_files: asnf.TlsSettings, tcp_port: int, tmp_path: Path
) -> None:
    """A device's own self-signed certificate can be listed in client_ca as
    it is; it is no CA certificate."""
    key, cert = tmp_path / "device.key", tmp_path / "device.pem"
    _key(key)
    _openssl(
        "req", "-x509", "-new", "-key", key, "-out", cert, "-days", "2", "-subj", "/CN=device",
        "-addext", "basicConstraints=critical,CA:FALSE",
    )  # fmt: skip
    client_ca = tmp_path / "client-ca.pem"
    shutil.copy(cert, client_ca)
    settings = dataclasses.replace(tls_files, client_ca=str(client_ca))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    try:
        _, writer = await connect_tls(tcp_port, client_context(pki, (cert, key)))
        writer.write(b"<14>before\n")
        await until(lambda: len(got.messages) == 1)
        client_ca.write_text(cert.read_text() + pki.client_ca.read_text())
        assert await handle._listener.reload_tls()
        assert not await handle._listener.reload_tls()  # nothing changed since
        stats = flat(handle)
        assert (stats["tls_kept_for_new_client_ca"], stats["tls_closed_for_new_client_ca"]) == (
            1,
            0,
        )
        writer.write(b"<14>after\n")
        await until(lambda: len(got.messages) == 2)
        writer.close()
    finally:
        await handle.close()


async def test_a_sender_revoked_during_its_handshake_is_closed_at_the_next_maintenance(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    revoking = make_crl(pki, tmp_path, (pki.client[0],))
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    got = Collector()
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(got))
    listener = handle._listener
    real = asyncio.BaseEventLoop.start_tls

    async def start_tls(loop: Any, transport: Any, protocol: Any, *args: Any, **kwargs: Any) -> Any:
        upgraded = await real(loop, transport, protocol, *args, **kwargs)
        if kwargs.get("server_side"):
            # The handshake is done; its result has not been looked at yet.
            shutil.copy(revoking, crl)
            assert await listener.reload_tls()
            assert flat(handle)["tls_closed_revoked"] == 0
        return upgraded

    monkeypatch.setattr(asyncio.BaseEventLoop, "start_tls", start_tls)
    try:
        reader, writer = await connect_tls(tcp_port, client_context(pki, pki.client))
        writer.write(b"<14>let in by the old list\n")
        await until(lambda: len(got.messages) == 1)
        listener._maintain()
        assert flat(handle)["tls_closed_revoked"] == 1
        assert await closed_by_peer(reader)
        writer.close()
    finally:
        await handle.close()


async def test_files_that_cannot_be_loaded_keep_the_old_revocation_list_too(
    pki: Pki,
    tls_files: asnf.TlsSettings,
    tcp_port: int,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    crl = tmp_path / "current.pem"
    shutil.copy(make_crl(pki, tmp_path), crl)
    settings = dataclasses.replace(tls_files, client_ca=str(pki.client_ca), crl=str(crl))
    handle = await asnf.get_hub().subscribe(tls(tcp_port, settings), sub(Collector()))
    try:
        shutil.copy(make_crl(pki, tmp_path, (pki.client[0],)), crl)
        _overwrite(settings.certfile, "half written")
        assert not await handle._listener.reload_tls()
        assert "keeps its certificate, client CA and revocation list" in caplog.text
    finally:
        await handle.close()


def _tlv(tag: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    assert len(content) < 128
    return bytes([tag, len(content)]) + content


def _cert_of(issuer: bytes) -> bytes:
    """The start of a certificate: serial number, algorithm, issuer."""
    return _tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x07"), _tlv(0x30), issuer))


def _issuer(tag: int, text: bytes, oid: bytes = b"\x55\x04\x03") -> bytes:
    return _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, oid), _tlv(tag, text))))


def test_names_are_compared_as_openssl_does() -> None:
    """RFC 5280, 7.1, and x509_name_canon in OpenSSL's crypto/x509/x_name.c:
    a CA's lists may write its name in another string type."""
    printable = certificate_id(_cert_of(_issuer(0x13, b"Home CA")))
    for same in (
        _issuer(0x0C, b"home  ca "),
        _issuer(0x1E, "HOME CA".encode("utf-16-be")),
        _issuer(0x1C, "Home CA".encode("utf-32-be")),
    ):
        assert certificate_id(_cert_of(same)) == printable
    for other in (
        _issuer(0x13, b"Home CB"),
        _issuer(0x13, b"Home CA", b"\x55\x04\x0a"),
        _issuer(0x03, b"Home CA"),  # a bit string: compared as it is
        _tlv(0x30),
    ):
        assert certificate_id(_cert_of(other)) != printable


def test_a_client_ca_file_must_hold_a_certificate(
    pki: Pki, tls_files: asnf.TlsSettings, tmp_path: Path
) -> None:
    crl = make_crl(pki, tmp_path)
    with pytest.raises(asnf.TlsError, match="holds no certificate") as caught:
        load_context(dataclasses.replace(tls_files, client_ca=str(crl)))
    assert caught.value.field == "tls.client_ca"

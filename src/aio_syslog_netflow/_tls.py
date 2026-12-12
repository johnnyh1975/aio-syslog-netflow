"""Syslog over TLS (RFC 5425): the settings of a TLS port and its context.

The settings say where the certificate, its key and, for mutual TLS, the
CA of the senders' certificates are. They are part of the
:class:`~aio_syslog_netflow.ListenerSpec`, so consumers that agree on
them share the port. Loading reads files and is done off the event loop.
"""

from __future__ import annotations

import hashlib
import os
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .errors import ConfigError

#: A file name: a string or a path object. Stored as the string.
type StrPath = str | os.PathLike[str]

#: Seconds a sender has to finish the TLS handshake after connecting.
HANDSHAKE_TIMEOUT = 10.0
#: Most pinned sender certificates.
MAX_FINGERPRINTS = 64
_HEX = frozenset("0123456789abcdef")


class TlsVersion(StrEnum):
    """The oldest TLS version a TLS port accepts."""

    TLS_1_2 = "1.2"
    TLS_1_3 = "1.3"


_VERSIONS = {
    TlsVersion.TLS_1_2: ssl.TLSVersion.TLSv1_2,
    TlsVersion.TLS_1_3: ssl.TLSVersion.TLSv1_3,
}


def _as_str[T](path: StrPath | T) -> str | T:
    """A path object as its string; anything else as given, for validate()."""
    return os.fspath(path) if isinstance(path, os.PathLike) else path


@dataclass(frozen=True, slots=True, init=False)
class TlsSettings:
    """The certificate a TLS port presents, and whom it lets in.

    ``certfile`` holds the server certificate and its chain in PEM;
    ``keyfile`` its private key, unless that is in ``certfile`` too.
    With ``client_ca`` set, a sender must present a certificate issued by
    one of the CAs in that PEM file (mutual TLS); without, any sender the
    subscriptions allow may connect. A renewed certificate is picked up
    without rebinding, within the listener's maintenance interval.

    ``client_fingerprints`` pins the senders' certificates: with it, a
    sender must also present one of these certificates, named by the
    SHA-256 of its DER form (hex, with or without colons, as
    ``openssl x509 -noout -fingerprint -sha256`` prints it). It needs
    ``client_ca``, and narrows "any certificate this CA issued" to these.

    ``crl`` names a PEM file of certificate revocation lists from the
    client CA: a sender whose certificate is listed is refused. It needs
    ``client_ca``. OpenSSL refuses every sender once the list for the
    sender's CA is missing from the file or past its next update, so keep
    it current; a changed file is loaded like a renewed certificate.

    The files may be given as strings or path objects; they are kept as
    strings, so that settings compare equal and stay JSON-friendly.
    """

    certfile: str
    keyfile: str | None
    client_ca: str | None
    min_version: TlsVersion
    #: Lower-case hex without colons, sorted, so that settings that pin
    #: the same certificates compare equal.
    client_fingerprints: tuple[str, ...]
    crl: str | None

    def __init__(
        self,
        certfile: StrPath,
        keyfile: StrPath | None = None,
        client_ca: StrPath | None = None,
        min_version: TlsVersion = TlsVersion.TLS_1_2,
        client_fingerprints: Iterable[str] | str = (),
        crl: StrPath | None = None,
    ) -> None:
        object.__setattr__(self, "certfile", _as_str(certfile))
        object.__setattr__(self, "keyfile", _as_str(keyfile))
        object.__setattr__(self, "client_ca", _as_str(client_ca))
        object.__setattr__(self, "min_version", min_version)
        object.__setattr__(self, "client_fingerprints", _fingerprints(client_fingerprints))
        object.__setattr__(self, "crl", _as_str(crl))
        # Config entries store strings: "1.3" is taken for TlsVersion.TLS_1_3.
        value: object = self.min_version
        if isinstance(value, str) and not isinstance(value, TlsVersion):
            try:
                object.__setattr__(self, "min_version", TlsVersion(value))
            except ValueError:
                pass  # validate() names the field

    def validate(self) -> None:
        """Raise :class:`ConfigError` naming the first invalid field.

        Checks the values only; whether the files exist and fit together
        is found out when the port is opened.
        """
        for name in ("certfile", "keyfile", "client_ca", "crl"):
            value = getattr(self, name)
            if value is None and name != "certfile":
                continue
            if not isinstance(value, str) or not value:
                raise ConfigError(f"tls.{name}", f"{value!r} is not a file path")
        if not isinstance(self.min_version, TlsVersion):
            raise ConfigError("tls.min_version", f"{self.min_version!r} is not one of 1.2, 1.3")
        if self.crl is not None and self.client_ca is None:
            raise ConfigError("tls.crl", "a revocation list needs tls.client_ca")
        pins = self.client_fingerprints
        if pins and self.client_ca is None:
            raise ConfigError(
                "tls.client_fingerprints", "pinning needs tls.client_ca, the CA that issued them"
            )
        if len(pins) > MAX_FINGERPRINTS:
            raise ConfigError("tls.client_fingerprints", f"pin at most {MAX_FINGERPRINTS}")
        for pin in pins:
            if not isinstance(pin, str) or len(pin) != 64 or not _HEX.issuperset(pin):  # noqa: PLR2004 -- SHA-256 in hex
                raise ConfigError(
                    "tls.client_fingerprints", f"{pin!r} is not a SHA-256 fingerprint"
                )

    def files(self) -> tuple[str, ...]:
        """The files the context is made from, for noticing a renewal."""
        return tuple(
            path
            for path in (self.certfile, self.keyfile, self.client_ca, self.crl)
            if path is not None
        )

    def trust_files(self) -> tuple[str, ...]:
        """The files that say which senders are trusted (client CA, CRL)."""
        return tuple(path for path in (self.client_ca, self.crl) if path is not None)


def _fingerprints(pins: object) -> tuple[Any, ...]:
    """The pins in one spelling; anything that is no text is kept for validate()."""
    if pins is None:  # a config entry without pins
        return ()
    if isinstance(pins, str | bytes) or not isinstance(pins, Iterable):
        pins = (pins,)  # one pin, or something validate() names
    spelled: list[Any] = []
    for pin in pins:
        value = pin.strip().replace(":", "").lower() if isinstance(pin, str) else pin
        if value not in spelled:
            spelled.append(value)
    if all(isinstance(pin, str) for pin in spelled):
        return tuple(sorted(spelled))
    return tuple(spelled)


def fingerprint(der: bytes) -> str:
    """The SHA-256 of a DER certificate, as pins are spelled."""
    return hashlib.sha256(der).hexdigest()


#: Most subject alternative names kept per sender certificate, and the
#: longest kept (a DNS name has at most 253 characters).
MAX_PEER_NAMES = 16
MAX_PEER_NAME = 253


@dataclass(frozen=True, slots=True)
class TlsPeer:
    """The verified certificate a TLS sender presented (mutual TLS only).

    ``subject`` is its common name, ``names`` its subject alternative
    names (DNS names and IP addresses, at most 16), ``fingerprint`` the
    SHA-256 of its DER form, as ``client_fingerprints`` spells it. A
    consumer can tell by them which device sent, whatever address it
    came from.
    """

    subject: str | None
    names: tuple[str, ...]
    fingerprint: str


def _short(value: object) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= MAX_PEER_NAME else None


def peer_of(tls: Any) -> TlsPeer | None:
    """The verified sender certificate of an ``ssl.SSLObject``, or ``None``
    when the sender presented none (a port without ``client_ca``)."""
    if tls is None:
        return None
    der = tls.getpeercert(binary_form=True)
    if der is None:
        return None
    details = tls.getpeercert() or {}
    subject = None
    for rdn in details.get("subject", ()):
        for key, value in rdn:
            if key == "commonName" and subject is None:
                subject = _short(value)
    names: list[str] = []
    for kind, value in details.get("subjectAltName", ()):
        name = _short(value)
        if kind in {"DNS", "IP Address"} and name is not None and name not in names:
            names.append(name)
            if len(names) == MAX_PEER_NAMES:
                break
    return TlsPeer(subject, tuple(names), fingerprint(der))


#: A file's modification and change time, size, device and inode.
type FileStamp = tuple[int, int, int, int, int]


def file_stamps(settings: TlsSettings) -> tuple[FileStamp | None, ...]:
    """A stamp of each file; ``None`` if missing. The change time and
    the device count too, so that a copy that keeps the modification
    time (``cp -p``) is noticed.

    Blocking (it stats files): call it off the event loop.
    """
    stamps: list[FileStamp | None] = []
    for path in settings.files():
        try:
            stat = os.stat(path)
        except OSError:
            stamps.append(None)
        else:
            stamps.append(
                (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_dev, stat.st_ino)
            )
    return tuple(stamps)


def _readable(field: str, path: str) -> None:
    """Raise ConfigError against ``field`` unless ``path`` can be read:
    OpenSSL's own error does not say which of the files it failed on."""
    try:
        with open(path, "rb"):
            pass
    except FileNotFoundError:
        raise ConfigError(field, f"{path} does not exist") from None
    except OSError as error:
        raise ConfigError(field, f"cannot read {path}: {error.strerror or error}") from None


def load_context(settings: TlsSettings) -> ssl.SSLContext:
    """The server context for ``settings``. Raises :class:`ConfigError`.

    Blocking (it reads files): call it off the event loop.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = _VERSIONS[settings.min_version]
    # No TLS 1.3 session tickets: a sender never resumes a session, and a
    # ticket it never reads turns its close into a reset, which makes the
    # kernel here discard what the listener has not read yet.
    context.num_tickets = 0
    # OpenSSL 3 refuses client-initiated renegotiation by default; 1.1.1,
    # which Python 3.13 still builds against, does not.
    context.options |= ssl.OP_NO_RENEGOTIATION
    asked: list[bool] = []

    def no_password() -> bytes:
        # Without this OpenSSL would ask on the terminal and block.
        asked.append(True)
        return b""

    _readable("tls.certfile", settings.certfile)
    if settings.keyfile is not None:
        _readable("tls.keyfile", settings.keyfile)
    try:
        context.load_cert_chain(settings.certfile, settings.keyfile, no_password)
    except ssl.SSLError as error:
        reason = error.reason or str(error)
        if asked:
            raise ConfigError(
                "tls.keyfile", "the key is encrypted; give it without a password"
            ) from None
        if reason == "KEY_VALUES_MISMATCH":
            raise ConfigError("tls.keyfile", "the key does not belong to the certificate") from None
        if settings.keyfile is None:
            raise ConfigError(
                "tls.certfile",
                f"certificate or key cannot be used ({reason}); a key in a file of its own "
                "goes in tls.keyfile",
            ) from None
        raise ConfigError("tls.certfile", f"certificate or key cannot be used: {reason}") from None
    except OSError as error:  # the file changed between the check and the load
        raise ConfigError("tls.certfile", f"cannot read the certificate: {error}") from None
    if settings.client_ca is not None:
        try:
            context.load_verify_locations(cafile=settings.client_ca)
        except FileNotFoundError:
            raise ConfigError("tls.client_ca", f"{settings.client_ca} does not exist") from None
        except (ssl.SSLError, OSError) as error:
            raise ConfigError("tls.client_ca", f"CA file cannot be used: {error}") from None
        context.verify_mode = ssl.CERT_REQUIRED
    if settings.crl is not None:
        _load_crl(context, settings.crl)
    return context


_CRL_BEGIN = b"-----BEGIN X509 CRL-----"
_CERTIFICATE = b"CERTIFICATE-----"


def _load_crl(context: ssl.SSLContext, path: str) -> None:
    """Add the revocation lists in ``path`` and check senders against them."""
    _readable("tls.crl", path)
    try:
        with open(path, "rb") as file:
            data = file.read()
    except OSError as error:  # pragma: no cover - the file changed since _readable
        raise ConfigError("tls.crl", f"cannot read {path}: {error}") from None
    # load_verify_locations would take a file of only certificates without
    # a word, and then refuse every sender for want of a list.
    if _CRL_BEGIN not in data:
        raise ConfigError("tls.crl", f"{path} holds no revocation list (PEM X509 CRL)")
    # ... and would trust every CA certificate in it, beyond client_ca.
    if _CERTIFICATE in data:
        raise ConfigError(
            "tls.crl", f"{path} holds certificates too; give only the revocation lists"
        )
    anchors = len(context.get_ca_certs())
    try:
        context.load_verify_locations(cafile=path)
    except (ssl.SSLError, OSError) as error:
        raise ConfigError("tls.crl", f"revocation list cannot be used: {error}") from None
    if len(context.get_ca_certs()) != anchors:  # pragma: no cover - changed since it was read
        raise ConfigError(
            "tls.crl", f"{path} holds certificates too; give only the revocation lists"
        )
    context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF

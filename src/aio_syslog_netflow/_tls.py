"""Syslog over TLS (RFC 5425): the settings of a TLS port and its context.

The settings say where the certificate, its key and, for mutual TLS, the
CA of the senders' certificates are. They are part of the
:class:`~aio_syslog_netflow.ListenerSpec`, so consumers that agree on
them share the port. Loading reads files and is done off the event loop.
"""

from __future__ import annotations

import base64
import hashlib
import math
import os
import ssl
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from .errors import ConfigError, TlsError

#: A file name: a string or a path object. Stored as the string.
type StrPath = str | os.PathLike[str]

#: Seconds a sender has to finish the TLS handshake after connecting.
HANDSHAKE_TIMEOUT = 10.0
#: Most pinned sender certificates.
MAX_FINGERPRINTS = 64
#: Bytes of a password that ssl takes.
MAX_KEY_PASSWORD = 1024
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
    ``client_ca``. When the file holds a list from every CA in
    ``client_ca``, the whole chain is checked, so a revoked intermediate
    CA is refused too; otherwise only the sender's own certificate.
    OpenSSL refuses every sender once a list it checks is missing from the
    file or past its next update, so keep it current; a changed file is
    loaded like a renewed certificate.

    ``key_password`` opens an encrypted private key, so that the key need
    not lie on the disk in the clear. A renewed key must have the same
    password. It is left out of ``repr()``, but is there in plain text for
    whoever reads the attribute, or stores or pickles the settings.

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
    key_password: str | None = field(repr=False)

    def __init__(
        self,
        certfile: StrPath,
        keyfile: StrPath | None = None,
        client_ca: StrPath | None = None,
        *,
        min_version: TlsVersion = TlsVersion.TLS_1_2,
        client_fingerprints: Iterable[str] | str = (),
        crl: StrPath | None = None,
        key_password: str | None = None,
    ) -> None:
        object.__setattr__(self, "certfile", _as_str(certfile))
        object.__setattr__(self, "keyfile", _as_str(keyfile))
        object.__setattr__(self, "client_ca", _as_str(client_ca))
        object.__setattr__(self, "min_version", min_version)
        object.__setattr__(self, "client_fingerprints", _fingerprints(client_fingerprints))
        object.__setattr__(self, "crl", _as_str(crl))
        object.__setattr__(self, "key_password", key_password)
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
            if not isinstance(value, str) or not value or "\0" in value:
                raise ConfigError(f"tls.{name}", f"{value!r} is not a file path")
        if not isinstance(self.min_version, TlsVersion):
            raise ConfigError("tls.min_version", f"{self.min_version!r} is not one of 1.2, 1.3")
        password = self.key_password
        # The messages never quote it. Longer ones ssl refuses with a ValueError.
        if password is not None and (
            not isinstance(password, str) or not 0 < _utf8_length(password) <= MAX_KEY_PASSWORD
        ):
            raise ConfigError(
                "tls.key_password", f"expected text of 1 to {MAX_KEY_PASSWORD} bytes in UTF-8"
            )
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

    def _files(self) -> tuple[str, ...]:
        """The files the context is made from, for noticing a renewal."""
        return tuple(
            path
            for path in (self.certfile, self.keyfile, self.client_ca, self.crl)
            if path is not None
        )

    def _trust_files(self) -> tuple[str, ...]:
        """The files that say which senders are trusted (client CA, CRL)."""
        return tuple(path for path in (self.client_ca, self.crl) if path is not None)


def _utf8_length(text: str) -> int:
    """Bytes of ``text``; 0 for a lone surrogate, which has no UTF-8."""
    try:
        return len(text.encode())
    except UnicodeEncodeError:
        return 0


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

    ``common_name`` is its subject's common name, ``names`` its subject alternative
    names (DNS names and IP addresses, at most 16), ``fingerprint`` the
    SHA-256 of its DER form, as ``client_fingerprints`` spells it. A
    consumer can tell by them which device sent, whatever address it
    came from.
    """

    common_name: str | None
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
    for path in settings._files():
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
    """Raise TlsError against ``field`` unless ``path`` can be read:
    OpenSSL's own error does not say which of the files it failed on."""
    try:
        with open(path, "rb"):
            pass
    except FileNotFoundError:
        raise TlsError(field, f"{path} does not exist") from None
    except OSError as error:
        raise TlsError(field, f"cannot read {path}: {error.strerror or error}") from None


#: OpenSSL's reasons for a key that opened but belongs to another
#: certificate: of the same kind, or of another one (an EC key for an RSA
#: certificate), for which it then misses a certificate.
_FOREIGN_KEY = frozenset({"KEY_VALUES_MISMATCH", "NO_CERTIFICATE_ASSIGNED"})


def load_context(settings: TlsSettings) -> ssl.SSLContext:
    """The server context for ``settings``. Raises :class:`TlsError`.

    Blocking (it reads files): call it off the event loop.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = _VERSIONS[settings.min_version]
    # No TLS 1.3 session tickets: a ticket the sender never reads turns its
    # close into a reset, which makes the kernel here discard what the
    # listener has not read yet. None for TLS 1.2 either. A TLS 1.2 sender
    # can still resume a session by its number from OpenSSL's own cache,
    # which Python cannot turn off, and OpenSSL checks no certificate then:
    # with a client CA the listener checks it (see valid_until()).
    context.num_tickets = 0
    context.options |= ssl.OP_NO_TICKET
    # OpenSSL 3 refuses client-initiated renegotiation by default; 1.1.1,
    # which Python 3.13 still builds against, does not.
    context.options |= ssl.OP_NO_RENEGOTIATION
    asked: list[bool] = []

    def password() -> str:
        # Without this OpenSSL would ask on the terminal and block.
        asked.append(True)
        return settings.key_password or ""

    _readable("tls.certfile", settings.certfile)
    if settings.keyfile is not None:
        _readable("tls.keyfile", settings.keyfile)
    try:
        context.load_cert_chain(settings.certfile, settings.keyfile, password)
    except ssl.SSLError as error:
        reason = error.reason or str(error)
        if reason in _FOREIGN_KEY:
            raise TlsError("tls.keyfile", "the key does not belong to the certificate") from None
        if asked and settings.key_password is None:
            raise TlsError(
                "tls.keyfile", "the key is encrypted; give its password in tls.key_password"
            ) from None
        if asked:
            raise TlsError(
                "tls.key_password", f"the key cannot be opened with this password ({reason})"
            ) from None
        if settings.keyfile is None:
            raise TlsError(
                "tls.certfile",
                f"certificate or key cannot be used ({reason}); a key in a file of its own "
                "goes in tls.keyfile",
            ) from None
        raise TlsError("tls.certfile", f"certificate or key cannot be used: {reason}") from None
    except OSError as error:  # the file changed between the check and the load
        raise TlsError("tls.certfile", f"cannot read the certificate: {error}") from None
    if settings.client_ca is not None:
        try:
            context.load_verify_locations(cafile=settings.client_ca)
        except FileNotFoundError:
            raise TlsError("tls.client_ca", f"{settings.client_ca} does not exist") from None
        except (ssl.SSLError, OSError) as error:
            raise TlsError("tls.client_ca", f"CA file cannot be used: {error}") from None
        # ssl takes a file of only revocation lists too, and would then
        # refuse every sender.
        if not context.cert_store_stats()["x509"]:
            raise TlsError("tls.client_ca", f"{settings.client_ca} holds no certificate")
        context.verify_mode = ssl.CERT_REQUIRED
    if settings.crl is not None:
        _load_crl(context, settings.crl)
    return context


_CRL_BEGIN = b"-----BEGIN X509 CRL-----"
_CERTIFICATE = b"CERTIFICATE-----"
_CERT_BEGIN = b"-----BEGIN CERTIFICATE-----"
_CERT_END = b"-----END CERTIFICATE-----"


def _load_crl(context: ssl.SSLContext, path: str) -> None:
    """Add the revocation lists in ``path`` and check senders against them."""
    _readable("tls.crl", path)
    try:
        with open(path, "rb") as file:
            data = file.read()
    except OSError as error:  # pragma: no cover - the file changed since _readable
        raise TlsError("tls.crl", f"cannot read {path}: {error}") from None
    # load_verify_locations would take a file of only certificates without
    # a word, and then refuse every sender for want of a list.
    if _CRL_BEGIN not in data:
        raise TlsError("tls.crl", f"{path} holds no revocation list (PEM X509 CRL)")
    # ... and would trust every CA certificate in it, beyond client_ca.
    if _CERTIFICATE in data:
        raise TlsError("tls.crl", f"{path} holds certificates too; give only the revocation lists")
    anchors = len(context.get_ca_certs())
    try:
        context.load_verify_locations(cafile=path)
    except (ssl.SSLError, OSError) as error:
        raise TlsError("tls.crl", f"revocation list cannot be used: {error}") from None
    if len(context.get_ca_certs()) != anchors:  # pragma: no cover - changed since it was read
        raise TlsError("tls.crl", f"{path} holds certificates too; give only the revocation lists")
    # The whole chain when the file has a list from every CA in client_ca,
    # so that a revoked intermediate CA is refused too; else the sender's
    # own certificate only, as OpenSSL would refuse every sender for want
    # of a list it cannot have.
    if _covers_every_ca(context, data):
        context.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
    else:
        context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF


def _covers_every_ca(context: ssl.SSLContext, data: bytes) -> bool:
    """Whether ``data`` holds a revocation list from each trusted CA."""
    try:
        issuers = {_crl_issuer(der) for der in _pem_bodies(data, _CRL_BEGIN, _CRL_END)}
        subjects = {certificate_subject(der) for der in context.get_ca_certs(binary_form=True)}
    except (ValueError, IndexError):
        return False
    return bool(subjects) and subjects <= issuers


# --- revocation of open connections -----------------------------------------
#
# ssl checks a revocation list only in the handshake. To close a connection
# whose certificate a new list revokes, the listener compares the sender's
# certificate (issuer and serial number) with the list itself. ssl checks
# the list's signature in the next handshake, not when it loads the list, so
# whoever can write the file can close connections here, but let no one in.
# Only the few DER fields needed are read.

_CRL_END = b"-----END X509 CRL-----"
_SEQUENCE = 0x30
_INTEGER = 0x02
_TIMES = (0x17, 0x18)  # UTCTime, GeneralizedTime
_EXPLICIT_VERSION = 0xA0
#: Most revoked certificates read from one file; a home CA revokes a few.
MAX_REVOKED = 100_000

#: A name in the form names are compared in, see :func:`_name`.
Name = tuple[frozenset[tuple[bytes, int, bytes]], ...]
#: (issuer name, serial number as DER content)
CertificateId = tuple[Name, bytes]
Revoked = frozenset[CertificateId]

#: The string types RFC 5280 and OpenSSL compare by their text, and how
#: each is encoded: UTF8, Printable, T61, IA5, Visible, Universal, BMP.
_STRINGS = {
    0x0C: "utf-8",
    0x13: "latin-1",
    0x14: "latin-1",
    0x16: "latin-1",
    0x1A: "latin-1",
    0x1C: "utf-32-be",
    0x1E: "utf-16-be",
}


def _tlv(data: bytes, at: int) -> tuple[int, int, int]:
    """The tag at ``at``, and where its content starts and ends."""
    tag = data[at]
    length = data[at + 1]
    start = at + 2
    if length & 0x80:
        count = length & 0x7F
        if not 0 < count <= 4:  # noqa: PLR2004 -- a length of up to 4 bytes
            raise ValueError("bad DER length")
        length = int.from_bytes(data[start : start + count], "big")
        start += count
    end = start + length
    if end > len(data):
        raise ValueError("DER runs past its end")
    return tag, start, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """(tag, element start, content start, content end) of each element."""
    found = []
    at = start
    while at < end:
        tag, content, after = _tlv(data, at)
        found.append((tag, at, content, after))
        at = after
    return found


def _name(der: bytes, start: int, end: int) -> Name:
    """The RDNs of the name between ``start`` and ``end``, in the form
    OpenSSL compares names in (``x509_name_canon`` in crypto/x509/x_name.c):
    text whatever its string type, without the case of ASCII letters, and
    with each run of white space as one space. A CA may write its name in
    another string type in its lists than in its certificates."""
    rdns = []
    for _, _, rdn, rdn_end in _children(der, start, end):
        attributes = set()
        for _, _, content, after in _children(der, rdn, rdn_end):
            oid, value = _children(der, content, after)[:2]
            tag, text = value[0], der[value[2] : value[3]]
            if tag in _STRINGS:
                decoded = text.decode(_STRINGS[tag], "backslashreplace").encode()
                tag, text = 0, b" ".join(decoded.lower().split())
            attributes.add((der[oid[2] : oid[3]], tag, text))
        rdns.append(frozenset(attributes))
    return tuple(rdns)


def certificate_id(der: bytes) -> CertificateId:
    """(issuer, serial number) of a DER certificate."""
    _, cert, cert_end = _tlv(der, 0)
    _, tbs, tbs_end = _tlv(der, cert)
    fields = _children(der, tbs, tbs_end)
    if fields[0][0] == _EXPLICIT_VERSION:
        fields = fields[1:]
    serial, issuer = fields[0], fields[2]
    if serial[0] != _INTEGER or issuer[0] != _SEQUENCE:
        raise ValueError("not a certificate")
    return _name(der, issuer[2], issuer[3]), der[serial[2] : serial[3]]


def certificate_subject(der: bytes) -> Name:
    """The subject name of a DER certificate."""
    _, cert, _ = _tlv(der, 0)
    _, tbs, tbs_end = _tlv(der, cert)
    fields = _children(der, tbs, tbs_end)
    if fields[0][0] == _EXPLICIT_VERSION:
        fields = fields[1:]
    subject = fields[4]
    if subject[0] != _SEQUENCE:
        raise ValueError("not a certificate")
    return _name(der, subject[2], subject[3])


def _crl_fields(der: bytes) -> list[tuple[int, int, int, int]]:
    """The fields of a DER revocation list after its version."""
    _, crl, _ = _tlv(der, 0)
    _, tbs, tbs_end = _tlv(der, crl)
    fields = _children(der, tbs, tbs_end)
    if fields[0][0] == _INTEGER:
        fields = fields[1:]
    if fields[1][0] != _SEQUENCE:
        raise ValueError("not a revocation list")
    return fields


def _crl_issuer(der: bytes) -> Name:
    """The issuer name of a DER revocation list."""
    issuer = _crl_fields(der)[1]
    return _name(der, issuer[2], issuer[3])


def _revoked_in(der: bytes, into: set[CertificateId]) -> None:
    fields = _crl_fields(der)
    name = _crl_issuer(der)
    rest = fields[3:]  # after the signature algorithm, issuer and thisUpdate
    if rest and rest[0][0] in _TIMES:
        rest = rest[1:]
    if not rest or rest[0][0] != _SEQUENCE:
        return  # nothing revoked
    for _, _, entry, entry_end in _children(der, rest[0][2], rest[0][3]):
        tag, start, end = _tlv(der, entry)
        if tag != _INTEGER or entry >= entry_end:
            raise ValueError("bad revoked entry")
        if len(into) >= MAX_REVOKED:
            raise ValueError("too many revoked certificates")
        into.add((name, der[start:end]))


def read_revoked(path: str) -> Revoked | None:
    """The certificates the PEM revocation lists in ``path`` revoke, or
    None if the file cannot be read, holds no list, or revokes more than
    MAX_REVOKED: then no open connection can be shown not to be revoked."""
    revoked: set[CertificateId] = set()
    try:
        with open(path, "rb") as file:
            data = file.read()
        bodies = _pem_bodies(data, _CRL_BEGIN, _CRL_END)
        if not bodies:
            return None
        for der in bodies:
            _revoked_in(der, revoked)
    except (OSError, ValueError, IndexError):
        return None
    return frozenset(revoked)


def _pem_bodies(data: bytes, begin: bytes, finish: bytes) -> list[bytes]:
    """The DER of each PEM block in ``data`` between these two lines."""
    found = []
    at = data.find(begin)
    while at >= 0:
        end = data.find(finish, at)
        if end < 0:
            break
        body = data[at + len(begin) : end]
        found.append(base64.b64decode(b"".join(body.split()), validate=True))
        at = data.find(begin, end)
    return found


def _time(data: bytes, field: tuple[int, int, int, int]) -> float:
    """A DER time as seconds since 1970, in the forms RFC 5280 ("Validity")
    allows: UTCTime for 1950 to 2049, GeneralizedTime, both to the second
    and in UTC."""
    tag, _, start, end = field
    text = data[start:end].decode("ascii")
    if tag == _TIMES[0]:
        text = ("19" if text[:2] >= "50" else "20") + text
    elif tag != _TIMES[1]:
        raise ValueError("not a time")
    return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC).timestamp()


def _not_after(der: bytes) -> float:
    """When a DER certificate expires."""
    _, cert, _ = _tlv(der, 0)
    _, tbs, tbs_end = _tlv(der, cert)
    fields = _children(der, tbs, tbs_end)
    if fields[0][0] == _EXPLICIT_VERSION:
        fields = fields[1:]
    return _time(der, _children(der, fields[3][2], fields[3][3])[1])


def read_deadlines(path: str | None) -> dict[Name, float] | None:
    """Until when the revocation lists in ``path`` are current, by issuer:
    the latest next update of its lists. None if that cannot be read."""
    deadlines: dict[Name, float] = {}
    if path is None:
        return deadlines
    try:
        with open(path, "rb") as file:
            bodies = _pem_bodies(file.read(), _CRL_BEGIN, _CRL_END)
        for der in bodies:
            fields = _crl_fields(der)
            following = fields[3:4]
            until = math.inf  # a list without a next update stays current
            if following and following[0][0] in _TIMES:
                until = _time(der, following[0])
            issuer = _crl_issuer(der)
            deadlines[issuer] = max(until, deadlines.get(issuer, until))
    except (OSError, ValueError, IndexError):
        return None
    return deadlines


def checks_whole_chain(context: ssl.SSLContext) -> bool:
    """Whether a handshake looks for each certificate of the chain in a
    revocation list, and not for the sender's own only."""
    every = ssl.VERIFY_CRL_CHECK_CHAIN
    return context.verify_flags & every == every


def valid_until(
    chain: Sequence[bytes], deadlines: Mapping[Name, float] | None, *, whole: bool
) -> float:
    """Until when a sender with this verified chain, its own certificate
    first, would pass a full handshake: the first of its certificates
    expires, or a list it is looked for in is due (``whole`` as in
    :func:`checks_whole_chain`). 0 if that cannot be told.

    OpenSSL checks neither again when a session is resumed. Everything
    else a handshake checks changes only with the files, and then the
    listener takes a new context, which knows no session."""
    until = math.inf
    if deadlines is None:
        return 0.0
    try:
        for number, der in enumerate(chain):
            until = min(until, _not_after(der))
            if whole or number == 0:
                until = min(until, deadlines.get(certificate_id(der)[0], math.inf))
    except (ValueError, IndexError):  # pragma: no cover - ssl verified it
        return 0.0
    return until


def trusted_certificates(context: ssl.SSLContext, settings: TlsSettings) -> frozenset[bytes]:
    """The DER of every certificate a chain may end in. ``context`` names
    only the CA certificates of ``client_ca``: a sender's own self-signed
    certificate, listed there as it is, is read from the file."""
    trusted = {bytes(der) for der in context.get_ca_certs(binary_form=True)}
    if settings.client_ca is not None:
        try:
            with open(settings.client_ca, "rb") as file:
                listed = _pem_bodies(file.read(), _CERT_BEGIN, _CERT_END)
            trusted.update(
                der for der in listed if certificate_id(der)[0] == certificate_subject(der)
            )
        except (OSError, ValueError, IndexError):  # changed since ssl read it: loaded again soon
            pass
    return frozenset(trusted)

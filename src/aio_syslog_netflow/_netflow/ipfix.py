"""NetFlow version 9 (RFC 3954) and IPFIX (RFC 7011) exports.

Both describe their records with templates that the exporter sends now
and then, so decoding needs state: a template store per listener, from
the embedded netflume parser. It is bounded per exporter (templates, and
observation domains: past them the domain used least recently goes
whole) and in all; when it is full, the exporter holding the most
templates gives one up, so that senders on many addresses cannot push
out one that holds few. Templates are bounded too: at most
:data:`MAX_TEMPLATE_FIELDS` fields, none of zero bytes, records of at
least :data:`MIN_DATA_RECORD` bytes (:data:`MIN_OPTIONS_RECORD` for
options), and one message yields at most :data:`MAX_RECORDS` records
(``records_capped``), so that one datagram cannot become tens of
thousands of records. A template refused under an ID already in use
removes the old one: its data is counted missing, never cut up by the
layout it replaced. Data that arrives before its template cannot be
read and is counted (``missing_template``).

Before anything is parsed, a datagram's sets must fit it (and an IPFIX
message the length its header gives), or it is refused whole. Inside a
set, a template or record that is cut short ends the set. Zero bytes
after the last set are padding, counted in ``trailing_bytes`` as for
version 5, as are any bytes past an IPFIX message's length.

Records become :class:`FlowRecord` s. Addresses are the IPv4 or IPv6
element that is filled in; ``packets`` and ``bytes`` the delta counts
(the total counts if an exporter sends only those, then the counts after
the observation point, ``postOctetDeltaCount``, then a firewall's
``initiatorOctets``; a count that is present, even 0, is never replaced
by the next one: OPNsense sends ``IN`` and an ``OUT`` of 0); start and end the
absolute flow times if the record has them, otherwise the times relative
to the export (``flowStartDeltaMicroseconds``) or to the exporter's
uptime (``flowStartSysUpTime``: with the version 9 header's uptime, for
IPFIX with ``systemInitTimeMilliseconds`` from the record or an options
record). Every other element stays in ``extra`` under its IANA name,
including any value of an unusual length that could not be taken.

Options records describe the exporter, not traffic, and are not
delivered. The listener reads two things from them per exporting
process: the sampling rate (per sampler, if the exporter has several)
and the time the exporter started. These are not saved with the templates:
after a restart they are known again when the exporter next sends them.
An exporter whose clock is more than
:data:`~aio_syslog_netflow._netflow.v5.CLOCK_TOLERANCE` away from the
arrival time has its flow times moved by its error, as for version 5.

Templates survive a restart only if the caller keeps them:
:meth:`TemplateDecoder.export_state` gives them as JSON-ready data with
the time each was last sent, :meth:`TemplateDecoder.import_state` loads
them again. Templates not sent for :data:`MAX_TEMPLATE_AGE` are not
loaded, nor ones the listener has already learned anew. A loaded
template is provisional: the exporter's next copy replaces it without
counting as redefined.
"""

from __future__ import annotations

import logging
import math
import struct
from collections import Counter, OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final, cast

from .._vendor.netflume.parse import (
    V9_DOMAIN,
    TemplateStore,
    parse_v9_or_ipfix,
    record_min_length,
)
from ..errors import ParseError
from .clock import absolute_time
from .elements import ELEMENTS, IDS
from .record import ExtraValue, FlowRecord, make_record
from .v5 import CLOCK_TOLERANCE

_LOGGER = logging.getLogger("aio_syslog_netflow")

V9: Final = 9
IPFIX: Final = 10
_V9_HEADER = struct.Struct("!HHIIII")
_IPFIX_HEADER = struct.Struct("!HHIII")
_SET_HEADER = struct.Struct("!HH")

#: Templates per listener, per sender address, and observation domains
#: per sender address with templates. Past a bound the template used
#: least recently goes, first that address's own.
MAX_TEMPLATES: Final = 256
MAX_TEMPLATES_PER_EXPORTER: Final = 32
MAX_DOMAINS_PER_EXPORTER: Final = 4
#: Fields in one template, and the fewest bytes a data record may take;
#: a template outside these is refused (``templates_rejected``).
MAX_TEMPLATE_FIELDS: Final = 64
MIN_DATA_RECORD: Final = 8
MIN_OPTIONS_RECORD: Final = 4
#: Records (flows and options) one message may yield. A message of the
#: shortest data records holds over a thousand, and every one costs
#: decoding in one piece on the event loop; real exporters fill datagrams
#: of one MTU, a few hundred records at most.
MAX_RECORDS: Final = 1024
#: Field values one message may decode: a record of many short fields
#: costs per field, not per record, and some kinds (MAC and IPv6
#: addresses) cost several microseconds each. A jumbo frame of real
#: records holds about 3,000.
MAX_FIELDS_PER_MESSAGE: Final = 4096
#: Template records one message may hold (real exporters send under 50),
#: and sets of any kind it may hold (each costs at least a lookup). Past
#: either, the rest of the message is left (``records_capped``).
MAX_TEMPLATE_RECORDS: Final = 256
MAX_SETS: Final = 1024
#: The widest sampling rate believed (one packet in 16 million); a larger
#: one is taken as no rate rather than multiplying counts past any sense.
MAX_SAMPLING_RATE: Final = 1 << 24
#: Seconds after which what an options record said (sampling rate, start
#: time) is forgotten if the exporting process has not said it again, as
#: templates are.
MAX_OPTIONS_AGE: Final = 86_400.0
#: How far an absolute flow time may lie from the export time before it is
#: taken as unset (``flow_times_out_of_range``): a year either way, far
#: beyond any clock error, near enough that every consumer can convert it.
MAX_FLOW_TIME_OFFSET: Final = 366 * 86_400.0
#: New template IDs one message may add; further new ones are refused
#: (``templates_rejected``) until the exporter sends them again. Each new
#: one costs a pass over the store, so this bounds what one datagram costs.
MAX_NEW_TEMPLATES_PER_MESSAGE: Final = MAX_TEMPLATES_PER_EXPORTER
#: Exporting processes whose options (sampling, start time) are kept, and
#: samplers per exporting process.
#: Exporting processes per sender address are bounded like its observation
#: domains, so that one address cannot push out the others' options.
MAX_CONTEXTS: Final = 256
MAX_CONTEXTS_PER_EXPORTER: Final = MAX_DOMAINS_PER_EXPORTER
MAX_SAMPLERS: Final = 16
#: Seconds since a template was last sent after which it is not loaded again.
MAX_TEMPLATE_AGE: Final = 86_400.0

#: Seconds within which a template whose layout changes again counts as
#: churning (``templates_churned``). An exporter changes a template when
#: it is configured, rarely twice within minutes; two exporting processes
#: on one address and observation domain that use the same template ID
#: change it back and forth every time either sends its templates.
CHURN_WINDOW: Final = 300.0
#: Seconds since a template last decoded a record within which it is in
#: use. A template in use is not pushed out by new templates from its
#: address (they are refused, ``templates_refused``), and a different
#: layout for it is held back (``templates_held_back``): it replaces the
#: old one once data came that only it can read, or once it came in two
#: datagrams with no copy of the old one between. While it waits, only
#: data that the old layout alone can read is read. A forged layout then
#: costs counted data at most, and the data after a real change is not
#: read by the old layout.
IN_USE_WINDOW: Final = 1800.0
#: Seconds that must lie between the two datagrams that bring a new layout
#: for a template in use. Two forged copies sent close together are not
#: an exporter's resend: exporters resend templates every few seconds at
#: most.
CONFIRM_SPACING: Final = 10.0
#: Seconds a template is refused after its layout flipped back: a layout
#: it had before its last change, again within CHURN_WINDOW. Two senders
#: then claim the template (one of them forged, or two exporting
#: processes sharing the ID), and neither can be told to be the real one,
#: so its data is not decoded rather than decoded by the wrong layout
#: (``templates_conflicted``; its data counts as ``missing_template``).
CONFLICT_QUARANTINE: Final = CHURN_WINDOW
#: How often an exporter is taken to resend its templates (the usual
#: setting; most do so more often) while the template is not KNOWN_LONG
#: enough to have seen it. What another layout claims counts for one such
#: interval and CHURN_WINDOW.
USUAL_RESEND: Final = 1800.0
KNOWN_LONG: Final = 3600.0
#: What a data set adds that does not fit its template exactly, and the
#: most it adds up to; a set that fits takes one off. While the sum is
#: above 0 the template is not used: one set out of order costs the next
#: three, an exporter that uses the ID for another layout since a restart
#: costs all until its template comes.
MISFIT: Final = 3
MAX_MISFITS: Final = 8
#: Milliseconds by which two start times of an exporter may differ and be
#: the same: one that works it out anew each time as now less its uptime.
START_JITTER: Final = 5_000
#: More bytes than any exporter pads a set with (RFC 7011, "Padding",
#: names alignment to 4 or 8), and the lengths of a field that say how
#: long a value is comes with the value ("Variable-Length Information
#: Element"): in the template, and in the value's first byte.
MAX_PADDING: Final = 8
_VARIABLE: Final = 65535
_LONG: Final = 255
#: The format of :meth:`TemplateDecoder.export_state`.
STATE_VERSION: Final = 1
_MAX_U32: Final = (1 << 32) - 1
_UPTIME_WRAP: Final = 1 << 32

_V4_ZERO: Final = "0.0.0.0"  # noqa: S104 -- an unset address, not a bind
_V6_ZERO: Final = "::"
#: (element, divisor to seconds) of absolute flow times, in order of preference.
_ABSOLUTE_STARTS: Final = (
    ("flowStartMilliseconds", 1000),
    ("flowStartSeconds", 1),
    ("flowStartMicroseconds", 1),
    ("flowStartNanoseconds", 1),
)
_ABSOLUTE_ENDS: Final = (
    ("flowEndMilliseconds", 1000),
    ("flowEndSeconds", 1),
    ("flowEndMicroseconds", 1),
    ("flowEndNanoseconds", 1),
)


@dataclass(frozen=True, slots=True)
class TemplateHeader:
    """The fields of a version 9 or IPFIX header that a collector needs.
    ``sys_uptime`` is None for IPFIX, which has none."""

    version: int
    export_time: int
    sequence: int
    observation_domain: int
    sys_uptime: int | None
    trailing_bytes: int = 0


@dataclass(slots=True)
class TemplateExport:
    """What one datagram held."""

    header: TemplateHeader
    records: list[FlowRecord]
    options: int
    templates_learned: int
    missing_template: int
    clock_off: bool
    #: Templates the message carried, learned or not: they cost a decode.
    templates_seen: int = 0
    #: Whether the message held more than one of its bounds allow
    #: (MAX_RECORDS, MAX_FIELDS_PER_MESSAGE, MAX_TEMPLATE_RECORDS, MAX_SETS).
    capped: bool = False
    #: Sets the message held, of any kind, with records or without: each
    #: costs a lookup, so they count towards the work budget too.
    data_sets: int = 0
    #: Absolute flow times too far from the export time, taken as unset.
    times_out_of_range: int = 0
    #: Data sets that ended in a record cut short (non-zero bytes after
    #: the last whole record, where only zero padding may be).
    records_truncated: int = 0
    #: Templates changed again within CHURN_WINDOW of their last change.
    templates_churned: int = 0


@dataclass(slots=True)
class _Context:
    """What options records said about one exporting process."""

    sampling_rate: int | None = None
    samplers: dict[int, int] = field(default_factory=dict)
    init_time_ms: int | None = None
    #: When an options record last said something (MAX_OPTIONS_AGE).
    seen_at: float = 0.0
    #: Per value ("rate", "init" or a sampler ID): a change waiting for
    #: its second datagram (value, datagram, time), the value before the
    #: last change and when it changed, and how long the value is not
    #: believed after it flipped back (as for templates).
    pending: dict[object, tuple[int, int, float]] = field(default_factory=dict)
    previous: dict[object, tuple[int, float]] = field(default_factory=dict)
    quarantined: dict[object, float] = field(default_factory=dict)
    #: Values whose quarantine ended, and when: the next one offered is
    #: believed only from a second datagram, as a change is.
    reconfirm: dict[object, float] = field(default_factory=dict)
    #: The last value offered per name (datagram, value, time), and the
    #: names one datagram offered two values for, and when: records
    #: scoped to an interface or line card that name no sampler. The
    #: process has no one value for them (``options_scoped``).
    offered: dict[object, tuple[int, int, float]] = field(default_factory=dict)
    scoped: dict[object, float] = field(default_factory=dict)
    #: Per name, the seconds between the last two datagrams that offered
    #: the believed value: how often the exporter resends it.
    resend: dict[object, float] = field(default_factory=dict)

    def window(self, name: object) -> float:
        """Seconds a change waits for its second datagram, and within
        which a value coming back is a flip: CHURN_WINDOW, or twice the
        exporter's resend interval if that is longer (a day at most)."""
        return max(CHURN_WINDOW, min(2 * self.resend.get(name, 0.0), MAX_OPTIONS_AGE))


_NO_CONTEXT: Final = _Context()

#: A template's layout: its fields, and whether it is an options template.
_Layout = tuple[list[Any], bool]
#: The bytes of a layout's shortest record, and whether that is every
#: record's length.
_Shape = tuple[int, bool]


@dataclass(slots=True)
class _Held:
    """A new layout for a template in use, waiting to be believed."""

    layout: _Layout
    message: int
    since: float
    #: Seconds after ``since`` for which the claim counts.
    patience: float
    #: Whether data that only the old layout can read came since: then
    #: its sender still uses the old one, and the new one is a stranger's
    #: (or a second process's that shares the ID).
    contested: bool = False
    #: Whether it is one side of a conflict lately: another copy of it is
    #: the next conflict, not a confirmation.
    disputed: bool = False
    #: As for the stored ones, worked out once.
    shape: _Shape = field(init=False)

    def __post_init__(self) -> None:
        self.shape = _shape(self.layout[0])


@dataclass(slots=True)
class _Dispute:
    """The two layouts of a conflict, kept past its quarantine."""

    layouts: tuple[_Layout, _Layout]
    patience: float
    until: float


_Key = tuple[str, int, int]


class _Store(TemplateStore):
    """netflume's template store, plus when each template was last sent
    and which ones were loaded rather than received."""

    def __init__(self, **bounds: int) -> None:
        # No events: nothing here reads them, and they would pile up.
        super().__init__(max_pending=0, **bounds)  # type: ignore[no-untyped-call]
        self.split_versions = True
        self.now = 0.0
        self.seen: dict[_Key, float] = {}
        self.provisional: set[_Key] = set()
        self.expired = 0
        # When each template last changed its layout, and how often one
        # changed again within CHURN_WINDOW of its last change.
        self.changed_at: dict[_Key, float] = {}
        self.churned = 0
        # The datagram being decoded (a count), when each template last
        # decoded a record, and new layouts for templates in use held back
        # until a second datagram brings them (IN_USE_WINDOW).
        self.message = 0
        self.used_at: dict[_Key, float] = {}
        self.held: dict[_Key, _Held] = {}
        self.held_at: dict[_Key, float] = {}
        self.held_back = 0
        # The layout each template had before its last change, templates
        # refused until a time after a flip back (CONFLICT_QUARANTINE),
        # and how often that happened.
        self.previous: dict[_Key, _Layout] = {}
        self.quarantined: dict[_Key, float] = {}
        # The sides of recent conflicts: who speaks first afterwards is
        # not believed alone either.
        self.disputes: dict[_Key, _Dispute] = {}
        # Loaded templates that the exporter has not sent since: it may
        # have changed them while nobody listened.
        self.unconfirmed: set[_Key] = set()
        # Since when each template is known, and the most seconds between
        # two copies of its layout with data in between: how often the
        # exporter resends it. The most, as a forger can add copies, but
        # not take away the exporter's.
        self.known_since: dict[_Key, float] = {}
        self.resend: dict[_Key, float] = {}
        # Per template, how badly recent data fitted it (MISFIT), those
        # whose exporter ends its sets in something other than zero
        # padding, those that data has fitted, and what shape its records
        # have.
        self.misfits: dict[_Key, int] = {}
        self.loose: set[_Key] = set()
        self.fitted: set[_Key] = set()
        self._shapes: dict[_Key, tuple[list[Any], _Shape]] = {}
        # When the exporter last sent its layout again while another one
        # waited: who sends others then is a stranger, and no reason to
        # leave the exporter's data unread.
        self.refuted_at: dict[_Key, float] = {}
        self.conflicted = 0

    def has_room(self, exporter: str, domain: int) -> bool:
        """Whether a template of this exporter and domain fits without
        pushing out another."""
        mine = [key for key in self.templates if key[0] == exporter]
        domains = {key[1] for key in mine}
        return (
            len(self.templates) < self.max_templates
            and len(mine) < self.max_per_exporter
            and (domain in domains or len(domains) < self.max_domains)
        )

    def put(
        self, exporter: str, domain: int, tid: int, fields: list[Any], options: bool = False
    ) -> bool:
        key = (exporter, domain, tid)
        until = self.quarantined.get(key)
        if until is not None:
            if self.now < until:
                return False
            del self.quarantined[key]
        old = self.templates.get(key)
        if old is not None and old != (fields, options):
            # However old: an exporter may resend its templates hours apart.
            pending = self.held.get(key)
            if (
                self.previous.get(key) == (fields, options)
                and self.now - self.changed_at[key] < MAX_TEMPLATE_AGE
            ) or (pending is not None and pending.disputed and not pending.contested):
                # Back to the layout before the last change, or a dispute
                # that goes on: two senders claim the template. Neither
                # is believed.
                self._conflict(key, old, (fields, options))
                return False
            # A loaded template that data did not fit is out of date.
            stale = key in self.unconfirmed and key in self.misfits
            if key not in self.provisional and self._protected(key) and not stale:
                if not self.acceptable(fields, options):  # type: ignore[no-untyped-call]
                    self.rejected += 1
                    return False
                if pending is None or pending.layout != (fields, options):
                    self._hold(key, (fields, options))
                    self.held_back += 1
                    # Two processes sharing the ID send their layouts in
                    # turn: each turn counts as churn, as a change would.
                    last = self.held_at.get(key)
                    if last is not None and self.now - last < CHURN_WINDOW:
                        self.churned += 1
                    self.held_at[key] = self.now
                    return False
                if pending.message == self.message or self.now - pending.since < CONFIRM_SPACING:
                    return False
                if pending.contested or self._refuted(key):
                    # Two senders claim the template, and the data or the
                    # exporter's own copies say which layout is its.
                    # Waits anew.
                    self._hold(key, (fields, options))
                    self.churned += 1
                    return False
            self.held.pop(key, None)
        elif old is not None:
            pending = self._claim(key)
            if pending is None:
                self.held.pop(key, None)
            else:
                # The old layout again: the one held back was a stranger's,
                # or a second process's that shares the ID. That tells who
                # is who only if the old one was here long before; between
                # two that came lately, both claims stand.
                self.churned += 1
                if pending.contested:
                    del self.held[key]
                elif not pending.disputed and self._established(key):
                    del self.held[key]
                    self.refuted_at[key] = self.now
            gap = self.now - self.seen.get(key, self.now)
            if gap >= CONFIRM_SPACING:
                if self.used_at.get(key, 0.0) > self.now - gap / 2:
                    # Not an outage: data came while no template did.
                    self.resend[key] = max(gap, self.resend.get(key, 0.0))
                if self.misfits.pop(key, None):
                    # The exporter says the same as before: its sets just
                    # do not end the way they should.
                    self.loose.add(key)
        redefined = self.redefined
        changed = cast(bool, super().put(exporter, domain, tid, fields, options))  # type: ignore[no-untyped-call]
        if self.templates.get(key) == (fields, options):
            self.seen[key] = self.now
            self.known_since.setdefault(key, self.now)
            self.unconfirmed.discard(key)
            if old != (fields, options):
                self._start_afresh(key)
            if key in self.provisional:
                # The exporter's own copy of a loaded template that has
                # decoded nothing yet: a stale copy, not a redefinition.
                self.provisional.discard(key)
                self.redefined = redefined
                if old is not None and old != (fields, options):
                    # But kept as a change: if it was a forger's, the
                    # loaded layout coming back is a flip back (a conflict).
                    self.previous[key] = old
                    self.changed_at[key] = self.now
        if self.redefined != redefined and old is not None:
            self.previous[key] = old
            last = self.changed_at.get(key)
            if last is not None and self.now - last < CHURN_WINDOW:
                self.churned += 1
            self.changed_at[key] = self.now
        return changed

    def _start_afresh(self, key: _Key) -> None:
        """A layout was stored that was not there before."""
        self.misfits.pop(key, None)
        self.loose.discard(key)
        self.fitted.discard(key)
        dispute = self.disputes.pop(key, None)
        if dispute is not None and self.now < dispute.until:
            one, other = dispute.layouts
            rival = other if self.templates[key] == one else one
            self.held[key] = _Held(rival, self.message, self.now, dispute.patience, disputed=True)

    def _patience(self, key: _Key) -> float:
        """Seconds within which the exporter's own copy of the template
        comes for certain."""
        resend = self.resend.get(key, 0.0)
        if not resend or self.now - self.known_since.get(key, self.now) < KNOWN_LONG:
            # Not known long enough to have seen how often.
            resend = max(resend, USUAL_RESEND)
        return resend + CHURN_WINDOW

    def _established(self, key: _Key) -> bool:
        """Whether the stored layout was there long enough that another
        sender's would have shown."""
        return self.now - self.known_since.get(key, self.now) >= self._patience(key)

    def _refuted(self, key: _Key) -> bool:
        at = self.refuted_at.get(key)
        return at is not None and self.now - at < self._patience(key)

    def _hold(self, key: _Key, layout: _Layout) -> None:
        self.held[key] = _Held(layout, self.message, self.now, self._patience(key))

    def _claim(self, key: _Key) -> _Held | None:
        """The layout that waits to replace the stored one, if its sender
        was heard within an interval in which an exporter repeats it."""
        held = self.held.get(key)
        if held is not None and self.now - held.since >= held.patience:
            return None
        return held

    def _conflict(self, key: _Key, stored: _Layout, offered: _Layout) -> None:
        used = key in self.used_at or key in self.held
        patience = self._patience(key)
        self._drop(key)
        if used:
            # Only a template that decoded data: a flood of flips fills
            # no table.
            self._quarantine(key)
            until = self.quarantined[key]
            self.disputes[key] = _Dispute((stored, offered), patience, until + patience)
            for gone in self.disputes.keys() - self.quarantined.keys():
                if len(self.disputes) <= self.max_templates:
                    break
                del self.disputes[gone]
        self.conflicted += 1
        self.churned += 1

    def readable(self, key: _Key, data: bytes, body: int, end: int) -> bool:
        """Whether a data set may be read by the layout stored for ``key``.

        A set must fit the stored layout exactly: an exporter that
        restarted may use the ID for another one, and its template may
        have been lost. While another layout claims the template, the set
        must not fit that one as well: what cannot be told is not read
        (``missing_template``) rather than read wrongly, unless the
        exporter refuted that claim lately. Data that only the waiting
        layout fits is what a changed exporter sends, and makes it the
        stored one."""
        if body >= end:
            return True
        layout = self.templates[key]
        shape = self._shapes.get(key)
        if shape is None or shape[0] is not layout[0]:
            shape = self._shapes[key] = (layout[0], _shape(layout[0]))
        loose = key in self.loose
        fits = _fits(data, body, end, layout[0], shape[1], loose)
        held = self._claim(key)
        if (
            not (fits or loose)
            and held is None
            and key not in self.unconfirmed
            and key not in self.fitted
            and self.now - self.seen[key] < CONFIRM_SPACING
        ):
            # Right after the exporter's own copy, the first data for it,
            # and nobody else claims the template: it is how this exporter
            # ends its sets.
            self.loose.add(key)
            return True
        if fits:
            self.fitted.add(key)
        if held is not None:
            fits_held = _fits(data, body, end, held.layout[0], held.shape, loose)
            if fits and not fits_held:
                held.contested = True
            elif fits_held and not fits:
                if (
                    not held.contested
                    and not self._refuted(key)
                    and self.now - held.since >= CONFIRM_SPACING
                ):
                    self._believe_data(key, held)
                return False
            elif fits and not self._refuted(key):
                return False
        if loose:
            return True
        return self._judge(key, fits)

    def _believe_data(self, key: _Key, held: _Held) -> None:
        """Data and template agree: the exporter changed its layout. The
        set that says so is left; the next is read by the new one."""
        del self.held[key]
        self.previous[key] = self.templates[key]
        self.changed_at[key] = self.now
        super().put(*key, *held.layout)  # type: ignore[no-untyped-call]
        self.seen[key] = self.now
        self.unconfirmed.discard(key)
        self.disputes.pop(key, None)
        self._start_afresh(key)

    def _judge(self, key: _Key, fits: bool) -> bool:
        score = self.misfits.get(key, 0)
        if not fits:
            self.misfits[key] = min(score + MISFIT, MAX_MISFITS)
            return False
        if not score:
            return True
        if score == 1:
            del self.misfits[key]
        else:
            self.misfits[key] = score - 1
        return False

    def _quarantine(self, key: _Key) -> None:
        """Refuse ``key`` for CONFLICT_QUARANTINE. The table is bounded as the store is
        (per exporter and in all): past a bound the quarantine that ends
        first goes, so a flood of flips cannot grow it."""
        quarantined = self.quarantined
        quarantined.pop(key, None)
        mine = [k for k in quarantined if k[0] == key[0]]
        if len(mine) >= self.max_per_exporter:
            del quarantined[min(mine, key=quarantined.__getitem__)]
        if len(quarantined) >= self.max_templates:
            del quarantined[min(quarantined, key=quarantined.__getitem__)]
        quarantined[key] = self.now + CONFLICT_QUARANTINE

    def _drop(self, key: _Key) -> None:
        # Every way a template leaves the store, a refused redefinition too.
        super()._drop(key)  # type: ignore[no-untyped-call]
        self.seen.pop(key, None)
        self.provisional.discard(key)
        self.changed_at.pop(key, None)
        self.used_at.pop(key, None)
        self.held.pop(key, None)
        self.held_at.pop(key, None)
        self.previous.pop(key, None)
        self.unconfirmed.discard(key)
        self.known_since.pop(key, None)
        self.resend.pop(key, None)
        self.refuted_at.pop(key, None)
        self.misfits.pop(key, None)
        self.loose.discard(key)
        self.fitted.discard(key)
        self._shapes.pop(key, None)

    def mark_used(self, key: _Key) -> None:
        super().mark_used(key)  # type: ignore[no-untyped-call]
        if key in self.templates:
            self.used_at[key] = self.now
            # A loaded template that decodes data is live: a different
            # layout must now wait for its second datagram like any other.
            self.provisional.discard(key)

    def _protected(self, key: _Key) -> bool:
        used = self.used_at.get(key)
        return used is not None and self.now - used < IN_USE_WINDOW


def _shape(fields: list[Any]) -> _Shape:
    fixed = all(length != _VARIABLE for _, _, length in fields)
    return record_min_length(fields), fixed  # type: ignore[no-untyped-call]


def _fits(  # noqa: PLR0913 -- the bytes, their bounds and what they are held against
    data: bytes, body: int, end: int, fields: list[Any], shape: _Shape, loose: bool = False
) -> bool:
    """Whether the data set from ``body`` to ``end`` is made of whole
    records of this layout, with nothing after them but zero padding
    shorter than MAX_PADDING and than a record. With ``loose``, whatever
    is shorter than a record may follow."""
    size, fixed = shape
    if fixed:
        whole = (end - body) // size
        body += whole * size
    else:
        whole = 0
        while end - body >= size:
            if whole == MAX_RECORDS:
                return True  # no more are read
            at = body
            for _, _, length in fields:
                if length == _VARIABLE:
                    if at >= end:
                        break
                    length, at = data[at], at + 1  # noqa: PLW2901 -- its length on the wire
                    if length == _LONG:
                        length, at = int.from_bytes(data[at : at + 2]), at + 2  # noqa: PLW2901
                at += length
            else:
                if at <= end:
                    body, whole = at, whole + 1
                    continue
            break
    if not whole or loose:
        return whole > 0
    left = data[body:end]
    return len(left) < min(MAX_PADDING, size) and not any(left)


def parse_template_header(data: bytes) -> TemplateHeader:
    """The header of a version 9 or IPFIX export, after checking that its
    sets fit the datagram. Raises :class:`ParseError`."""
    version = int.from_bytes(data[:2])
    if version == IPFIX:
        if len(data) < _IPFIX_HEADER.size:
            raise ParseError(f"IPFIX message of {len(data)} bytes is shorter than its header")
        _, length, export_time, sequence, domain = _IPFIX_HEADER.unpack_from(data)
        if not _IPFIX_HEADER.size <= length <= len(data):
            raise ParseError(f"IPFIX message of {len(data)} bytes says it has {length}")
        trailing = _walk_sets(data, _IPFIX_HEADER.size, length) + len(data) - length
        return TemplateHeader(IPFIX, export_time, sequence, domain, None, trailing)
    if len(data) < _V9_HEADER.size:
        raise ParseError(f"NetFlow v9 export of {len(data)} bytes is shorter than its header")
    _, _, uptime, export_time, sequence, source_id = _V9_HEADER.unpack_from(data)
    trailing = _walk_sets(data, _V9_HEADER.size, len(data))
    return TemplateHeader(V9, export_time, sequence, source_id, uptime, trailing)


def _walk_sets(data: bytes, offset: int, end: int) -> int:
    """Bytes of padding after the last set. Raises :class:`ParseError`
    if a set does not fit."""
    while end - offset >= _SET_HEADER.size:
        set_id, length = _SET_HEADER.unpack_from(data, offset)
        if length < _SET_HEADER.size:
            if not any(data[offset:end]):
                break
            raise ParseError(f"set {set_id} at byte {offset} has a length of {length}")
        if offset + length > end:
            over = offset + length - end
            raise ParseError(f"set {set_id} at byte {offset} runs {over} bytes past the end")
        offset += length
    return end - offset


class TemplateDecoder:
    """Decodes version 9 and IPFIX exports for one listener; keeps the
    templates and the exporters' options."""

    __slots__ = (
        "_contexts",
        "contexts_evicted",
        "contexts_expired",
        "options_churned",
        "options_conflicted",
        "options_held_back",
        "options_scoped",
        "store",
    )

    def __init__(self) -> None:
        self.store = _Store(
            max_templates=MAX_TEMPLATES,
            max_per_exporter=MAX_TEMPLATES_PER_EXPORTER,
            max_domains=MAX_DOMAINS_PER_EXPORTER,
            max_fields=MAX_TEMPLATE_FIELDS,
            min_data_record=MIN_DATA_RECORD,
            min_options_record=MIN_OPTIONS_RECORD,
            max_records=MAX_RECORDS,
            max_new_per_message=MAX_NEW_TEMPLATES_PER_MESSAGE,
            max_fields_per_message=MAX_FIELDS_PER_MESSAGE,
            max_template_records=MAX_TEMPLATE_RECORDS,
            max_sets=MAX_SETS,
            use_needs_records=True,
        )
        self._contexts: OrderedDict[tuple[str, int], _Context] = OrderedDict()
        self.contexts_evicted = 0
        self.contexts_expired = 0
        #: Changed options values held back for a second datagram, and
        #: values not believed because they flipped back.
        self.options_held_back = 0
        self.options_conflicted = 0
        self.options_churned = 0
        #: Datagrams that offered two values for one name.
        self.options_scoped = 0

    def decode(self, data: bytes, *, exporter: str, received_at: float) -> TemplateExport:
        """The flows of one export. Raises :class:`ParseError`."""
        header = parse_template_header(data)
        self.store.now = received_at
        self.store.message += 1
        stats: Counter[str] = Counter()
        churned = self.store.churned
        _, flows, options = cast(
            "tuple[object, list[dict[str, object]], list[dict[str, object]]]",
            parse_v9_or_ipfix(data, exporter, self.store, stats, ELEMENTS),  # type: ignore[no-untyped-call]
        )
        domain = header.observation_domain
        # v9 and IPFIX from one address are different exporting processes,
        # as in the template store.
        key = (exporter, domain | V9_DOMAIN if header.version == V9 else domain)
        for option in options:
            self._learn(key, option, received_at)
        context = self._contexts.get(key, _NO_CONTEXT)
        if context is not _NO_CONTEXT and flows:
            # Data keeps an exporting process's options, as it keeps its
            # templates: not the first to go when others send options.
            self._contexts.move_to_end(key)
        out_of_range = [0]
        clock_off = abs(header.export_time - received_at) > CLOCK_TOLERANCE
        shift = received_at - header.export_time if clock_off else 0.0
        version = header.version
        records = [
            make_record(
                received_at,
                exporter,
                domain,
                version,
                _take_address(flow, "sourceIPv4Address", "sourceIPv6Address"),
                _take_address(flow, "destinationIPv4Address", "destinationIPv6Address"),
                _take_int(flow, "sourceTransportPort"),
                _take_int(flow, "destinationTransportPort"),
                _take_int(flow, "protocolIdentifier"),
                counts[0],
                counts[1],
                _take_time(
                    flow,
                    _ABSOLUTE_STARTS,
                    "flowStartDeltaMicroseconds",
                    "flowStartSysUpTime",
                    header,
                    context,
                    shift,
                    out_of_range,
                ),  # fmt: skip
                _take_time(
                    flow,
                    _ABSOLUTE_ENDS,
                    "flowEndDeltaMicroseconds",
                    "flowEndSysUpTime",
                    header,
                    context,
                    shift,
                    out_of_range,
                ),  # fmt: skip
                _take_int(flow, "ingressInterface"),
                _take_int(flow, "egressInterface"),
                _take_int(flow, "tcpControlBits"),
                _take_int(flow, "ipClassOfService"),
                _sampling_rate(flow, context),
                counts[2],
                # The element table decodes to int, float or text only.
                cast("dict[str, ExtraValue]", flow),
            )
            for flow in flows
            for counts in (_take_counts(flow),)
        ]
        return TemplateExport(
            header,
            records,
            len(options),
            stats["templates_new"],
            stats["deferred"],
            clock_off,
            stats["templates_seen"],
            bool(stats["capped"]),
            stats["sets"],
            out_of_range[0],
            stats["records_truncated"],
            self.store.churned - churned,
        )

    def expire(self, now: float) -> int:
        """Forget templates their exporter has not sent for
        :data:`MAX_TEMPLATE_AGE`, as :meth:`import_state` leaves them out;
        returns how many. An exporter sends its templates every few
        minutes, so one that stopped for a day is gone or changed."""
        store = self.store
        oldest = now - MAX_TEMPLATE_AGE
        stale = [key for key, seen in store.seen.items() if seen < oldest]
        for key in stale:
            store._drop(key)  # noqa: SLF001 -- our own subclass
        store.expired += len(stale)
        for key in [k for k, until in store.quarantined.items() if until <= now]:
            del store.quarantined[key]
        for key in [k for k, dispute in store.disputes.items() if dispute.until <= now]:
            del store.disputes[key]
        # What options said ages the same way: an exporter that stopped
        # sampling usually stops sending its sampler's options too, and its
        # flows must not be scaled by the old rate for ever.
        oldest_options = now - MAX_OPTIONS_AGE
        for process in [k for k, c in self._contexts.items() if c.seen_at < oldest_options]:
            del self._contexts[process]
            self.contexts_expired += 1
        # A value's last change matters for CHURN_WINDOW, a change waiting
        # for its second datagram as long, a quarantine until it ends:
        # older entries go, so samplers that came and went leave nothing.
        for context in self._contexts.values():
            _forget_old(context, now)
        return len(stale)

    def shift(self, seconds: float) -> None:
        """Move every template's last sighting by ``seconds``: the wall
        clock was set, and the templates did not age by the step."""
        seen = self.store.seen
        for key in seen:
            seen[key] += seconds
        changed = self.store.changed_at
        for key in changed:
            changed[key] += seconds
        quarantined = self.store.quarantined
        for key in quarantined:
            quarantined[key] += seconds
        # When templates last decoded data, and their held-back layouts:
        # a step must neither end the protection nor shorten the wait.
        used = self.store.used_at
        for key in used:
            used[key] += seconds
        held_at = self.store.held_at
        for key in held_at:
            held_at[key] += seconds
        held = self.store.held
        for table in (self.store.known_since, self.store.refuted_at):
            for key in table:
                table[key] += seconds
        for dispute in self.store.disputes.values():
            dispute.until += seconds
        for waiting in held.values():
            waiting.since += seconds
        for context in self._contexts.values():
            context.seen_at += seconds
            for name, (value, message, at) in context.pending.items():
                context.pending[name] = (value, message, at + seconds)
            for name, (value, at) in context.previous.items():
                context.previous[name] = (value, at + seconds)
            for name in context.quarantined:
                context.quarantined[name] += seconds
            for name in context.reconfirm:
                context.reconfirm[name] += seconds
            for name, (message, value, at) in context.offered.items():
                context.offered[name] = (message, value, at + seconds)
            for name in context.scoped:
                context.scoped[name] += seconds

    def export_state(self, accepts: Callable[[str], str | None], now: float) -> dict[str, Any]:
        """The templates of the exporters that ``accepts`` takes, as data
        that JSON can hold, for :meth:`import_state` after a restart."""
        store = self.store
        templates = [
            {
                "exporter": exporter,
                "domain": domain & _MAX_U32,
                "netflow_version": V9 if domain & V9_DOMAIN else IPFIX,
                "template_id": tid,
                "options": options,
                "fields": [_spec(name, length) for name, _, length in fields],
                "seen_at": store.seen.get((exporter, domain, tid), now),
            }
            for (exporter, domain, tid), (fields, options) in store.templates.items()
            if accepts(exporter) is not None
        ]
        return {"version": STATE_VERSION, "saved_at": now, "templates": templates}

    def import_state(self, state: object, accepts: Callable[[str], str | None], now: float) -> int:
        """Load templates that :meth:`export_state` gave; returns how many.

        Entries that are not well formed, of exporters ``accepts`` does not
        take, not sent for :data:`MAX_TEMPLATE_AGE`, already known, outside
        the store's bounds, or that would push out a template learned since
        the start are left out. State of a newer format (saved by a later
        release, before a downgrade) loads nothing: the exporters send
        their templates again soon. Raises :class:`ValueError` if
        ``state`` is not such data at all.
        """
        version = state.get("version") if isinstance(state, dict) else None
        if isinstance(version, int) and not isinstance(version, bool) and version > STATE_VERSION:
            _LOGGER.info(
                "Saved NetFlow templates are of a newer format (%s, this release reads %s);"
                " not loaded, the exporters send them again soon",
                version,
                STATE_VERSION,
            )
            return 0
        if not (
            isinstance(state, dict)
            and version == STATE_VERSION
            and isinstance(state.get("templates"), list)
        ):
            raise ValueError(f"not templates saved by export_templates (version {STATE_VERSION})")
        store = self.store
        loaded = 0
        # More entries than the store holds cannot all be loaded.
        for entry in state["templates"][: 4 * MAX_TEMPLATES]:
            template = _template(entry)
            if template is None:
                continue
            exporter, domain, tid, options, specs, seen_at, version = template
            address = accepts(exporter)
            if address is None or now - seen_at > MAX_TEMPLATE_AGE:
                continue
            stored = domain | V9_DOMAIN if version == V9 else domain
            key = (address, stored, tid)
            if key in store.templates or not store.has_room(address, stored):
                continue  # what was learned since the start is newer
            fields = [_field(*spec) for spec in specs]
            store.now = min(seen_at, now)
            store.put(address, stored, tid, fields, options)
            if key in store.templates:
                store.provisional.add(key)
                store.unconfirmed.add(key)
                # It was in use before: once the exporter has sent it
                # again, it is as good as one known for long.
                store.known_since[key] = now - KNOWN_LONG
                loaded += 1
        return loaded

    def _learn(self, key: tuple[str, int], option: dict[str, object], now: float) -> None:
        """Keep what an options record says about the exporting process."""
        rate = _rate(option)
        start = _int(option.get("systemInitTimeMilliseconds"))
        if rate is None and not start:
            return
        context = self._contexts.get(key)
        if context is None:
            contexts = self._contexts
            mine = [other for other in contexts if other[0] == key[0]]
            if len(mine) >= MAX_CONTEXTS_PER_EXPORTER:
                del contexts[mine[0]]  # this address's own, used least recently
                self.contexts_evicted += 1
            elif len(contexts) >= MAX_CONTEXTS:
                contexts.popitem(last=False)
                self.contexts_evicted += 1
            context = contexts[key] = _Context()
        else:
            self._contexts.move_to_end(key)
        context.seen_at = now
        if start:
            start = _same_start(context, start)
            context.init_time_ms = self._settle(context, "init", context.init_time_ms, start, now)
        if rate is not None:
            sampler = _sampler(option)
            if sampler is None:
                context.sampling_rate = self._settle(
                    context, "rate", context.sampling_rate, rate, now
                )
            elif sampler in (tracked := _samplers_tracked(context)) or len(tracked) < MAX_SAMPLERS:
                believed = self._settle(context, sampler, context.samplers.get(sampler), rate, now)
                if believed is None:
                    context.samplers.pop(sampler, None)
                else:
                    context.samplers[sampler] = believed
                # The first sampler's rate is the process's too, for flows
                # that name no sampler or one not known: a guess, and one
                # that a forged sampler cannot change afterwards.
                if context.sampling_rate is None and not (
                    "rate" in context.quarantined or "rate" in context.scoped
                ):
                    context.sampling_rate = believed

    def _settle(  # noqa: PLR0913 -- the value and where it is kept
        self, context: _Context, name: object, current: int | None, offered: int, now: float
    ) -> int | None:
        """The value to believe for ``name`` once an options record
        offered ``offered``. Anyone can forge an options record, so a
        change is taken as a template's is: from a second datagram
        CONFIRM_SPACING later, and a value that flips back within
        CHURN_WINDOW is not believed for CONFLICT_QUARANTINE. Two values
        in one datagram are records of one process scoped to its parts
        (interfaces, line cards): no value is believed for CHURN_WINDOW
        after the last such datagram, and nothing counts as churn."""
        message = self.store.message
        last = context.offered.get(name)
        context.offered[name] = (message, offered, now)
        if last is not None and last[0] != message:
            # Measured on the believed value, as a forger sending often
            # must not make the window short; the first gap otherwise.
            if last[1] == offered == current or name not in context.resend:
                context.resend[name] = now - last[2]
        if last is not None and last[0] == message and last[1] != offered:
            if context.scoped.get(name) != now:
                self.options_scoped += 1
            context.scoped[name] = now
        if name in context.scoped:
            if now - context.scoped[name] < CHURN_WINDOW:
                for table in (context.pending, context.previous, context.quarantined):
                    table.pop(name, None)
                context.reconfirm.pop(name, None)
                return None
            del context.scoped[name]
        until = context.quarantined.get(name)
        if until is not None:
            if now < until:
                return None
            del context.quarantined[name]
            # Its claimants are still about: the first to speak after the
            # quarantine must not win at once.
            context.reconfirm[name] = now
        if current == offered or (current is None and name not in context.reconfirm):
            waiting = context.pending.pop(name, None)
            if current is not None and waiting is not None:
                # The value again while another waited for its second
                # datagram: two senders take turns, as for templates.
                self.store.churned += 1
                self.options_churned += 1
            return offered
        before = context.previous.get(name)
        if before is not None and before[0] == offered and now - before[1] < context.window(name):
            context.pending.pop(name, None)
            del context.previous[name]
            context.quarantined[name] = now + CONFLICT_QUARANTINE
            self.options_conflicted += 1
            self.store.churned += 1
            return None
        pending = context.pending.get(name)
        if name in context.reconfirm and (
            current is not None or (pending is not None and pending[0] != offered)
        ):
            # Within CHURN_WINDOW of a quarantine's end, a second value
            # (beside the one believed or waiting): the claimants are
            # still at it, and neither is believed.
            context.pending.pop(name, None)
            context.quarantined[name] = now + CONFLICT_QUARANTINE
            self.options_conflicted += 1
            self.store.churned += 1
            return None
        if (
            pending is not None
            and pending[0] == offered
            and pending[1] != message
            and now - pending[2] >= CONFIRM_SPACING
        ):
            del context.pending[name]
            if current is not None:
                context.previous[name] = (current, now)
            return offered
        if pending is None or pending[0] != offered:
            context.pending[name] = (offered, message, now)
            self.options_held_back += 1
        return current


def _same_start(context: _Context, start: int) -> int:
    """``start``, or the start time known already that it is another
    reading of (START_JITTER)."""
    waiting, before = context.pending.get("init"), context.previous.get("init")
    for known in (
        context.init_time_ms,
        waiting[0] if waiting is not None else None,
        before[0] if before is not None else None,
    ):
        if known is not None and abs(known - start) <= START_JITTER:
            return known
    return start


def _samplers_tracked(context: _Context) -> set[object]:
    """The sampler IDs a process's options state holds anything for: a
    rate, a change waiting, a last change or a quarantine. They count
    against MAX_SAMPLERS together, so a sampler that is quarantined or
    flipped still takes its place."""
    names: set[object] = set(context.samplers)
    for table in (
        context.pending,
        context.previous,
        context.quarantined,
        context.reconfirm,
        context.offered,
        context.scoped,
    ):
        names.update(name for name in table if type(name) is int)
    return names


def _forget_old(context: _Context, now: float) -> None:
    # A change waits, and a flip back counts, for twice the exporter's
    # resend interval: one that resends its options every 10 minutes
    # must still confirm a change, and a forged pair between two of its
    # resends must still show when the real value comes back.
    for name in [n for n, (_, at) in context.previous.items() if now - at >= context.window(n)]:
        del context.previous[name]
    for name in [n for n, (_, _, at) in context.pending.items() if now - at >= context.window(n)]:
        del context.pending[name]
    for name, until in [(n, u) for n, u in context.quarantined.items() if u <= now]:
        del context.quarantined[name]
        context.reconfirm[name] = until
    for name in [n for n, at in context.reconfirm.items() if now - at >= CHURN_WINDOW]:
        del context.reconfirm[name]
    for name in [n for n, (_, _, at) in context.offered.items() if now - at >= MAX_OPTIONS_AGE]:
        del context.offered[name]
        context.resend.pop(name, None)
    for name in [n for n, at in context.scoped.items() if now - at >= CHURN_WINDOW]:
        del context.scoped[name]


def _int(value: object) -> int | None:
    return value if type(value) is int else None


def _take_int(flow: dict[str, object], name: str) -> int | None:
    value = flow.get(name)
    if type(value) is not int:
        return None
    del flow[name]
    return value


#: Where a record's packets and bytes are read from, in order: both come
#: from the first pair that the record has either of (the others stay in
#: ``extra``), so packets and bytes always count the same thing.
_COUNTS: Final = (
    ("packetDeltaCount", "octetDeltaCount", False),
    ("packetTotalCount", "octetTotalCount", True),
    ("postPacketDeltaCount", "postOctetDeltaCount", False),
    ("postPacketTotalCount", "postOctetTotalCount", True),
    # Cisco ASA (NSEL) and other firewalls: what the initiator sent, as
    # deltas in the flow-update and teardown records.
    ("initiatorPackets", "initiatorOctets", False),
)


def _take_counts(flow: dict[str, object]) -> tuple[int | None, int | None, bool]:
    """Packets, bytes, and whether they are running totals."""
    for packets, octets, totals in _COUNTS:
        if type(flow.get(packets)) is int or type(flow.get(octets)) is int:
            return _take_int(flow, packets), _take_int(flow, octets), totals
    return None, None, False


def _is_address(value: object) -> bool:
    # A value of the wrong length decodes to an integer or to hexadecimal
    # text, which has neither dots nor colons.
    return type(value) is str and ("." in value or ":" in value)


def _take_address(flow: dict[str, object], v4: str, v6: str) -> str | None:
    """The address of the family that is filled in. A template that
    carries both sends the unused one as zeros, which is dropped."""
    four, six = flow.get(v4), flow.get(v6)
    four_ok, six_ok = _is_address(four), _is_address(six)
    if four_ok and (four != _V4_ZERO or not six_ok or six == _V6_ZERO):
        chosen, other, unused = v4, v6, _V6_ZERO
    elif six_ok:
        chosen, other, unused = v6, v4, _V4_ZERO
    else:
        return None
    if flow.get(other) == unused:
        del flow[other]
    return cast(str, flow.pop(chosen))


def _take_time(  # noqa: PLR0913 -- the record, where to look, and three anchors
    flow: dict[str, object],
    absolute: tuple[tuple[str, int], ...],
    delta: str,
    uptime: str,
    header: TemplateHeader,
    context: _Context,
    shift: float,
    out_of_range: list[int],
) -> float | None:
    """A flow time in seconds since the epoch, from the first element that
    the record has and that can be read; None if there is none. An
    absolute time further than MAX_FLOW_TIME_OFFSET from the export time
    is counted in ``out_of_range`` and stays in ``extra`` as it came."""
    for name, divisor in absolute:
        value = flow.get(name)
        # Zero is an unset field, not 1970 (or 1900).
        if type(value) in (int, float) and value:
            seconds = cast(float, value) / divisor
            if abs(seconds - header.export_time) > MAX_FLOW_TIME_OFFSET:
                out_of_range[0] += 1
                return None
            del flow[name]
            return seconds + shift
    anchor = header.export_time + shift
    micros = _int(flow.get(delta))
    if micros is not None:
        return _relative(flow, delta, anchor - micros / 1_000_000, anchor, out_of_range)
    stamp = _int(flow.get(uptime))
    if stamp is None:
        return None
    if header.sys_uptime is not None:
        return _relative(
            flow, uptime, absolute_time(stamp, header.sys_uptime, anchor), anchor, out_of_range
        )
    started = _int(flow.get("systemInitTimeMilliseconds"))
    if not started and "init" not in context.pending:
        # While another start time waits for its second datagram, the
        # exporter may have restarted: times would be off by its uptime.
        started = context.init_time_ms
    if not started:
        return None
    # Both are milliseconds of a 32-bit uptime that wraps after 49.7 days:
    # the exporter's uptime at the export, then the same rule as for v9.
    exported_ms = int(header.export_time * 1000) - started
    ended = _int(flow.get("flowEndSysUpTime"))
    last = absolute_time(stamp if ended is None else ended, exported_ms % _UPTIME_WRAP, anchor)
    if anchor - last > CLOCK_TOLERANCE:
        # Nobody reports a flow a day after its end: the exporter has
        # restarted, and its new start time has not come yet.
        return None
    seconds = absolute_time(stamp, exported_ms % _UPTIME_WRAP, anchor)
    return _relative(flow, uptime, seconds, anchor, out_of_range)


def _relative(
    flow: dict[str, object], name: str, seconds: float, anchor: float, out_of_range: list[int]
) -> float | None:
    """A time worked out from ``flow[name]`` relative to the export, held
    to the same bound as an absolute one: a delta of eight bytes can lie
    hundreds of millennia back."""
    if abs(seconds - anchor) > MAX_FLOW_TIME_OFFSET:
        out_of_range[0] += 1
        return None
    del flow[name]
    return seconds


def _rate(record: dict[str, object]) -> int | None:
    """The sampling rate (one packet in N) a record gives, if any; one
    above MAX_SAMPLING_RATE is no rate."""
    rate = _any_rate(record)
    return rate if rate is None or rate <= MAX_SAMPLING_RATE else None


def _any_rate(record: dict[str, object]) -> int | None:
    for name in ("samplingInterval", "samplerRandomInterval"):
        value = _int(record.get(name))
        if value:
            return value
    selected = _int(record.get("samplingPacketInterval"))
    skipped = _int(record.get("samplingPacketSpace"))
    if selected and skipped is not None:
        return (selected + skipped) // selected
    size = _int(record.get("samplingSize"))
    population = _int(record.get("samplingPopulation"))
    if size and population:
        return max(1, population // size)
    # PSAMP (RFC 5477). The rate is a whole number: 0.4 is read as one in
    # 2 (rounded from 2.5), so scaled counts are an estimate.
    probability = record.get("samplingProbability")
    if type(probability) is float and 1e-9 <= probability <= 1.0:
        return max(1, round(1 / probability))
    return None


def _sampler(record: dict[str, object]) -> int | None:
    sampler = _int(record.get("samplerId"))
    return _int(record.get("selectorId")) if sampler is None else sampler


def rate_missing(flow: FlowRecord) -> bool:
    """Whether a flow names its sampler but nothing gave a rate: its
    counts stand for more traffic, and nobody knows how much. The usual
    case is a restart before the exporter's next options record. Sampler
    0 is the exporter saying that the flow was not sampled."""
    extra = flow._extra  # noqa: SLF001 -- the proxy costs more, per flow
    if "samplerId" not in extra and "selectorId" not in extra:  # most
        return False
    return flow.sampling_rate is None and bool(_sampler(cast("dict[str, object]", extra)))


#: Every element _rate and _sampler read: a record with none of them
#: (most) takes its exporting process's rate after one set operation.
_SAMPLING_ELEMENTS: Final = frozenset(
    (
        "samplingInterval",
        "samplerRandomInterval",
        "samplingPacketInterval",
        "samplingPacketSpace",
        "samplingSize",
        "samplingPopulation",
        "samplingProbability",
        "samplerId",
        "selectorId",
    )
)


def _sampling_rate(flow: dict[str, object], context: _Context) -> int | None:
    """A flow's sampling rate: its own, its sampler's, or its exporting
    process's last known one."""
    if _SAMPLING_ELEMENTS.isdisjoint(flow):
        return context.sampling_rate
    rate = _rate(flow)
    if rate is not None:
        return rate
    sampler = _sampler(flow)
    if sampler is None:
        return context.sampling_rate
    return context.samplers.get(sampler, context.sampling_rate)


def _spec(name: str, length: int) -> list[int]:
    """A field as [element id, length] or [id, length, enterprise number]."""
    element = IDS.get(name)
    if element is not None:
        return [element, length]
    if name.startswith("ie"):
        return [int(name[2:]), length]
    enterprise, element_id = name[1:].split(".")
    return [int(element_id), length, int(enterprise)]


def _field(element: int, length: int, enterprise: int | None = None) -> tuple[str, str, int]:
    """A field as the parser keeps it, named like the parser names it."""
    if enterprise is not None:
        return (f"e{enterprise}.{element}", "auto", length)
    name, kind = ELEMENTS.get(element, (f"ie{element}", "auto"))
    return (name, kind, length)


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _template(
    entry: object,
) -> tuple[str, int, int, bool, list[list[int]], float, int] | None:
    """One saved template, checked field by field; None if it is not one."""
    if not isinstance(entry, dict):
        return None
    exporter, domain, tid = entry.get("exporter"), entry.get("domain"), entry.get("template_id")
    options, specs, seen_at = entry.get("options"), entry.get("fields"), entry.get("seen_at")
    # Saved by 0.1.0, before v9 and IPFIX were kept apart: taken as IPFIX;
    # a v9 exporter's template is learned again from its next copy.
    version = entry.get("netflow_version", IPFIX)
    if not (
        version in (V9, IPFIX)
        and type(version) is int
        and isinstance(exporter, str)
        and _whole(domain, 0, _MAX_U32)
        and _whole(tid, 256, 0xFFFF)
        and type(options) is bool
        and isinstance(specs, list)
        and 0 < len(specs) <= MAX_TEMPLATE_FIELDS
        and all(_is_spec(spec) for spec in specs)
        and type(seen_at) in (int, float)
        and math.isfinite(cast(float, seen_at))
    ):
        return None
    return (
        exporter,
        cast(int, domain),
        cast(int, tid),
        options,
        cast(list[list[int]], specs),
        float(cast(float, seen_at)),
        version,
    )


def _is_spec(spec: object) -> bool:
    if not isinstance(spec, list) or len(spec) not in (2, 3):
        return False
    # Version 9 field types use all 16 bits (Cisco NSEL: 33000 and up); an
    # enterprise element's id has 15, its top bit marks the enterprise.
    return (
        _whole(spec[0], 0, 0xFFFF if len(spec) == 2 else 0x7FFF)
        and _whole(spec[1], 0, 0xFFFF)
        and (len(spec) == 2 or _whole(spec[2], 0, _MAX_U32))
    )

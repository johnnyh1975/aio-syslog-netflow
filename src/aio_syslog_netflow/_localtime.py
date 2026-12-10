"""The host's local time as a tzinfo, following its daylight-saving rules.

``datetime.now().astimezone().tzinfo`` is a fixed offset and would be an
hour off for half the year; this asks the C library for each moment.

Because it asks anew each time, a datetime that kept this tzinfo would
change its meaning when the host's zone changes. The RFC 3164 parser
therefore only uses it to find the offset and hands out a fixed
``datetime.timezone`` (see ``rfc3164._closest_year``).
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta, tzinfo

_ZERO = timedelta(0)


class LocalTime(tzinfo):
    """Local time as the host's C library knows it."""

    def _local(self, dt: datetime) -> time.struct_time:
        stamp = time.mktime(
            (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, dt.weekday(), 0, -1)
        )
        return time.localtime(stamp)

    def utcoffset(self, dt: datetime | None) -> timedelta:
        if dt is None:
            return timedelta(seconds=-time.timezone)
        return timedelta(seconds=self._local(dt).tm_gmtoff)

    def dst(self, dt: datetime | None) -> timedelta:
        if dt is None or not self._local(dt).tm_isdst:
            return _ZERO
        return timedelta(seconds=self._local(dt).tm_gmtoff + time.timezone)

    def tzname(self, dt: datetime | None) -> str:
        if dt is None:
            return time.tzname[0]
        return self._local(dt).tm_zone

    def fromutc(self, dt: datetime) -> datetime:
        # The default derives the offset from utcoffset() of the local
        # wall time, which is ambiguous in the hour the clocks go back.
        # Converting the instant itself is not.
        stamp = dt.replace(tzinfo=UTC).timestamp()
        local = time.localtime(stamp)
        return datetime(*local[:6], dt.microsecond, tzinfo=self)

    def __repr__(self) -> str:
        return "LocalTime()"


#: The one instance; it holds no state.
LOCAL_TIME = LocalTime()

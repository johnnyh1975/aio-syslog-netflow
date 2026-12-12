"""How many different values: exact while few, a HyperLogLog sketch after.

A :class:`Distinct` counts up to ``EXACT`` values exactly, keeping the
hash of each. Past that it turns into a HyperLogLog sketch of
``2**PRECISION`` one-byte registers (256 bytes), whose estimate is off by
about 6.5 % (one standard error; about 13 % in 95 % of cases) whatever
the number of values: bounded memory for a host that talks to thousands
of addresses, as a scan does. Under 0.5 KB per counter, exact or
sketched.

Values are hashed with Python's ``hash`` mixed with a random key drawn
once per process, so no one can pick values (ports, say, whose ``hash``
is the same everywhere) that land in chosen registers to push an
estimate up or down. Estimates are only comparable within one process.
"""

from __future__ import annotations

from array import array
from collections.abc import Hashable
from math import log
from secrets import randbits
from typing import Final

#: Values counted exactly before the sketch takes over.
EXACT: Final = 16
#: Register index bits: 2**8 = 256 registers.
PRECISION: Final = 8
_REGISTERS: Final = 1 << PRECISION
_REST: Final = 64 - PRECISION
_REST_MASK: Final = (1 << _REST) - 1
_MASK: Final = (1 << 64) - 1
# Bias correction for 256 registers (Flajolet et al., 2007).
_ALPHA: Final = 0.7213 / (1 + 1.079 / _REGISTERS)
# 2**-rank for every rank a register can hold.
_POWERS: Final = tuple(2.0**-rank for rank in range(_REST + 2))
#: The per-process key mixed into every hash.
_KEY = randbits(64)


def _mixed(hashed: int) -> int:
    # The finaliser of MurmurHash3 over the keyed hash, so every bit of
    # ``hash`` counts (``hash`` of a small int is the int) and the key
    # decides where a value lands.
    h = (hashed ^ _KEY) & _MASK
    h = ((h ^ (h >> 33)) * 0xFF51AFD7ED558CCD) & _MASK
    h = ((h ^ (h >> 33)) * 0xC4CEB9FE1A85EC53) & _MASK
    return h ^ (h >> 33)


class Distinct:
    """Counts different values, exactly up to ``EXACT``, estimated after."""

    __slots__ = ("_empty", "_harmonic", "_registers", "_values")

    def __init__(self) -> None:
        # Up to EXACT hashes in one flat array: about 0.2 KB, where a set
        # of int objects would take several times that.
        self._values: array[int] | None = array("q")
        self._registers = bytearray()
        # Kept up to date as registers rise, so count() is quick: a
        # summary asks two counters of every local host.
        self._harmonic = float(_REGISTERS)
        self._empty = _REGISTERS

    def add(self, value: Hashable) -> None:
        values = self._values
        if values is not None:
            # The hash, not the value: no tuple or string kept alive.
            hashed = hash(value)
            if hashed in values:
                return
            values.append(hashed)
            if len(values) > EXACT:
                self._values = None
                self._registers = bytearray(_REGISTERS)
                for seen in values:
                    self._sketch(_mixed(seen))
        else:
            self._sketch(_mixed(hash(value)))

    def _sketch(self, h: int) -> None:
        rank = _REST - (h & _REST_MASK).bit_length() + 1
        registers = self._registers
        index = h >> _REST
        old = registers[index]
        if rank > old:
            registers[index] = rank
            self._harmonic += _POWERS[rank] - _POWERS[old]
            if not old:
                self._empty -= 1

    @property
    def estimated(self) -> bool:
        """Whether :meth:`count` is an estimate."""
        return self._values is None

    def count(self) -> int:
        """The number of different values added (estimated past EXACT)."""
        values = self._values
        if values is not None:
            return len(values)
        estimate = _ALPHA * _REGISTERS * _REGISTERS / self._harmonic
        empty = self._empty
        if estimate <= 2.5 * _REGISTERS and empty:
            # Small range: linear counting is the better estimate.
            estimate = _REGISTERS * log(_REGISTERS / empty)
        # Never below what the set held when the sketch took over.
        return max(round(estimate), EXACT + 1)

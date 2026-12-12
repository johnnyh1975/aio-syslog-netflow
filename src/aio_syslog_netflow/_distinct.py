"""How many different values: exact while few, a HyperLogLog sketch after.

A :class:`Distinct` holds up to ``EXACT`` values in a set and counts them
exactly. Past that it turns into a HyperLogLog sketch of ``2**PRECISION``
one-byte registers (256 bytes), whose estimate is within about 6.5 % (one
standard error) whatever the number of values: bounded memory for a host
that talks to thousands of addresses, as a scan does.

The hash is Python's own, mixed: values must be hashable, and estimates
are only comparable within one process (``hash`` of a string changes
between runs).
"""

from __future__ import annotations

from collections.abc import Hashable
from math import log
from typing import Final

#: Values counted exactly before the sketch takes over.
EXACT: Final = 64
#: Register index bits: 2**8 = 256 registers.
PRECISION: Final = 8
_REGISTERS: Final = 1 << PRECISION
_REST: Final = 64 - PRECISION
_REST_MASK: Final = (1 << _REST) - 1
_MASK: Final = (1 << 64) - 1
# Bias correction for 256 registers (Flajolet et al., 2007).
_ALPHA: Final = 0.7213 / (1 + 1.079 / _REGISTERS)


class Distinct:
    """Counts different values, exactly up to ``EXACT``, estimated after."""

    __slots__ = ("_registers", "_values")

    def __init__(self) -> None:
        self._values: set[Hashable] | None = set()
        self._registers = bytearray()

    def add(self, value: Hashable) -> None:
        values = self._values
        if values is not None:
            values.add(value)
            if len(values) > EXACT:
                self._values = None
                self._registers = bytearray(_REGISTERS)
                for seen in values:
                    self._sketch(seen)
        else:
            self._sketch(value)

    def _sketch(self, value: Hashable) -> None:
        # The finaliser of MurmurHash3, so every bit of ``hash`` counts
        # (``hash`` of a small int is the int).
        h = hash(value) & _MASK
        h = ((h ^ (h >> 33)) * 0xFF51AFD7ED558CCD) & _MASK
        h = ((h ^ (h >> 33)) * 0xC4CEB9FE1A85EC53) & _MASK
        h ^= h >> 33
        rank = _REST - (h & _REST_MASK).bit_length() + 1
        registers = self._registers
        index = h >> _REST
        if rank > registers[index]:
            registers[index] = rank

    @property
    def estimated(self) -> bool:
        """Whether :meth:`count` is an estimate."""
        return self._values is None

    def count(self) -> int:
        """The number of different values added (estimated past EXACT)."""
        values = self._values
        if values is not None:
            return len(values)
        registers = self._registers
        harmonic = sum(2.0**-rank for rank in registers)
        estimate = _ALPHA * _REGISTERS * _REGISTERS / harmonic
        empty = registers.count(0)
        if estimate <= 2.5 * _REGISTERS and empty:
            # Small range: linear counting is the better estimate.
            estimate = _REGISTERS * log(_REGISTERS / empty)
        # Never below what the set held when the sketch took over.
        return max(round(estimate), EXACT + 1)

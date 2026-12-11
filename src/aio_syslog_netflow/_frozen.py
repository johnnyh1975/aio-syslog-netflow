"""Pickling and deep-copying for the frozen results that hold read-only mappings.

``MappingProxyType`` cannot be pickled, so :class:`SyslogMessage`,
:class:`Batch` and :class:`FlowBatch` would refuse ``pickle`` and
``copy.deepcopy``, which a consumer handing batches to a process pool or
a cache needs. Each such class reduces itself to its fields with every
read-only mapping thawed into a marked dict, and is rebuilt with the
mappings read-only again. Nothing global changes: ``copyreg`` is left
alone.
"""

from __future__ import annotations

from dataclasses import fields
from types import MappingProxyType
from typing import Any


class _Thawed(dict[Any, Any]):
    """A dict that was a read-only mapping before pickling."""

    __slots__ = ()


def _thaw(value: object) -> object:
    if isinstance(value, MappingProxyType):
        return _Thawed({key: _thaw(item) for key, item in value.items()})
    return value


def _freeze(value: object) -> object:
    if isinstance(value, _Thawed):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    return value


def reduce_frozen(obj: Any) -> tuple[Any, tuple[Any, ...]]:
    """``obj.__reduce__()`` for a frozen dataclass holding read-only mappings."""
    return _restore, (type(obj), {f.name: _thaw(getattr(obj, f.name)) for f in fields(obj)})


def _restore(cls: type, values: dict[str, object]) -> object:
    obj: object = object.__new__(cls)
    for name, value in values.items():
        object.__setattr__(obj, name, _freeze(value))
    return obj

"""Write or check the snapshot of the library's public API.

The public API is what ``aio_syslog_netflow.__all__``,
``aio_syslog_netflow.parsers.__all__`` and
``aio_syslog_netflow.testing.__all__`` list. For each name the snapshot
holds what a caller can rely on: signatures, enum members, dataclass
fields and the public methods and properties of classes. A change to any
of it changes the text, so ``tests/test_public_api.py`` fails until the
snapshot is written again on purpose::

    python scripts/api_snapshot.py --update

Then name the change in CHANGELOG.md: a removal or renaming breaks callers.
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import inspect
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, TypeAliasType

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT = ROOT / "tests" / "api" / "public_api.txt"
PACKAGE = "aio_syslog_netflow"
_ADDRESS = re.compile(r" at 0x[0-9a-f]+")


def _clean(text: str) -> str:
    return _ADDRESS.sub("", text)


def _signature(obj: Any) -> str:
    try:
        return _clean(str(inspect.signature(obj)))
    except (TypeError, ValueError):
        return "(...)"


def _def(function: Any) -> str:
    """``async def`` for a coroutine function: a switch either way breaks callers."""
    return "async def" if inspect.iscoroutinefunction(function) else "def"


def _own(cls: type) -> bool:
    return cls.__module__.split(".")[0] == PACKAGE


def _bases(cls: type) -> str:
    return ", ".join(base.__qualname__ for base in cls.__bases__)


def _dataclass_flags(cls: type) -> str:
    params = cls.__dataclass_params__  # type: ignore[attr-defined]
    flags = [name for name in ("frozen", "order", "eq") if getattr(params, name)]
    if "__slots__" in cls.__dict__:
        flags.append("slots")
    return ", ".join(flags)


#: Behaviour a caller relies on without calling a method by name.
_DUNDERS = ("__bool__", "__len__", "__iter__", "__contains__", "__getitem__", "__match_args__")


def _parameters(cls: type) -> tuple[str, ...]:
    try:
        return tuple(inspect.signature(cls).parameters)
    except (TypeError, ValueError):
        return ()


def _attributes(cls: type) -> list[str]:
    """Instance attributes a non-dataclass declares, such as an error's ``field``."""
    if dataclasses.is_dataclass(cls) or not _own(cls):
        return []
    hints = inspect.get_annotations(cls)
    return [
        f"  attribute {name}: {getattr(kind, '__forward_arg__', kind)}"
        for name, kind in hints.items()
        if not name.startswith("_")
    ]


def _dunders(cls: type) -> list[str]:
    lines = []
    for klass in cls.__mro__:
        if not _own(klass):
            continue
        for name in _DUNDERS:
            if name not in vars(klass):
                continue
            if name == "__match_args__":
                # A dataclass's follows its fields, shown above.
                if not dataclasses.is_dataclass(cls):
                    lines.append(f"  __match_args__ = {vars(klass)[name]!r}")
            else:
                lines.append(f"  {name}")
        if "__hash__" in vars(klass) and vars(klass)["__hash__"] is None:
            lines.append("  __hash__ = None (not hashable)")
    return sorted(set(lines))


def _members(cls: type) -> list[str]:
    """Public methods, properties and class attributes, own classes only."""
    seen: dict[str, str] = {}
    fields = {f.name for f in dataclasses.fields(cls)} if dataclasses.is_dataclass(cls) else set()
    for klass in reversed(cls.__mro__):
        if not _own(klass):
            continue
        for name, value in vars(klass).items():
            if name.startswith("_") or name in fields:
                continue
            if isinstance(value, property):
                seen[name] = f"  property {name}"
            elif isinstance(value, classmethod):
                seen[name] = f"  classmethod {name}{_signature(getattr(cls, name))}"
            elif isinstance(value, staticmethod):
                seen[name] = f"  staticmethod {name}{_signature(value.__func__)}"
            elif inspect.isfunction(value):
                seen[name] = f"  {_def(value)} {name}{_signature(value)}"
            elif not (isinstance(cls, enum.EnumMeta) and isinstance(value, cls)):
                seen[name] = f"  {name}: {type(value).__qualname__}"
    return [seen[name] for name in sorted(seen)]


def _render_class(name: str, cls: type) -> list[str]:
    if isinstance(cls, enum.EnumMeta):
        lines = [f"enum {name}({_bases(cls)})"]
        members: list[enum.Enum] = list(cls)
        lines += [f"  {member.name} = {member.value!r}" for member in members]
        return lines + _members(cls)
    lines = [f"class {name}({_bases(cls)})"]
    if dataclasses.is_dataclass(cls):
        lines.append(f"  dataclass({_dataclass_flags(cls)})")
        public = [f for f in dataclasses.fields(cls) if not f.name.startswith("_")]
        lines += [f"  field {f.name}: {f.type}" for f in public]
    if "_token" in _parameters(cls):
        # Made by the library only: its arguments are internal.
        lines.append("  init: made by the library, not by callers")
    elif dataclasses.is_dataclass(cls) or (_own(cls) and "__init__" in vars(cls)):
        lines.append(f"  init{_signature(cls)}")
    return lines + _attributes(cls) + _members(cls) + _dunders(cls)


def _render(prefix: str, module: ModuleType) -> list[str]:
    lines: list[str] = []
    for name in sorted(module.__all__):
        obj = getattr(module, name)
        if inspect.isclass(obj):
            lines += _render_class(prefix + name, obj)
        elif inspect.isfunction(obj):
            lines.append(f"{_def(obj)} {prefix}{name}{_signature(obj)}")
        elif isinstance(obj, TypeAliasType):
            lines.append(f"type {prefix}{name} = {_clean(str(obj.__value__))}")
        elif inspect.ismodule(obj):
            lines.append(f"module {prefix}{name}")
        else:
            lines.append(f"{prefix}{name}: {type(obj).__qualname__}")
    return lines


def render() -> str:
    """The public API as text, one line per item."""
    import aio_syslog_netflow
    from aio_syslog_netflow import parsers, testing

    lines = (
        _render("", aio_syslog_netflow)
        + _render("parsers.", parsers)
        + _render("testing.", testing)
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="write the snapshot")
    args = parser.parse_args(argv)
    text = render()
    if args.update:
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT.write_text(text, encoding="utf-8")
        print(f"wrote {SNAPSHOT.relative_to(ROOT)}")
        return 0
    if SNAPSHOT.read_text(encoding="utf-8") == text:
        print("public API unchanged")
        return 0
    print("public API changed; run python scripts/api_snapshot.py --update", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

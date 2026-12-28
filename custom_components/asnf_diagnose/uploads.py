"""The TLS files uploaded in the form of a listening entry.

They are kept in ``asnf_diagnose/tls/`` in the configuration folder, named
by what they hold: a new certificate never overwrites one in use, and
entries that share a port with the same certificate name the same file, as
the library asks for.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final

from homeassistant.components.file_upload import process_uploaded_file
from homeassistant.core import HomeAssistant
from homeassistant.util.hass_dict import HassKey

from .const import DOMAIN, TLS_FILES, UPLOAD_DIR

#: The names :func:`store_uploads` gives, and the ones that begin with the
#: port, which entries of older versions point at.
_STORED: Final = re.compile(r"(?:[0-9a-f]{16}|\d{1,5})-(?:cert|key|client_ca)\.pem")
#: What each open dialog has stored, by its flow id: its entry may be about
#: to name a file that another dialog no longer needs.
OPEN_DIALOGS: HassKey[dict[str, list[str]]] = HassKey(f"{DOMAIN}_uploads")
#: Between them a file could be found stored and be deleted at once.
_STORING = threading.Lock()


def store_uploads(
    hass: HomeAssistant, values: dict[str, Any], written: list[str]
) -> dict[str, Any]:
    """The form's values with each uploaded TLS file moved into the
    folder and its path in place of the typed one, and in ``written`` too,
    the dialog's list in :data:`OPEN_DIALOGS`. In a thread: it writes files."""
    stored = dict(values)
    for name in TLS_FILES:
        file_id = stored.pop(f"{name}_upload", None)
        if not file_id:
            continue
        with process_uploaded_file(hass, file_id) as uploaded:
            data = uploaded.read_bytes()
        digest = hashlib.sha256(data).hexdigest()[:16]
        relative = f"{UPLOAD_DIR}/{digest}-{name.removeprefix('tls_')}.pem"
        target = Path(hass.config.path(relative))
        target.parent.mkdir(parents=True, exist_ok=True)
        # A private key is secret: only Home Assistant's user reads it. Some
        # file systems know no rights; the upload is of use there too.
        with contextlib.suppress(OSError):
            target.parent.chmod(0o700)
        with _STORING:
            written.append(relative)
            _write(target, data)
        stored[name] = relative
    return stored


def _write(target: Path, data: bytes) -> None:
    """Write ``data`` whole or not at all. A file that holds it already
    stays as it is: an entry may be using it."""
    if target.is_file() and target.read_bytes() == data:
        return
    partial = target.with_suffix(".partial")
    try:
        partial.touch(mode=0o600)
        partial.write_bytes(data)
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)


def named_files(values: Mapping[str, Any]) -> list[str]:
    """The TLS files an entry's data names."""
    return [values[name] for name in TLS_FILES if values.get(name)]


async def async_forget_uploads(hass: HomeAssistant, files: Iterable[str]) -> None:
    """Delete those of ``files`` that were uploaded, unless an entry or
    another open dialog uses them (``files`` is the dialog's own list
    then). A file the user put into the folder stays."""

    def resolved(file: str) -> Path:
        # An entry may name an uploaded file in the user's own spelling.
        return Path(os.path.normpath(hass.config.path(file)))

    entries = hass.config_entries.async_entries(DOMAIN)
    used = {resolved(file) for entry in entries for file in named_files(entry.data)}
    folder = resolved(UPLOAD_DIR)
    paths = {
        path
        for path in map(resolved, files)
        if path not in used and path.parent == folder and _STORED.fullmatch(path.name)
    }

    def delete() -> None:
        with _STORING:
            dialogs = list(hass.data.get(OPEN_DIALOGS, {}).values())
            wanted = {resolved(file) for own in dialogs if own is not files for file in own}
            for path in paths - wanted:
                path.unlink(missing_ok=True)

    if paths:
        await hass.async_add_executor_job(delete)

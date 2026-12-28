"""TLS files uploaded in the form of a listening entry: where they are
kept, that one never overwrites another, and when they are deleted."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntry, ConfigEntryState, ConfigFlowResult
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow

from custom_components.asnf_diagnose import config_flow, uploads
from custom_components.asnf_diagnose.const import UPLOAD_DIR

DOMAIN = "asnf_diagnose"


@pytest.fixture(autouse=True)
def _own_folder(hass: HomeAssistant, tmp_path: Path) -> None:
    hass.config.config_dir = str(tmp_path / "config")


def _self_signed(directory: Path) -> tuple[Path, Path]:
    """A certificate for 127.0.0.1 and its key, as PEM files."""
    import datetime as dt  # noqa: PLC0415 - only these tests need it

    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = directory / "upload-cert.pem", directory / "upload-key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file


CERT_ID = "11111111-1111-4111-8111-111111111111"
GONE_ID = "33333333-3333-4333-8333-333333333333"
KEY_ID = "22222222-2222-4222-8222-222222222222"


def _new_pair(tmp_path: Path, name: str) -> tuple[Path, Path]:
    (tmp_path / name).mkdir()
    return _self_signed(tmp_path / name)


@pytest.fixture
def files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """What each upload id stands for; tests change it."""
    cert_file, key_file = _new_pair(tmp_path, "first")
    known = {CERT_ID: cert_file, KEY_ID: key_file}

    @contextlib.contextmanager
    def uploaded(_: HomeAssistant, file_id: str) -> Iterator[Path]:
        if file_id not in known:
            raise ValueError("File does not exist")
        yield known[file_id]

    monkeypatch.setattr(uploads, "process_uploaded_file", uploaded)
    return known


def _values(port: int, **more: Any) -> dict[str, Any]:
    return {
        "source": "127.0.0.1",
        "port": port,
        "transport": "tls",
        "device": "sophos_sfos",
        "events": False,
        "silent_minutes": 0,
        "tls_cert_upload": CERT_ID,
        "tls_key_upload": KEY_ID,
    } | more


async def _add(hass: HomeAssistant, port: int, **more: Any) -> ConfigFlowResult:
    flow = hass.config_entries.flow
    result = await flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "listen_syslog"})
    result = await flow.async_configure(result["flow_id"], _values(port, **more))
    await hass.async_block_till_done()
    return result


async def _reconfigure(
    hass: HomeAssistant, entry: ConfigEntry, port: int, **more: Any
) -> ConfigFlowResult:
    flow = hass.config_entries.flow
    result = await flow.async_init(
        DOMAIN,
        context={"source": config_entries.SOURCE_RECONFIGURE, "entry_id": entry.entry_id},
    )
    result = await flow.async_configure(result["flow_id"], _values(port, **more))
    await hass.async_block_till_done()
    return result


def _check_key(stored: Path, uploaded: Path) -> None:
    assert stored.read_bytes() == uploaded.read_bytes()
    for path in (stored, stored.parent):
        assert path.stat().st_mode & 0o077 == 0


def _kept(hass: HomeAssistant) -> set[str]:
    folder = Path(hass.config.path(UPLOAD_DIR))
    return {f"{UPLOAD_DIR}/{path.name}" for path in folder.glob("*")}


async def test_uploaded_tls_files_are_kept_used_and_deleted_with_the_entry(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path]
) -> None:
    result = await _add(hass, udp_port)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result.get("errors")
    entry = result["result"]
    assert entry.state is ConfigEntryState.LOADED
    assert "tls_cert_upload" not in entry.data
    assert _kept(hass) == {entry.data["tls_cert"], entry.data["tls_key"]}
    stored_key = Path(hass.config.path(entry.data["tls_key"]))
    assert stored_key.name.endswith("-key.pem")
    _check_key(stored_key, files[KEY_ID])
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert _kept(hass) == set()


async def test_a_refused_upload_leaves_the_working_files(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], tmp_path: Path
) -> None:
    entry = (await _add(hass, udp_port))["result"]
    kept = _kept(hass)
    broken = tmp_path / "broken.pem"
    broken.write_text("no certificate")
    good, files[CERT_ID] = files[CERT_ID], broken
    result = await _reconfigure(hass, entry, udp_port)
    assert result["errors"] == {"base": "invalid_tls_files"}
    assert _kept(hass) == kept
    # The second file of a form is gone: the first is not kept either.
    files[CERT_ID] = good
    result = await _reconfigure(hass, entry, udp_port, tls_key_upload=GONE_ID)
    assert result["errors"] == {"base": "upload_failed"}
    assert _kept(hass) == kept
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_a_new_upload_replaces_the_old_files(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], tmp_path: Path
) -> None:
    entry = (await _add(hass, udp_port))["result"]
    before = _kept(hass)
    files[CERT_ID], files[KEY_ID] = _new_pair(tmp_path, "second")
    result = await _reconfigure(hass, entry, udp_port)
    assert result["reason"] == "reconfigure_successful"
    assert entry.state is ConfigEntryState.LOADED
    assert _kept(hass) == {entry.data["tls_cert"], entry.data["tls_key"]}
    assert not _kept(hass) & before
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_an_upload_never_touches_the_files_of_another_entry(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], tmp_path: Path
) -> None:
    """The first entry moves to another port and keeps its files; a new one
    takes the port it left."""
    one = (await _add(hass, udp_port))["result"]
    paths = {name: one.data[name] for name in ("tls_cert", "tls_key")}
    other = udp_port + 1 if udp_port < 32000 else udp_port - 1
    flow = hass.config_entries.flow
    result = await flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_RECONFIGURE, "entry_id": one.entry_id}
    )
    typed = {k: v for k, v in _values(other).items() if not k.endswith("_upload")} | paths
    result = await flow.async_configure(result["flow_id"], typed)
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert {name: one.data[name] for name in paths} == paths
    files[CERT_ID], files[KEY_ID] = _new_pair(tmp_path, "second")
    two = (await _add(hass, udp_port))["result"]
    assert not {two.data["tls_cert"], two.data["tls_key"]} & set(paths.values())
    assert len(_kept(hass)) == 4
    # Adding the second one again is refused, and leaves nothing behind.
    files[CERT_ID], files[KEY_ID] = _new_pair(tmp_path, "third")
    assert (await _add(hass, udp_port))["type"] is FlowResultType.ABORT
    assert (await _reconfigure(hass, one, udp_port))["reason"] == "already_configured"
    assert len(_kept(hass)) == 4
    for entry in (one, two):
        assert entry.state is ConfigEntryState.LOADED
        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_two_entries_share_a_port_with_the_same_upload(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path]
) -> None:
    """The library lets listeners share a port whose settings match, and
    the file names are part of them."""
    one = (await _add(hass, udp_port))["result"]
    two = (await _add(hass, udp_port, source="127.0.0.2"))["result"]
    for entry in (one, two):
        assert entry.state is ConfigEntryState.LOADED
    assert len(_kept(hass)) == 2
    await hass.config_entries.async_remove(one.entry_id)
    assert len(_kept(hass)) == 2
    await hass.config_entries.async_remove(two.entry_id)
    assert _kept(hass) == set()


async def test_a_second_upload_leaves_the_file_in_use_alone(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same upload writes nothing, and a disk that is full spoils no
    file another entry uses."""
    one = (await _add(hass, udp_port))["result"]
    key = Path(hass.config.path(one.data["tls_key"]))
    before = await hass.async_add_executor_job(key.stat)
    two = (await _add(hass, udp_port, source="127.0.0.2"))["result"]
    after = await hass.async_add_executor_job(key.stat)
    assert (after.st_mtime_ns, after.st_ino) == (before.st_mtime_ns, before.st_ino)
    assert two.data["tls_key"] == one.data["tls_key"]

    kept = _kept(hass)
    files[CERT_ID], files[KEY_ID] = _new_pair(files[CERT_ID].parent, "second")
    real = Path.write_bytes

    def full(self: Path, data: bytes) -> int:
        real(self, data[:10])
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_bytes", full)
    result = await _add(hass, udp_port, source="127.0.0.3")
    assert result["errors"] == {"base": "upload_failed"}
    assert _kept(hass) == kept


async def test_a_folder_without_rights_takes_the_upload(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(self: Path, mode: int) -> None:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(Path, "chmod", refused)
    result = await _add(hass, udp_port)
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_a_refused_dialog_leaves_the_files_of_another_open_one(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path]
) -> None:
    """Both uploaded the same certificate, one with a wrong key: the other
    has stored its files, but has no entry yet."""
    other: list[str] = []
    dialogs: dict[str, list[str]] = {"other": other}
    hass.data.setdefault(uploads.OPEN_DIALOGS, dialogs)
    await hass.async_add_executor_job(
        uploads.store_uploads, hass, {"tls_cert_upload": CERT_ID}, other
    )
    files[KEY_ID] = _new_pair(files[CERT_ID].parent, "second")[1]
    result = await _add(hass, udp_port)
    assert result["errors"]
    assert _kept(hass) == set(other)
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done()
    assert _kept(hass) == set(other)
    left = hass.data[uploads.OPEN_DIALOGS]
    assert set(left) == {"other"}


async def test_an_abandoned_dialog_leaves_no_files(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    flow = hass.config_entries.flow
    result = await flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "listen_syslog"})
    real = uploads.store_uploads

    def closed_meanwhile(
        hass: HomeAssistant, values: dict[str, Any], written: list[str]
    ) -> dict[str, Any]:
        async def close() -> None:
            flow.async_abort(result["flow_id"])
            await asyncio.sleep(0.05)  # what the closing deletes is gone by now

        asyncio.run_coroutine_threadsafe(close(), hass.loop).result(5)
        return real(hass, values, written)

    monkeypatch.setattr(config_flow, "store_uploads", closed_meanwhile)
    with contextlib.suppress(UnknownFlow):
        await flow.async_configure(result["flow_id"], _values(udp_port))
    await hass.async_block_till_done()
    assert _kept(hass) == set()
    assert hass.config_entries.async_entries(DOMAIN) == []


async def test_only_uploaded_files_are_deleted(hass: HomeAssistant) -> None:
    """Uploads of older versions are named by the port; what the user put
    into the folder, or keeps elsewhere, stays."""
    uploaded = [f"{UPLOAD_DIR}/6514-{kind}.pem" for kind in ("cert", "key", "client_ca")]
    own = [f"{UPLOAD_DIR}/mine.pem", "ssl/6514-key.pem"]

    def write() -> None:
        for name in uploaded + own:
            path = Path(hass.config.path(name))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)

    def left() -> list[str]:
        return [name for name in uploaded + own if Path(hass.config.path(name)).exists()]

    await hass.async_add_executor_job(write)
    await uploads.async_forget_uploads(hass, uploaded + own)
    assert await hass.async_add_executor_job(left) == own


async def test_a_form_error_deletes_no_file_that_was_typed(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path]
) -> None:
    typed = f"{UPLOAD_DIR}/{udp_port}-cert.pem"
    path = Path(hass.config.path(typed))

    def write() -> None:
        path.parent.mkdir(parents=True)
        path.write_bytes(files[CERT_ID].read_bytes())

    await hass.async_add_executor_job(write)
    flow = hass.config_entries.flow
    result = await flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "listen_syslog"})
    values = {k: v for k, v in _values(udp_port).items() if not k.endswith("_upload")}
    result = await flow.async_configure(
        result["flow_id"], values | {"tls_cert": typed, "tls_key": "typo.pem"}
    )
    assert result["errors"] == {"base": "tls_file_missing"}
    flow.async_abort(result["flow_id"])
    await hass.async_block_till_done()
    assert _kept(hass) == {typed}


@pytest.mark.parametrize("spelling", ["{}", "./{}", "{config}/{}", "asnf_diagnose/../{}"])
async def test_files_two_entries_use_stay_until_both_are_gone(
    hass: HomeAssistant, udp_port: int, files: dict[str, Path], spelling: str
) -> None:
    one = (await _add(hass, udp_port))["result"]
    paths = {name: one.data[name] for name in ("tls_cert", "tls_key")}
    other = udp_port + 1 if udp_port < 32000 else udp_port - 1
    values = _values(other, source="127.0.0.2") | {
        name: spelling.format(path, config=hass.config.config_dir) for name, path in paths.items()
    }
    flow = hass.config_entries.flow
    result = await flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await flow.async_configure(result["flow_id"], {"next_step_id": "listen_syslog"})
    result = await flow.async_configure(
        result["flow_id"], {k: v for k, v in values.items() if not k.endswith("_upload")}
    )
    await hass.async_block_till_done()
    two = result["result"]
    assert two.state is ConfigEntryState.LOADED
    await hass.config_entries.async_remove(one.entry_id)
    assert _kept(hass) == set(paths.values())
    await hass.config_entries.async_remove(two.entry_id)
    assert _kept(hass) == set()

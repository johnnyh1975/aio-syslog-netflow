"""Constants of the diagnose integration."""

from __future__ import annotations

from typing import Final

import aio_syslog_netflow as asnf

DOMAIN: Final = "asnf_diagnose"

#: The kind of a config entry: the one entry that runs checks on demand.
KIND_DIAGNOSE: Final = "diagnose"

#: The kind of a config entry that keeps listening (one per port and payload).
KIND_LISTENER: Final = "listener"

#: What sends the lines of a syslog entry: the parsers of the library by
#: name, in the order of the form, and lines that are only received.
DEVICE_OTHER: Final = "other"
PARSERS: Final = {
    parser.name: parser
    for parser in (
        asnf.parsers.SOPHOS_SFOS,
        asnf.parsers.OPENWRT,
        asnf.parsers.UNIFI,
        asnf.parsers.MIKROTIK,
        asnf.parsers.PF_FIREWALL,
        asnf.parsers.PF_FILTERLOG,
        asnf.parsers.LINUX_FIREWALL,
        asnf.parsers.PROXMOX,
    )
}
DEVICES: Final = (*PARSERS, DEVICE_OTHER)

#: Event fired for every preset rule of the device's parser that triggers,
#: when switched on.
EVENT: Final = f"{DOMAIN}_event"

#: Seconds between health checks of a listening entry.
HEALTH_EVERY: Final = 60.0

#: The fields of a TLS entry that name files, and where uploaded ones are
#: kept, in the configuration folder.
TLS_FILES: Final = ("tls_cert", "tls_key", "tls_client_ca")
UPLOAD_DIR: Final = f"{DOMAIN}/tls"

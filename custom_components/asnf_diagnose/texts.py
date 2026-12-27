"""The recommendations as text. Home Assistant's translation files have no
place for text that is put together at runtime, so both languages are here.
"""

# ruff: noqa: E501 - a table of sentences, one a line where they fit
from __future__ import annotations

from typing import Final

TEXTS: Final[dict[str, dict[str, str]]] = {
    "en": {
        "recommendations": "Recommendations",
        "measured": "Measured",
        "nothing": "Nothing stands out.",
        "early": (
            "The shortest record covers {hours} hours. Recommendations on channels need "
            "{enough} hours; a full day with normal use says most."
        ),
        "processor": (
            "Processor: busiest core {now} %, highest {highest} % (core {core}, {at}). "
            "Memory: {memory} % in use."
        ),
        "radio": (
            "{band}, channel {channel}: {busy} % busy, {own} % by its own Wi-Fi; highest "
            "{highest} % ({highest_own} % own, {at}). {wlans}"
        ),
        "wlan": "{ssid} (VLAN {vlan}): {clients} devices",
        "port": "{port} port: highest {highest} Mbit/s ({at})",
        "silent": "**{name}** has sent nothing since {at}.",
        "memory": "**{name}**: {used} % of the memory in use for half an hour. Find out what fills it.",
        "core_now": "**{name}**: core {core} has been full for ten minutes ({busy} % on average).",
        "restart": "**{name}** started {count} time(s) in 24 hours, last at {at}. If that was not you, look at its log.",
        "core_flowd": (
            "**{name}**: let softflowd look at fewer packets (sampling). Core {core} was full for "
            "{minutes} minutes, last at {at}; softflowd took {flowd} % of a core then."
        ),
        "core_one": (
            "**{name}**: try irqbalance. Core {core} was full for {minutes} minutes, last at {at}, "
            "while the others were {others} % busy on average."
        ),
        "core_all": (
            "**{name}**: move devices to another access point. All cores were busy for {minutes} "
            "minutes, last at {at} (core {core} full, the others {others} %)."
        ),
        "air_others": (
            "**{name}**, {band}: try another channel. Channel {channel} was full for {minutes} "
            "minutes, last at {at}: {busy} % busy, {other} % of it by others, {own} % by this "
            "access point."
        ),
        "air_own": (
            "**{name}**, {band}: spread the load, by cable for devices that stay in place or on "
            "another band. Channel {channel} was full for {minutes} minutes, last at {at}: "
            "{busy} % busy, {own} % by this access point itself."
        ),
        "air_own_move": (
            "**{name}**, {band}: move devices to **{quiet}**. Channel {channel} was full for "
            "{minutes} minutes, last at {at}: {busy} % busy, {own} % by this access point itself. "
            "{quiet} was {quiet_busy} % busy in the same minutes."
        ),
        "same_channel": (
            "**{name}** and **{other_name}**, {band}: put them on channels that do not overlap. "
            "Channels {channel} and {other_channel} were busy together for {minutes} minutes, last "
            "at {at} ({busy} % and {other_busy} %), and one hears the other."
        ),
        "same_channel_24": (
            "**{name}** and **{other_name}**, 2.4 GHz: lower the transmit power, or use another of "
            "the channels 1, 6 and 11. Channels {channel} and {other_channel} were busy together "
            "for {minutes} minutes, last at {at} ({busy} % and {other_busy} %), and one hears the "
            "other."
        ),
        "client_place": (
            "Device **{client}** ({ssid}) suits **{better}** better: {better_signal} dBm there, "
            "{signal} dBm on {name}, where it was for {minutes} minutes."
        ),
        "client_band": (
            "Device **{client}** ({ssid}) can use 5 GHz: {better_signal} dBm on {better}. It was on "
            "2.4 GHz on {name} for {minutes} minutes ({signal} dBm, {airtime} minutes of airtime)."
        ),
        "client_weak": (
            "Device **{client}** ({ssid}) has a weak signal: {signal} dBm on {name} for {minutes} "
            "minutes ({airtime} minutes of airtime, {megabytes} MB). No better access point is "
            "known; move it, or use a cable."
        ),
        "power": (
            "**{name}**: try less transmit power. {count} devices that stay in place hold on to it "
            "although another access point is stronger."
        ),
    },
    "de": {
        "recommendations": "Empfehlungen",
        "measured": "Messwerte",
        "nothing": "Nichts Auffälliges.",
        "early": (
            "Die kürzeste Aufzeichnung umfasst {hours} Stunden. Empfehlungen zu Kanälen brauchen "
            "{enough} Stunden, am meisten sagt ein ganzer Tag mit normalem Betrieb."
        ),
        "processor": (
            "Prozessor: vollster Kern {now} %, Höchstwert {highest} % (Kern {core}, {at}). "
            "Speicher: {memory} % belegt."
        ),
        "radio": (
            "{band}, Kanal {channel}: {busy} % belegt, davon {own} % durch das eigene WLAN; "
            "Höchstwert {highest} % ({highest_own} % eigenes, {at}). {wlans}"
        ),
        "wlan": "{ssid} (VLAN {vlan}): {clients} Geräte",
        "port": "{port}-Port: Höchstwert {highest} Mbit/s ({at})",
        "silent": "**{name}** hat seit {at} nichts gesendet.",
        "memory": "**{name}**: Seit einer halben Stunde sind {used} % des Speichers belegt. Prüfen, was ihn füllt.",
        "core_now": "**{name}**: Kern {core} ist seit zehn Minuten voll (im Mittel {busy} %).",
        "restart": "**{name}** ist in 24 Stunden {count}-mal gestartet, zuletzt um {at}. Wenn du das nicht warst, sieh in sein Log.",
        "core_flowd": (
            "**{name}**: softflowd weniger Pakete ansehen lassen (Sampling). Kern {core} war "
            "{minutes} Minuten voll, zuletzt um {at}; softflowd brauchte dabei {flowd} % eines Kerns."
        ),
        "core_one": (
            "**{name}**: irqbalance testen. Kern {core} war {minutes} Minuten voll, zuletzt um {at}, "
            "die übrigen Kerne waren dabei im Mittel zu {others} % ausgelastet."
        ),
        "core_all": (
            "**{name}**: Geräte auf einen anderen Access Point verteilen. Alle Kerne waren {minutes} "
            "Minuten stark ausgelastet, zuletzt um {at} (Kern {core} voll, die übrigen {others} %)."
        ),
        "air_others": (
            "**{name}**, {band}: anderen Kanal testen. Kanal {channel} war {minutes} Minuten voll, "
            "zuletzt um {at}: {busy} % belegt, davon {other} % durch andere und {own} % durch diesen "
            "Access Point."
        ),
        "air_own": (
            "**{name}**, {band}: Last verteilen, feste Geräte per Kabel oder auf ein anderes Band. "
            "Kanal {channel} war {minutes} Minuten voll, zuletzt um {at}: {busy} % belegt, davon "
            "{own} % durch diesen Access Point selbst."
        ),
        "air_own_move": (
            "**{name}**, {band}: Geräte auf **{quiet}** verteilen. Kanal {channel} war {minutes} "
            "Minuten voll, zuletzt um {at}: {busy} % belegt, davon {own} % durch diesen Access Point "
            "selbst. {quiet} war in denselben Minuten nur zu {quiet_busy} % belegt."
        ),
        "same_channel": (
            "**{name}** und **{other_name}**, {band}: auf Kanäle legen, die sich nicht überlappen. "
            "Die Kanäle {channel} und {other_channel} waren {minutes} Minuten gleichzeitig belegt, "
            "zuletzt um {at} ({busy} % und {other_busy} %), und einer hört den anderen."
        ),
        "same_channel_24": (
            "**{name}** und **{other_name}**, 2,4 GHz: Sendeleistung senken oder einen anderen der "
            "Kanäle 1, 6 und 11 nehmen. Die Kanäle {channel} und {other_channel} waren {minutes} "
            "Minuten gleichzeitig belegt, zuletzt um {at} ({busy} % und {other_busy} %), und einer "
            "hört den anderen."
        ),
        "client_place": (
            "Gerät **{client}** ({ssid}) passt besser zu **{better}**: dort {better_signal} dBm, an "
            "{name} nur {signal} dBm, und dort war es {minutes} Minuten."
        ),
        "client_band": (
            "Gerät **{client}** ({ssid}) kann 5 GHz nutzen: {better_signal} dBm an {better}. Es war "
            "{minutes} Minuten auf 2,4 GHz an {name} ({signal} dBm, {airtime} Minuten Funkzeit)."
        ),
        "client_weak": (
            "Gerät **{client}** ({ssid}) hat schwachen Empfang: {signal} dBm an {name}, {minutes} "
            "Minuten lang ({airtime} Minuten Funkzeit, {megabytes} MB). Ein besserer Access Point ist "
            "nicht bekannt; umstellen oder per Kabel anschließen."
        ),
        "power": (
            "**{name}**: weniger Sendeleistung testen. {count} feste Geräte bleiben an ihm hängen, "
            "obwohl ein anderer Access Point stärker wäre."
        ),
    },
}

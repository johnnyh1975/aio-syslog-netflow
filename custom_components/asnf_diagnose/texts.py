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
        "core_alone": (
            "**{name}**: move devices to another access point. Core {core}, the only one, was full "
            "for {minutes} minutes, last at {at}."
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
        "users": "Most of it by: {users}.",
        "top": "Busiest process: {busiest} ({busy} %), largest: {largest} ({megabytes} MB).",
        "speed": "link {speed} Mbit/s",
        "answers": "Answer time",
        "gateway": "Gateway",
        "internet": "Internet",
        "around": "Other Wi-Fis around (scan of {at}): {parts}.",
        "seen": "channel {channel}: {count}, strongest {signal} dBm",
        "moment": "Around **{at}**. Airtime: busy, in brackets by the own Wi-Fi.",
        "no_minutes": "No measurements from this time.",
        "time": "Time",
        "core": "Core",
        "devices": "Devices",
        "trend": "Per day: airtime mean / highest minute, busiest core, memory, mean time to the internet, most devices at once.",
        "day": "Day",
        "memory_short": "Memory",
        "change": "{at}, {radio}: {what} from {old} to {new}.",
        "what_mhz": "channel",
        "what_width": "channel width in MHz",
        "what_power": "transmit power in dBm",
        "effect": "Airtime on average {before} % before and {after} % after.",
        "driver": "**{name}**: {crashes} radio crashes and {timeouts} network timeouts in 24 hours, last at {at}. If they keep coming, take it off power for 30 seconds.",
        "link_slow": "**{name}**: check the cable. The LAN port runs at {speed} Mbit/s instead of 1000.",
        "link_errors": "**{name}**: check cable and switch port. {errors} faulty packets and {changes} changes of the link on the LAN port in 24 hours, last at {at}.",
        "gateway_slow": "**{names}**: look at cable, switch and firewall, not at the Wi-Fi. The gateway answered slowly or not at all over the cable, on {name} for {minutes} minutes, last at {at} ({mean} ms on average, {lost} % lost).",
        "internet_slow": "Internet, not Wi-Fi: seen from **{names}**, the internet answered slowly or not at all over the cable, on {name} for {minutes} minutes, last at {at} ({mean} ms on average, {lost} % lost).",
        "dns_slow": "DNS, not Wi-Fi: seen from **{names}**, the DNS server answered slowly or not at all, on {name} {minutes} times, last at {at} ({mean} ms on average, {lost} % lost).",
        "client_hops": "Device **{client}** ({ssid}) keeps changing its place: {count} times in {hours} hours between {names} ({airtime} minutes of airtime). Less transmit power on 2.4 GHz or a test without 802.11r can help.",
        "band": "Band",
        "minutes": "Minutes",
        "mean": "Mean",
        "place": "Access point",
        "hour": "Hour from",
        "range": "Weakest / strongest",
        "levels": "Share of the minutes per signal in dBm, as the access point receives the device: -60 or better is very good, -67 good, -75 just enough.",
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
        "core_alone": (
            "**{name}**: Geräte auf einen anderen Access Point verteilen. Kern {core}, der einzige, "
            "war {minutes} Minuten lang voll, zuletzt um {at}."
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
        "users": "Am meisten beteiligt: {users}.",
        "top": "Aktivster Prozess: {busiest} ({busy} %), größter: {largest} ({megabytes} MB).",
        "speed": "Verbindung {speed} Mbit/s",
        "answers": "Antwortzeit",
        "gateway": "Gateway",
        "internet": "Internet",
        "around": "Andere WLANs in der Umgebung (Suche von {at}): {parts}.",
        "seen": "Kanal {channel}: {count}, stärkstes {signal} dBm",
        "moment": "Rund um **{at}**. Funkkanal: belegt, in Klammern durch das eigene WLAN.",
        "no_minutes": "Keine Messwerte aus dieser Zeit.",
        "time": "Zeit",
        "core": "Kern",
        "devices": "Geräte",
        "trend": "Je Tag: Funkkanal im Mittel / vollste Minute, vollster Kern, Speicher, mittlere Antwortzeit ins Internet, höchste Zahl gleichzeitiger Geräte.",
        "day": "Tag",
        "memory_short": "Speicher",
        "change": "{at}, {radio}: {what} von {old} auf {new}.",
        "what_mhz": "Kanal",
        "what_width": "Kanalbreite in MHz",
        "what_power": "Sendeleistung in dBm",
        "effect": "Funkkanal im Mittel vorher {before} %, nachher {after} % belegt.",
        "driver": "**{name}**: {crashes} Abstürze eines Funkteils und {timeouts} Netzwerk-Aussetzer in 24 Stunden, zuletzt um {at}. Häufen sie sich, 30 Sekunden vom Strom nehmen.",
        "link_slow": "**{name}**: Kabel prüfen. Der LAN-Port läuft mit {speed} statt 1000 Mbit/s.",
        "link_errors": "**{name}**: Kabel und Switch-Port prüfen. {errors} fehlerhafte Pakete und {changes} Wechsel der Verbindung am LAN-Port in 24 Stunden, zuletzt um {at}.",
        "gateway_slow": "**{names}**: Kabel, Switch und Firewall ansehen, nicht das WLAN. Das Gateway antwortete über das Kabel langsam oder gar nicht, an {name} {minutes} Minuten lang, zuletzt um {at} (im Mittel {mean} ms, {lost} % verloren).",
        "internet_slow": "Internet, nicht WLAN: Von **{names}** aus antwortete das Internet über das Kabel langsam oder gar nicht, an {name} {minutes} Minuten lang, zuletzt um {at} (im Mittel {mean} ms, {lost} % verloren).",
        "dns_slow": "DNS, nicht WLAN: Von **{names}** aus antwortete der DNS-Server langsam oder gar nicht, an {name} {minutes}-mal, zuletzt um {at} (im Mittel {mean} ms, {lost} % verloren).",
        "client_hops": "Gerät **{client}** ({ssid}) wechselt ständig den Platz: {count}-mal in {hours} Stunden zwischen {names} ({airtime} Minuten Funkzeit). Weniger Sendeleistung auf 2,4 GHz oder ein Test ohne 802.11r kann helfen.",
        "band": "Band",
        "minutes": "Minuten",
        "mean": "Mittel",
        "place": "Access Point",
        "hour": "Stunde ab",
        "range": "Schwächster / stärkster",
        "levels": "Anteil der Minuten je Empfang in dBm, wie der Access Point das Gerät hört: -60 oder besser ist sehr gut, -67 gut, -75 gerade ausreichend.",
    },
}

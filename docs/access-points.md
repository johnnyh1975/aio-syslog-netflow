# Performance of OpenWrt access points

The [Diagnose integration](diagnose-integration.md) can watch how busy
your OpenWrt access points are, compare them with each other, and suggest
what to change. It answers questions such as: was it slow last night
because the channel was full, or because the processor was? Which device
hangs on to the wrong access point?

It only suggests. Nothing on an access point is changed by it.

## How it works

A small service on each access point (`ap-monitor`, a shell script)
measures once a minute and sends the figures as IPFIX records, the format
NetFlow v9 became, to the port of a NetFlow entry. NetFlow from the access
point itself (softflowd) can go to the same port. The integration keeps one
day of figures by the minute for all access points together, and four weeks
by the hour.

| Measured | Per | From |
| --- | --- | --- |
| Processor load: mean and highest ten seconds | core | `/proc/stat` |
| Memory, uptime, softflowd's share of the processor | access point | `/proc` |
| Airtime: how busy the channel is, and how much of it is the access point's own Wi-Fi | radio | `iw survey dump` |
| Devices, with the VLAN | Wi-Fi | `iw station dump`, `network.wireless` |
| Signal, traffic, airtime | device | `iw station dump` |
| Throughput: highest ten seconds | LAN and WAN port | `/proc/net/dev` |
| Speed, errors, lost links | LAN and WAN port | `/sys/class/net` |
| Time to answer: gateway, internet, DNS server | access point | `ping`, `nslookup` |
| Faults: crashes of a radio, network timeouts, radar, out of memory | access point | `dmesg` |
| Busiest and largest process, firmware version | access point | `/proc`, `/etc/os-release` |
| Temperature, channel, width, transmit power | radio | `hwmon`, `iw` |
| What a device can do (802.11n/ac/ax, k, v, MBO, MFP) | device | `hostapd` |

For the time to answer, each access point sends five pings a minute to its
gateway and to one.one.one.one (Cloudflare; dns.google if a filter blocks
that name), and asks its DNS server for
openwrt.org every five minutes. To ping another address, name it after the
port when you install: `sh -s 192.0.2.10 2055 ADDRESS`. It may be one in
your own network.

What is not the access point's own airtime is everything else on the
channel: neighbours, your other access points, and other radio sources. The
driver does not tell them apart. ath10k at times counts everything it hears
as its own; then the page takes what the access point sent and an estimate
of what its devices sent.

## Set up

1. Home Assistant: add *Keep listening for NetFlow* (port 2055), or
   reconfigure the entry you have, with the addresses of all access points.
2. On your computer, for one access point after the other (replace both
   addresses; the second is Home Assistant's):

   ```bash
   ssh root@192.0.2.4 'sh -s 192.0.2.10' < contrib/openwrt/ap-monitor-install.sh
   ```

   [The script](../contrib/openwrt/ap-monitor-install.sh) installs the
   package `ucode-mod-socket`, writes three files and starts the service. It
   ends by showing the first measurement. A port other than 2055 goes after
   the address.

To remove it: `ssh root@192.0.2.4 'sh -s remove' < contrib/openwrt/ap-monitor-install.sh`.

Look around for other Wi-Fis, by hand only, because the radio leaves its
channel for some seconds and not every driver takes that well:
`ssh root@192.0.2.4 'ap-monitor scan'` looks on 2.4 GHz; with the name of an
interface (`ap-monitor scan phy0-ap0`) on that radio. The page then shows
the other Wi-Fis per channel.

It needs OpenWrt with the package manager `apk` (25.12 or later) and says so
when that is missing.

A firmware update removes the service; run the script again after one.
Measurements are held in RAM and never written to the flash.

Checked with OpenWrt 25.12 on an access point with ath10k-ct radios
(IPQ4019, QCA9886) for the output of its tools; other drivers may not report
airtime, and those parts then stay empty.

## Read the result

*Settings → Devices & services → aio-syslog-netflow Diagnose → Configure*
on the diagnose entry → *Access points: measurements and recommendations*.
There are four pages:

- **Recommendations and current figures.** Every recommendation carries the
  figures it rests on.
- **Look up a time.** When it was slow at 20:15, enter that: all access
  points from five minutes before to five minutes after, with the devices
  that used most of each minute.
- **Look at a device.** For each of the last 24 hours the access points and
  bands it was on, how well it was received there, and how its minutes
  spread over good and weak reception.
- **The last weeks.** A line per day, and for each changed channel, width or
  transmit power the mean airtime of up to a week before and after, once
  both sides have a day.

Devices have the name Home Assistant knows them by, from its devices or a
device tracker, with the last three groups of their MAC address; without a
name the whole address.

| Recommendation | When |
| --- | --- |
| irqbalance, softflowd sampling, or fewer devices | a core at 80 % or more for at least 5 minutes in a day; which of the three depends on the other cores and on softflowd (with a single core, never irqbalance) |
| another channel, or spread the load | a channel at 60 % or more for at least 15 minutes, by others or by the access point itself |
| channels apart, or less transmit power | two access points on overlapping channels busy at the same time, one hearing the other |
| a device suits another access point, or 5 GHz | it stayed in place for an hour or more, and was seen there with a better signal |
| a device keeps changing its place | 4 changes or more an hour between Wi-Fis or access points (30 at least), as far as one look a minute shows them, and a minute or more of airtime in a day |
| check the cable | the LAN port below 1000 Mbit/s, 100 faulty packets, or 3 changes of the link in a day |
| cable, switch and firewall; internet; or DNS | slow or lost answers over the cable for at least 10 minutes in a day (DNS: 3 times); no Wi-Fi setting changes those. A gateway or address that answered no ping in a day, an hour of them at least, counts as one that does not answer pings |
| weak signal | -75 dBm or less for an hour or more, and no better access point known |

Airtime of a device is what the driver counts for sending to it, and for what it
sends an estimate from its bytes and rate.
A device is only named when it takes at least 1 % of the airtime of its
minutes: a sensor that says a word now and then costs nothing where it is.

The minutes of a device are those in which the access point heard it. A
device that sleeps for longer has fewer of them, and an access point that
still lists a device after it moved on stops counting.

Recommendations on channels need six hours of measurements. The thresholds
are rules of thumb, not standards: try one change at a time and compare.

These show up under *Repairs* at once: memory at 80 % or more for half an
hour, a core full for ten minutes, a restart, faults of a radio or the
network port, and an access point that stopped sending. After a day without
a word an access point counts as taken out of service: the issue goes, and
after four weeks its figures do.

## Privacy and trust

The records hold MAC addresses and Wi-Fi names and travel over your network
unencrypted, like NetFlow. Home Assistant keeps them for a day (the hourly
figures of four weeks name no device), and the last scan, in its
`.storage` folder (written every six hours and when it stops). Removing the last
NetFlow entry deletes them; while none runs, nothing is checked. The
diagnostics download of the diagnose entry holds the measurements with
numbers in place of addresses and names. Anyone in your network who can forge
the address of an access point can forge its figures; nothing acts on them
but this page and its repair issues.

## The records

IPFIX with observation domain 16720 (a scan: 16721) and elements under enterprise number
32473, which [RFC 5612](https://www.rfc-editor.org/rfc/rfc5612) sets aside
for examples: these elements are private to this script and the integration
and may change with any version. An element with all bits set means that the
access point does not know the value. The table is `KINDS` in the script and
`FIELDS` in `custom_components/asnf_diagnose/access_points.py`; a test keeps
the two in step.

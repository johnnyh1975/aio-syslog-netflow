#!/bin/sh
# Sets up performance measurements on an OpenWrt access point. They go as
# IPFIX records to the NetFlow port of the Diagnose integration, which
# evaluates all access points together (docs/access-points.md).
#
#   install: ssh root@AP 'sh -s HOME_ASSISTANT_IP [PORT [PING_ADDRESS]]' < ap-monitor-install.sh
#   remove:  ssh root@AP 'sh -s remove' < ap-monitor-install.sh
#
# Adds the package ucode-mod-socket and three files: /usr/bin/ap-monitor,
# /usr/bin/ap-monitor-send and /etc/init.d/ap-monitor. Network and Wi-Fi
# settings stay as they are; measurements are held in /tmp (RAM) only.
# Run it again after a firmware update.
TARGET=$1
PORT=${2:-2055}
INTERNET=$3
usage() {
  echo "$1"
  echo "Use: sh -s HOME_ASSISTANT_IP [PORT [PING_ADDRESS]], or: sh -s remove"
  echo "Nothing was changed."
  exit 1
}
stop_service() {
  [ -x /etc/init.d/ap-monitor ] || return
  echo "Stopping the measurement that runs now ..."
  /etc/init.d/ap-monitor stop </dev/null
  /etc/init.d/ap-monitor disable </dev/null
}
echo "##### $(uci -q get system.@system[0].hostname)"
# Everything is checked before the service that may run now is stopped.
case "$TARGET" in
  remove) ;;
  *[!0-9.]* | *.*.*.*.*) usage "'$TARGET' is no IPv4 address." ;;
  [0-9]*.[0-9]*.[0-9]*.[0-9]*) ;;
  *) usage "Say where to send." ;;
esac
case "$PORT" in *[!0-9]* | ??????*) usage "'$PORT' is no port." ;; esac
{ [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } || usage "'$PORT' is no port."
case "$INTERNET" in *[!A-Za-z0-9.-]* | -*) usage "'$INTERNET' is no address or name to ping." ;; esac
if [ "$TARGET" = remove ]; then
  stop_service
  rm -f /usr/bin/ap-monitor /usr/bin/ap-monitor-send /etc/init.d/ap-monitor
  rm -rf /tmp/ap-monitor
  echo "Removed. The package stays; to remove it too: apk del ucode-mod-socket"
  exit 0
fi

echo "1/4 Package ucode-mod-socket"
if [ -e /usr/lib/ucode/socket.so ]; then
  echo "  already there"
elif ! command -v apk >/dev/null; then
  echo "FAILED: this OpenWrt has no apk (it came with 25.12). Install the package"
  echo "ucode-mod-socket yourself, if there is one, and start again. Nothing was changed."
  exit 1
else
  { apk update && apk add ucode-mod-socket; } </dev/null || {
    echo "FAILED: the package could not be installed. Nothing was changed."
    exit 1
  }
fi

echo "2/4 Writing the scripts"
stop_service
cat > /usr/bin/ap-monitor <<'MEASURE'
#!/bin/sh
# Measures once a minute and hands the lines to ap-monitor-send.
# Usage: ap-monitor HOST PORT [PING_ADDRESS]. Changes nothing on the access point.
# ap-monitor scan [INTERFACE] looks once for the Wi-Fis around and sends
# them. The radio leaves its channel for that, so it only runs by hand.
# The first word of a line is its kind; "-" is a value the driver lacks.
#  sys     uptime_s load1 mem_available_kB mem_total_kB tmp_free_kB softflowd_% softflowd_peak_% hostname
#  cpu     core busy_% peak_% network_%                (peak: the highest 10 seconds)
#  port    name rx_kbit rx_peak tx_kbit tx_peak        (as the access point sees it)
#  radio   phy MHz noise_-dBm active_ms busy_ms rx_ms tx_ms width_MHz center_MHz txpower_dBm temperature_C   (ms: counters)
#  wlan    name phy vlan clients 802.11r ssid
#  client  wlan mac signal_-dBm rx_bytes tx_bytes tx_packets retries failed airtime_us tx_Mbit rx_Mbit connected_s
#          rx_packets rx_dropped inactive_ms streams abilities   (a sum: 1 HT, 2 VHT, 4 HE, 8 802.11k, 16 802.11v, 32 MBO, 64 MFP)
#  link    name speed_Mbit up ups_and_downs rx_errors tx_errors rx_dropped tx_dropped rx_crc_errors   (counters)
#  answer  gateway|internet|dns sent lost mean_ms worst_ms
#  faults  radio_crashes transmit_timeouts kernel_warnings radar out_of_memory   (in the kernel log)
#  top     version busiest_% busiest_name largest_MB largest_name firmware
#  seen    phy bssid MHz signal_-dBm ssid               (only from a scan)
VERSION=4
CONFIG=/etc/init.d/ap-monitor
if [ "$1" = scan ]; then
  ONLY=$2 SCAN=1
  # shellcheck disable=SC2046
  set -- $(sed -n 's|.*command /usr/bin/ap-monitor ||p' "$CONFIG")
fi
HOST=$1 PORT=${2:-2055}
INTERNET=${3:-one.one.one.one dns.google}
CHOSEN=$3
DNS_NAME=${DNS_NAME:-openwrt.org}
DIR=${DIR:-/tmp/ap-monitor}
STEP=${STEP:-10}
PROC=${PROC:-/proc}
SEND=${SEND:-/usr/bin/ap-monitor-send}
NET=${NET:-/sys/class/net}
RADIOS=${RADIOS:-/sys/class/ieee80211}
mkdir -p "$DIR"

wlans() {
  iw dev | awk '/^phy#/{p=$1; sub("#","",p)} /Interface/{i=$2} /type AP/{print i, p}'
}

# Which VLAN and name a Wi-Fi has, from the running configuration. The
# status holds the Wi-Fi keys too; only network and name are read from it.
map_wlans() {
  local status name phy net ssid vlan fast
  status=$(ubus call network.wireless status 2>/dev/null)
  wlans | while read -r name phy; do
    net=$(printf '%s' "$status" | jsonfilter -e "@.*.interfaces[@.ifname='$name'].config.network[0]" 2>/dev/null)
    ssid=$(printf '%s' "$status" | jsonfilter -e "@.*.interfaces[@.ifname='$name'].config.ssid" 2>/dev/null | tr -d '\000-\037')
    fast=$(printf '%s' "$status" | jsonfilter -e "@.*.interfaces[@.ifname='$name'].config.ieee80211r" 2>/dev/null)
    case "$fast" in true | 1) fast=1 ;; *) fast=0 ;; esac
    vlan=$(uci -q get "network.$net.device")
    case "$vlan" in "") vlan=- ;; *.*) vlan=${vlan##*.} ;; *) vlan=1 ;; esac
    printf '%s\n' "$name $phy $vlan $fast ${ssid:--}"
  done
}

snapshot() {
  echo "--"
  grep '^cpu[0-9]' "$PROC/stat"
  [ -n "$FLOWD" ] && awk '{print "flowd", $14+$15}' "$PROC/$FLOWD/stat" 2>/dev/null
  sed -n 's/^ *\([a-z0-9-]*\): */net \1 /p' "$PROC/net/dev" |
    grep -E '^net (lan|wan|phy[0-9]+-ap[0-9]+) '
}

# One minute: seven looks ten seconds apart, their mean and highest.
minute() {
  {
    k=0
    while [ $k -le 6 ]; do
      snapshot
      [ $k -lt 6 ] && sleep "$STEP"
      k=$((k + 1))
    done
  } | awk -v step="$STEP" '
    function up(x) {return x<0 ? 0 : x}
    /^cpu/ {
      all=0; for(k=2;k<=9;k++) all+=$k; idle=$5+$6; c=substr($1,4)
      if(c in A) {d=all-A[c]; if(d>0) {
        u=up(100*(d-(idle-I[c]))/d); s[c]+=u; q[c]+=100*($8-Q[c])/d; m[c]++; if(u>x[c]) x[c]=u}}
      A[c]=all; I[c]=idle; Q[c]=$8; next}
    $1=="flowd" {if(seen) {u=up($2-f)/step; fs+=u; fm++; if(u>fx) fx=u} f=$2; seen=1; next}
    $1=="net" {i=$2; if(i in R) {
        r=up($3-R[i])*8/step/1000; t=up($11-T[i])*8/step/1000
        rs[i]+=r; ts[i]+=t; n[i]++; if(r>rx[i]) rx[i]=r; if(t>tx[i]) tx[i]=t}
      R[i]=$3; T[i]=$11}
    END {
      for(c=0;c<32;c++) if(m[c]) printf "cpu %d %.0f %.0f %.0f\n", c, s[c]/m[c], x[c], q[c]/m[c]
      if(fm) printf "flowd %.0f %.0f\n", fs/fm, fx
      for(i in n) printf "port %s %.0f %.0f %.0f %.0f\n", i, rs[i]/n[i], rx[i], ts[i]/n[i], tx[i]
    }'
}

system() {
  # shellcheck disable=SC2046
  set -- $(sed -n 's/^flowd //p' "$DIR/minute")
  echo "sys $(cut -d. -f1 "$PROC/uptime") $(cut -d' ' -f1 "$PROC/loadavg")" \
    "$(awk '/^MemAvailable/{a=$2} /^MemTotal/{t=$2} END{print a, t}' "$PROC/meminfo")" \
    "$(df -k "$DIR" | awk 'NR>1 && NF>=4 {f=$(NF-2)} END{print f+0}')" \
    "${1:--} ${2:--} $(uci -q get system.@system[0].hostname)"
}

# How long the gateway, the internet and the DNS server take to answer.
# DNS is asked every fifth minute only, to stay out of its statistics.
answers() { # round
  local gateway server start code address
  gateway=$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')
  # The address is looked up once an hour, so that a DNS server that is
  # slow or gone does not count as a slow internet.
  # A filter such as Pi-hole answers 0.0.0.0 or an address of its own for a
  # name it blocks; that is not the internet, so the next name is tried.
  # An address chosen at the installation may be a private one.
  if [ ! -s "$DIR/internet" ] || [ $(($1 % 60)) -eq 0 ]; then
    for one in $INTERNET; do
      address=$(ping -4 -c 1 -w 5 "$one" 2>/dev/null | sed -n 's/^PING [^(]*(\([0-9.]*\)).*/\1/p')
      case "${CHOSEN:+chosen }$address" in
        "chosen " | "chosen 0."* | "chosen 127."*) ;;
        "" | 0.* | 127.* | 10.* | 192.168.* | 169.254.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) ;;
        *) echo "$address" > "$DIR/internet"; break ;;
      esac
    done
  fi
  for one in "gateway $gateway" "internet $(cat "$DIR/internet" 2>/dev/null)"; do
    [ -n "${one#* }" ] && ping -c 5 -w 7 "${one#* }" 2>/dev/null | awk -v n="${one%% *}" '
      /packets transmitted/ {s=$1; l=s-$4}
      /min\/avg\/max/ {split($0, a, "= "); split(a[2], b, "/"); m=b[2]; x=b[3]+0}
      END {if(s) print "answer", n, s, l, (m=="" ? "-" : m), (m=="" ? "-" : x)}'
  done
  [ $(($1 % 5)) -eq 0 ] || return
  # shellcheck disable=SC2086
  server=$(cat ${RESOLV:-/tmp/resolv.conf.d/resolv.conf.auto /etc/resolv.conf} 2>/dev/null | awk '/^nameserver/{print $2; exit}')
  [ -n "$server" ] || return
  start=$(cut -d' ' -f1 "$PROC/uptime")
  nslookup "$DNS_NAME" "$server" >/dev/null 2>&1
  code=$?
  # Subtracted first: %d in this awk ends at 2^31, 24.8 days in ms.
  awk -v s="$start" -v c="$code" '{t=($1-s)*1000; if(c) print "answer dns 1 1 - -"; else printf "answer dns 1 0 %.0f %.0f\n", t, t}' "$PROC/uptime"
}

links() {
  local name at
  for name in lan wan; do
    at=$NET/$name
    [ -d "$at" ] || continue
    echo "link $name $(for f in speed carrier carrier_changes statistics/rx_errors statistics/tx_errors \
      statistics/rx_dropped statistics/tx_dropped statistics/rx_crc_errors; do
      v=$(cat "$at/$f" 2>/dev/null)
      printf '%s ' "${v:--}"
    done)"
  done
}

faults() {
  dmesg | awk '
    /firmware crashed/ {a++} /transmit queue.*timed out/ {b++} /cut here/ {c++}
    /[Rr]adar.*detected/ {d++} /Out of memory/ {e++}
    END {print "faults", a+0, b+0, c+0, d+0, e+0}'
}

# The busiest process of the minute (a core is 100 %) and the one with
# the most memory. Two readings of /proc/PID/stat, before and after.
top_process() {
  { cat "$DIR/before"; echo "--"; cat "$PROC"/[0-9]*/stat 2>/dev/null; } |
    awk -v step="$STEP" -v version="$VERSION" \
      -v firmware="$(sed -n "s/^VERSION=['\"]*\([^'\"]*\).*/\1/p" /etc/os-release)" '
    /^--$/ {after=1; next}
    {
      open=index($0, "("); close_=0
      for(k=length($0); k>open; k--) if(substr($0,k,1)==")") {close_=k; break}
      name=substr($0, open+1, close_-open-1); gsub(/ /, "_", name)
      split(substr($0, close_+2), f, " "); ticks=f[12]+f[13]
      if(!after) T[$1]=ticks
      else {
        d=ticks-T[$1]; if($1 in T && d>best) {best=d; busiest=name}
        if(f[22]>most) {most=f[22]; largest=name}
      }
    }
    END {printf "top %d %.0f %s %.0f %s %s\n", version, best/6/step, (busiest=="" ? "-" : busiest),
      most*4/1024, (largest=="" ? "-" : largest), (firmware=="" ? "-" : firmware)}'
}

temperature() { # phy
  local file
  for file in "$RADIOS/$1"/device/hwmon/hwmon*/temp1_input; do
    [ -r "$file" ] && awk '{printf "%.0f", $1/1000}' "$file" 2>/dev/null && return
  done
  echo -
}

# What hostapd knows of the clients: MAC and the sum of their abilities.
abilities() { # interface
  ubus call "hostapd.$1" get_clients 2>/dev/null | tr -d '\t",' | awk '
    function out() {if(mac!="") print mac, sum}
    /^[0-9a-f][0-9a-f]:[0-9a-f:]*: \{$/ {out(); mac=substr($1,1,17); sum=0; list=""; next}
    /^ht: true/ {sum+=1} /^vht: true/ {sum+=2} /^he: true/ {sum+=4}
    /^mbo: true/ {sum+=32} /^mfp: true/ {sum+=64}
    /^rrm: \[/ {list="rrm"; n=0; any=0; next}
    /^extended_capabilities: \[/ {list="ext"; n=0; next}
    /^\]/ {if(list=="rrm" && any) sum+=8; list=""; next}
    list=="rrm" && /^[0-9]/ {if($1>0) any=1; next}
    list=="ext" && /^[0-9]/ {if(n==2 && int($1/8)%2) sum+=16; n++; next}
    END {out()}'
}

radio() { # interface phy
  {
    iw dev "$1" info 2>/dev/null
    iw dev "$1" survey dump 2>/dev/null
  } | awk -v p="$2" -v e="$(temperature "$2")" '
    function out() {if(use) print "radio", p, f, n, a, b, r, x, w, c, d, e}
    BEGIN {w=c=d="-"}
    /width:/ && /center1:/ {for(k=1;k<NF;k++) {if($k=="width:") w=$(k+1); if($k=="center1:") c=$(k+1)}}
    /txpower/ {d=$2}
    /^Survey/ {out(); use=0; f=n=a=b=r=x="-"}
    /frequency:/ {f=$2} /in use/ {use=1} /noise:/ {n=-$2}
    /active time:/ {a=$4} /busy time:/ {b=$4} /receive time:/ {r=$4} /transmit time:/ {x=$4}
    END {out()}'
}

clients() { # interface phy vlan 802.11r ssid
  {
    abilities "$1"
    iw dev "$1" station dump 2>/dev/null
  } | SSID="$5" awk -v i="$1" -v p="$2" -v v="$3" -v q="$4" '
    function out() {if(mac!="") all=all "client " i " " mac " " g " " rb " " tb " " tp " " w " " e " " d " " tr " " rr " " c \
      " " rp " " rd " " ia " " st " " (mac in able ? able[mac] : "-") "\n"}
    /^[0-9a-f][0-9a-f]:/ && NF==2 {able[$1]=$2; next}
    /^Station/ {out(); mac=$2; z++; g=rb=tb=tp=w=e=d=tr=rr=c=rp=rd=ia="-"; st=1}
    /^[ \t]*signal:/ {g=-$2} /rx bytes:/ {rb=$3} /tx bytes:/ {tb=$3} /tx packets:/ {tp=$3}
    /tx retries:/ {w=$3} /tx failed:/ {e=$3} /tx duration:/ {d=$3}
    /tx bitrate:/ {tr=$3} /rx bitrate:/ {rr=$3} /connected time:/ {c=$3}
    /rx packets:/ {rp=$3} /rx drop misc:/ {rd=$4} /inactive time:/ {ia=$3}
    /bitrate:/ {for(k=4;k<=NF;k++) {
      if($k ~ /-NSS$/ && $(k+1)>st) st=$(k+1)
      if($k=="MCS" && int($(k+1)/8)+1>st) st=int($(k+1)/8)+1}}
    END {out(); print "wlan", i, p, v, z+0, q, ENVIRON["SSID"]; printf "%s", all}'
}

scan() {
  map_wlans | while read -r name phy rest; do
    [ -n "$ONLY" ] && [ "$ONLY" != "$name" ] && continue
    case " $done_ " in *" $phy "*) continue ;; esac
    # Without a name only the 2.4 GHz radio looks.
    [ -z "$ONLY" ] && ! iw dev "$name" info | grep -q 'channel [0-9]* (24' && continue
    done_="$done_ $phy"
    echo "Looking for Wi-Fis with $name ..." >&2
    iw dev "$name" scan ap-force | awk -v p="$phy" '
      function out() {if(b!="") print "seen", p, b, f, g, (s=="" ? "-" : s)}
      /^BSS / {out(); b=substr($2,1,17); f=g="-"; s=""}
      /^\tfreq:/ {f=int($2)} /^\tsignal:/ {g=-$2} /^\tSSID:/ {s=$0; sub(/^\tSSID: */, "", s)}
      END {out()}'
  done
}

if [ -n "$SCAN" ]; then
  scan > "$DIR/scan"
  sort -k5 -n "$DIR/scan"
  ucode "$SEND" "$HOST" "$PORT" "$DIR/sequence-scan" 1 < "$DIR/scan"
  echo "$(wc -l < "$DIR/scan") Wi-Fis found and sent."
  exit
fi

round=0 before=
while :; do
  FLOWD=$(pidof softflowd | cut -d' ' -f1)
  cat "$PROC"/[0-9]*/stat > "$DIR/before" 2>/dev/null
  answers $round > "$DIR/answers" &
  minute > "$DIR/minute"
  wait
  now=$(wlans)
  if [ "$now" != "$before" ] || [ $((round % 60)) -eq 0 ]; then
    map_wlans > "$DIR/wlans"
    before=$now
  fi
  {
    system
    grep -v '^flowd' "$DIR/minute"
    cat "$DIR/answers"
    links
    faults
    top_process
    seen=" "
    while read -r name phy vlan fast ssid; do
      case "$seen" in
        *" $phy "*) ;;
        *) seen="$seen$phy "; radio "$name" "$phy" ;;
      esac
      clients "$name" "$phy" "$vlan" "$fast" "$ssid"
    done < "$DIR/wlans"
  } > "$DIR/latest"
  ucode "$SEND" "$HOST" "$PORT" "$DIR/sequence" < "$DIR/latest"
  round=$((round + 1))
  [ -n "$ROUNDS" ] && [ $round -ge "$ROUNDS" ] && break
done
MEASURE

cat > /usr/bin/ap-monitor-send <<'SEND'
'use strict';
// Sends the lines of ap-monitor (standard input) as IPFIX (RFC 7011).
// Usage: ucode ap-monitor-send HOST PORT SEQUENCE_FILE [SCAN]
// A scan is sent under a domain of its own, with a sequence of its own.
// The elements are private ones under enterprise number 32473, which
// RFC 5612 keeps for documentation. A number with all bits set stands for
// a value the access point does not know.
import * as fs from 'fs';
import * as socket from 'socket';

const ENTERPRISE = 32473;
const DOMAIN = 16720 + int(ARGV[3] || 0);	// tells these exports from softflowd's
const MAX_BODY = 1200;		// stays below any usual MTU

// Per kind: number of its template, and [element, type] in line order.
// Types: a count of bytes, a text ("s" and its length), a MAC address;
// "x10" and "x100" are sent as whole numbers after multiplying.
const KINDS = {
	sys: [ 300, [ [ 10, 4 ], [ 11, 'x100' ], [ 12, 4 ], [ 13, 4 ], [ 14, 4 ], [ 15, 1 ], [ 16, 1 ], [ 17, 's24' ] ] ],
	cpu: [ 301, [ [ 20, 2 ], [ 21, 2 ], [ 22, 2 ], [ 23, 2 ] ] ],
	port: [ 302, [ [ 30, 's16' ], [ 31, 4 ], [ 32, 4 ], [ 33, 4 ], [ 34, 4 ] ] ],
	radio: [ 303, [ [ 40, 's16' ], [ 41, 2 ], [ 42, 1 ], [ 43, 8 ], [ 44, 8 ], [ 45, 8 ], [ 46, 8 ], [ 47, 2 ], [ 48, 2 ], [ 49, 'x10' ], [ 72, 2 ] ] ],
	wlan: [ 304, [ [ 50, 's16' ], [ 51, 's16' ], [ 52, 2 ], [ 53, 2 ], [ 55, 1 ], [ 54, 's32' ] ] ],
	client: [ 305, [ [ 60, 's16' ], [ 61, 'mac' ], [ 62, 1 ], [ 63, 8 ], [ 64, 8 ], [ 65, 4 ], [ 66, 4 ], [ 67, 4 ], [ 68, 8 ], [ 69, 'x10' ], [ 70, 'x10' ], [ 71, 4 ], [ 73, 4 ], [ 74, 4 ], [ 75, 4 ], [ 76, 1 ], [ 77, 1 ] ] ],
	link: [ 306, [ [ 80, 's16' ], [ 81, 4 ], [ 82, 1 ], [ 83, 4 ], [ 84, 4 ], [ 85, 4 ], [ 86, 4 ], [ 87, 4 ], [ 88, 4 ] ] ],
	answer: [ 307, [ [ 90, 's16' ], [ 91, 1 ], [ 92, 1 ], [ 93, 'x100' ], [ 94, 'x100' ] ] ],
	faults: [ 308, [ [ 100, 4 ], [ 101, 4 ], [ 102, 4 ], [ 103, 4 ], [ 104, 4 ] ] ],
	top: [ 309, [ [ 110, 2 ], [ 111, 2 ], [ 112, 's16' ], [ 113, 2 ], [ 114, 's16' ], [ 115, 's16' ] ] ],
	seen: [ 310, [ [ 120, 's16' ], [ 121, 'mac' ], [ 122, 2 ], [ 123, 1 ], [ 124, 's32' ] ] ],
};

function number(value, size) {
	let out = '';
	for (let k = size - 1; k >= 0; k--)
		out += chr(value < 0 ? 255 : (value >> (8 * k)) & 255);
	return out;
}

function width(type) {
	if (type == 'mac') return 6;
	if (type == 'x10' || type == 'x100') return 4;
	return substr(type, 0, 1) == 's' ? int(substr(type, 1)) : type;
}

function encode(text, type) {
	const size = width(type);
	if (type == 'mac')
		return join('', map(split(text, ':'), (part) => chr(hex(part))));
	if (type != 'x10' && type != 'x100' && substr(type, 0, 1) == 's') {
		let out = text == '-' ? '' : substr(text, 0, size);
		while (length(out) < size) out += chr(0);
		return out;
	}
	// Anything that is no number is not known either.
	if (text == null || !match(text, /^-?[0-9]+(\.[0-9]*)?$/)) return number(-1, size);
	const factor = type == 'x10' ? 10 : type == 'x100' ? 100 : 1;
	const value = factor == 1 ? int(text) : int(+text * factor + 0.5);
	const most = size == 8 ? 0x7fffffffffffffff : (1 << (8 * size)) - 2;
	return number(value < 0 ? 0 : value > most ? most : value, size);
}

function set(id, body) {
	return number(id, 2) + number(length(body) + 4, 2) + body;
}

let templates = '';
for (let kind, spec in KINDS) {
	templates += number(spec[0], 2) + number(length(spec[1]), 2);
	for (let field in spec[1])
		templates += number(field[0] | 0x8000, 2) + number(width(field[1]), 2) + number(ENTERPRISE, 4);
}

const file = ARGV[2];
let sequence = int(fs.readfile(file) || '0') & 0xffffffff;
const sock = socket.create(socket.AF_INET, socket.SOCK_DGRAM);
if (!sock || !sock.connect(ARGV[0], int(ARGV[1]))) {
	warn(`ap-monitor-send: no socket to ${ARGV[0]}:${ARGV[1]}: ${socket.error()}\n`);
	exit(1);
}

function send(body, records) {
	sock.send(number(10, 2) + number(length(body) + 16, 2) + number(time(), 4) +
		number(sequence, 4) + number(DOMAIN, 4) + body);
	sequence = (sequence + records) & 0xffffffff;
}

send(set(2, templates), 0);
let body = '', records = 0, line;
while (length(line = fs.stdin.read('line'))) {
	const at = index(line, ' ');
	const spec = KINDS[substr(line, 0, at)];
	if (!spec) continue;
	const last = length(spec[1]) - 1;
	const words = split(rtrim(line, '\n'), ' ', last + 2);	// a name may hold spaces
	// iw writes what is not plain ASCII in a name as \xc3\xa4.
	if (spec[0] == 310 && words[last + 1])
		words[last + 1] = replace(words[last + 1], /\\x([0-9a-f][0-9a-f])/g, (all, code) => chr(hex(code)));
	let record = '';
	for (let k, field in spec[1])
		record += encode(words[k + 1], field[1]);
	const one = set(spec[0], record);
	if (length(body) + length(one) > MAX_BODY) {
		send(body, records);
		body = '';
		records = 0;
	}
	body += one;
	records++;
}
if (records) send(body, records);
fs.writefile(file, `${sequence}`);
SEND

cat > /etc/init.d/ap-monitor <<'SERVICE'
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1
start_service() {
	procd_open_instance
	procd_set_param command /usr/bin/ap-monitor TARGET PORT
	procd_set_param nice 10
	procd_set_param stderr 1
	procd_set_param respawn 3600 60 5
	procd_close_instance
}
SERVICE
sed -i "s/TARGET PORT/$TARGET $PORT $INTERNET/" /etc/init.d/ap-monitor
chmod 755 /usr/bin/ap-monitor /etc/init.d/ap-monitor

echo "3/4 Starting the service"
rm -rf /tmp/ap-monitor
/etc/init.d/ap-monitor enable </dev/null
/etc/init.d/ap-monitor start </dev/null

echo "4/4 Waiting for the first measurement (a good minute)"
k=0
while [ $k -lt 10 ] && [ ! -s /tmp/ap-monitor/sequence ]; do
  sleep 10
  k=$((k + 1))
  echo "  ... $((k * 10)) s"
done
if [ -s /tmp/ap-monitor/sequence ]; then
  echo "First measurement (MAC addresses shortened):"
  sed -E 's/([0-9a-f]{2}:){5}([0-9a-f]{2})/xx:\2/g' /tmp/ap-monitor/latest
  echo "OK: measuring, and sending to $TARGET:$PORT once a minute."
else
  echo "FAILED: no measurement was sent. Please pass on what follows:"
  ls -l /tmp/ap-monitor
  logread 2>/dev/null | grep ap-monitor | tail -5
  exit 1
fi

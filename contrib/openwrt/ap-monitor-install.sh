#!/bin/sh
# Sets up performance measurements on an OpenWrt access point. They go as
# IPFIX records to the NetFlow port of the Diagnose integration, which
# evaluates all access points together (docs/access-points.md).
#
#   install: ssh root@AP 'sh -s HOME_ASSISTANT_IP' < ap-monitor-install.sh
#   remove:  ssh root@AP 'sh -s remove' < ap-monitor-install.sh
#
# Adds the package ucode-mod-socket and three files: /usr/bin/ap-monitor,
# /usr/bin/ap-monitor-send and /etc/init.d/ap-monitor. Network and Wi-Fi
# settings stay as they are; measurements are held in /tmp (RAM) only.
# Run it again after a firmware update.
TARGET=$1
PORT=${2:-2055}
echo "##### $(uci -q get system.@system[0].hostname)"
case "$TARGET" in
  remove | *.*.*.*) ;;
  *) echo "Say where to send: sh -s HOME_ASSISTANT_IP [PORT], or: sh -s remove"; exit 1 ;;
esac
if [ -x /etc/init.d/ap-monitor ]; then
  echo "Stopping the measurement that runs now ..."
  /etc/init.d/ap-monitor stop </dev/null
  /etc/init.d/ap-monitor disable </dev/null
fi
if [ "$TARGET" = remove ]; then
  rm -f /usr/bin/ap-monitor /usr/bin/ap-monitor-send /etc/init.d/ap-monitor
  rm -rf /tmp/ap-monitor
  echo "Removed. The package stays; to remove it too: apk del ucode-mod-socket"
  exit 0
fi

echo "1/4 Package ucode-mod-socket"
if [ -e /usr/lib/ucode/socket.so ]; then
  echo "  already there"
else
  { apk update && apk add ucode-mod-socket; } </dev/null || {
    echo "FAILED: the package could not be installed. Nothing else was changed."
    exit 1
  }
fi

echo "2/4 Writing the scripts"
cat > /usr/bin/ap-monitor <<'MEASURE'
#!/bin/sh
# Measures once a minute and hands the lines to ap-monitor-send.
# Usage: ap-monitor HOST PORT. Changes nothing on the access point.
# The first word of a line is its kind; "-" is a value the driver lacks.
#  sys     uptime_s load1 mem_available_kB mem_total_kB tmp_free_kB softflowd_% softflowd_peak_% hostname
#  cpu     core busy_% peak_% network_%                (peak: the highest 10 seconds)
#  port    name rx_kbit rx_peak tx_kbit tx_peak        (as the access point sees it)
#  radio   phy MHz noise_-dBm active_ms busy_ms rx_ms tx_ms width_MHz center_MHz txpower_dBm   (ms: counters)
#  wlan    name phy vlan clients ssid
#  client  wlan mac signal_-dBm rx_bytes tx_bytes tx_packets retries failed airtime_us tx_100kbit rx_100kbit connected_s
HOST=$1 PORT=${2:-2055}
DIR=${DIR:-/tmp/ap-monitor}
STEP=${STEP:-10}
PROC=${PROC:-/proc}
SEND=${SEND:-/usr/bin/ap-monitor-send}
mkdir -p "$DIR"

wlans() {
  iw dev | awk '/^phy#/{p=$1; sub("#","",p)} /Interface/{i=$2} /type AP/{print i, p}'
}

# Which VLAN and name a Wi-Fi has, from the running configuration. The
# status holds the Wi-Fi keys too; only network and name are read from it.
map_wlans() {
  local status name phy net ssid vlan
  status=$(ubus call network.wireless status 2>/dev/null)
  wlans | while read -r name phy; do
    net=$(echo "$status" | jsonfilter -e "@.*.interfaces[@.ifname='$name'].config.network[0]" 2>/dev/null)
    ssid=$(echo "$status" | jsonfilter -e "@.*.interfaces[@.ifname='$name'].config.ssid" 2>/dev/null)
    vlan=$(uci -q get "network.$net.device")
    case "$vlan" in *.*) vlan=${vlan##*.} ;; *) vlan=1 ;; esac
    echo "$name $phy $vlan ${ssid:--}"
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

radio() { # interface phy
  {
    iw dev "$1" info 2>/dev/null
    iw dev "$1" survey dump 2>/dev/null
  } | awk -v p="$2" '
    function out() {if(use) print "radio", p, f, n, a, b, r, x, w, c, d}
    BEGIN {w=c=d="-"}
    /width:/ && /center1:/ {for(k=1;k<NF;k++) {if($k=="width:") w=$(k+1); if($k=="center1:") c=$(k+1)}}
    /txpower/ {d=$2}
    /^Survey/ {out(); use=0; f=n=a=b=r=x="-"}
    /frequency:/ {f=$2} /in use/ {use=1} /noise:/ {n=-$2}
    /active time:/ {a=$4} /busy time:/ {b=$4} /receive time:/ {r=$4} /transmit time:/ {x=$4}
    END {out()}'
}

clients() { # interface phy vlan ssid
  iw dev "$1" station dump 2>/dev/null | awk -v i="$1" -v p="$2" -v v="$3" -v s="$4" '
    function out() {if(mac!="") all=all "client " i " " mac " " g " " rb " " tb " " tp " " w " " e " " d " " tr " " rr " " c "\n"}
    /^Station/ {out(); mac=$2; z++; g=rb=tb=tp=w=e=d=tr=rr=c="-"}
    /signal:/ {g=-$2} /rx bytes:/ {rb=$3} /tx bytes:/ {tb=$3} /tx packets:/ {tp=$3}
    /tx retries:/ {w=$3} /tx failed:/ {e=$3} /tx duration:/ {d=$3}
    /tx bitrate:/ {tr=$3} /rx bitrate:/ {rr=$3} /connected time:/ {c=$3}
    END {out(); print "wlan", i, p, v, z+0, s; printf "%s", all}'
}

round=0 before=
while :; do
  FLOWD=$(pidof softflowd | cut -d' ' -f1)
  minute > "$DIR/minute"
  now=$(wlans)
  if [ "$now" != "$before" ] || [ $((round % 60)) -eq 0 ]; then
    map_wlans > "$DIR/wlans"
    before=$now
  fi
  {
    system
    grep -v '^flowd' "$DIR/minute"
    seen=" "
    while read -r name phy vlan ssid; do
      case "$seen" in
        *" $phy "*) ;;
        *) seen="$seen$phy "; radio "$name" "$phy" ;;
      esac
      clients "$name" "$phy" "$vlan" "$ssid"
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
// Usage: ucode ap-monitor-send HOST PORT SEQUENCE_FILE
// The elements are private ones under enterprise number 32473, which
// RFC 5612 keeps for documentation. A number with all bits set stands for
// a value the access point does not know.
import * as fs from 'fs';
import * as socket from 'socket';

const ENTERPRISE = 32473;
const DOMAIN = 16720;		// tells these exports from softflowd's
const MAX_BODY = 1200;		// stays below any usual MTU

// Per kind: number of its template, and [element, type] in line order.
// Types: a count of bytes, a text ("s" and its length), a MAC address;
// "x10" and "x100" are sent as whole numbers after multiplying.
const KINDS = {
	sys: [ 300, [ [ 10, 4 ], [ 11, 'x100' ], [ 12, 4 ], [ 13, 4 ], [ 14, 4 ], [ 15, 1 ], [ 16, 1 ], [ 17, 's24' ] ] ],
	cpu: [ 301, [ [ 20, 2 ], [ 21, 2 ], [ 22, 2 ], [ 23, 2 ] ] ],
	port: [ 302, [ [ 30, 's16' ], [ 31, 4 ], [ 32, 4 ], [ 33, 4 ], [ 34, 4 ] ] ],
	radio: [ 303, [ [ 40, 's16' ], [ 41, 2 ], [ 42, 1 ], [ 43, 8 ], [ 44, 8 ], [ 45, 8 ], [ 46, 8 ], [ 47, 2 ], [ 48, 2 ], [ 49, 'x10' ] ] ],
	wlan: [ 304, [ [ 50, 's16' ], [ 51, 's16' ], [ 52, 2 ], [ 53, 2 ], [ 54, 's32' ] ] ],
	client: [ 305, [ [ 60, 's16' ], [ 61, 'mac' ], [ 62, 1 ], [ 63, 8 ], [ 64, 8 ], [ 65, 4 ], [ 66, 4 ], [ 67, 4 ], [ 68, 8 ], [ 69, 'x10' ], [ 70, 'x10' ], [ 71, 4 ] ] ],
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
	if (text == '-' || text == null) return number(-1, size);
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
sed -i "s/TARGET PORT/$TARGET $PORT/" /etc/init.d/ap-monitor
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

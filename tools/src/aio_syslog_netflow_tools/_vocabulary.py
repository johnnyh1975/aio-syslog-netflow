"""Words that logs are written in.

A dump keeps these and replaces every other word (see
:meth:`~aio_syslog_netflow_tools._anonymize.Anonymizer.words`), as nobody
can list what people call their devices, rooms and networks. The words
come from the log lines this library is tested with and from its parsers;
names of people, places and rooms are left out on purpose. One missing
here costs readability, one too many can cost privacy: when in doubt,
leave it out.
"""

from __future__ import annotations

VOCABULARY = frozenset(
    """
    aaaa abdr able abort aborted aborting about above absolute ac accept acceptable accepted
    access accessed accessing account accounting ack acknowledgement acl acme acquired across
    act action active activities activity activityname actually adapter add added addon addr
    address addressed addresses adj adjacency adjacent admin administrator admins admit
    admitted adopted advance advbase advertise advertisement advskew aes after again against
    age agent agentd aggfrag aggregator agree ahead aid ainterface aio airtime alarm alert alg
    algo algorithm alias alink alive all allow allowed allowlist already also alt always am
    ambient ambiguous an anchor and android anonymization another answer answers antenna
    antispam antivirus any anything ap apache api apk app appears append appfilter appliance
    application applied apply appresolvedby apr apt archive are arp arpa arrival arrive arrived
    arrives arriving as ascii aside asnf assert assigned assistant associate associated
    association assword at ath atp attack attacks attempt attempted attempts attr attribute
    attributes audit aus auth authenticate authenticated authenticating authentication author
    authoritative authorized authorizer authors authpriv auto automatic av avahi avail avpn
    awan away awifi ba back backdrop backlog backpressure backslashes backup bad badge ban band
    bandwidth banip base based basic batch batches be beacon became because become becomes been
    before began begin beginning beginnings begins begun behind being belong belongs below
    besides between beyond bfdd bfg bgp bgpd biflow big bin binding bitmask bits blackhole
    blacklist blank blob block blocked blocking blocklist bluetooth bm board bom bond boot
    booted booting bootp both bound box bps br branch breaks bridge brings broadcast
    broadcasting browser bruteforce bsd bssid bst btrfs budget buf buffer built bun bus
    business busy busybox but by bye byte bytes ca caa cable cac cache caddy caf call callable
    callback callbacks called calls cam came camera can cannot cap capability capitals capped
    caps captive capture card carp carried carrier carries carrying case cast category cause
    caused cc ccmp cef cert certfile certificate certificates ces cet cfd cfg cgroup ch chacha
    chain chan change changed changes changing channel characters charon chat check checked
    checking checksum child children choose chooses chose chromecast chronyd chunk churned ci
    cipher cisco class classification clean clear cleared cli client clients clock close closed
    closes closing cloud cluster cmd cn cname cnt co code codec cold collection collector
    collision collisions com combo comes command comment commit comp compat compatible complete
    completed component components compress computed con condition conf confidence config
    configd configuration configurator configured confirm conflict conflicted congested conn
    connect connected connecting connection connections connevent connid conns conntrack
    console consumed consumer consumers content contenttype context contexts continuation
    contributors controller cookie cooldown copied copy copyright core could couldn count
    counted counter counters counting country counts covers cp cphb cpnx cpu crash crashed crc
    create created creating credentials critical crl cron crond crontab crowd crowdsec cs cst
    ct current custom cut cutting cwr cycle cycled da daemon daily data database dataclass
    datalength date datetime day days db dbm dc dco dd ddns de deactivated deadline deassigned
    deauth deauthed deauthenticated deauthentication debug dec december decides decision decode
    decoded decoder decoding decrypt decrypted def default defaults deferred deflt degraded
    delay delayed delete deleted deleting delivered delta dem demo denied denies deny deploy
    depth descr description dest destination detach detail details detected detector dev
    deviation device devices df dfs dgp dhclient dhcp dhcpack dhcpadvertise dhcpc dhcpcd
    dhcpconfirm dhcpd dhcpdiscover dhcpinformation dhcpnak dhcprebind dhcprelease dhcprenew
    dhcpreply dhcprequest dhcpsolicit dhcpv diagnose diagnostics dict did didn diff different
    differing digest digit digits dir direct directions directory dis disable disabled disassoc
    disassociated disassociation discard discarded disconnect disconnected disconnecting
    discover discovered disk disp dispatcher display distinguisher dmn dmz dnat dnf dns dnsmasq
    dnssec do docker dockerd docs documentation documented does doh doing domain done dot
    dovecot down download downloaded dpinger dpkg dpp dpt driver drop dropbear dropped drops ds
    dsa dshield dst dstzone dstzonetype dtc dtim due duid dump duplex duplicate duplicates
    duration during duser dvc dvchost dynamic each eaddrinuse eaddrnotavail eap eapol earlier
    early earlyoom eb ec ecdsa ece ecmp ecn edge ee ees effective egress eigrp either element
    elements else embedded emergency empty enable enabled enc encap encrypt encrypted
    encryption end ended ending endpoint ends engine enough enp ens enter entered entering
    entity entries entry epoch equal error errormsg errors es escaped esp esphome est
    established estimate estimated esxi et etc eth ether etherip ethernet euid ev evc event
    events every everything evntslog exact exactly example exceeded exception exceptions excl
    execute executed executing exhausted exist exists exit exited exiting exp expected
    experience expire expired expires expiry export exported exporter exporting express ext
    extension external extra facility factor fail failed failing failover fails failure
    failures fair fake fallback false fan far faster fatal fault fb fcs feature feb february
    feed fetch fetching fi field fields figures file files fills filter filtered filtering
    filterlog filterlogs fin final find fingerprint fingerprints finished finite firetv
    firewall firewalld firmware first fits five fixed flag flags flash flex flood flooding
    flowlbl flush fname focal fold follow followed follows for forbidden force forged format
    formats formed formerr forms forum forw forward forwarded forwarding found four fpa fpau
    fpm fraction fractional fragment frame framed framing free freeradius freq frequency
    frequent from frozen frr ft ftp full func function further fw fwd fwmark gateway gave gb
    gbps gcm general generated generating generic get getattr getptr getting ghz gib gid
    gigabit gigabitethernet given gives giving global gmt gmtp go goes good got gp gpl gr
    grafana granted group groups guard guest guests gui gw had halt halted hand handle handler
    hands handshake handshakes handshaking happened haproxy hard hardware harmonic has hash
    have hbh hd hdr head header headers health heartbeat held hello helper helpers here hex hh
    hi hid high history hit hlen holding home homeassistant homekit honeypot hop hoplimit host
    hostap hostapd hostkey hostname hosts hotspot hour hours hs ht html http httpd https htype
    hub hyperv hz iaccess iadmin iana iauth ibssid ibytes icategory iclient icm icmp icmpv id
    identifier identifies identity idetected idevice idirection idle ids idst iduration ieee if
    iface ifirewall iflow ifmp ifname igb igc igmp igmpproxy ignore ignored ignoring ihl ihost
    iips ik ike ikev ilast ilink image imap impersonation import in inactive inactivity inbound
    incoming incomplete indented index indicator inet inetwork inf influxdb info information
    infrastructure ingress init initialiser initialization initialize initialized initiated
    initiator inner inode input ins inside insights install installed instance instead int
    integration interactive interface interfaces interference interim internal internet
    interrupt into intrusion inv invalid invented io ios iot ip ip6tables ipackets ipad ipcp
    ipcv ipdst ipencap iphone ipolicy ippc ips ipsec ipsrc iptables ipv ireported irisk is
    isettings isoformat isotimestamp isp isrc issue issued issuer isub it item its itself
    iusage ivpn iwan iwifi ix jffs jitter job join journal json judge jumbo jump just kb kbps
    keep keepalive keepalived keepcnt keepidle keepintvl keeps kept kerberos kernel key
    keyboard keyfile keyid keys keyword khz kib kicked kill killed kinds klogd kmod known knows
    kubernetes kvm kwargs label lacp lagg lan laptop largest last late latency later layer ldap
    lead leading leak leap learned learning lease leases leave leaves leaving lede left legacy
    len length less lets letsencrypt level lf lib library light lighttpd like limit line
    lineproto lines link linux list listed listen listener listening live lldp llmnr lo load
    loaded loading local localdomain lock locked log logd logged logger logging login logind
    logins logout logread logrotate logs logship lone longer longest looks loop loopback los
    loss lost low lower lte lua luci lxc mac macdst machine macos macproto macsrc macvlan made
    main maintenance make maker makes manager mangle manual manually many mapped mapping
    mappings mar mariadb martian mask masq master match matched matches matching matter maximum
    maybe mb mbps mcad md mdns mdnsd media medium mem member memory mes mesh message messages
    meta metering method metric metro mez mf mfa mgmt mhz mi mib microseconds mikro mikrotik
    min mini minimum miniupnpd mins minus minute mirror mismatch missing mit mix mlme mlo
    mmcblk mnt mobike mode model modelled modemmanager modified module moment monitor monitored
    month more mosquitto most mount mounted move moved moves mqtt ms mschapv msg msgid mss
    mssfix mstp mtu much multicast must mwan mwan3track mysql na nam name named names naming
    nanoseconds napt narrower nas nat native nb near need needed needs negative negotiated
    negotiation neighbor neither netfilter netgate netifd netlink netmask network networkconf
    networkd networkmanager networks never new newer newwanip next nf nft nftables ng nginx nic
    nintendo nl no noanswer nodata node noerror noise noisy non nonce none nonexistent nop nor
    normal normalised not note nothing notice noticing notification nov now nr ns nsense nsh
    nssa ntfy ntlm ntp ntpd ntpdate nul null number numbering numbers nvme nxdomain oauth obj
    object observation observed occurred occurrence oct octets odhcp6c odhcpd of off offer
    offering offline offset offsets often oidc ok old older oldest on once one ones ongoing
    online only oom op opaque opcode open opened opening openntpd openssh openssl opentelemetry
    openvpn openvpnx openwrt operation opkg opnsense opt option options or order org
    originating os ospf ospfigp otel other others otp out outbound outcome outgoing outliers
    output outside over overflow overhead overlap overlayfs overload override overrides
    oversize ovpn ovpns owe own owner owners pa packet packets pacman pad padding padn pair
    pairs pairwise pam panic param parameter parameters paramprob parse parser parsers partial
    partition parts party pass passed passphrase password past path pattern paused payload peak
    peer peername peers pem pending per percent perhaps permanent permission permit permitted
    pf pflog pfsense pgtables phase phone php phy physical physin physout pid pim pin ping
    pinned pinning pins pixel pkhash pkt pkts place placeholders plain planned platform
    playstation please plugin pm pmtu po podman poe point pointer points policy poll poly pool
    poor pop population port portal portion ports portscan pos positive possible post postfix
    postgres potential power powered ppp pppd pppoe pptp preauth prec precedence prefix
    prefixlen presented preshared pressure prev prevention previous pri primary printable
    printer prints prio priority private privileges pro probably probe probing problem problems
    proc procd process processed processes processor procid product profile program project
    projects prometheus promiscuous propagated proper properties proposal protection proto
    protocol provided proxmox proxy prune pseudo psh psk ptr pts ptype pubkey public publickey
    publish put puts pv pvp pxe py python qemu qnap qty qualifier quality query queue quic
    quick quiet quota quote racoon radar radio radius radiusd radvd raise raised raises random
    range rank rate ratelimit raw rb rc rcvbuf rdr re reach reached read reader reading
    readonly reads ready real realm reason reassembly reassociated reassociation reauth
    reauthentication rebind reboot rebooted rebooting receive received receiveddrops
    receivederrors receivedkbytes receives receiving recent reconnect reconnected reconnecting
    record recovered recovery recv red redefined redirect redis reduce redundant references
    referer refresh refusal refusals refused regex region register registered registers regular
    reject rejected rekey rekeyed rekeying rel relative relay release released reliability
    reload reloaded reloading reloads remaining remembered remembers remote remove removed
    renew renewal renewed repeat repeated repeats replace replaced replay replication reply
    report reported reports req request requested requests required res reserve reserved reset
    resolve resolved resource respond responder response rest restart restarted restarting
    restarts restored result resume resumed resyncs ret retransmits retries retry retrying
    return returned returns rev revision revocation revoked rfc right ring risk rj rmem roamed
    roaming rohc roku role rollback root rotate route routed router routeradv routes routing
    rpcd rpfilter rrset rrsig rsa rsn rss rssi rst rstp rsync rsyslog rsyslogd rt rtalert rto
    rtt rule rules run running runs rvd rx sa sack sae said same saml sample sampler sasl save
    saved say sbin scale scan scanned sched schedule scheduled scheduler scope scoped score scp
    script scsi sd sda sdid sdwan sec second seconds secret secs section sector secure security
    seen seg segment select selected selection selector self semantics send sender senders
    sending sends sense sensor sent sep seq sequence serial serv served server servers servfail
    service services session sessions set setting settings setup several severe severity sf
    sfos sfp sftp sfv sfvh sfw sh sha shape share shared sharing shell shelly shield shim shmem
    short shortened should show shown shut shutdown shutting sides sig sigint signal signature
    signed signs sigterm sigusr silent since single sinkhole site six size sizes skip sla slave
    slot slow smbd smp smtp smtpd snapshot snat sni snmpd snort so soa sock socket soft
    softflowd solicitation some sonos soon sophos source sources space spaces spamd spare spawn
    speaker speaks spec speed spelled spelling spi spis splice spliced split spt squares
    squashfs src srcnat srczone srczonetype srp srv ss ssdp ssh sshd ssid ssl sslvpn sstp sta
    stable stack stacktrace stahtd stale stamp stamps stand standard standby stands start
    started starting starts startup state states static station statistics stats status stays
    stddev step still stop stopped stopping storage store stored stp str stream strength
    strerror strict string strings strip strong strongswan structured su subclass subnet
    subscribe subscription subscriptions subsystem subtype succeeded success successful
    successfully such sudo suffix suite sum summary summed supervisor supplicant supported
    suricata surrogate suspended suspicious sv svr swan switch switched syn sync synced
    synchronized synchronous syncookies synology synproxy sys syslog syslogd system systemd
    systems sysupgrade syswrapper sz table tables tag tail take takes tap target task tasmota
    tax tb tc tcp tcpdump td team technique technology telegraf telemetry tells telnet temp
    temperature temporary term terminal terminate terminated test tests text than that the
    their them then there these they third this those thread threat three threshold throttled
    through throughput tick ticket tik time timed timeout timer times timestamp timesyncd
    timezone tkip tl tls tls1 tmp tmpfs to today token too took top topic topics topology tos
    total totals totp tra trace traceback track tracked tracker traditional traefik traffic
    trailing tran trans transaction transactionid transfer transfered transition transmit
    transmitteddrops transmittederrors transmittedkbytes transports tree tries trigger
    triggered true truenas truncated trust trusted try trying ts tstamp tstampreply ttl tty tun
    tunnel tuple turn tv twice two tx txt type typically tz uapsd ubifs ubiquiti ubnt ubuntu
    ubus ubusd uc uci ud udhcpc udm udmp udp ufw uhttpd uid ulogd unable unassigned
    unassociated unauthorized unavailable unbound undef under unexpected uni unif unifi unit
    units unkn unknown unlearned unlike unlink unlock unlocked unnamed unproductive unquoted
    unreachable unreachport unread unreadable unregister unregistered unrouted unsigned
    unsolicited unsupported unterminated until untrusted up update updated updates updating
    updown upgrade upgraded uplink upload upnp upper uptime urg urgent urgp url us usage usb
    usbcore use used user userauth username userportal userrules users uses usg using usr
    usually usw utf utilization utm uuid ux valid validate validation validity value values var
    vconnid vendor verdict verified verify version versions very veth vhid via vid violation
    virtual vlan vlanid vm vmware vnstatd voice volume vpn vproto vr vrfid vrrp vti vtnet vtun
    vy vyos waf wait waiting wall wan wants warning was watchdog watched way wazuh wb web
    webadmin website well were wes wesp wevent wg what whatever when where whether which
    whichever while who whoever whole whose why wi wider width wifi winbox window windows wins
    wire wired wireguard wireless with within without wlan word words work worker worst would
    wpa wpa2 wpapsk wps wrap write writes writing written wrong wrote wrt wscale xbox xdr xe
    xfe xff xfs xg xgs xml xtp year yes yesterday yet yum zabbix zebra zero zigbee zone zones
    zwave
    """.split()
)

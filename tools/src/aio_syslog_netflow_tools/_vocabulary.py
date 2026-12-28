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
    4way aaaa abandoned abdr able abort aborted aborting about above absolute ac accept
    acceptable accepted access accessed accessing account accounting ack acknowledgement acl
    acme acquired across acs act action active activities activity activityname actually
    adapter add added addon addr address addressed addresses adj adjacency adjacent admin
    administrator admins admit admitted adopted advance advbase advertise advertisement
    advertisements advskew aes after again against age agent agentd aggregator agree ahead aid
    aio airtime alarm alert alg algo algorithm alias alink alive all allow allowed allowlist
    already also alt always am an anchor and android anonymization another answer answers
    antenna antispam antivirus any anything ap apache apcli api apk app appcat appears append
    appfilter appid appliance application applications applied apply appresolvedby apprisk apr
    apt archive are arp arpa arrival arrive arrived arrives arriving as ascii aside asnf assert
    assigned assistant associate associated association at ath atp attack attacks attempt
    attempted attempts attr attribute attributes audit aus auth authenticate authenticated
    authenticating authentication author authoritative authorized authorizer authors authpriv
    auto automatic av avahi avail avpn awan away awifi axe ba back backlog backpressure
    backslashes backup bad badge ban band bandwidth banip base based basic bat batch batches
    bce be beacon became because become becomes been before began begin beginning beginnings
    begins begun behind being belong belongs below besides between beyond bfdd bfg bge bgp bgpd
    biflow big bin binding bitmask bits blackhole blacklist blank blob block blocked blocking
    blocklist bluetooth bm board bom bond boot booted booting bootp both bounced bound box bps
    br branch breaks bridge brings broadcast broadcasting browser browsing bruteforce bsd bss
    bssid bst btm btrfs budget buf buffer build built bun bus business busy busybox but by bye
    byte bytes c6a1 c6a2 c6a3 c6a4 ca caa cable cac cache caddy caf call callable callback
    callbacks called calls came camera can cannot cap capability capped caps captive capture
    card carp carried carrier carries carrying case cast cat category cause caused cc ccmp cef
    cert certfile certificate certificates ces cet cfd cfg cgroup ch chacha chain chan change
    changed changes changing channel characters charon chat check checked checking checksum
    child children choose chooses chose chrome chromecast chronyd chunk churned ci cipher cisco
    class classification clean clear cleared cli client clients clock close closed closes
    closing cloud cluster cmd cn cn1 cn1label cn2 cn2label cn3 cn3label cname cni cnt co code
    codec cold collection collector collision collisions com combo comes command comment commit
    comp compat compatible compiled complete completed component components compress computed
    con condition conf conferencing confidence config configd configuration configurator
    configured confirm conflict conflicted congested conn connect connected connecting
    connection connections connevent connid conns conntrack console consumed consumer consumers
    content contenttype context contexts continuation contributors controller cookie cooldown
    coordinates copied copy copyright core could couldn count countapp counted counter counters
    counting country counts covers cp cphb cpnx cpu craction crash crashed crc create created
    creating credentials critical crl crlevel cron crond crontab crowdsec crscore cs cs1
    cs1label cs2 cs2label cs3 cs3label cs4 cs4label cs5 cs5label cs6 cs6label csa cst ct ctrl
    ctstate current custom cut cutting cwr cxl cycle cycled da daemon daily data database
    dataclass datalength date datetime day days db dbm dc dccp dco dd ddns de deactivated
    deadline deassigned deauth deauthed deauthenticated deauthentication debian debug dec
    december decides decision declined decode decoded decoder decoding decrypt decrypted def
    default defaults deferred deflt degraded delay delayed delete deleted deleting delivered
    delivery delta dem demo denied denies deny deploy depth descr description desktop dest
    destination destinationtranslatedaddress detach detail details detected detector dev
    devcategory deviation device devicecustomstring devicedirection deviceexternalid
    deviceinboundinterface deviceoutboundinterface devices devid devname df dfs dgp dhclient
    dhcp dhcpack dhcpadvertise dhcpc dhcpcd dhcpconfirm dhcpd dhcpdiscover dhcpinformation
    dhcpnak dhcprebind dhcprelease dhcprenew dhcpreply dhcprequest dhcpsolicit dhcpv dhost
    diagnose diagnostics dict did didn diff different differing digest digit digits dir direct
    direction directions directory dis disable disabled disassoc disassociated disassociation
    discard discarded disconnect disconnected disconnecting discover discovered disk disp
    dispatcher display distinguisher dmac dmn dmz dnat dnf dns dnsmasq dnssec dntdom do docker
    dockerd docs documentation documented does doh doing domain done dot dovecot down download
    downloaded dpid dpinger dpkg dpp dpriv dproc dpt driver drop dropbear dropped drops ds dsa
    dshield dst dstintf dstintfrole dstip dstmac dstport dstserver dstzone dstzonetype dtc dtim
    dtz due duid dump duplex duplicate duplicates duration during duser dvc dvchost dvcmac
    dvcpid dynamic each eaddrinuse eaddrnotavail eap eapol earlier early earlyoom eb ec ecdsa
    ece ecmp ecn edge ee ees effective egp egress eigrp either element elements else em email
    embedded emergency empty enable enabled enc encap encrypt encrypted encryption end ended
    ending endpoint ends engine engines eno enough enp ens enter entered entering entertainment
    entity entries entry epoch equal error errormsg errors es escaped esp esphome est
    established estimate estimated esxi et etc eth ether etherip ethernet euid ev evc event
    events eventtime every everything exact exactly example exceeded exception exceptions excl
    execute executed executing exhausted exist exists exit exited exiting exp expected expire
    expired expires expiry explorer export exported exporter exporting express ext extension
    external externalid extra facility factor fail failed failing failover fails failure
    failures fake fallback false fan far faster fatal fault fb fcs feature feb february fedora
    feed fetch fetching feth fi field fields figures file files fills filter filtered filtering
    filterlog filterlogs fin final find fingerprint fingerprints finished finite fired firefox
    firetv firewall firewalld firmware first fits five fixed flag flags flannel flash flex
    flood flooding flow flowlbl flows flush fname focal fold follow followed follows for
    forbidden force forged format formats formed formerr forms forum forums forw forward
    forwarded forwarding found four fpa fpau fpm fraction fractional fragment frame framed
    framing free freeradius freq frequency frequent friendly from frozen frr fsize ft ftp full
    func function further fw fwbr fwd fwln fwmark fwpr gaming gateway gave gb gbe gbps gcm
    general generated generating generic geo get getattr getptr getting ggp ghz gib gid gigabit
    gigabitethernet given gives giving global gmt gmtp go goes good google got gp gpio gpl gpon
    gr grafana granted gre greylisted group groups gtk guard guest guests gui gw ha had halt
    halted hand handle handler handshake handshakes handshaking happened haproxy hard hardware
    has hash hassio have hb hbh hd hdr head header headers health heartbeat held helper helpers
    here hex hh hi hid high hip history hit hlen holding home homeassistant homekit honeypot
    hop hoplimit hopopt host hostap hostapd hostkey hostname hosts hotspot hour hours hs ht
    html http httpd https htype hub hyperv hz iana iap iauth icm icmp icmpv id identifier
    identifies identity idle idrp ids idst ieee if iface ifmp ifname igb igc igmp igmpproxy
    ignore ignored ignoring igp igtk ihl ik ike ikev image imap impersonation import in
    inactive inactivity inbound incoming incomplete incorrect indented index indicator inet
    inetwork inf influxdb info information infrastructure ingress init initialiser
    initialization initialize initialized initiated initiator inner inode input ins insert
    inside insights install installed instance instant instead int integration intended
    interactive interface interfaces interference interim internal internet interrupt into
    intrusion inv invalid invented inzone io ios iot ip ip6tables ipad ipcomp ipcp ipcv ipdst
    ipencap iphone ipip iplen ippc ips ipsec ipsrc iptables ipv irisk is isoformat isotimestamp
    isp issue issued issuer it item its itself ix ixl jffs jitter job join journal json jumbo
    jump just kb kbps keep keepalive keepalived keepcnt keepidle keepintvl keeps kept kerberos
    kernel key keyboard keyfile keyid keys keyword khz kib kicked kill killed kinds klogd kmod
    known knows kubernetes kvm kwargs l2tp label lacp lagg lan laptop largest last lat late
    latency later layer ldap lead leading leak leap learned learning lease leases leave leaves
    leaving lede left legacy len length less lets letsencrypt level lf lib library light
    lighttpd like limit line lineproto lines link linux list listed listen listener listening
    live lldp llmnr lng lo load loaded loading local localdomain lock locked log logd logdesc
    logged logger logging logid login logind logins logout logread logrotate logs logship lon
    lone longer longest looks loop loopback los loss lost low lower lte lua luci lxc mac macdst
    machine macos macproto macsrc macvlan made mailbox main maintenance make maker makes
    manager mangle manual manually many mapped mapping mappings mar mariadb mark martian mask
    masq master mastersrcmac match matched matches matching matter maximum maybe mb mbps mcad
    md mdns mdnsd media medium mem member memory mes mesh message messages messaging messenger
    meta metering method methods metric metro mez mf mfa mgmt mhz mi mib microseconds microsoft
    mikro mikrotik min mini minimum miniupnpd mins minus minute mirror mismatch mismatched
    missing mit mix mlme mlo mlx mmcblk mnt mobike mobile mode model modelled modemmanager
    modified module moment monitor monitored month more mosquitto most mount mounted mountpoint
    move moved moves mpls mqtt ms mschapv msg msgid mss mssfix mstp mtu much multicast must
    mwan mwan3track mwlwifi mysql na nam name named names naming nanoseconds napt narrower nas
    nat native nb near need needed needs negative negotiated negotiation neighbor neither
    netfilter netgate netifd netlink netmask network networkconf networkd networking
    networkmanager networks never new newer news newwanip next nf nft nftables ng nginx nic
    nintendo nl no noanswer nodata node noerror noise noisy non nonce none nonexistent nop nor
    normal normalised not note nothing notice noticing notif notification nov now nr ns nsense
    nsh nssa ntfy ntlm ntp ntpd ntpdate nul null number numbering numbers nvme nxdomain oauth
    obj object objectionable observation observed occupancy occurred occurrence oct octet
    octets odhcp6c odhcpd of off offer offering offline offset offsets often oidc ok old older
    oldest on once one ones ongoing online only oom op opaque opcode open opened opening
    openntpd openssh openssl opentelemetry openvpn openvpnx openwrt operation opkg opmode
    opnsense opt option options or order org originating os ospf ospfigp osversion otel other
    others otp out outbound outcome outgoing outliers outlook output outside outzone over
    overflow overhead overlap overlayfs overload override overrides oversize ovpn ovpnc ovpns
    ovs owe own owner owners p2p pa package packet packets pacman pad padding padn pair pairs
    pairwise pam panic param parameter parameters paramprob parse parser parsers partial
    partition parts party pass passed passphrase password past path pattern paused payload peak
    peer peername peers pem pending per percent perhaps permanent permission permit permitted
    pf pflog pfsense pgtables phase phone php phy physical physin physout pid pim pin ping
    pinned pinning pins pixel pkhash pkt pkts place placeholders plain planned platform
    playstation please plugin pm pmk pmkid pmksa pmtu po podman poe point pointer points policy
    policyid policyname policytype poll poluuid poly pon pool pop population port portal
    portion ports portscan pos position positive possible post postfix postgres potential power
    powered ppp pppd pppoe pptp preauth prec precedence prefix prefixlen presented preshared
    pressure prev prevention previous pri primary printable printer prints prio priority
    private privileges pro probably probe probing problem problems proc procd process processed
    processes processor procid product productive profile program project projects prometheus
    promiscuous propagated proper properties proposal proposed protection proto protocol
    provided proxmox proxy prune pseudo psh psk ptk ptr pts ptype pubkey public publickey
    publish put puts pv pvp pxe py python qemu qnap qsfp qsfpplus qty qualifier quality query
    queue queued quic quick quiet quota quote ra racoon radar radio radius radiusd radvd rai
    raise raised raises random range rank rate ratelimit raw rb rc rcvbuf rcvdbyte rcvdpkt rdr
    re reach reached read reader reading readonly reads ready real realm reason reassembly
    reassoc reassociated reassociation reauth reauthentication rebind reboot rebooted rebooting
    receive received receiveddrops receivederrors receivedkbytes receives receiving recent
    reconnect reconnected reconnecting record recovered recovery recv red redefined redirect
    redis reduce redundant references referer refresh refusal refusals refused regex region
    register registered registers regular reject rejected rekey rekeyed rekeying rel relative
    relay release released reliability reload reloaded reloading reloads remaining remembered
    remembers remote remove removed renew renewal renewed repeat repeated repeats replace
    replaced replay replication reply report reported reports req request requested
    requestmethod requests required res reserve reserved reset resolve resolved resource resp
    respond responder response rest restart restarted restarting restarts restored result
    resume resumed resyncs ret retransmits retries retry retrying return returned returns rev
    revision revocation revoked rfc right ring risk risky rj rmem roam roamed roaming rohc roku
    role rollback root rotate rotated rotation route routed router routeradv routes routing
    rpcd rpfilter rrset rrsig rsa rsn rss rssi rst rstp rsvp rsync rsyslog rsyslogd rt rtalert
    rto rtt rule ruleid rulename rules ruleset run running runs rvd rx sa sack sae safari said
    same saml sample sampler sampling samsung sasl save saved say sbin scale scan scanned sched
    schedule scheduled scheduler scope scoped score scp script scsi sctp sd sda sdid sdwan
    search sec second seconds secret secs section sector secure security seen seg segment
    select selected selection selector self semantics send sender senders sending sends sense
    sensor sent sentbyte sentpkt sep seq sequence serial serv served server servers servfail
    service services session sessionid sessions set setting settings setup several severe
    severity sf sfos sfp sfpplus sftp sfv sfvh sfw sh sha shape share shared sharing shell
    shelly shield shim shmem short shortened shost should show shown shut shutdown shutting
    sides sig sigint signal signature signed signs sigterm sigusr silent since single sinkhole
    sip site six size sizes skip skype sla slave slot slow smac smbd smp smtp smtpd snapshot
    snat sni snmpd snort sntdom so soa social sock socket soft softflowd software solicitation
    some sonos soon sophos source sources sourcetranslatedaddress space spaces spamd spare
    spawn speaker speaks spec speed spelled spelling spi spid spis splice spliced split spriv
    sproc spt squashfs src srcintf srcintfrole srcip srcmac srcnat srcport srcserver srczone
    srczonetype srp srv ss ssdp ssh sshd ssid ssl sslaction sslvpn sstp sta stable stack
    stacktrace stahtd stale stamp stamps stand standard standby start started starting starts
    startup state states static station statistics stats status stays stddev step still stop
    stopped stopping storage store stored stp str stream streaming strength strerror strict
    string strings strip strong strongswan structured su sub subclass subject subnet subscribe
    subscription subscriptions subsystem subtype succeeded success successful successfully such
    sudo suffix suid suite sum summary summed supervisor supplicant supported suricata
    surrogate suspended suspicious sv svr switch switched swp syn sync synced synchronized
    synchronous syncookies synology synproxy sys syslog syslogd system systemd systems
    sysupgrade syswrapper sz table tables tag tail tailscale take takes tap target task tasmota
    tax tb tc tcp tcpdump td team teams technique technology telegraf telemetry tells telnet
    temp temperature template templates temporary term terminal terminate terminated
    terminating test tests text than that the their them then there these they third this those
    thread threat three threshold throttled through throughput tick ticket tik time timed
    timeout timer times timestamp timesyncd timezone tkip tl tls tls1 tm tmp tmpfs to today
    token too took top topic topics topology tos total totals totp tra trace traceback track
    tracked tracker traditional traefik traffic trailing tran trandisp trans transaction
    transactionid transfer transfered transip transition transmit transmitteddrops
    transmittederrors transmittedkbytes transport transports tree tries trigger triggered true
    truenas truncated trust trusted try trying ts tstamp tstampreply ttl tty tun tunnel tuple
    turn tv twice two tx txt type typically tz uapsd ubifs ubiquiti ubnt ubuntu ubus ubusd uc
    uci ud udhcpc udm udmp udp udplite ue ufw uhttpd uid ulogd unable unassigned unassociated
    unauthorized unavailable unbound undef undeliverable under unexpected uni unifi unit units
    unkn unknown unlearned unlike unlink unlock unlocked unnamed unproductive unquoted
    unreachable unreachport unread unreadable unregister unregistered unrouted unsigned
    unsolicited unsupported unterminated until untrusted up update updated updates updating
    updown upgrade upgraded uplink upload upnp upper uptime urg urgent urgp url us usage usb
    usbcore use used user userauth username userportal userrules users uses usg using usr
    usually usw utc utf utilization utm utmaction utun uuid ux valid validate validation
    validity value values var vconnid vd vdom vendor verdict verified verify version versions
    very veth vhid via vid violation virbr virtual vlan vlanid vm vmbr vmware vmx vnet vnstatd
    voice volume vpn vproto vr vrfid vrrp vti vtnet vtun vy vyos waf wait waiting wall wan
    wants warning was watchdog watched way wazuh wb wdev wds web webadmin webex website well
    wep were wesp wevent wg what whatever when where whether which whichever while who whoever
    whole whose why wi wider width wifi win winbox window windows windows10 wins wire wired
    wireguard wireless with within without wl wlan wlp wlx word words work worker worst would
    wpa wpa2 wpapsk wps wrap write writes writing written wrong wrote wrt wscale wwan wwn wwp
    xbox xdr xe xfe xff xfs xg xgs xml xtp year yes yesterday yet yum zabbix zebra zero
    zerotier zigbee zone zones zoom zwave
    """.split()
)

#: Of these, the ones that are people's names too: known in small letters
#: and in capitals (``bond0``, ``PIM``), but not as ``Bond``.
WORDS_AND_NAMES = frozenset("bond case dot free job mark pam pim shelly wall".split())

#: What numbers of two to four digits usually follow: interfaces,
#: VLANs, algorithms, versions, tables and processes.
NUMBERED = frozenset(
    """
    ac aes android arcfour ath ax base be bond br bridge bss cab camellia chacha chain chan
    channel cl con conn core cpu dhcp disk docker eap ecdsa ed eno enp ens eth ether evp fd
    feth ffdhe fib fwbr fwln fwpr gcm ge gigabitethernet group hmac http ich id ieee if iface
    igb igc ike index intel interface ios ip ipsec ipv irq ix ixgbe ixl lagg lan line lo loop
    macvlan mbps md mhz mmcblk modp mtu mwan nat netmap node nvme ovpn ovpnc ovpns phase phy
    pid poly port ppp pppoe proto pts queue r radio rfc rsa rule ruleset rx sd seq session sfp
    sfpplus sha slot ssh sta table tap tcp team thread tls ttl tty tun tx udp ue unit utf utun
    v veth virbr vlan vmbr vmx vnet vpn vti vtnet wan wg wifi win windows wl wlan worker wwan x
    xg xgs zone
    """.split()
)

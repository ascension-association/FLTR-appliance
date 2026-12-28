## Network protection

FLTR's network protection steers a LAN's traffic through the Ramekin device with targeted ARP, blocks malware, and enforces family-friendly DNS. FLTR then applies its rules and time limits to the steered traffic. See [Network protection](../README.md#network-protection) in the README for when it starts and how it works with filtering.

### Usage

FLTR starts network protection for you, as `fltr network`, on a one-interface appliance next to the router, so there is nothing extra to install. Pass its options through FLTR's `-network-args`, for example in a device's `FLTR_ARGS`:

```sh
ramekin device set fltr --env 'FLTR_ARGS="-network-args=-targets=192.168.1.50,192.168.1.51 -refresh=6h"' --apply
```

`-network=on` starts it even where FLTR doesn't detect a one-interface appliance, and `-network=off` turns it off.

Before steering, network protection turns on IP forwarding and turns off ICMP redirects on its interface (`send_redirects`, for the interface and for `all`). Steered traffic leaves through the interface it arrived on, so the kernel would otherwise tell devices to send it straight to the router, past the filtering. It refuses to steer if either setting doesn't take effect.

### Example

```
# wait a few minutes after FLTR starts network protection, then from a steered client:
nslookup bad-example.com
```

### Options

Run `fltr network -help` to list all options and their defaults.

- `-i` LAN interface (default `eth0`)
- `-gw` user-defined IP or `auto` to use the current router's default gateway (default `auto`)
- `-steer` steer clients with targeted ARP (default `true`). In [bridge mode](../README.md#bridge-mode), FLTR passes `-steer=false`: the LAN's traffic already crosses the appliance, so only the DNS resolver and the nftables blocking run, and IP forwarding and ICMP redirects are left alone
- `-targets` comma-separated client IPs, or `all` to steer every host on the subnet (self and gateway excluded; default `all`). With `all`, hosts that join later are steered too: within seconds when they announce their address (as devices do when they join the network), and otherwise at the next `-rescan`
- `-rescan` with `-targets=all`, how often to ARP-scan the subnet for hosts that weren't noticed joining (default `10m`; `0` disables). A scan asks every address in about 2 seconds for a /24 (about 2 ms apart), and waits up to 1 second for late answers. Subnets larger than a /22 (1,022 addresses) aren't scanned: devices there are steered as they announce themselves, and FLTR reports `large_network` (see [the API](API.md#get-apiv1status)). At most 1,024 devices are steered
- `-exclude` comma-separated IPv4 or MAC addresses of devices never steered, such as Wi-Fi extenders and access points, another router, or another filtering device. Added to the app's list (`PUT /api/v1/steer-exclude`, read from `-settings-file`, which takes effect within seconds). Excluded devices aren't protected. A device found steering traffic itself (it claims the router's address while the router still answers) is left alone the same way, and reported as `steer_conflict`
- `-dns` listen address for the safe-search resolver (default `:53`; `""` disables)
- `-upstream` primary upstream DNS server (default `4.150.168.57`; `:53` assumed)
- `-upstream2` secondary/failover upstream DNS server (default `104.197.28.121`)
- `-blocklists` comma-separated blocklist URLs. Search engines that don't enforce safe search (HaGeZi No Safe Search) are blocked on top of these, always (default: OISD Big, or OISD Small when the app's **Block malware and trackers** is off, + OISD NSFW + HaGeZi Anti-Piracy + HaGeZi Gambling + HaGeZi NSFW + StevenBlack Fake News + HaGeZi Native Trackers + HaGeZi Pop-Up Ads + HaGeZi Fake + HaGeZi Threat Intelligence Medium + CERT Polska + Echap Stalkerware + ShadowWhisperer Gambling/Malware/Remote/Risk/Scam/Shock/Typo)
  - Test sites, to check that blocking works, are blocked as their category whenever a list of that category is loaded, and reported like any site on it: [exampleadultsite.com](http://exampleadultsite.com) (`Adult content`), [examplemalwaredomain.com](http://examplemalwaredomain.com), [examplebotnetdomain.com](http://examplebotnetdomain.com) and [malware.wicar.org](http://malware.wicar.org) (`Malware`), and [internetbadguys.com](http://internetbadguys.com) (`Phishing`). From FLTR 0.4.4; before, they were always blocked as `Custom`.
  - FLTR's own test page, [test.fltr.us](https://test.fltr.us), is always blocked, whatever the lists and allowlists, and reported as `FLTR test page`. When it does load, it says how to fix protection. The app's **Open test page** opens it. From FLTR 0.6.15.
- `-block` comma-separated domains to always sinkhole (adds to built-in defaults)
- `-allowlists` comma-separated allowlist URLs, same formats as `-blocklists` (default: ShadowWhisperer Whitelist + BadBlock captive/certs/time/push/safe-browsing/captcha whitelists; `none` disables)
- `-allow` comma-separated domains to never sinkhole (allowlist; adds to built-in defaults)
- `-allow-ips` comma-separated IPs never blocked by the IP range lists (adds to built-in defaults: the OpenDNS FamilyShield, Yandex DNS Family, UltraDNS Public Family Secure, AdGuard DNS Family Protection, DNS for Family, Control D Family Friendly, Safe Surfer, and CleanBrowsing Family filter resolvers)
- `-block-nft` install nftables named sets + forward-path drop rule
- `-block-ips` comma-separated IPs to seed into the block sets (implies `-block-nft`)
- `-ip-blocklists` CIDR range blocklist URLs, gz ok (default: DoH + malicious-source lists; `none` disables). Meta's own networks are never blocked by these lists, which sometimes pick up its servers; rules that block its apps still work
- `-block-countries` block forwarded traffic to IP ranges of the [full/partial U.S. entry-suspension countries](https://www.congress.gov/crs-product/IN12631) (default on; `-block-countries=false` disables; uses nftables)
- `-ipv6` `auto` (default): allow IPv6 in bridge mode (`-steer=false`), where it crosses the appliance and is filtered like IPv4, and block it when steering, where it would go around the appliance; `true` or `false` to force. When allowed, the DoH and VPN IPv6 range lists are added, and every blocked IPv4 address and range is also blocked inside the NAT64 prefix `64:ff9b::/96`, where IPv6-only devices reach IPv4 servers
- `-steer6` when steering (one cable), steer IPv6 through the appliance too (on by default; `-steer6=false` turns it off, and so does `-ipv6=false`): it advertises itself as the devices' preferred IPv6 router (high preference, no prefixes, 10-minute lifetime, withdrawn when it stops), drops the ICMPv6 redirects Linux would send, and masquerades forwarded IPv6 so replies come back through it. Devices then can't take incoming IPv6 connections, even through a port opened on the router
  - Most home routers hand out their own address as the IPv6 DNS server, and that address is on the home network, so devices would send lookups straight to it. With `-steer6` and `-redirect-dns`, the appliance takes over the router's on-link DNS addresses: it tells devices they're at its MAC address (unsolicited neighbor advertisements every 5 seconds, and answers to devices' neighbor solicitations), so lookups reach its resolver. It never answers a duplicate address check, so the router keeps its addresses, and it gives them back when it stops. So that devices rarely need to look the address up themselves (the router would answer first, and the lookup they queued meanwhile would go to it), the appliance also seeds their neighbor caches every 5 seconds: it sends each device it knows of a neighbor solicitation from the router's address, carrying the appliance's MAC address, which devices take in. Only a device that forgot the address and looks it up before the next seeding still asks. When the router advertises itself with high preference too, competing with the appliance's advertisements, the appliance takes over the router's own link-local address the same way, so devices reach the appliance whichever router they pick
- `-settings-file` fltr's settings file (fltr passes it), for the app's settings network protection applies while it runs: IPv6 is blocked on the home network unless `allow_ipv6` is set, which turning off the app's Block IPv6 switch does (blocking rejects forwarded IPv6, TCP with a reset, the rest with "administratively prohibited", and answers no AAAA records), reread when the file changes
- `-steer6-exempt` with `-steer6`, comma-separated MAC addresses of devices left out of the masquerading, such as a NAS or a game console: their incoming IPv6 connections work, but their own outgoing TCP over IPv6 isn't filtered (QUIC still is)
- `-ech` allow TLS 1.3 Encrypted Client Hello (blocked by default)
- `-block-encrypted-dns` block DoT/DoQ + known DoH endpoints + Tor relay ports 9001/9030 (default on; uses nftables)
- `-block-vpn` block VPNs: WireGuard handshakes on any UDP port, default VPN / mesh protocol ports, VPN provider and tool domains, the servers Opera's built-in VPN and Opera Mini's data saving fetch pages through (Opera Mini's from FLTR 0.6.11, and by Opera's address ranges from FLTR 0.6.13, since Opera Mini remembers their addresses), and commercial VPN server IP ranges (default on; `-block-vpn=false` disables; uses nftables)
- `-anon-list` with `-block-vpn`, a large IPv4 list of anonymous proxies and VPN servers checked against devices' connections instead of loaded into nftables (default: [FireHOL Anonymous](https://iplists.firehol.org/?ipset=firehol_anonymous); `none` disables); see [Anonymous Proxies](#anonymous-proxies)
- `-redirect-dns` transparently redirect clients' port-53 DNS to this resolver (default on; needs resolver on :53)
- `-refresh` how often to re-fetch domain + IP blocklists (default `12h`; `0` disables)
- `-allow-file` JSON file of domains a parent allowed for some devices, reread when it changes (fltr passes `/data/api/allows.json`; see [FLTR's page](../README.md#fltrs-page))
- `-local-name` answer these comma-separated names (e.g. `my.fltr.us,fltr.home,fltr.internal,fltr.local`) with the interface's address (fltr passes its `-page-name`)
- `-check` comma-separated domains or IPs to look up: reports whether each is blocked and which list(s) include it, then exits without steering (see below)

### Checking a Domain or IP

Run with `-check` to see whether something is blocked and why. It fetches the same lists the appliance would load under the other flags given, so pass the same flags as your deployment:

On your workstation, with the binary from `make`:

```
$ bin/fltr-amd64 network -check metrics.icloud.com,2.144.0.1,github.com
metrics.icloud.com: BLOCKED (DNS sinkhole)
    https://big.oisd.nl/ (metrics.icloud.com)
    https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.apple-onlydomains.txt (metrics.icloud.com)
2.144.0.1: BLOCKED (IP)
    https://www.ipdeny.com/ipblocks/data/aggregated/ir-aggregated.zone (2.144.0.0/14)
github.com: not blocked by DNS
  resolves to 140.82.114.3: not blocked by IP
```

The app asks the running appliance the same about a site, with _Check a site_ in its Settings (from FLTR 0.6.20; see [the API](API.md#get-apiv1checkdomain)).

The entry in parentheses is what matched: the listed (parent) domain or the containing IP range. Domains that aren't sinkholed are also resolved with the local resolver and each address is checked against the IP lists. Allowlist overrides, safe-search rewrites, reserved ranges, and dropped IPv6 are reported too.

### Anonymous Proxies

[FireHOL Anonymous](https://iplists.firehol.org/?ipset=firehol_anonymous) lists some 3.6 million addresses of open proxies, VPN servers and Tor exits, almost all single addresses: as nftables interval sets it slowed the appliance down. Network protection keeps it in memory instead (about 15 MB, a lookup well under a microsecond) and, once a minute, checks the connections in the conntrack table against it. A server on the list is blocked (added to `blocked_v4`, so it's refused from then on) when false positives are unlikely:

- no device got its address from a DNS lookup through FLTR in the last 24 hours: apps reach their servers by name, while VPN apps often connect by address (their names are on the domain lists, so lookups for them fail); and
- the connection carried real traffic: 1 MB, or it lasted from one check to the next (so a connection is caught within one to two minutes).

The list's cloud addresses change hands (about one AWS address in 160 is on it), so the first rule keeps a game or app server that took over such an address from being blocked. A block is lifted when a device later gets the address from a DNS lookup, when the list no longer has it (refreshed with the others), or when network protection restarts; the device then trips it again if it's still at it. At most 4096 servers are blocked at once: past that, a new block lets go of the one no device has tried for longest, so new servers are always blocked. Each block is logged (`GET /blocks`, class "Anonymous proxy", list "FireHOL Anonymous", category "VPNs & proxies") and tells the parent at once (a `bypass_attempt` event). The appliance's own connections and `-allow-ips` are never blocked.

### Safe-Search

| Site                                                     | Answer                     |
| -------------------------------------------------------- | -------------------------- |
| google.com / www.google.<tld>                            | forcesafesearch.google.com |
| youtube.com, m./www.youtube.com, youtube*.googleapis.com | restrict.youtube.com       |
| bing.com / www.bing.com                                  | strict.bing.com            |
| duckduckgo.com                                           | safe.duckduckgo.com        |

### Allowlist

- [BadBlock Whitelists](https://github.com/celenityy/BadBlock/tree/pages/abp) - captive portal, certificate, time, push notification, safe browsing, and captcha domains
- [ShadowWhisperer Whitelist](https://github.com/ShadowWhisperer/BlockLists/blob/master/Whitelists/Whitelist)

### Automatic Refresh

Many of these lists update daily. The appliance re-fetches both layers on an interval (default every `12h`, `-refresh 0` to disable):

- the domain lists are reloaded into a fresh set and swapped in atomically, so the resolver never sees a half-built list
- the CIDR ranges are diffed against what is currently loaded and only the changed entries are added/removed in `cidr_v4`/`cidr_v6` (the drop rules are left untouched)
- an unchanged list does no netlink work at all
- if any list fails to download, or is cut off part way, during a refresh, it's logged and the domain lists (or the IP ranges) stay as they were until the next refresh, so a failed download never drops a list's blocks; until every list has loaded in full once, what did load is used, and if no IP list loaded at startup, the first refresh that loads any sets the IP ranges up

### Additional Security

- Cloudflare Oblivious DoH (ODOH) blocked by default
- Firefox DoH blocked by default
- various Tor elements blocked

### Credits & Thanks

- [FireHOL](https://iplists.firehol.org/)
  - [level1](https://iplists.firehol.org/?ipset=firehol_level1)
    - [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/): blocks botnet C&C servers
    - [SANS Internet Storm Center (dshield)](https://dshield.org/): blocks emerging cyber threats
    - [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/): blocks networks used by professional spam or cyber-crime operations, and used for dissemination of malware, trojan downloaders, botnet controllers, or other kinds of malicious activity
  - [level2](https://iplists.firehol.org/?ipset=firehol_level2)
    - [blocklist.de](https://www.blocklist.de/en/): blocks hackers actively attempting fraud/abuse
    - [GreenSnow](https://greensnow.co/): blocks hackers actively attempting fraud/abuse
  - [dm_tor](https://iplists.firehol.org/?ipset=dm_tor) ([dan.me.uk](https://www.dan.me.uk/tornodes)): blocks Tor relays
  - [et_tor](https://iplists.firehol.org/?ipset=et_tor) ([Emerging Threats](https://rules.emergingthreats.net/)): blocks Tor relays
  - [iblocklist_onion_router](https://iplists.firehol.org/?ipset=iblocklist_onion_router) ([I-Blocklist](https://www.iblocklist.com/)): blocks Tor relays
  - [firehol_anonymous](https://iplists.firehol.org/?ipset=firehol_anonymous): finds and blocks anonymous proxies and VPN servers devices connect to (see [Anonymous Proxies](#anonymous-proxies)), from
    - [DroneBL](https://dronebl.org/): open proxies and other anonymizers
    - IP2Location IP2Proxy LITE: FLTR uses the IP2Proxy LITE database for [proxy and VPN detection](https://www.ip2location.com) ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/))
    - FireHOL's proxy lists
  - [socks_proxy_30d](https://iplists.firehol.org/?ipset=socks_proxy_30d) ([Free Proxy List](https://www.socks-proxy.net/)): blocks open SOCKS proxies of the last 30 days
  - [sslproxies_30d](https://iplists.firehol.org/?ipset=sslproxies_30d) ([SSLProxies](https://www.sslproxies.org/)): blocks open SSL proxies of the last 30 days
  - [tor_exits_30d](https://iplists.firehol.org/?ipset=tor_exits_30d) ([Tor Project](https://check.torproject.org/)): blocks Tor exit relays of the last 30 days
- [CERT Polska](https://cert.pl/en/warning-list/): blocks phishing domains checked by Poland's national CERT
- [Echap](https://github.com/AssoEchap/stalkerware-indicators): blocks the servers stalkerware apps report to. This includes commercial monitoring apps such as mSpy and FlexiSPY
- [HaGeZi](https://github.com/hagezi/dns-blocklists): blocks piracy sites, gambling sites, porn, native device/app/OS trackers, pop-up ads, scam/fake stores, search engines without safe search, malware, phishing and command-and-control domains from threat-intelligence feeds, encrypted DNS, VPN, Tor, and proxy bypass domains
- [I-Blocklist](https://www.iblocklist.com/list?list=dufcxgnbjsdwmwctgfuj): blocks people who have shared child pornography in the P2P community
- [ipdeny](https://www.ipdeny.com/): provides geo data
- [oisd](https://oisd.nl/): blocks ads, malware, and porn (OISD Big by default, OISD Small when the app asks for it)
- [Safe Surfer](https://safesurfer.io): provides family-friendly upstream DNS filtering
- [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists): blocks gambling, malware, phishing, remote-control tools, risky hosts, scams, gore, typosquatting, VPN, and proxy domains
- [StevenBlack](https://github.com/StevenBlack/hosts): blocks fake news sites
- [X4BNet](https://github.com/X4BNet/lists_vpn): blocks VPNs

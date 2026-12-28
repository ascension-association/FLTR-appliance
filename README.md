# FLTR-appliance

A powerful internet protection and screentime management appliance that's easy to use!

FLTR uses [nDPI](https://github.com/ntop/nDPI) to identify traffic. A source
can be matched by any of the following:

- **IP address or prefix**, such as `192.168.1.23` or `192.168.1.0/28`
- **MAC address**, such as `aa:bb:cc:dd:ee:ff`
- **JA4 client fingerprint**, such as `t13d1516h2_8daaf6152771_02713d6af862`.
  Patterns can use `*`, for example `t13d*_8daaf6152771_*`.

By default everything a person does online counts toward their screen time, websites too, except calls. A parent can leave out more kinds of apps, such as messaging or music. FLTR can also block anything nDPI detects, such as just Instagram or TikTok, or whole categories like social networks. See [Choosing what to block](#choosing-what-to-block).

Sources can also get a **daily allowance**, for example 2 hours of screentime per
day, measured in active minutes and shared by a user's devices. See
[Daily allowances](#daily-allowances).

FLTR also provides **network protection**: safe-search DNS and malware, VPN
and country blocking. On an appliance with one network interface next to your
existing router, it steers the LAN's traffic through the appliance, so FLTR can
filter it. See [Network protection](#network-protection).

**Important:** FLTR is a _network packet inspection appliance_, not a _router_ —
it requires a separate, pre-existing router device on your network to function. In the
United States, this is an important distinction as explained in
[Section 2 of The Secure Networks Act](https://www.fcc.gov/supplychain/coveredlist).

## Quick start

You need a Linux workstation with Go, [Apptainer](https://apptainer.org),
`syft`, `grype` and the `ramekin` CLI, as in Ramekin's
[Quick start](https://github.com/ascension-association/ramekin/wiki/Quick-start).
The image build needs nothing else: zig, autotools and Go for the build all
come from its build stage.

1. Set `platform` in `ramekin.yaml`: `linux/arm64` (the default) for the
   R76S, Q6A or a Raspberry Pi, or `linux/amd64` for a PC. To publish to a
   fleet, also set `releases.github`.
2. Create your keys and build:

   ```sh
   ramekin keys generate
   ramekin build
   ```

   The build cross-compiles nDPI and FLTR for the device and scans the image
   for CVEs. The first build takes a few minutes; later ones reuse
   `build/cache` and take about a minute.

3. Set up a device as the Ramekin Quick start describes. Give it FLTR's
   health check, so that a release only counts as healthy once it is actually
   filtering:

   ```sh
   ramekin device init fltr --no-updates --health-exec "fltr health"   # a development device
   ramekin device set fltr --health-exec "fltr health" --apply         # or an existing one
   ```

4. Push the image, then tell FLTR what to block:

   ```sh
   ramekin push fltr
   ramekin device set fltr --env 'TZ=America/Denver' \
     --env 'FLTR_RULES=mac aa:bb:cc:dd:ee:01 user=alice allow=2h; ip 192.168.1.0/28' --apply
   ramekin logs fltr
   ```

   The log starts with the QR code that pairs the companion app (see
   [App API](#app-api)), then shows the mode FLTR runs in and each blocked
   connection.

To ship to a fleet, use `ramekin publish` and `ramekin promote` as for any
Ramekin app. First set `version` in [version.go](version.go) to the version
you'll publish (the app shows it, and ramekin doesn't pass it into the
build), then run `ramekin build`: `ramekin publish` ships the last build in
build/fltr.sif as it is, without building. A release that fails `fltr health` (for example, because the
kernel can't run it in queue mode) is rolled back on its own.

## Configuring FLTR

Ramekin devices have no shell, so FLTR takes its configuration from places
you can change without one. Rules are checked in this order, and the first
rule that matches a source applies:

1. **The companion app**, through the [App API](#app-api). Its changes are kept
   in `/data/api/settings.json` on the device.
2. **Flags** `-ip`, `-mac` and `-ja4`, if you pass any (see `FLTR_ARGS` below).
3. **`FLTR_RULES`**, a device's own rules, in the rules-file syntax below
   with `;` between rules:

   ```sh
   ramekin device set fltr --env 'FLTR_RULES=mac aa:bb:cc:dd:ee:01 user=alice allow=2h; ip 192.168.1.23 user=alice' --apply
   ```

4. **[`rules.txt`](rules.txt)** in this repository, which the image installs
   as `/etc/fltr/rules.txt`. Use it for rules every device should get; they
   change with a new release.

The rules syntax, in `rules.txt` and `FLTR_RULES`:

```
# <ip|mac|ja4> <value> [user=NAME] [allow=DURATION]
mac aa:bb:cc:dd:ee:01 user=alice allow=2h   # Alice's phone
ip  192.168.1.23      user=alice            # Alice's laptop: shares her 2h
mac aa:bb:cc:dd:ee:02 user=bob   allow=1h   # Bob's tablet
ip  192.168.1.0/28                          # kids' VLAN: always blocked
ja4 t13d1516h2_8daaf6152771_*               # a smart TV app: always blocked
```

Put more specific rules (single devices) before broader ones (subnets).

Any other [flag](#flags) goes in **`FLTR_ARGS`**, which FLTR parses after the
image's own flags, so it overrides them. Quote a value that contains spaces:

```sh
ramekin device set fltr --env 'FLTR_ARGS=-fail-open -protocols=YouTube,YouTubeUpload,YouTubeKids,TikTok "-network-args=-targets=192.168.1.50,192.168.1.51"' --apply
```

Set the timezone for [daily allowances](#daily-allowances) with
`--env TZ=America/Denver`; the timezone database is built into FLTR. (The
`-timezone` flag works too.) `ramekin device set fltr` with no flags shows a
device's current settings.

`--env` changes reach the device with `--apply` (or the next
`ramekin device update`).

### What the image runs

[`fltr.def`](fltr.def) runs FLTR as:

```sh
fltr -rules=/etc/fltr/rules.txt -labels=/etc/fltr/labels.txt \
     -state=/data/state.json -block-log=/data/blocks.jsonl \
     -api-dir=/data/api -log-pairing=always
```

`/data` is the per-device directory Ramekin keeps across updates and
rollbacks, so allowance use, the block log and the app's settings and pairing
survive a new release.

## How it works

1. FLTR installs its own nftables table, `inet gk_fltr`. The table has one
   forward chain at priority -10. Other tables are left alone. Ramekin runs
   the container in the host's network namespace with full privileges, so
   the table filters the device's forwarded traffic just as a native program
   would.
2. The chain hands the first ~32 packets of each forwarded connection to FLTR.
   It uses the `ct packets` and `ct direction` expressions. This happens in one
   of two modes:
   - **Queue (inline)**: the packets are held in **NFQUEUE** until FLTR
     decides. The packet that identifies YouTube, such as the TLS ClientHello
     or QUIC Initial, is dropped, so nothing from a blocked connection reaches
     the server. Once a connection is allowed, it goes into an allow set, and
     its remaining packets skip the queue. Needs `CONFIG_NFT_QUEUE`.
   - **Log (passive)**: copies of the packets go to FLTR over **NFLOG**,
     and the packets themselves pass immediately. The block lands right behind
     the packet that identified YouTube, so that one packet (usually the
     ClientHello) still reaches the server. Needs
     `CONFIG_NETFILTER_NETLINK_LOG`.

   `-mode=auto` (the default) uses queue mode. It falls back to log mode only
   with `-fail-open`, because log mode cannot fail closed (see below).

3. FLTR feeds those packets to nDPI. This step identifies YouTube from the
   TLS/QUIC SNI or the HTTP host, and computes the client's JA4 fingerprint.
   The client's MAC address comes from the packet's link-layer header, or from
   `/proc/net/arp` if the header is missing.
4. Suppose a flow is YouTube (`YouTube`, `YouTubeUpload` or `YouTubeKids`) and
   its source matches a rule. FLTR then adds the flow's 5-tuple to an
   nftables set that has a timeout.
5. After that, the chain rejects every packet of the flow in the kernel. It
   sends a TCP RST for TCP and an ICMP admin-prohibited message for QUIC.
   FLTR also tells the client right away, so the connection fails at once
   instead of hanging:
   - for TCP, a RST built from the client's own ACK number
   - for QUIC, an ICMP port unreachable that quotes the client's Initial
     packet. On the connected UDP sockets that browsers use for QUIC, this
     becomes an immediate `ECONNREFUSED`. The browser then falls back to TCP,
     which is blocked as well.

Blocking is decided per connection, so other Google services on the same server
IPs keep working.

### Failing closed (default) or open

By default FLTR **fails closed**. If it crashes or hangs, its queue rules
stay installed with no one listening. If it falls behind until the queue
fills, or cannot track a new flow, the packets are dropped instead of passing
unfiltered. Already-established connections keep working, but new connections
stall until FLTR is back. Ramekin restarts a container that exits (after 2
seconds by default), and the restarted FLTR takes over the leftover rules.
Stopping FLTR on purpose (SIGTERM, which Ramekin sends when it stops or
updates the container) removes its table and restores normal traffic.

With `-fail-open`, the queue rules use `bypass` and the queue is opened in
fail-open mode, so traffic passes unfiltered while FLTR is down or
overloaded.

Log mode only sees copies of packets, so it always fails open. FLTR warns
about this when started with `-mode=log`, and without `-fail-open`,
`-mode=auto` refuses to start rather than fall back to it.

### Factory reset

On the NanoPi R76S, the RST button resets FLTR to factory settings:

1. Unplug the power.
2. Press and hold the **RST** button.
3. Keep holding it while you plug the power back in.
4. Let go when the red **SYS** light goes out for 4 seconds (about 15
   seconds after plugging in).

FLTR then forgets every paired app, its people, rules, names and allowed
sites (`/data/api`), the allowance use (`/data/state.json`) and the block
log, and starts as a new appliance. The first app to tap **Find my FLTR appliance**
within 72 hours pairs with it.

If the reset can't remove everything (a failing storage card, say), FLTR keeps filtering but leaves the app API off, so no app that was paired before can connect; the log says so. Restart the appliance, or hold RST again, to try again. A reset the app asked for is tried again at every start until it finishes.

Before that, SYS is on steadily for a moment at power-on, blinks slowly
while the appliance starts, then blinks quickly for 5 seconds once FLTR sees the
button: quick blinking means "keep holding". It is off for 4 seconds while
FLTR resets, then blinks slowly again. The reset happens as soon as the
4 seconds start, so letting go any time after SYS goes dark is fine.
Letting go while it is still blinking cancels the reset, and pressing RST
while the appliance is running does nothing. FLTR only checks the button as it
starts, so a long press can't be an accident. The reset leaves alone the
appliance's Ramekin identity and updates, and the settings given with `ramekin
device set` (`FLTR_ARGS`, `FLTR_RULES`, `TZ`); `ramekin device release`
resets those. `GET /api/v1/status` reports the last reset as `last_reset`.
`-reset-button=false` turns the button off.

The app can do the same reset, for an appliance sold or given away: **Forget this appliance**, then **Reset for a new owner** (FLTR 0.4.1 or later; see `POST /api/v1/reset` in [docs/API.md](docs/API.md)). FLTR restarts to do it, and the same is wiped and kept as with the button.

FLTR logs `reset: RST button held at start` when it sees the button. The
reset happens before the appliance has set its clock after the power cut, so
`last_reset` appears once the clock is set, with the time of the reset.

The power LED is driven through Ramekin: firmware with ramekind v0.3.15 or
later (r76s firmware 1.0.18 or later) lets apps light the board's LEDs, so
it needs no setting. On older firmware, the reset works without the LED,
unless the appliance has the board's LEDs bound writable into the container:

```sh
ramekin device set fltr \
  --bind /sys/devices/platform/gpio-leds/leds:/sys/devices/platform/gpio-leds/leds \
  --apply
```

Only set that bind on R76S appliances: Ramekin won't start the app if the path
doesn't exist on the board. FLTR logs which way it lights the LED
(`reset: showing progress on LED red:power (Ramekin agent)`).

### Health check

`fltr health` exits 0 once FLTR has installed its table and is filtering,
and fails otherwise. With `--health-exec "fltr health"`, Ramekin only commits
a new release once that holds, and rolls back one that never gets there. It
reads a marker FLTR writes to `/run/fltr/ready`, which lives on the
container's own tmpfs, so a table left behind by a crashed run doesn't count.

It also fails when FLTR is running but stuck, which would otherwise cut the home off the internet (failing closed) or leave it unprotected (failing open) until someone noticed. FLTR's main loop writes `/run/fltr/alive` every second, and `fltr health` fails when:

- the main loop hasn't written it for 20 seconds;
- the packet engine has been on one packet for more than 10 seconds;
- a queue (in queue mode) has 2048 or more packets waiting;
- network protection's resolver, while it's protecting, doesn't answer one of FLTR's own names (`-page-name`), which it answers itself, so an internet outage doesn't count.

From Ramekin 0.4.4 the device runs the check every 30 seconds while FLTR runs and restarts FLTR after 3 failures in a row. If restarting doesn't help, for example because a driver is stuck, it can reboot the appliance, at most once an hour:

```sh
ramekin device set fltr --health-exec "fltr health" --health-reboot-after 3 --apply
```

### Kernel requirements

All of these must be built in (`=y`): `NF_TABLES_INET`, `NFT_CT`,
`NFT_REJECT_INET`, `NF_CONNTRACK`, and at least one of the following:

- `NFT_QUEUE` and `NETFILTER_NETLINK_QUEUE`, for queue mode
- `NETFILTER_NETLINK_LOG` and `NFT_LOG`, for log mode

[Bridge mode](#bridge-mode) also needs `BRIDGE` and `BRIDGE_NETFILTER`.

The NanoPi R76S kernel
([kernel.r76s](https://github.com/ascension-association/kernel.r76s)) and
[kernel.q6a](https://github.com/ascension-association/kernel.q6a), for the
Radxa Dragon Q6A, support both modes, so FLTR runs inline and fails closed
there. The stock gokrazy kernels support log mode only, so they need
`FLTR_ARGS=-mode=log` (or `-fail-open`).

### QUIC

QUIC is handled like TCP. nDPI decrypts the QUIC Initial packets (their keys
are public, derived from the connection ID) and reads the SNI and JA4
fingerprint from the ClientHello. This works even when the ClientHello spans
several Initial packets, as it does with the post-quantum key shares that
current browsers send. QUIC JA4 fingerprints start with `q`, for example
`q13d0313h3_55b375c5d22e_4156cdf64688`, while TLS-over-TCP ones start with `t`.
A JA4 rule therefore matches only one transport unless you use a wildcard
such as `*_55b375c5d22e_*`.

## Logs and the block log

FLTR logs to stdout, which `ramekin logs fltr` shows (`-f` to follow). At
startup it logs which mode it runs in, for example
`fltr running in queue (inline) mode`. If queue mode was unavailable, it also
logs why it fell back. Each blocked flow is logged like this:

```
BLOCK tcp 192.168.1.10:49020 -> 142.250.1.1:443 TLS.YouTube mac=02:00:00:00:00:10 host=www.youtube.com ja4=t13d1516h2_8daaf6152771_02713d6af862 rule=ip:192.168.1.0/28
```

FLTR also logs the appliance's network ports: each port's link at startup and whenever it changes (for example `link eth0: up at 1000 Mb/s full duplex`, with a note to check the cable when a port links below gigabit or at half duplex), and once a minute any packets a port or the kernel lost, by cause (for example `link eth0: in the last 1m0s, packets 37 missed (receive buffers full)`). A port that links slowly or drops bursts of packets slows downloads through the appliance, most of all from distant servers.

FLTR also appends each blocked flow to `/data/blocks.jsonl` as one JSON
object per line (JSON Lines), which the companion app reads through the API:

```json
{
  "time": "2026-10-12T22:19:17.702995018Z",
  "proto": "tcp",
  "client": "192.168.1.10",
  "client_port": 35338,
  "server": "142.250.1.1",
  "server_port": 443,
  "mac": "02:00:00:00:00:10",
  "class": "TLS.YouTube",
  "host": "www.youtube.com",
  "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
  "rule": { "type": "ip", "value": "192.168.1.0/28" },
  "mode": "queue"
}
```

`time` is in UTC. `mac`, `host` and `ja4` are left out when unknown, and so is
`client_label` when [no label](#naming-fingerprints) matches. `rule`
is the rule that matched. `reason` is `rule` (blocked outright),
`allowance_exhausted` or `paused` (from the app).

[Network protection](#network-protection)'s DNS blocks go there too, with
`reason` `blocklist` and the list that has the domain, by name and category,
so the app can say why a site didn't load:

```json
{
  "time": "2026-10-12T22:20:05Z",
  "proto": "dns",
  "client": "192.168.1.10",
  "client_port": 0,
  "server": "",
  "server_port": 53,
  "mac": "02:00:00:00:00:10",
  "class": "DNS",
  "host": "www.bet365.com",
  "user": "alice",
  "reason": "blocklist",
  "list": "HaGeZi Gambling",
  "category": "Gambling",
  "entry": "bet365.com"
}
```

A device's blocks for one listed domain are logged once every 10 minutes,
and lists that block all day in the background (ads, trackers, device
telemetry, pop-up ads) aren't logged. See [the API](docs/API.md#get-apiv1blocks).

When the file would exceed
`-block-log-max-size` (10 MiB by default), it is renamed to
`blocks.jsonl.1`, replacing any older one, and a new file is started. This
bounds the space it uses to about twice that size. Only blocks are logged;
use `FLTR_ARGS=-v` to see every classified flow in the regular log.

## Daily allowances

A rule with `user=NAME` and `allow=DURATION` (at most `24h`) gives a person that much time online each day. Everything counts, websites, schoolwork and email included, except calls and any other category or app a parent leaves off the protocol list (see [Choosing what to block](#choosing-what-to-block)). Once a user's time is up they get no internet at all until the reset, not even for what doesn't count:

- **Users.** Rules with the same `user=NAME` share one allowance, so a user
  can have several devices, identified by IP or MAC. A user's allowance is set
  with `allow=` on any of their rules (if it is set more than once, the values
  must agree). A rule with `allow=` but no user has an allowance of its own, only for
  the protocol list: other traffic neither counts nor stops.
  `-allowance=DURATION` sets the allowance of rules and users that have no
  `allow=`. The default is 0, which means always blocked (for a user, no internet at all).
- **Days of the week.** In the app, a user's allowance can differ by day, such as two hours on weekdays and three at the weekend, and so can their bedtime, night by night (`allowance_days` and bedtime `days` in [docs/API.md](docs/API.md)). The day follows the daily reset.
- **Active minutes.** Only time spent actually using the internet counts. Every minute (`-usage-interval`) in which a user's devices moved at least 64 KiB is charged as one minute, by the kernel's byte counters for each connection. Video playback moves megabytes per minute. A paused video or an idle background tab only sends keepalives, so it isn't charged. A user on two devices at once is charged once per minute, not twice.
- **What doesn't count.** Calls at first, and any category or app a parent unticks in the app: video sites, social media, streaming, video, games, messaging, calls, music, shopping, AI chatbots, kids' apps, downloads, VPNs and crypto can each be left out, and nothing else can. Background services, such as updates, push notifications, photo backups and Wi-Fi calling, don't count either. FLTR tells apps apart by connection, so an app left out can still use a minute when it opens an ordinary site as well.
- **All activity.** FLTR also adds up each user's time with any activity, including the categories left out, and up to 5 quiet minutes between two active ones, since reading a long page moves next to nothing. The app shows it when it's more than the time that counts. Nothing is cut off by it.
- **Running out.** When a user's time is used up, FLTR blocks their open metered connections, which then end immediately (TCP connections are reset; QUIC connections get an ICMP error), and within a minute their devices get no internet at all until the reset, as at bedtime. A connection blocked this way stays blocked until the reset, or until a parent gives extra time, even if it lasts. FLTR's page and DNS still answer, so they can ask for more time. Extra time from a parent brings the internet back at once. The blocks are written to the block log with `"reason":"allowance_exhausted"`; devices that keep trying are logged with `"class":"Internet"` at most every 15 minutes. A try is a device looking up a few sites, not one checking in by itself (connection and time checks, push notifications, updates, sync), so a phone in a drawer doesn't fill the log; see `GET /blocks` in [docs/API.md](docs/API.md). Pausing a user (`PUT /users/{name}/pause`) cuts them off the same way, with `"reason":"paused"`.
- **Daily reset.** Allowances reset at `-reset-time` (default `00:00`) in
  the device's timezone. It is UTC unless you set `TZ` (or `-timezone`), for
  example `--env TZ=America/Denver`.
- **Persistence.** FLTR keeps each user's use for the day, and the
  connections it is metering, in `/data/state.json`. A restart or a new
  release doesn't reset anyone's time, and connections metered before the
  restart keep being counted.

The log shows metered connections and how much time is left:

```
METER tcp 192.168.1.10:55590 -> 142.250.1.1:443 TLS.YouTube mac=aa:bb:cc:dd:ee:01 host=www.youtube.com ... rule=mac:aa:bb:cc:dd:ee:01 user=alice allowance=2h left=1h12m
allowance alice: 2h used up; no internet until Tue 00:00 MDT
```

With `-v`, FLTR also logs each minute charged.

The accuracy is one usage interval. The interval in which a connection starts
is charged in full, so someone may get up to a minute less than the full
allowance. If you lower an allowance below what a user has already used, or
remove it, their open metered connections are cut at the next usage interval.

## App API

FLTR serves an HTTPS JSON API on port 8443 that a companion app (the gk-fltr
app) uses to show each user's time and to change allowances, devices, extra
time and pauses. `FLTR_ARGS=-api=off` turns it off. The app's changes go to
`/data/api/settings.json`, take effect at once, and take precedence over the
other rules.

On first start FLTR creates a token and a self-signed certificate in
`/data/api`. It logs the QR code that the app scans to pair at every start,
as soon as the device has a home network address, so `ramekin logs fltr`
shows it (`ramekin restart fltr` shows it again). Anyone who has the QR code
can control FLTR, so keep it private. Reading a device's log takes its
Ramekin credentials, which already allow replacing its software; to keep the
QR code out of the log after pairing, set `FLTR_ARGS=-log-pairing=never`.

Setting up doesn't need the log at all: until an app has paired, the app's **Find my FLTR appliance** button finds FLTR on the home Wi-Fi and pairs without the QR code. After the first app pairs (either way), this stops, and only a new token (from `-unpair` or a [factory reset](#factory-reset)) opens it again. During setup, any device on the home network could pair first. If that worries you, set `-auto-pair=false`.

If no app pairs within 72 hours of setup, this closes too (`-auto-pair-window`), so an appliance plugged in only for network protection doesn't stay open for the first device on the home network to take over months later. The 72 hours start when the appliance's clock is set, and a restart doesn't reset them. After that, pair with the QR code, or factory-reset the appliance for a fresh 72 hours. The app says so when it finds an appliance that has closed.
Other phones pair with the QR code: from the log, or from an app that's already paired (Settings → Pairing → **Pair another admin phone**, FLTR app 0.3.20 and later). From FLTR 0.6.0, each phone gets a token of its own when it pairs, and a QR code shown by another phone pairs one phone within 10 minutes. A parent can remove one phone in the app (Settings → **Admin phones**), which cuts it off at home and away, without unpairing the others (see [Admin phones](docs/API.md#admin-phones)).

To unpair every app, replace the token with `-unpair`. It takes any value,
such as the date, and acts once per value, so it can stay set:

```sh
ramekin device set fltr --env 'FLTR_ARGS=-unpair=2026-11-12' --apply
```

The certificate and its pin stay the same, so apps pair again by scanning the
new QR code.

The API listens on the home network only. From FLTR 0.5.0, a phone that turns on remote access in the app also reaches it away from home, through FLTR's relays over libp2p, with the phone's own token and pinned TLS (see [Remote access](docs/API.md#remote-access)); the appliance connects to the relays only while a phone has it on.
FLTR closes connections from outside the subnets of its non-uplink
interfaces before TLS. That includes the network of an ISP router in front
of it, even though that network is private too. Without the token, nobody on
the home network can use the API either. [docs/API.md](docs/API.md)
describes pairing, certificate pinning and the endpoints.

### What FLTR learns about devices

To help the app tell devices apart, FLTR records what each device says about
itself on the home network:

- **Manufacturer** of its MAC address, from the IEEE registries built into
  FLTR. Phones and laptops often use a random "private" MAC address per
  Wi-Fi network, which has no manufacturer.
- **DHCP requests** the device broadcasts when it joins or renews: its host
  name, vendor class (e.g. `android-dhcp-14`, `MSFT 5.0`) and parameter list,
  from which FLTR guesses the operating system. FLTR never answers them; the
  router stays the DHCP server.
- **Multicast DNS (Bonjour)**: names and models from AirPlay, Google Cast,
  HomeKit, printers and Apple devices. FLTR asks for these every 10 minutes.
- **SSDP/UPnP**: TVs, streaming sticks, consoles and printers point to a
  description with their manufacturer, model and friendly name. FLTR reads
  it over plain HTTP from the device that announced it, and from no other
  address.

All of this stays on the appliance; FLTR contacts nothing outside the home network
for it. It is kept in memory only, and `-device-info=false` turns off
everything but the MAC address manufacturer. `GET /api/v1/devices` returns
it (see [docs/API.md](docs/API.md#get-apiv1devices)), and FLTR's page uses
a device's own name for a device that hasn't been given one.

## FLTR's page

Anyone on the home network can open **http://my.fltr.us** (or the appliance's
address) to see what FLTR does for the device they're using:

- whether network protection is active, how long FLTR has been running and
  how many devices are active;
- the device's name and who it belongs to, with that person's screen time
  left today, or that it's paused;
- what was blocked on the device in the last day, and why (the list and
  category, or out of time).

From there, they can **ask a parent** to unblock a site a domain list
blocks, or for 15, 30 or 60 more minutes, with an optional message. The
request becomes an event for the app (see [Network protection](#network-protection)),
which notifies the parent and lets them allow the site for an hour, until
the daily reset or until they take it back, or give the time, or say no.
The page shows the answer. An allowed site is unblocked only for the device
that asked: fltr writes it to `/data/api/allows.json`, network protection's
resolver stops blocking it for that device's address, and the allow
follows the device by its MAC address when its address changes. An
address another device has taken since doesn't keep it: the allow waits
until the device that asked is seen again. Allows
cover DNS blocks only; app rules and IP blocks still apply. There's no
cloud service, so the parent hears about requests when their phone is on
the home Wi-Fi.

A device that's nobody's yet also gets **"Is this your device?"**: pick a
person set up in the app, and the parent confirms it in the app, which
gives the device to that person by its MAC address. It's the easy way to
set up a family's devices: open my.fltr.us on each child's phone or tablet
instead of working out which entry in the app's device list is which.

A device a parent blocked in the app (no internet at all, see
`PUT /blocked/{mac}` in [docs/API.md](docs/API.md)) can still open the page,
which says it's blocked.

The page is HTTP on port 80 (`-page`), and HTTPS on port 443
(`-page-tls`) once the appliance has the certificate for `my.fltr.us` (below).
It's part of the app API, so `-api=off` turns it off too. It's for the home network only, and shows each
device only its own blocks and requests, nothing about other devices,
people or pairing. Since another site could try to use it through a
visitor's browser, it answers only to its own names or the address it was
reached on (against DNS rebinding), requires a token in its forms and
checks their origin, and sends a strict content security policy. A device
can make 10 requests a day, one pending per site.

`my.fltr.us` is the name to give people. Network protection's resolver
answers it with the appliance's address for every device whose DNS goes through
FLTR, which includes every steered or bridged device, whatever DNS server
it's set to use. Because `.us` is a real top-level domain, browsers open
`my.fltr.us` typed on its own instead of searching for it.

Browsers try HTTPS first, and strict ones (Brave, Vanadium, Chrome with
"Always use secure connections") warn before, or refuse, an HTTP-only page.
So the appliance serves `https://my.fltr.us` with a publicly trusted certificate,
for that name alone. The
[`page-cert` workflow](.github/workflows/page-cert.yml) gets one from
Let's Encrypt about every 30 days, each lasting 45 (proving the domain through DreamHost's
DNS API), with a fresh key each time, and publishes it on the `page-cert`
branch with the key encrypted to `keys/page-cert.recipient`. Appliances fetch it
at start and every 12 hours, decrypt the key with
`/etc/fltr/page-cert.agekey` (built into the image from
`keys/page-cert.agekey`, which isn't in git: releases are encrypted, so only
appliances have it), and take it only if it's trusted for `my.fltr.us`, current,
matches its key and is newer than theirs. The last good one is kept in the
API directory and served while GitHub can't be reached. Until an appliance has one
(or with `-page-cert=""`), port 443 fails the handshake and browsers fall
back to HTTP. Every appliance holds the key, so someone with an appliance could
impersonate `my.fltr.us` on a network they're on; if a key ever gets out,
run the workflow by hand with _force_ and appliances take the new certificate
within 12 hours.

A device whose DNS doesn't go through FLTR (another network, mobile data,
a VPN, Private DNS or a browser's secure DNS, or an appliance that's off) gets
the public `my.fltr.us` instead: a page saying the network isn't
protected by FLTR, and what to check. Its source is
[`subdomain/my/index.html`](https://github.com/ascension-association/FLTR-website/blob/main/subdomain/my/index.html)
in the FLTR-website repository. That site serves HTTPS too (DreamHost's
own certificate), but must stay reachable over plain HTTP: no redirect from
HTTP to HTTPS and no HSTS on `my.fltr.us`, nor HSTS with
`includeSubDomains` on `fltr.us`. Browsers remember both, and would then
insist on HTTPS for `my.fltr.us` at home, where an appliance that has no
certificate yet (or an older appliance) serves only HTTP.

**https://test.fltr.us** checks a browser the other way around: FLTR always blocks it (FLTR 0.6.15), so if the page loads, that browser is getting around FLTR, and the page says what to check. The app's _Open test page_ opens it. Its source is [`subdomain/test`](https://github.com/ascension-association/FLTR-website/tree/main/subdomain/test) in the FLTR-website repository. Unlike `my.fltr.us`, it needs a valid certificate at all times: a certificate error would look like FLTR blocking it.

Signing in is different: while the appliance has its certificate, `/signin`
over HTTP only redirects to `https://my.fltr.us/signin`, so PINs and
the sign-in cookie never cross the home network in the clear. The redirect is
a temporary one, which browsers don't remember. With no certificate, signing in
works over HTTP, so a device waiting to sign in isn't stuck.

The page also answers to `fltr.home`, `fltr.internal` (ICANN reserved
`.internal` for private networks) and `fltr.local`, which FLTR also
announces with multicast DNS (port 5353) on the home network's interface.
Browsers treat these as searches when they're typed on their own, so type
`fltr.home/` or `http://fltr.home`; and some devices, or computers whose
firewall drops multicast DNS, can't resolve `fltr.local` at all.

On Android 17, apps can't reach the home network until they're allowed
to: a browser without its **Nearby devices** permission (Settings → Apps →
the browser → Permissions) can't open the page under any name or address,
and Chromium-based ones (Brave, Chrome) say only `ERR_TOO_MANY_RETRIES`.
The FLTR app's Household page card says so too.

`-page-name` sets the names, comma-separated, the first being the one FLTR
tells people to use (in its log and when the page is opened under another
name).

## Network protection

FLTR runs on an appliance with one network interface next to the existing router,
which it requires. There, FLTR's network protection uses ARP to steer the
LAN's traffic through the appliance for inspection, passes it on to the router,
and FLTR filters that traffic as it passes through. Network protection also answers the LAN's DNS with
safe search and blocklists, and blocks malware, VPNs, encrypted DNS and some
countries. On an appliance with two ports, FLTR can instead sit in the wire between
the router and the LAN, with no ARP steering (see [Bridge mode](#bridge-mode)).

- **When it starts.** With `-network=auto` (the default), FLTR starts
  network protection once the appliance has had one routable interface, with the
  default gateway, on two checks 15 seconds apart. In bridge mode, it starts
  the same way on the bridge, without steering, and restarts whenever the appliance
  moves in or out of bridge mode. On an appliance with more than
  one routable interface, it never starts. Such an appliance can look like a
  one-interface appliance briefly at boot, and steering there would redirect the
  uplink's network instead of the LAN.
  `-network=on` starts it regardless, and `-network=off` never does.
- **Devices reaching many addresses.** From FLTR 0.4.11, FLTR reads the conntrack table once a minute and counts, for each device, the internet addresses it tried to connect to that never answered, and those on ports worms spread over (SSH, Telnet, SMB, Remote Desktop, Android debugging, TR-069). A smart home device over 30 (or 10 on those ports) for 2 minutes in a row, or any other device over 100 (or 30) for 3, gets a `many_addresses` alert, and FLTR keeps a smart home device that does to the addresses its own lookups gave it, so it keeps working with its own cloud, until a parent lets it go or a day passes without it. From FLTR 0.4.15, one still in its learning week is also locked to the sites it learned so far (see `PUT /smart-home/{mac}`), so it can't look up new ones while held. The app's **Watch for hacked devices** switch (`PUT /threat-alerts`) and `-scan-alerts=false` turn this off. See `GET /status` in [docs/API.md](docs/API.md).
- **Risky connections.** From FLTR 0.4.12, FLTR reads the flow risks nDPI finds in the first packets of each connection it already classifies, and alerts (`risky_connection`) on three that are rare at home: a request matching a known exploit pattern (such as Log4J), a password sent without encryption, and a connection to a machine-made host name, the way unwanted software finds its server. A machine-made name is checked again on its registered domain, and names under a cloud's or service's own domain (private suffixes of the Public Suffix List, such as `blob.core.windows.net`) don't count, nor do well-known companies' names that look machine-made, such as Verizon's `myvzw.com` (FLTR 0.6.12). Sites a parent allowed, everywhere or on the device, don't alert. Six more risks (a known-malware TLS fingerprint or server, a program downloaded over plain HTTP, self-signed or expired certificates, a known protocol on an odd port) are only counted, in `GET /flow-risks`, to see which are quiet enough to alert on later. The **Watch for hacked devices** switch and `-risk-alerts=false` turn the alerts off.
- **Unusually large uploads.** From FLTR 0.4.14, FLTR counts what each smart home device sends to the internet each hour, from the conntrack byte counts it already reads for bandwidth. In the device's first week as smart home gear it learns its usual hour (the 95th percentile) and its largest. After that, an hour above both 10 times the usual hour and 50 MB alerts (`large_upload`), once a day per device, growing with each further unusual hour, with how much it sent and the three sites most of it went to. A camera that uploads clips learns a high usual hour and stays quiet; one that sends 100 KB an hour doesn't alert at 1 MB. Nothing is blocked on its own, as a firmware update or a backup can look the same; the app's alert offers _That was expected_, which takes that hour as usual, and _Block it from the internet_. Phones and computers are left out: what they send varies too much to judge. Learning is kept in `/data/api/uploads.json`; a device unmarked and marked again learns anew.
- **Known malware fingerprints.** From FLTR 0.4.13, FLTR also alerts (`risky_connection`, risk `known_malware` or `testing_tool`) when a device's JA4 client fingerprint is on its list of known malware and security testing tools. The list comes from [r3m0s's malicious JA4 database](https://github.com/r3m0s/malicious-ja4-database) and [FoxIO's JA4+ mapping](https://github.com/FoxIO-LLC/ja4), downloaded while running and refreshed daily (`-ja4-lists`); nothing from them is built into the image. Every fingerprint ordinary software sends too is left out: those FoxIO or [ja4db](https://github.com/Niicolaa/ja4db-export) name as a browser, library, device, OS or VPN, those ja4db saw 10 times or more without a malware name, and twelve FLTR leaves out itself (Windows' WinINET, .NET, TLS (which SmartScreen uses) and notification service, Go's TLS clients and the SoftEther VPN client, which the sources list as Cobalt Strike, Sliver, Evilginx, AzureHound, GraphRunner, AADInternals, TokenTactics, IcedID, Havoc and Trojan.MSIL). That leaves 11 fingerprints, such as Covenant and Cobalt Strike 4.9.1; Mythic, PoshC2, GraphSpy and ROADtools count as security testing tools, more likely someone's IT work at home, and their alert says so.
- **Settings.** `-network-args` passes options to network protection,
  separated by spaces. Quote it inside `FLTR_ARGS`, e.g.
  `FLTR_ARGS="-network-args=-targets=192.168.1.50,192.168.1.51 -ech"`. In
  auto mode, FLTR adds `-i` with the detected interface unless you give
  one. [The options](docs/NETWORK.md) cover targets, safe-search
  DNS, blocklists and allowlists, and VPN, encrypted DNS, ECH and country
  blocking.
- **Safe search, always.** Network protection forces safe search on the
  search engines that support it (Google, Bing, DuckDuckGo, YouTube), and
  always blocks the ones that don't (HaGeZi No Safe Search, category
  `Filter bypass`), so it can't be avoided by switching engines. No
  setting or option turns this off.
- **A separate process.** Network protection runs as `fltr network`, in its
  own process. If it exits, FLTR restarts it after 10 seconds, waiting longer
  each time up to 5 minutes. Stopping FLTR on purpose (SIGTERM) stops it
  too, which restores the clients' ARP caches first. Its log lines appear in
  FLTR's log with a prefix.

Filtering and network protection work together:

- **Separate nftables tables.** FLTR's forward chain (priority -10) runs
  before network protection's (priority 0). A connection must pass both.
- **They strengthen each other.** Network protection blocks Encrypted Client
  Hello, which would hide the host name FLTR needs, and blocks VPNs and
  encrypted DNS that could get around it.
- **The app API still works.** On an appliance whose only interface carries the
  default route, that interface's subnet counts as the home network.
- **Only steered devices are filtered.** Traffic that doesn't pass through
  the appliance never reaches FLTR.
- **The app hears about changes.** `GET /status` reports whether network
  protection is steering, in bridge mode or not protecting, how many devices
  FLTR saw traffic from in the last 15 minutes, and events such as a mode
  change, both ports in use while devices are on the router's side, or the
  appliance having been off or unplugged (from a heartbeat file in `-api-dir`,
  rewritten every minute; gaps under 5 minutes, such as a restart for an
  update, aren't reported). See [the API](docs/API.md#get-apiv1status).
- **Failing closed covers the whole LAN.** Every steered device's traffic
  passes through FLTR's queue. If FLTR is down, new connections stall
  for all of them until it restarts, not just for restricted users.
  `-fail-open` avoids that.

### Router compatibility

ARP steering needs devices to talk to each other directly on the home
network. Most home routers allow that, but some setups don't:

- **Wi-Fi extenders that rewrite MAC addresses.** Many range extenders
  (for example the NETGEAR EX series in extender mode) show every device
  behind them to the rest of the network with the extender's own MAC. FLTR
  can't tell those devices apart, and steering one steers them all
  through the extender. Use the extender in access-point mode with a cable,
  use a mesh system, or exclude the extender (`-exclude` or the app's
  list) and accept that devices behind it aren't protected.
- **Client isolation, "Block ARP broadcast", or AP isolation.** With
  these, the router or access point won't let devices hear FLTR. Turn
  them off for the network your devices use.
- **Guest networks.** Devices on the router's guest Wi-Fi are usually
  isolated or on another subnet, so FLTR can't reach them. Put devices you
  want protected on the main network.
- **Hardware NAT acceleration.** Some routers (often "NAT acceleration",
  "Flow offload", "Runner" or "CTF") send replies straight back to the
  device, around FLTR. FLTR finds these devices and routes their traffic
  through itself both ways (`one_way` events), but turning acceleration off
  avoids it.
- **Another device that steers traffic.** Another filtering or
  parental-control device (including a second FLTR), or a router
  feature that does the same. Two of them fight over the same devices.
  When FLTR hears another device claim the router's address while the
  router still answers, it stops steering that device, fixes its own entry
  for the router so its traffic can't loop back through the other device,
  and reports `steer_conflict`. Turn one of them off.
- **Large networks.** FLTR scans networks of up to a /22 (1,022
  addresses) for devices and steers up to 1,024. On a larger network, it
  steers devices as they join or reconnect instead, and reports
  `large_network`. A /24 (`255.255.255.0`) is enough for most homes.

[Bridge mode](#bridge-mode) avoids all of these: with FLTR in the wire
between the router and the devices, nothing needs steering.

### Bridge mode

On the NanoPi R76S, the firmware puts both ethernet ports in a bridge,
`br0`, which has the appliance's address (from the router's DHCP) and `eth0`'s
MAC address. Spanning tree is on, so plugging both ports into the same switch
doesn't create a loop.

- **One cable** (in either port): the bridge works like a single
  interface, and network protection steers the LAN with ARP as usual.
- **Two cables**: connect one port to a LAN port on the router, and the other
  to the switch or access point the household's devices use. All of their
  traffic then crosses the appliance, with no ARP steering. FLTR logs
  `bridge mode: br0 bridges eth0 and eth1, with the router alone on eth0`,
  and network protection restarts with `-steer=false`. It still answers DNS
  with safe search and blocklists, and keeps the IP, VPN and encrypted-DNS
  blocking, since those rules see bridged traffic too. Unplugging a cable
  switches back to ARP steering within about 30 seconds.
- **Two cables, but devices on the router's side**: a second cable alone
  doesn't mean the appliance sits in the wire. A laptop plugged into the spare
  port while the household stays on the router would otherwise end steering
  and leave everyone but that laptop unfiltered. So FLTR uses bridge mode
  only while the bridge's forwarding table shows nothing but the router on
  the router's port. If it sees any other device there (wired to the router,
  or on the router's Wi-Fi), it keeps steering every device, on both ports,
  and logs `br0 bridges eth0 and eth1, but devices are connected on the
router's side (eth0)`. A device seen there keeps the appliance steering for a
  day after it was last seen, since a quiet device ages out of the table in
  minutes but could still talk to the router directly when it wakes. A
  device that shows up behind the appliance (on the other port) stops counting
  at once. If the appliance can't tell which port the router is on, it asks the
  router (one ARP request), and steers until it knows. Moving out of bridge mode, it keeps filtering bridged traffic until steering runs, so nothing crosses unfiltered in between.
- **Changing modes**: network protection's resolver answers DNS again
  within seconds of the restart. Its blocklists take a minute or more to
  download, and until then it blocks only its built-in domains and
  `-block`, still with safe search. In ARP steering, it waits for the
  blocklists before it steers anyone, so devices use the router meanwhile.

Don't connect the appliance to the ISP's modem. The appliance needs its own address,
and devices behind the router all reach the modem from one address, so
per-device rules would stop working. Devices that connect to the router
directly, including over the router's own Wi-Fi, keep the appliance steering (see
above), which protects them but gives up bridge mode. Turn the router's
Wi-Fi off, or put an access point behind the appliance, to keep bridge mode.

Bridged traffic reaches FLTR's rules only through the kernel's bridge
netfilter (`CONFIG_BRIDGE_NETFILTER`). In bridge mode, FLTR
turns on `net.bridge.bridge-nf-call-iptables` and `-ip6tables`, and
checks that they took effect. If it can't, FLTR refuses to run, and its
health check fails, because the appliance would otherwise pass that traffic
unfiltered while looking healthy. Unlike FLTR being down in queue mode,
that would not fail closed.

Otherwise (one cable, or two while it steers), FLTR turns them off. Network
protection routes steered traffic into and back out of `br0`. With bridge
netfilter on, the R76S's kernel loses most of those routed packets, so
steered devices lose their internet connection.

### If the nftables ruleset is flushed

If another program flushes the whole nftables ruleset (for example
`nft flush ruleset`), FLTR's table goes with it. FLTR checks for its
table every second and reinstalls it if it is missing, including its blocked
and metered connections. Filtering pauses during that window, and traffic
passes unfiltered then even when failing closed, because the rules themselves
are gone.

## Choosing what to block

The protocol list has the kinds of apps that count toward screen time and are blocked for a device rule without `allow=`. Websites, email and everything else outside the categories below always count for a user, whatever the list holds (see [Daily allowances](#daily-allowances)).

Parents can choose from the app (Settings, _Screen time categories_): a list set there is kept in `settings.json` and replaces `-protocols` until it is reset to the appliance's default in the app. `-protocols` is the default.

`-protocols` takes a comma-separated list of nDPI protocol names, and `category:NAME` for every protocol in a category. The default is every category the app offers but calls (`VoIP`), so parents untick what they don't want counted rather than finding what to add, and calling home doesn't use up a child's time: `Media` (video sites, YouTube), `SocialNetwork`, `Streaming`, `Video` (Zoom too), `Game`, `Chat`, `Music`, `Shopping`, `ArtifIntelligence`, `Children` (YouTube Kids), `Download`, `VPN` and `Crypto_Currency`, each as `category:NAME`. Names are case-insensitive. To change it
for every device, add the flag to the `%runscript` in `fltr.def`; for one
device, put it in `FLTR_ARGS`. Use the `protocols` subcommand on your
workstation (see [Building](#building-and-testing)) to find names:

```
$ bin/fltr-amd64 protocols insta face
NAME               CATEGORY       BREED
Facebook           SocialNetwork  Fun
FacebookMessenger  Chat           Acceptable
FacebookVoip       VoIP           Acceptable
Instagram          SocialNetwork  Fun
```

The subcommand matches each query against protocol names and categories.
Related options:

- `fltr protocols -category SocialNetwork` lists one category.
- `fltr protocols -categories` lists all categories with their protocol
  counts.
- `fltr protocols` with no query lists everything, about 490 protocols.

For example:

```
-protocols=YouTube,YouTubeUpload,YouTubeKids,Instagram,Facebook,FbookReelStory,TikTok
-protocols=YouTube,YouTubeUpload,YouTubeKids,category:SocialNetwork
```

Check a category's members before blocking all of it. `Video`, for
example, includes Zoom, and YouTube itself is in `Media`.

A service often appears as several protocols. Facebook's reels and stories
are listed as `FbookReelStory`, for example, and YouTube Kids as `YouTubeKids`,
so search before relying on a single name. FLTR and `inspect` report an unknown name or category
at startup.

## Finding JA4 fingerprints

- Run FLTR with `FLTR_ARGS=-v`. It then logs every classified flow with its
  MAC, host and JA4, not just the blocked ones.
- Or capture traffic on any Linux machine and classify the capture offline,
  using the same flags as on the device:

  ```sh
  tcpdump -i eth0 -w capture.pcap
  bin/fltr-amd64 inspect -v -ja4 't13d1516h2_*' capture.pcap
  ```

  `inspect` reads classic pcap files (Ethernet, raw IP, Linux SLL/SLL2). It
  does not read pcapng; convert with `editcap -F pcap in.pcapng out.pcap`.

A JA4 fingerprint identifies the **client software**, not the device: all
current Chrome browsers share one fingerprint. JA4 rules work best for apps
with a distinctive TLS stack, such as a smart TV's YouTube app.

### Naming fingerprints

[`labels.txt`](labels.txt) gives JA4 fingerprints readable names. The image
installs it as `/etc/fltr/labels.txt`. FLTR then adds `client=<label>` to its
log lines and `client_label` to the block log, so you see
`client="Chrome (QUIC)"` next to the hash. Labels only name software. They
don't change what gets blocked.

```
# <ja4 pattern> <label>; the first match applies
q13d0313h3_55b375c5d22e_*  Chrome (QUIC)
t13d1516h2_8daaf6152771_*  Chrome (TCP)
*_55b375c5d22e_*           Chromium-family
```

To add to it, capture traffic from one client and let `inspect` record the
fingerprints, then build and publish a new release:

```sh
bin/fltr-amd64 inspect -labels labels.txt -learn "Kids' tablet YouTube app" capture.pcap
```

`-learn` appends each JA4 in the capture that no entry matches yet, as an
exact fingerprint. A capture often holds background traffic from other apps
too, so check the new lines. You can also widen an entry with `*` so it
survives minor version changes, as in `*_55b375c5d22e_*` above.

The end of `labels.txt` is written by `fltr labels-import`: FoxIO's 27 names for ordinary software from its [JA4+ mapping](https://github.com/FoxIO-LLC/ja4) (the `ja4` column, under FoxIO's BSD-3-Clause JA4 license, whose notice it carries), and two scanners from [0x4D31's honeypot data](https://github.com/0x4D31/honeypot-data) (CC BY 4.0). FoxIO's mapping changes now and then, so run it before each release and review the diff:

```sh
go run . labels-import -labels labels.txt
```

Entries above that part win, as the first match applies. Malware names are never labels. While running, FLTR also downloads [ja4db-export](https://github.com/Niicolaa/ja4db-export)'s snapshot once (12 MB, pinned to a commit and checked against its SHA-256; it has no license, so none of it is in the image) and keeps 51 more names for ordinary software in `/data/api/ja4db.json`, one per fingerprint, such as "Chrome 41–45 (Windows XP)". They apply after `labels.txt`.

## Flags

Pass flags through `FLTR_ARGS` (or the `%runscript` in `fltr.def`).

| Flag                       | Default                                         | Description                                                                                                                                             |
| -------------------------- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-ip`, `-mac`, `-ja4`      |                                                 | Rules; repeatable or comma-separated                                                                                                                    |
| `-rules`                   | `/etc/fltr/rules.txt`*                          | Rules file; reloaded when it changes                                                                                                                    |
| `-labels`                  | `/etc/fltr/labels.txt`*                         | File naming client software by JA4; reloaded when it changes                                                                                            |
| `-api`                     | `:8443`                                         | Address of the app API, or `off`; repeatable. Only the home network can connect                                                                         |
| `-api-dir`                 | `/data/api`                                     | Token, TLS certificate and `settings.json` of the app API                                                                                               |
| `-api-url`                 |                                                 | URL for the app in the pairing QR code (default: the device's first LAN address)                                                                        |
| `-unpair`                  |                                                 | Replace the API token, unpairing every app, once per distinct value                                                                                     |
| `-remote`                  | `true`                                          | Let phones that turn on remote access in the app reach the app API away from home, through FLTR's relays (see [docs/API.md](docs/API.md#remote-access)) |
| `-remote-relays`           | `/dnsaddr/relay.fltr.us`                        | Relays for remote access                                                                                                                                |
| `-remote-port`             | `0`                                             | UDP and TCP port for remote access (0: any free port)                                                                                                   |
| `-auto-pair`               | `true`                                          | Until an app has paired, let the first app on the home network pair without the QR code                                                                 |
| `-auto-pair-window`        | `72h`                                           | Close `-auto-pair` this long after setup (first start or a factory reset) if no app has paired, counted from when the clock is set; `0` for no limit    |
| `-page`                    | `:80`                                           | Address of [FLTR's page](#fltrs-page) for everyone on the home network (with the app API); `""` for none                                                |
| `-page-tls`                | `:443`                                          | Address of FLTR's page over HTTPS, once the appliance has the certificate for `my.fltr.us`; `""` for none                                               |
| `-page-cert`               | the `page-cert` branch                          | URL the certificate for `my.fltr.us` and its encrypted key are published under; `""` for none (the page is HTTP only)                                   |
| `-page-name`               | `my.fltr.us,fltr.home,fltr.internal,fltr.local` | Names FLTR's page answers to, comma-separated, the first being the one to tell people; `.local` names are announced with multicast DNS                  |
| `-reset-button`            | `true`                                          | [Factory reset](#factory-reset) when the RST button is held while the appliance powers on                                                               |
| `-device-info`             | `true`                                          | [Learn what devices are](#what-fltr-learns-about-devices) from their DHCP, mDNS and SSDP/UPnP announcements                                             |
| `-log-pairing`             | `new` (`always`*)                               | When to log the pairing QR code: `new` (when the token is created), `always` or `never`                                                                 |
| `-network`                 | `auto`                                          | Run [network protection](#network-protection): `auto` (only on a one-interface appliance next to the router), `on` or `off`                             |
| `-network-args`            |                                                 | Options for network protection, separated by spaces                                                                                                     |
| `-scan-alerts`             | `true`                                          | Alert when a device tries to reach many internet addresses, and keep a smart home device that does to its usual sites                                   |
| `-ja4-lists`               | `true`                                          | Download JA4 lists while running: known malware and security testing tools (daily) and ja4db's names for ordinary software (once)                       |
| `-risk-alerts`             | `true`                                          | Alert on connections nDPI finds risky: a known exploit pattern, a password sent without encryption, a machine-made host name                            |
| `-upload-alerts`           | `true`                                          | Alert when a smart home device sends far more to the internet in an hour than it learned to in its first week                                           |
| `-allowance`               | `0`                                             | Daily allowance for rules and users without `allow=`; 0 means always blocked                                                                            |
| `-state`                   | `/data/state.json`*                             | File where allowance use is kept across restarts                                                                                                        |
| `-reset-time`, `-timezone` | `00:00`, `Local`                                | When daily allowances reset; `Local` follows `TZ`                                                                                                       |
| `-usage-interval`          | `1m`                                            | How often use is measured; each active interval is charged in full                                                                                      |
| `-protocols`               | every category the app offers but calls (above) | nDPI protocol names, or `category:NAME`, to count toward screen time or block; see `fltr protocols`                                                     |
| `-block-timeout`           | `10m`                                           | How long a blocked connection stays in the set                                                                                                          |
| `-max-packets`             | `24`                                            | Packets per flow to classify before giving up                                                                                                           |
| `-mode`                    | `auto`                                          | `queue` (inline), `log` (passive) or `auto` (queue; log only with `-fail-open`)                                                                         |
| `-fail-open`               | `false`                                         | Let traffic through unfiltered when FLTR is down or overloaded                                                                                          |
| `-block-log`               | `/data/blocks.jsonl`*                           | Append blocked flows as JSON lines to this file                                                                                                         |
| `-block-log-max-size`      | `10485760`                                      | Rotate the block log to `FILE.1` beyond this many bytes; 0 for no limit                                                                                 |
| `-no-reset`                | `false`                                         | Don't send TCP RSTs or ICMP errors to blocked clients                                                                                                   |
| `-queue-num`               | `4269`                                          | NFQUEUE numbers in queue mode; this one and the next are used                                                                                           |
| `-nflog-group`             | `4269`                                          | NFLOG group in log mode                                                                                                                                 |
| `-table`, `-priority`      | `gk_fltr`, `-10`                                | nftables table name and forward chain priority                                                                                                          |
| `-ready-file`              | `/run/fltr/ready`                               | Written once filtering has started, for `fltr health`                                                                                                   |
| `-ndpi-license`            | `not-for-profit`                                | nDPI 6 license mode; see below                                                                                                                          |
| `-v`                       | `false`                                         | Log every classified flow                                                                                                                               |

\* set by the image's `%runscript`; the program itself defaults to none (or
`new` for `-log-pairing`).

Environment variables:

| Variable     | Description                                                          |
| ------------ | -------------------------------------------------------------------- |
| `FLTR_RULES` | Rules in the rules-file syntax, separated by `;` or newlines         |
| `FLTR_ARGS`  | Extra flags, parsed after the command line; quote values with spaces |
| `TZ`         | Timezone of `-timezone=Local`, e.g. `America/Denver`                 |

## Building and testing

`ramekin build` is all you need for the device image. [`fltr.def`](fltr.def)
has two stages:

- The **build stage** runs natively on the workstation. It installs Go, zig
  and autotools from Wolfi, builds a static `libndpi.a` for the device with
  zig as the C cross compiler (the nDPI source is checked against a pinned
  SHA-256), and links a fully static `fltr`. nDPI, Go modules and zig's cache
  are kept in `build/cache` between builds.
- The **final stage** is Chainguard's `static` image with `fltr`, `rules.txt` and `labels.txt`. It provides the CA certificates network protection needs to download blocklists, and has no shell, libc or package manager, since `fltr` is static and runs no other programs.

To run `inspect` and `protocols`, or the tests, build on the workstation. You
need Go, [zig](https://ziglang.org/download/) and autotools
(`autoconf automake libtool pkg-config make`):

```sh
make ndpi   # downloads nDPI 6.0 and builds a static libndpi.a for amd64 and arm64
make        # builds bin/fltr-amd64 and bin/fltr-arm64
make test
```

To build for one architecture only, run `make ndpi ARCHS=amd64` and
`make ARCHS=amd64`.

The Android app builds two things from this repository, at a commit it pins: `cmd/fltr-away`, the helper that carries remote access, and `mobile/`, the app's own filter for _Roaming protection_ (FLTR 0.6.3), bound with gomobile. `mobile/` runs `internal/filter` on DNS queries the app's VPN hands it (`internal/dnstun`), and refuses connections to the networks in `BlockedRoutes`, which the VPN also routes to it: Opera's servers and the two DNS servers built into Opera Mini (`1.1.1.1` and `8.8.8.8`), all reached without a lookup. It answers unencrypted lookups sent to those two itself. It also passes on, unchanged, the connections to `CarriedRoutes`, Meta's IPv4 networks (`internal/carry`, with gVisor's network stack): WhatsApp sends its calls from the VPN's own address, so they fail if they go around it. It keeps the default lists as a `filter.CompactBlocklist`, about 34 MB of memory for two million domains instead of about 230 MB. `LISTDIR=/tmp/lists go test -tags memcheck -run TestMemory -v ./mobile` measures that with the real lists. `go.mod` records gobind as a tool, so with the Android NDK installed and `ANDROID_NDK_HOME` set, `gomobile bind -target=android/arm64 -androidapi 26 -trimpath -ldflags="-s -w" ./mobile` builds the AAR.

`scripts/netns-test.sh` runs an end-to-end test without root. It uses
unprivileged network namespaces to build client, router and server
namespaces, runs FLTR with real nftables and NFQUEUE or NFLOG, and checks
the following:

- `fltr health` fails before FLTR starts and passes once it filters.
- TLS-over-TCP and QUIC connections to YouTube hostnames fail immediately,
  while other connections succeed.
- Every block is written to the JSON block log.
- After `kill -9`, new connections stall (fail closed) or pass (fail open).

Pass FLTR flags after the binary to choose the configuration. `FLTR_RULES`
and `FLTR_ARGS` work too:

```sh
scripts/netns-test.sh bin/fltr-amd64 -ip 192.168.1.10              # queue, fail closed
scripts/netns-test.sh bin/fltr-amd64 -ip 192.168.1.10 -fail-open
scripts/netns-test.sh bin/fltr-amd64 -mode log -ip 192.168.1.10
FLTR_RULES='ip 192.168.1.10 user=kid' scripts/netns-test.sh bin/fltr-amd64 -v
```

`NETNS_TOPO=bridge` runs the same tests with FLTR in [bridge
mode](#bridge-mode), in the wire between the client and the router. Its
bridged traffic is filtered only with `br_netfilter` loaded, which needs root
once (without it, FLTR must refuse to start):

```sh
sudo modprobe br_netfilter
NETNS_TOPO=bridge scripts/netns-test.sh bin/fltr-amd64
```

`scripts/netns-dns-test.sh` checks DNS in bridge mode. It starts network
protection with a blocklist server that never answers, and the client's DNS
to the router must get FLTR's answers throughout, both while that download
times out (a minute) and after. It needs `br_netfilter` and `nc` (OpenBSD
netcat).

`scripts/netns-allowance-test.sh` tests daily allowances the same way: a 4
second allowance, measured every second, cuts off TCP and QUIC streams, and the
use survives a restart.

`scripts/netns-page-test.sh` tests [FLTR's page](#fltrs-page): after a
block, the client must see it on the page, and the page must refuse other
Host names, forms without a valid token and posts from other sites. It needs
`curl`.

`scripts/netns-ipv6-test.sh` tests an IPv6-only home network, where devices
reach IPv4-only sites through their CLAT and the ISP's NAT64 gateway, so
everything they send past FLTR is IPv6. The client has no IPv4 at all and
dials the server at its NAT64 address (`64:ff9b::cb00:710a`). TLS over TCP
and QUIC must be filtered as on IPv4. So must QUIC whose Initial arrives as
IPv6 fragments, which FLTR sees only after the kernel's conntrack has
reassembled them. After `kill -9`, new connections must stall. It works with
`NETNS_TOPO=bridge` too, and then also starts network protection, which must
let IPv6 through in bridge mode and block an IPv4 address it blocks at its
NAT64 address as well. The other tests run with an IPv6-only client when
`NETNS_V6ONLY=1` is set (`netns-test.sh` also needs `-ip 2001:db8:1::10`).

`scripts/netns-steer6-test.sh` tests one-cable IPv6 steering (network
protection's `-steer6`, on by default): FLTR, the router and a dual-stack client share one
link, and the router advertises itself as the IPv6 router as usual. With FLTR,
the client must switch to FLTR as its IPv6 router, TLS and QUIC must be
filtered over IPv6 and IPv4, and incoming connections to the client break.
The router also hands out its own on-link address as the DNS server, and
lookups to it must reach FLTR's resolver, while the router's duplicate address
check for it still succeeds.
When FLTR stops, the client must go back to the router at once. With the
client in `-steer6-exempt`, its incoming connections work again.
`scripts/netns-steer6-rival-test.sh` runs it with a router that advertises
high preference too: FLTR must take the router's own address over, so the
client's IPv6 is filtered even through the router's route, and give it back
when it stops. `scripts/netns-ra-experiment.sh` shows why masquerading is
needed.

`scripts/netns-oneway-test.sh` tests a router that sends replies straight
back to devices, around ARP steering (its fast path or ARP protection): FLTR
must notice within a few minutes and masquerade the device's IPv4, so its
replies come back through FLTR and its connections are filtered again.

`scripts/netns-damaged-state-test.sh` replays an appliance rebooted soon after a
factory reset, with every file FLTR saved since then back empty. FLTR must
still start and filter, replace its token and certificate (pairing opens, as
after a reset), and keep the new ones at the next start. FLTR syncs each file
it saves to disk before relying on it, so this shouldn't happen, but the files
of older releases, or a failing disk, can still come back like that.

## Limitations

- **Only forwarded traffic is seen.** This covers LAN-to-internet traffic. It
  does not cover devices on the same L2 segment or the device's own traffic.
- **Risky connections are judged on their first packets.** nDPI sees only the packets FLTR classifies a connection on, so a password or exploit pattern sent later in a long connection isn't seen, and neither is anything inside encryption.
- **Uploads are counted once a minute.** A connection that opens and closes between two reads of the conntrack table isn't counted, which barely matters for the tens of megabytes an unusual hour takes. Uploads to other devices at home aren't counted, nor is anything sent while FLTR wasn't running.
- **Scans of the home network aren't seen.** The check for devices reaching many addresses counts internet addresses only, as FLTR only sees traffic to the internet. A device FLTR keeps to its usual sites is kept by its IPv4 addresses.
- **MAC matching** works only for clients directly attached to one of the
  device's L2 segments. Phones may use a randomized MAC per network.
- **Encrypted Client Hello (ECH)**: if YouTube starts accepting ECH, the SNI
  would be hidden and detection would rely on nDPI's other heuristics.
  Network protection blocks ECH by default. VPNs and proxies also bypass
  FLTR, unless network protection blocks them.
- **QUIC connection migration**: a QUIC connection that changes address after
  its handshake has no ClientHello for nDPI to see. Blocked connections never
  finish the handshake, so this only matters if FLTR was not running when the
  connection was set up.
- **Network protection restarts with FLTR.** FLTR is the first process of
  its container, and a container ends with its first process, so if FLTR
  crashes, network protection stops too (without restoring ARP caches). The
  restarted container starts it again, and it steers the clients again.
- **Device details depend on what devices announce.** DHCP requests are
  heard when a device joins or renews by broadcast; a device that renews
  straight with the router is named from mDNS or UPnP only. A device on a
  different subnet (behind another router) isn't heard at all.
- **Some networks can't be steered.** Extenders that rewrite MAC
  addresses, client isolation, guest networks and another steering device
  keep devices out of reach, or partly so (see
  [Router compatibility](#router-compatibility)). Excluded devices aren't
  protected.
- **No files on the device to edit.** Ramekin devices have no shell, so the
  rules and labels files ship in the image. Per-device rules go in the app or
  `FLTR_RULES`.

## Licensing

FLTR is licensed under the Mozilla Public License 2.0 ([LICENSE](LICENSE)).
It statically links nDPI,
which is LGPLv3, with some dissectors dual-licensed from nDPI 6.0 on (see
nDPI's `README.license.md`). `-ndpi-license` selects which dissectors are
enabled:

- `not-for-profit`: all dissectors; for non-commercial use
- `for-profit-lgpl`: LGPL dissectors only
- `for-profit-dual`: all dissectors; requires a commercial license from ntop

Because this repository includes the build scripts, anyone can relink the
binary against a modified nDPI.

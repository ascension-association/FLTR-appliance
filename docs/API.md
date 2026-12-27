# FLTR app API (v1)

FLTR serves the gk-fltr app API: an HTTPS JSON API for a companion app, so a parent can see
usage and change allowances from a phone. It is on by default, on port 8443.

## Configuration

```
-api=:8443                     # default; or specific addresses (repeatable), or off
-api-dir=/data/api             # default; holds token, cert.pem, key.pem, settings.json
-api-url=https://fltr.lan:8443     # optional: the URL the app should use, for the QR code
-log-pairing=always            # set by the image: log the QR code at every start
-auto-pair=false               # optional: don't let the first app pair without the QR code
-auto-pair-window=72h          # optional: close auto-pairing this long after setup if no app pairs (0: no limit)
-unpair=2026-11-12             # optional: replace the token once per value
```

## Home network only

Version 1 works only on the home network. The home network is the subnets
of the device's interfaces **other than its uplinks** (the interfaces that
carry a default route), plus loopback. Link-local IPv6 clients count only on
a home interface. The check follows interface changes within seconds.

Being private isn't enough. Behind an ISP router, the uplink's network is
private too (e.g. 192.168.0.x), and its devices are outside the home.

- Connections from outside the home network are closed as soon as they are
  accepted, before TLS. The app sees a connection reset or a TLS handshake
  failure.
- If one gets through anyway, the request is answered with 403.
- FLTR refuses to start with a public `-api` address.

The app should say "connect to your home Wi-Fi" when it can't reach the
router or gets a 403.

From FLTR 0.5.0, a phone can also reach the API away from home: see [Remote access](#remote-access).

## Pairing

On first start FLTR creates a random token and a self-signed TLS
certificate in `-api-dir`. The Ramekin image runs it with
`-log-pairing=always`, so it logs a pairing QR code at every start, once the
device has a home network address; read it with `ramekin logs <device>`, and
`ramekin restart <device>` to show it again. (`-log-pairing=new`, the
program's default, logs it only when the token is created.)

Where there is a shell, `fltr pair` shows it too:

```sh
fltr pair                    # QR code in the terminal
fltr pair -png /tmp/pair.png
```

Pass `pair` the same `-api`, `-api-dir` and `-api-url` flags as FLTR if
you changed them. The URL in the QR code uses the device's first home
network address. With several LAN interfaces (e.g. a guest network), set
`-api-url` so it uses the right one.

The QR code holds a URI:

```
fltr://pair?url=https%3A%2F%2F192.168.1.1%3A8443&token=<64 hex chars>&pin=sha256%2F<base64>
```

| Parameter | Meaning                                                                        |
| --------- | ------------------------------------------------------------------------------ |
| `url`     | Base URL of the API, no trailing slash                                         |
| `token`   | The appliance's token, which pairs a phone (see [Admin phones](#admin-phones)) |
| `pin`     | SHA-256 of the certificate's public key (SPKI), base64, prefixed `sha256/`     |

From FLTR 0.6.0, this token only pairs a phone: the app trades it for a token of its own with `POST /api/v1/phones` (see [Admin phones](#admin-phones)), and uses that one from then on. The app should store its token in encrypted storage (e.g. Android Keystore and EncryptedSharedPreferences), and needn't keep the appliance's.

To unpair every app, start FLTR with `-unpair=<value>` (for example
`FLTR_ARGS=-unpair=2026-11-12`), which replaces the token once per distinct
value. The certificate and its pin stay the same.

### Pairing without the QR code

Until an app has paired, the first app on the home network can pair
without the QR code. FLTR records the first pairing, by either method, in
`-api-dir` and from then on accepts only the QR code. Only a new token (on
first start or with `-unpair`) opens it again. Tokens made before this
feature existed stay closed. `-auto-pair=false` turns it off.

If no app pairs within `-auto-pair-window` (default 72h) of a new token, auto-pairing closes too, and only the QR code pairs until the next new token. The window starts the first time FLTR sees the clock set (2026 or later; an appliance without a battery-backed clock starts far earlier until it reaches a time server), and its start is kept in `-api-dir`, so restarts don't extend it.

This trades some safety for ease: during setup, any device on the home
network can pair first. If the parent's app can't pair this way because
someone else got there first, use `-unpair` and pair again.

These two endpoints need no token, but they still work only from the
home network:

- `GET /api/v1/pair` returns `{"fltr": true, "name": "<host name>", "open": true, "expired": false}`.
  `open` is whether an app can pair now. `expired` is true when it can't because the window closed with no app paired, rather than because an app paired (FLTR 0.4.2 and later; older appliances leave it out).
- `POST /api/v1/pair` returns `{"token": "<64 hex chars>"}` to the first
  caller while `open` is true, and closes it. After that, or once the window has closed, it returns 409.

There is no pin to check before pairing, so the app trusts on first use. It
takes the pin from the certificate of the connection that got the token, and
pins it from then on.

An app can find the appliance by trying `GET /api/v1/pair` on port 8443 at the
phone's gateway, then at the rest of the phone's subnet. The certificate
check can't pass yet, so the app accepts any certificate for this probe and
records its pin. It should then send the POST over a connection pinned to
that pin, and ask the person to confirm the appliance first.

## TLS: trust by pin

The certificate is self-signed and isn't tied to a host name or address, so
the platform's default checks will reject it. The app must:

1. Accept the server certificate only if the SHA-256 of its
   `SubjectPublicKeyInfo` matches the pin, and reject everything else.
2. Skip host name verification. The pin already proves the server's
   identity, and the router's address may change.

With OkHttp, use a custom `X509TrustManager` whose `checkServerTrusted`
compares the leaf certificate's `publicKey.encoded` (which is the DER SPKI)
hashed with SHA-256 against the pin, together with a `HostnameVerifier` that
returns true. Never use a trust-all manager without the pin check. On
Android 9 and later, HTTPS needs no network security config change.

The certificate's key is P-384 (from FLTR 0.2.40; the NSA's December 2026
advisory leaves P-256 off its approved list). An appliance with a P-256 certificate
from before replaces it when it starts, so apps must pair again.

## Requests

- Send `Authorization: Bearer <token>` with every request except `/pair`: the phone's own token (see [Admin phones](#admin-phones)). The appliance's token, and an invitation code, only work for `POST /phones` (401 for anything else). A linked phone's key and a link code only work for the requests under [Linked phones](#linked-phones-roam-companion) (403 for anything else).
- Request and response bodies are JSON (UTF-8). Request bodies are at most
  64 KiB, and unknown fields are rejected.
- From FLTR 0.6.2, JSON answers are gzip-compressed for clients that send `Accept-Encoding: gzip`. Away from home this matters: FLTR's relays reset a relayed connection after 1 MiB, and a week of `GET /history` is several times that uncompressed.
- Durations are whole seconds, and times are RFC 3339.
- Errors look like `{"error": "message"}` and use these status codes:

| Code | When                                                                                           |
| ---- | ---------------------------------------------------------------------------------------------- |
| 400  | Invalid body or value                                                                          |
| 401  | Missing or wrong token                                                                         |
| 403  | Request from outside the home network                                                          |
| 404  | Unknown user                                                                                   |
| 409  | `POST /pair` after an app has paired; `POST /phones` from a paired phone or past 16 phones     |
| 429  | 10 failed authentications from this address within a minute; retry after `Retry-After` seconds |
| 500  | Server-side failure, e.g. disk                                                                 |

## Model

- A **user** is a person who can have several devices. Their devices share one **daily allowance** of active minutes. From FLTR 0.6.20 everything they do online counts, websites too, except the optional categories left off the protocol list (`-protocols`, or the list set with `PUT /protocols`): by default only calls. Before, only what's on the list counted.
- Users come from two places. The **rules file** (`rules.txt`, edited by hand)
  and the **settings file** (`settings.json`, written by this API). The app's
  device rules apply before the rules file, and an allowance set by the app
  overrides `allow=` in the rules file. Deleting a user through the API removes
  only the app's settings, so a user defined in the rules file remains.
- **Extra time** and **pause** apply until the next daily reset only.
- Changes take effect for new connections at once. Open connections of a
  paused user, or of one whose time ran out, are cut at the next usage
  interval (`-usage-interval`, 1 minute by default).

## Endpoints

### `GET /api/v1/status`

```json
{
  "version": "0.2.30",
  "mode": "queue",
  "fail_closed": true,
  "protocols": ["YouTube", "YouTubeUpload", "YouTubeKids"],
  "started": "2026-10-12T08:00:00Z",
  "last_reset": "2026-10-01T17:12:40Z",
  "timezone": "America/Denver",
  "timezone_source": "app",
  "page_https": true,
  "tls_key_exchange": "X25519MLKEM768",
  "time": "2026-10-12T15:00:00Z",
  "uptime_seconds": 25200,
  "appliance_uptime_seconds": 93600,
  "next_reset": "2026-10-13T06:00:00Z",
  "rules": { "ip": 1, "mac": 3, "ja4": 0 },
  "users": 2,
  "protection": {
    "state": "steering",
    "since": "2026-10-12T08:00:30Z",
    "message": "FLTR is protecting the devices on your home network.",
    "devices_active": 9
  },
  "events": [
    {
      "id": 7,
      "time": "2026-10-12T14:31:02Z",
      "kind": "router_side",
      "message": "Both of FLTR's ports are in use, but some devices are connected straight to your router (by cable or its Wi-Fi). FLTR keeps protecting all of them, including any on its second port."
    },
    {
      "id": 6,
      "time": "2026-10-12T08:00:00Z",
      "kind": "offline",
      "message": "FLTR was off or unplugged for about 2 hours, so your devices weren't protected during that time.",
      "from": "2026-10-12T06:01:00Z",
      "to": "2026-10-12T08:00:00Z"
    }
  ]
}
```

`version` is fltr's release (missing before 0.2.25).

`uptime_seconds` is how long fltr has been running since it last started, which a new release, a restart or a power cut resets. `appliance_uptime_seconds` is how long the appliance itself has been on since it booted, which a new release doesn't reset (FLTR 0.4.3 and later; left out if the appliance can't tell).

`last_reset` is when the appliance was last reset to factory settings, with its
RST button or from the app (`POST /reset`; see [Factory reset](../README.md#factory-reset)). It is
missing if it never was, and for the first moments after a button reset,
until the appliance has set its clock. An app that pairs with an appliance that was set up
before can use it to tell the parent the appliance was reset, and when.

`protection` is what network protection covers now:

- `state` is one of:
  - `steering`: FLTR steers every device's traffic through itself (one
    cable, or two while devices are on the router's side).
  - `bridge`: FLTR sits between the router and the devices.
  - `waiting`: not protecting, because the appliance doesn't look like it's next
    to the router (for example, its cable goes somewhere else).
  - `starting`, `off` (network protection is turned off) or `manual`
    (running with the settings FLTR was given).
- `message` says the same in plain words for the parent.
- `devices_active` counts devices FLTR saw traffic from in the last 15
  minutes. A sudden drop while the household is home means devices
  stopped going through FLTR.
- `ipv6` is there only while the home router offers IPv6 and the appliance is
  steering (one cable), which lets devices reach the internet around FLTR:
  with one cable FLTR can only steer IPv4. In bridge mode IPv6 crosses FLTR
  and is filtered like IPv4, so it isn't reported. FLTR hears the router's advertisements
  and the devices' IPv6 neighbor messages (multicast), not the traffic
  itself. `since` is when the router started offering it, `last_advert`
  its latest advertisement, `router` its MAC address, `prefixes` the
  global prefixes devices take addresses from, and `dhcpv6` whether it
  hands out addresses with DHCPv6. `devices` were seen with a global IPv6
  address in the last day, most recent first: `mac`, up to 4 recent
  `addresses`, and `last_seen`. A Wi-Fi access point or switch that
  filters multicast can hide devices. Not reported when network
  protection is off or runs with `-ipv6`.

  ```json
  "ipv6": {
    "since": "2026-12-02T18:00:00Z",
    "last_advert": "2026-12-02T19:20:00Z",
    "router": "aa:bb:cc:00:00:01",
    "prefixes": ["2001:db8:1:2::/64"],
    "devices": [
      {"mac": "02:11:22:33:44:55", "addresses": ["2001:db8:1:2::1234"], "last_seen": "2026-12-02T19:18:40Z"}
    ]
  }
  ```

- `one_way` is there while FLTR masquerades some devices' IPv4 because
  their replies went around it: with one cable, some routers send replies
  straight back to devices (their fast path, NAT acceleration or Express
  Forwarding, or ARP protection ignoring ARP steering), so connections
  weren't all filtered. Each entry has the device's `ip`, `mac` (if known)
  and `since`. While a device is listed, port forwards on the router to it
  don't work. From FLTR 0.2.40.

`events` are changes the parent should hear about, newest first, at most 50. They survive restarts, and `id` keeps increasing, so the app can
remember the last `id` it showed and notify about newer ones. `kind` is a
`state` the appliance changed to (`steering`, `bridge`, `waiting`),
`router_side` (both ports are in use while devices are connected straight
to the router, so FLTR keeps steering all of them; the next one comes only
after the appliance has been in bridge mode again), `request` (someone asked for
something on FLTR's page; `request_id` names it in `GET /requests`),
`night_activity` (a person without a bedtime that night was online late at night:
one of their devices moved over 1 MB in a minute between 10:30 PM and 4:30 AM,
appliance time, with sites that aren't background services: from FLTR 0.4.10,
app and system updates, photo and cloud backup, push notifications and
connection checks don't count, so a phone left charging overnight isn't
reported. One event per person per night, which keeps its `id` and `time`
but grows as the night goes on: `user` is the person, `minutes` how many
minutes they were online between `from` and `to`, `devices` the names of
the devices, and `message` sums it up), or
`bypass_attempt` (from FLTR 0.3.11: a device looked up 3 different VPN or
proxy services within 10 minutes, which FLTR blocked. That's often a phone's
or app's own privacy feature, not someone trying to get around FLTR, so from
FLTR 0.4.4 the message says so calmly; iCloud Private Relay and other lookups phones make on their own
don't count. One event per person, or device that isn't anyone's, per day,
which grows like `night_activity`: `user`, `from`, `devices`, and `sites`
the services looked up, which network protection blocked; for a smart home
device the message says that's unusual for it),
`many_addresses` (from FLTR 0.4.11: a device tried to connect to many internet addresses in a minute, minute after minute: 30 addresses that never answered or 10 on ports worms spread over (TCP 22, 23, 2323, 445, 3389, 5555 and 7547) for 2 minutes in a row for a smart home device, 100 or 30 for 3 minutes for any other. That's how a taken-over camera or computer spreads, though games and file-sharing apps on phones and computers can do it too, and the message says so. One event per device per day, which grows with each further minute: `device` (`mac …` or `ip …`), `mac` when known, `user` if it's someone's, `devices` its name, `from` and `to`, `minutes` over the limit, `addresses` tried in them, `ports` the worm ports among them, and `held`, `true` when FLTR keeps a smart home device to the addresses its own lookups gave it (`kept_since` in `GET /devices`). A device whose connections get no answer at all isn't counted: that's the router sending replies around FLTR (`one_way`). `PUT /devices/{mac}/expected` stops them for a device for 7 days, and `PUT /threat-alerts` for every device),
`risky_connection` (from FLTR 0.4.12: one of a device's connections had a flow risk nDPI found in its first packets, one of `possible_exploit` (a request matching a known exploit pattern, such as Log4J), `clear_text_password` (a password sent without encryption) or `dga_domain` (a connection to a machine-made host name, the way unwanted software finds its server; a name under a cloud's or service's own domain doesn't count, nor, from FLTR 0.6.12, a well-known company's that looks machine-made); from FLTR 0.4.13 also `known_malware` or `testing_tool` (the device's JA4 client fingerprint is on FLTR's list of known malware or of security testing tools, with what it's listed as in `software`, such as `["Covenant"]`; see the README's network protection section). Sites a parent allowed don't alert. For phones and computers the message names the ordinary explanation first. One event per device, risk and day, which grows with each new site: `device`, `mac`, `user`, `devices`, `from` and `to` as for `many_addresses`, `risks` (the one risk) and `sites` (host names, or the server's address without one; at most 10). `PUT /devices/{mac}/expected` stops the risk for those sites on the device, and `PUT /threat-alerts` stops them all),
`large_upload` (from FLTR 0.4.14: a smart home device sent far more to the internet in an hour than its usual hour, which it learns in its first week as smart home gear: above both 10 times its usual (95th percentile) hour and 50 MB. One event per device per day, which grows with each further unusual hour: `device`, `mac`, `user`, `devices`, `from` (the start of the first unusual hour) and `to` as for `many_addresses`, `bytes` (sent in that day's unusual hours), `minutes` (60 for each such hour), `usual_bytes` (its usual hour) and `servers` (the sites most of it went to, at most three). Nothing is blocked. `PUT /devices/{mac}/expected` takes that hour as usual, and `PUT /threat-alerts` stops them),
`smart_home_impostor` (from FLTR 0.3.12: something using a smart home or
shared device's MAC address says different things about itself on the network
than the device did, such as another OS, host name or DHCP fingerprint:
likely someone posing as it to get around their limits. One per device per
day, with `from`, `devices` and `message`),
`signin` (someone signed in a new device as a person on FLTR's page),
`one_way` (FLTR found a device whose replies the router sends straight
back, around it, and now routes its traffic through itself both ways; see
`protection.one_way`),
`pin_locked` (5 wrong PINs for a person: signing in as them is locked for
15 minutes), `ipv6` (the router has offered IPv6 for 2 minutes; the message counts the
devices seen using it, and `protection.ipv6` has the details), `ipv6_off`
(after an `ipv6`, IPv6 no longer gets around FLTR: the router stopped
offering it, which FLTR says only after listening for 30 minutes, so a
restart doesn't report it, or the appliance moved to bridge mode),
`steer_conflict` (another device, named by MAC in the message, claims the
router's address while the router still answers: another filtering device or
a router feature steering traffic too. FLTR stops steering it and keeps its
own traffic going straight to the router), `large_network` (the home
network is larger than a /22, so FLTR doesn't scan it and steers devices
only as they join or reconnect; or it already steers 1,024 devices, the
most it does; both are reported once per device or network, even though
network protection restarts), or `offline` (the appliance was
off or unplugged for 5 minutes or more between `from` and `to`; it's
reported once the appliance is back and its clock is set). `message` is for the
parent, in plain words.

The appliance can't report while it's off or unplugged. When the app can't
reach it on the home network, it should say so too: unplugging it is the
simplest way around it.

`timezone` is the appliance's timezone, for the daily reset and every time of day
FLTR keeps, and `timezone_source` where it came from: `app`
(`PUT /timezone`), `appliance` (`-timezone`; `box` before 0.3.8) or `default` (nothing set, so UTC).
Apps should set it from the parent's phone when it isn't `app`.

`page_https` is whether FLTR's page answers `https://my.fltr.us` now: the
appliance has a trusted certificate for it (from FLTR 0.2.32). Apps should link
to `https://my.fltr.us` when it's true, and `http://my.fltr.us` otherwise;
`http://` always works.

`tls_key_exchange` (from FLTR 0.2.40) is the key exchange of the
connection the request came on: `X25519MLKEM768` is post-quantum (hybrid);
`X25519` or `P-256` isn't.

### `PUT /api/v1/timezone`

`{"timezone": "America/Denver"}` sets the appliance's timezone (an IANA name),
kept in the settings file and in effect at once; `{"timezone": ""}` goes
back to `-timezone`. An unknown name answers 400. It answers like
`GET /status`, and the change is logged (`GET /blocks`, reason `change`,
`change` `timezone`).

Only the appliance's own clock (set over the internet) and this setting count.
What a device says its time or timezone is never does, so changing a
phone's clock or timezone changes nothing on FLTR. Changing the appliance's
timezone, or its clock jumping, never starts a new day early: a new day
starts only at a reset at least 20 hours after the last one, so the day in
progress may run long once, but use isn't wiped.

### `GET /api/v1/users`

Returns all users, sorted by name, as an array of user objects:

```json
{
  "name": "alice",
  "allowance_seconds": 7200,
  "used_seconds": 2580,
  "all_seconds": 9300,
  "extra_seconds": 1800,
  "remaining_seconds": 6420,
  "paused": false,
  "managed": true,
  "devices": [
    { "type": "mac", "value": "aa:bb:cc:dd:ee:01", "source": "settings" },
    {
      "type": "ip",
      "value": "192.168.1.23/32",
      "source": "rules",
      "name": "Living room TV"
    }
  ]
}
```

- `allowance_seconds` is today's allowance. `remaining_seconds` is `allowance + extra − used`, floored at 0, and 0
  while the user is paused. An `allowance_seconds` of 0 means always blocked
  unless extra time is granted.
- `used_seconds` counts a usage interval when the user's devices moved at least 64 KiB in it with anything but background services (updates, push notifications, photo backups, Wi-Fi calling) and what's left off the protocol list. Before FLTR 0.6.20 it counted only what's on the list.
- `all_seconds` (from FLTR 0.6.16) is today's time with any activity on the user's devices, also with what's left off the protocol list, and with quiet spells of up to 5 minutes between two active intervals. It isn't enforced and doesn't change `remaining_seconds`.
- From FLTR 0.4.10, `allowance_days` is each day's allowance (`"mon"` … `"sun"`), present only when days of the week have their own. Which day it is follows the daily reset: until the reset, it's still the day before.
- `managed` is true if the user has an entry in the settings file, so
  `DELETE` applies to it.
- Each device's `source` is `settings` (editable through the API) or `rules`
  (only editable in `rules.txt`).
- `name` is the name given to that exact device rule with `PUT /names`, and
  is missing if there is none.

### `GET /api/v1/users/{name}`

Returns one user object, or 404.

### `PUT /api/v1/users/{name}`

Creates or replaces the user's settings:

```json
{
  "allowance_seconds": 7200,
  "devices": [
    { "type": "mac", "value": "AA:BB:CC:DD:EE:01" },
    { "type": "ip", "value": "192.168.1.23" }
  ]
}
```

- `name` may contain letters, digits, `_`, `.` and `-`.
- `allowance_seconds` can be 0 to 86400. `null` or leaving it out means no
  override, so the rules file and `-allowance` decide.
- `devices` replaces the user's settings devices, not their `rules` devices.
  The `type` is `ip` (an address or prefix) or `mac`. Values are normalized,
  as in the example response above.
- From FLTR 0.4.10, `allowance_days` gives days of the week an allowance of their own, in seconds over `allowance_seconds`: `{"sat": 10800, "sun": 10800}` for two hours on weekdays and three at the weekend. Days are `mon`, `tue`, `wed`, `thu`, `fri`, `sat` and `sun`; each can be 0 to 86400. Leaving it out keeps the days the user has, and `{}` removes them.
- At least one of `allowance_seconds` or `devices` is required.

Returns the resulting user object. A device that already belongs to another
user in the rules file now belongs to this user, because the app's rules
apply first. The user's bedtime and sign-in PIN are kept.

Users also have `has_pin` (they can sign in a new device on FLTR's page, see
[Sign-in](#sign-in)), and devices signed in that way are listed with
`"source": "signin"` until the sign-in ends.

From FLTR 0.3.12, `"shared": true` in the body makes the user a shared device rather than a person: a device the household shares, such as the living room TV, with a bedtime and allowance of its own (the app names them with `_` for spaces, as `Living_room_TV`). Once set it stays until the user is deleted, and the user object has `"shared": true`. A shared device has no PIN (`PUT /pin` answers 400; becoming shared drops one), and FLTR watches its devices for impostors as for smart home devices (see `PUT /smart-home/{mac}`), so copying its address gets a teenager its bedtime, not their own freedom.

### `DELETE /api/v1/users/{name}`

Removes the user's settings and returns 204. Returns 404 if the user has
none, and 409 if they have a [linked phone](#linked-phones-roam-companion).

### `POST /api/v1/users/{name}/extra`

```json
{ "seconds": 1800 }
```

Grants extra time until the next reset and returns the user object.
`seconds` must be non-zero and between −86400 and 86400. A negative value
takes extra time back, but extra time never goes below 0. A user who was out of time gets the internet back at once.

### `PUT /api/v1/users/{name}/pause` and `DELETE /api/v1/users/{name}/pause`

`PUT` pauses the user until the next reset, so they have no time left.
`DELETE` resumes them. Both return the user object, and take effect at once.

From FLTR 0.4.7, a user who is out of time for the day, or paused, gets no internet at all until the reset, as at bedtime: not just the protocols FLTR meters. Their devices are found and cut off the same way, FLTR's page and DNS still answer (so they can ask for more time), and devices that try to go online are logged with reason `allowance_exhausted` or `paused` and `class` `Internet`, at most every 15 minutes per device. An allowance of 0 means no internet at all.

### `PUT /api/v1/users/{name}/bedtime` and `DELETE /api/v1/users/{name}/bedtime`

`PUT` with `{"from": "22:00", "to": "05:00"}` gives the user a bedtime:
every day from `from` to `to` (`to` before `from` spans midnight) their
devices get no internet at all, not just the protocols FLTR manages. Open
connections are cut too. `DELETE` takes it away. Both return the user
object, which has `bedtime` (`from`, `to`) when set, `bedtime_now`, and
`bedtime_ends` while it's bedtime. Changes are logged (reason `change`,
`change` `bedtime`).

- From FLTR 0.4.10, `days` gives nights of the week a bedtime of their own, or none, by the day the night starts: `{"from": "21:00", "to": "06:00", "days": {"fri": {"from": "22:30", "to": "08:00"}, "sat": {"off": true}}}` is 9 PM to 6 AM, but Friday night 10:30 PM to 8 AM and no bedtime on Saturday night. A night's morning belongs to it: Friday's bedtime above ends Saturday at 8 AM. `PUT` replaces the whole bedtime, days included, and the user object has `days` only when some night has its own. A person whose night has no bedtime counts as having none for `night_activity`.
- Times are the appliance's clock in its timezone (`PUT /timezone`). A device's
  own clock or timezone changes nothing.
- It takes effect within a minute, and at once when set. FLTR's page and
  DNS still answer, so a device can show why it's offline.
- The user's devices are found by their MAC rules (and their current IPv4
  addresses) and single-address IP rules; an IP range or a JA4 rule isn't
  one person's device, so it isn't covered.
- Devices that try to go online during bedtime are logged with reason
  `bedtime` (at most every 15 minutes per device). See `GET /blocks` for
  what counts as a try.

### `GET /api/v1/devices`

Lists the devices on the home network FLTR has seen in the last 30 days
(kept across restarts), most recently seen first, at most 512. `active` is
true for those seen in the last 15 minutes, and `since` (from FLTR 0.2.33)
is when the current stretch of activity began: when the device was first
seen, or came back after more than 15 minutes without traffic. Turning a
device's Wi-Fi off and on moves it to now, which shows a parent which
device in the list it is. This helps the app pick devices for a user.

```json
[
  {
    "ip": "192.168.1.10",
    "mac": "aa:bb:cc:dd:ee:01",
    "client_label": "Chrome (QUIC)",
    "ja4": "q13d0313h3_55b375c5d22e_4156cdf64688",
    "host": "www.youtube.com",
    "active": true,
    "last_seen": "2026-10-12T14:59:31Z",
    "user": "alice",
    "rule": "mac aa:bb:cc:dd:ee:01",
    "name": "Alice's phone",
    "manufacturer": "Apple",
    "model": "iPhone15,2",
    "hostname": "Alices-iPhone",
    "device_name": "Alice's iPhone",
    "os": "Apple",
    "dhcp_fingerprint": "1,121,3,6,15,108,114,119,252,95,44,46"
  }
]
```

- `mac` is missing when unknown.
- The FLTR appliance itself isn't listed (by its addresses or MAC addresses):
  it isn't anyone's device. The router is, marked `router`.
- `ip` is the device's IPv4 address whenever the appliance knows it, even if its
  latest connection used IPv6; a device seen only over IPv6 with no known
  IPv4 address shows its IPv6 one.
- `client_label` comes from FLTR's `-labels` file (`labels.txt` in the image).
- `user` and `rule` show what the device matches now.
- `host` is from the device's most recent connection and may be any site.
- `name` comes from `PUT /names`, by the device's MAC address if it has a
  name, or else by its IP address. It is missing if neither has a name.
- `manufacturer`, `model`, `hostname`, `device_name` and `os` are what
  the device says about itself on the home network (see
  [What FLTR learns about devices](../README.md#what-fltr-learns-about-devices)),
  each missing when unknown:
  - `manufacturer` comes from the device's UPnP description or mDNS
    announcements, or else from its MAC address (IEEE registry).
  - `model` is the device's own model name or identifier, e.g.
    `Roku Ultra 4800X`, `Chromecast`, `MacBookPro18,3`.
  - `hostname` is the host name it sent with DHCP, or else its mDNS
    host name.
  - `device_name` is the name it announces for itself, e.g.
    `Living Room TV`. It is not `name`, which people give it in the app.
  - `os` is `Windows`, `Android`, `Apple` or `Linux`, a guess from DHCP
    or mDNS.
- `private_mac` is `true` when the MAC address is a random, locally
  administered one, as phones and laptops use for privacy. It has no
  manufacturer, and may change.
- `dhcp_vendor_class` (DHCP option 60) and `dhcp_fingerprint` (option 55,
  the parameter request list, as comma-separated numbers) are as the device
  sent them, for apps that recognize more devices than FLTR does.
- `router` is `true` for the home network's router: FLTR's default
  gateway, matched by IP address or MAC address. The app shows it but
  doesn't offer to give it to a person. It is missing for other devices.
- `blocked` is `true` when a parent blocked the device from the internet
  (`PUT /blocked/{mac}`, from FLTR 0.2.33). It is missing otherwise.
- From FLTR 0.3.12, `smart_home` is `true` for a device a parent marked as
  smart home gear (`PUT /smart-home/{mac}`), with `lock_from` (when it's
  locked to the sites it learned), `locked` (`true` once it is),
  `learned_sites` (the domains it looked up while learning) and `impostor`
  (`true` while something using its address says different things about
  itself; also for a shared device's). `allowed_sites` lists the domains a parent allowed on this
  device only (`PUT /devices/{mac}/allow/{domain}`), for any device. All are
  missing when they don't apply.
- From FLTR 0.4.11, `kept_since` is when FLTR started keeping a smart home device to the internet addresses its own lookups give it, after it tried to reach many addresses (a `many_addresses` event). It may still reach the home network and the addresses it looks up, so it keeps working with its own cloud; connections to any other internet address are refused. It's let go after a day without trying many addresses, by `DELETE /devices/{mac}/kept`, or by `PUT /devices/{mac}/expected`. FLTR keeps its IPv4 addresses only (`PUT /ipv6` allows IPv6). It's kept across restarts, in `/data/api/scan.json`, and missing for devices FLTR isn't keeping.
- From FLTR 0.4.14, `upload_baseline` is a smart home device's usual hour of sending to the internet, in bytes (the 95th percentile of the hours in its first week as smart home gear, or what a parent said was expected since). An hour above both 10 times it and 50 MB is a `large_upload` event. It's missing for other devices and while the device is still learning.
- From FLTR 0.3.13, `app_seen` is when the FLTR app was last used on the device (to within an hour), for the phones the app runs on: they stay online while the home is paused (`PUT /pause`). It is missing for other devices.

### `DELETE /api/v1/devices/{id}`

From FLTR 0.3.9. Removes a device from the list, by its MAC address (any usual spelling), or by its IP address for a device listed without one: for a device that came by once, such as a guest's phone. The name given to it goes too, and so do its smart home mark, the sites allowed on it alone, and its requests, with any site allowed when it asked (from FLTR 0.6.7). It answers 204, and is logged as a change (`GET /blocks`, reason `change`, `change` `device_forgotten`). If the device comes back, it's listed again as a new one.

A device that is someone's (by the settings or the rules file) or that a parent blocked answers 409: it would vanish from the list while its person or block still applied. Take it from its person, or let it back online, first. A device not listed answers 404.

### `PUT /api/v1/blocked/{mac}` and `DELETE /api/v1/blocked/{mac}`

`PUT` blocks the device with this MAC address (any usual spelling) from
the internet entirely, whoever it belongs to: an unknown device on the home
network, say. `DELETE` lets it back online. Both answer
`{"mac": "68:54:5a:54:01:23", "blocked": true}` (or `false`), with the MAC
address normalized, take effect within 2 seconds, and are logged as a
change (`GET /blocks`, reason `change`, `change` `device_blocked` or
`device_unblocked`). The list is kept in the settings file (`blocked`).

A blocked device shares the firewall set with bedtimes: all its traffic
through FLTR is refused, open connections included. FLTR's page still
opens on it and says it's blocked. Blocking the router, or the phone
making the request, answers 400. A device with a private (random) MAC
address can come back under a new one; sign-in for new devices
(`PUT /signin`) keeps such devices off until someone lets them in.

### `GET /api/v1/pause`, `PUT` and `DELETE /api/v1/pause`

From FLTR 0.3.13 (older appliances answer 404). Pauses the internet for the whole home at once, for dinner time, say. `PUT` pauses it from now, for `{"seconds": 3600}` (1 to 86400), or until a parent resumes it with no body or `{"seconds": 0}`; pausing again starts over from now. `DELETE` resumes it. All three answer:

```json
{
  "paused": true,
  "from": "2026-12-15T01:00:00Z",
  "until": "2026-12-15T02:00:00Z"
}
```

`until` is missing for a pause until resumed, and both `from` and `until` are missing when it isn't paused (`{"paused": false}`). A pause whose `until` has passed is over. `PUT` and `DELETE` take effect within 2 seconds, and are logged as a change (`GET /blocks`, reason `change`, `change` `home_paused` or `home_resumed`). The pause is kept in the settings file (`pause`), so it holds across restarts.

While the home is paused, every device's traffic through FLTR is refused, open connections included (TCP is reset), and from FLTR 0.6.8 connections made to a device from outside too (once the router is known), but for the devices that must stay on:

- the phones the app was used on within the last 30 days (`app_seen` in `GET /devices`), so a parent can resume it, and Android doesn't give up on the home Wi-Fi for mobile data;
- smart home devices (`PUT /smart-home/{mac}`): cameras, doorbells, thermostats;
- the router.

Shared devices, such as the living room TV, are paused like everyone's. FLTR's page still opens on a paused device and says until when the home is paused. As with bedtime, devices FLTR doesn't steer (`PUT /steer-exclude`), and IPv6 around FLTR while it's allowed (`PUT /ipv6`), aren't paused.

### `PUT /api/v1/smart-home/{mac}` and `DELETE /api/v1/smart-home/{mac}`

From FLTR 0.3.12. `PUT` marks the device with this MAC address (any usual spelling) as smart home gear: a thermostat, a camera, a doorbell. It's nobody's, so it has no allowance or bedtime: it's taken off anyone it belonged to (a person it was the only device of, with no allowance of their own, answers 400) and signed out, it's never held at sign-in, and giving it to a person later unmarks it. `DELETE` makes it an ordinary device again and forgets what FLTR learned about it. Both answer `{"mac": "68:54:5a:54:01:23", "smart_home": true}` (or `false`) and are logged as a change (`change` `smart_home`). The list is kept in the settings file (`smart_home`); the router answers 400, and so does the phone making the request.

So that copying its MAC address gets someone nowhere:

- For 7 days after it's marked, FLTR learns the domains it looks up (by registrable domain under the ICANN suffixes, such as `ring.com` or `amazonaws.com`; at most 200). After that it is locked: network protection's resolver answers anything else it looks up with NXDOMAIN, logged as a block (`list` "Smart home lock", `category` "Not its usual sites"). Sites allowed on every device or on this device, and time servers, stay open. A device that learned nothing all week (it was off) keeps learning instead. From FLTR 0.4.15, a device held for reaching many internet addresses (`kept_since`) in its learning week is locked at once to the domains learned so far, and learns nothing more until it's let go; one that learned nothing is only held. The resolver matches a locked device by MAC address, from the neighbor table, so the lock holds over IPv4 and IPv6.
- FLTR keeps what it first heard the device say about itself (OS, host name, DHCP vendor class and fingerprint). Many devices say more than one thing, such as a TV asking for its network settings one way from standby and another when it's on, so from FLTR 0.4.5, for the device's first week (as smart home gear, or from when FLTR first heard it as a shared device) every way it's heard is learned too, without an alert. After that, when what it says matches none of them, the device is listed with `impostor` and a `smart_home_impostor` event tells the parent. `PUT` again, after a reset or update that changed it, says it's really the device: FLTR adds what it heard to what the device may say (before 0.4.5, it forgot what it had heard and listened afresh), and keeps the sites it learned.

### `PUT /api/v1/devices/{mac}/trust`

From FLTR 0.3.12. Says the smart home or shared device with this MAC address is really itself, after a reset or update changed what it says about itself: FLTR stops reporting an impostor (`impostor` in `GET /devices`) and adds what it heard to what the device may say (FLTR 0.4.5; before, it listened afresh). It answers 204 and is logged as a change (`change` `device_trusted`). `PUT /smart-home/{mac}` again does the same for smart home gear.

### `PUT /api/v1/devices/{mac}/allow/{domain}` and `DELETE`

From FLTR 0.3.12. Allows a domain (with its subdomains) that a domain list blocks, or that a smart home device's lock blocks, on one device only, by MAC address (an IP address answers 400), until taken back with `DELETE`. `domain` takes what a parent typed or picked, as for `PUT /allowlist/{domain}`. It answers `{"mac": "68:54:5a:54:01:23", "domains": ["nest.com"]}`, the device's allowed domains now, and is logged as a change (`change` `site_allowed` or `site_disallowed`). At most 100 per device; adult content stays blocked whatever is allowed. Kept in the settings file (`device_allow`), and dropped when the device is removed from the list.

### `PUT /api/v1/devices/{mac}/expected`

From FLTR 0.4.11. "That was expected", for a threat alert about the device with this MAC address: `{"kind": "many_addresses"}` stops `many_addresses` events for it for 7 days, and lets it go if FLTR was keeping it to its usual sites. It answers `{"mac": "68:54:5a:54:01:23", "kind": "many_addresses"}`.

From FLTR 0.4.12, `{"kind": "risky_connection", "risk": "clear_text_password", "sites": ["cam.example"]}`, with the `risks` and `sites` of a `risky_connection` event, stops that risk alerting again for those sites on the device, for good. It answers with the same fields and `mac`.

From FLTR 0.4.14, `{"kind": "large_upload"}` takes the device's latest unusual hour as its usual one (`upload_baseline` in `GET /devices`), so only an hour 10 times that alerts again. It answers `{"mac": "68:54:5a:54:01:23", "kind": "large_upload"}`.

Other kinds, or a `risky_connection` without sites or with a risk that doesn't alert, answer 400. Both are logged as a change (`change` `alert_expected`).

### `DELETE /api/v1/devices/{mac}/kept`

From FLTR 0.4.11. Lets a device FLTR keeps to its usual sites (`kept_since` in `GET /devices`) reach any address again. It answers `{"mac": "68:54:5a:54:01:23", "kept": false}`, or 404 if FLTR wasn't keeping it, and is logged as a change (`change` `device_released`). If it tries to reach many addresses again, it's kept again.

### `GET /api/v1/names` and `PUT /api/v1/names`

Names are labels people give devices, such as "Alice's iPad". They are
kept in the settings file and don't affect filtering.

`GET` returns every name, sorted by type and value:

```json
[{ "type": "mac", "value": "aa:bb:cc:dd:ee:01", "name": "Alice's iPad" }]
```

`PUT` sets one name and returns it:

```json
{ "type": "mac", "value": "AA:BB:CC:DD:EE:01", "name": "Alice's iPad" }
```

- `type` is `mac` or `ip`, and the value is normalized as for users, so an
  IP address becomes `192.168.1.23/32`. Name a device by MAC when it has
  one: the name stays when its IP address changes.
- `name` is trimmed, and is at most 64 characters with no control
  characters. An empty name removes the device's name.

### `GET /api/v1/protocols` and `PUT /api/v1/protocols`

The protocol list says which optional categories count toward each user's daily allowance (once it runs out, the user gets no internet at all): `Media`, `SocialNetwork`, `Streaming`, `Video`, `Game`, `Chat`, `VoIP`, `Music`, `Shopping`, `ArtifIntelligence`, `Children`, `Download`, `VPN` and `Crypto_Currency`. A protocol in one of them doesn't count unless the list has it or its category; everything else, such as `Web`, always counts (from FLTR 0.6.20), on the list or not. Entries are nDPI protocol names such as `YouTube`, or
`category:NAME` for every protocol in an nDPI category. The appliance starts with
`-protocols`; a list set here is kept in the settings file and replaces it,
across restarts, until it is reset.

`GET` returns the list in effect and every protocol nDPI can detect, by
category (both sorted case-insensitively):

```json
{
  "protocols": [
    "YouTube",
    "YouTubeUpload",
    "YouTubeKids",
    "category:SocialNetwork"
  ],
  "default": [
    "category:Media",
    "category:SocialNetwork",
    "category:Streaming",
    "..."
  ],
  "custom": true,
  "categories": [
    { "name": "Media", "protocols": ["YouTube", "YouTubeUpload", "..."] },
    { "name": "SocialNetwork", "protocols": ["Facebook", "Instagram", "..."] }
  ]
}
```

- `default` is the appliance's own list (`-protocols`); `custom` is true when the
  list in effect was set through this API.

`PUT` with `{"protocols": [...]}` replaces the list, and with
`{"protocols": null}` goes back to `default`. It answers like `GET`.

- Entries are trimmed; blanks and case-insensitive duplicates are dropped.
  At least one entry is needed, at most 512, each at most 64 characters with
  no commas. An unknown protocol or category answers 400 and changes
  nothing.
- The new list applies to new connections at once. Users' time used today is
  kept.
- Categories such as `Network`, `Web` or `System` hold what most of the
  internet runs on: listing them would use up allowances, then block, almost
  everything. Apps should offer only the categories that make sense to a
  parent.

### `GET /api/v1/allowlist`, `PUT` and `DELETE /api/v1/allowlist/{domain}`

Sites a parent allowed for every device, although a domain list blocks them.
They are kept in the settings file. An allowed domain covers its
subdomains.

`GET`, and `PUT` and `DELETE` after the change, return the list, sorted:

```json
{ "domains": ["school.example", "www.bet365.com"] }
```

- `PUT` allows `{domain}` (URL-escaped); `DELETE` takes it back. Both are
  idempotent.
- `{domain}` is cleaned: lowercased, and a scheme, path, leading `*.` or
  trailing dot is dropped, so `https://www.Example.com/x` allows
  `www.example.com`. An IP address or a name without a dot answers 400. At
  most 500 sites.
- Some categories can't be allowed: names on a list of category
  `Adult content`, `Malware`, `Phishing`, `Spyware`, `Filter bypass`,
  `VPNs & proxies` or `FLTR test page` (`test.fltr.us`, from FLTR 0.6.15)
  stay blocked, whatever this list or a site request allows, and FLTR's page
  doesn't offer to ask for them.
- This only affects network protection's domain lists (DNS). It doesn't
  unblock the protocols FLTR manages (`GET /protocols`), app rules or IP
  lists.
- Lookups this lets through are logged with reason `allowed`
  (`GET /blocks`).

### `GET /api/v1/check/{domain}`

From FLTR 0.6.20. Whether an ordinary device at home can open a site, and if not, why, for a parent who asks. Nothing is logged or changed. `{domain}` is cleaned as for `PUT /allowlist`, so a whole address works too.

```json
{
  "domain": "bet365.com",
  "host": "bet365.com",
  "blocked": true,
  "list": "HaGeZi Gambling",
  "category": "Gambling",
  "entry": "bet365.com",
  "screen_time": true
}
```

- `host` is the name the answer is about: `domain`, or its `www.` name when only that is on a list.
- `list`, `category` and `entry` are as in `GET /blocks`, for a site on a domain list. `locked` is true when its category can't be allowed (see `PUT /allowlist`), and `allowed` when a parent allowed it on every device, so it isn't blocked.
- `address_blocked`: every address the site has is in a range FLTR blocks, such as a blocked country's. `blocked` is true too, and allowing the site doesn't open it.
- `no_address`: no list has it, but the upstream DNS server gives no address. There's no such site, or the upstream's own family filter blocks it; FLTR can't tell which.
- `unknown`: the upstream DNS server didn't answer, so FLTR only knows that no list blocks it.
- `safe_search`: it's answered with its safe search or restricted version.
- `app` is the app nDPI knows the site by, such as `YouTube`, and `screen_time` is whether using the site uses up daily time: true for every site, unless its app is left off the protocol list (`GET /protocols`).
- `loading`: the lists are still downloading after a start, so the answer may change in a few minutes.
- Fields other than `domain`, `host`, `blocked` and `screen_time` are left out when empty or false.

It answers for any ordinary device: sites allowed on one device, a smart home device's lock, bedtimes, pauses and used-up time aren't considered. A name that isn't a domain answers 400, and 503 means network protection is off or hasn't started. The upstream DNS server sees the name, unless a list blocks it. The answer can take up to about 10 seconds when that server is slow.

### `GET /api/v1/history`

FLTR's long-term record, for audits and charts. Unlike the block log it
never rotates or ages out: it's kept in `history/` in the API directory, a
file per month. Entries come oldest first.

| Query            | Meaning                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------ |
| `since`, `until` | Only entries in this time range (RFC 3339; `until` defaults to now)                                          |
| `type`           | `change` or `hour`                                                                                           |
| `limit`          | The oldest this many, 1 to 10000 (default 1000). Page by passing the last entry's `time` as the next `since` |

`change` entries are every change a parent made, as in the block log
(`client`, `change`, `host`, `detail`).

`hour` entries sum up one hour (UTC, `time` is its start) for one device,
and for a user's managed time:

```json
{
  "type": "hour",
  "time": "2026-11-28T20:00:00Z",
  "user": "alice",
  "device": "mac aa:bb:cc:dd:ee:01",
  "blocks": { "allowance_exhausted": 2, "blocklist": 1 },
  "categories": { "Gambling": 1 },
  "apps": { "YouTube": 2 },
  "allowed": 1,
  "bytes": 1001000,
  "top_domains": [
    { "domain": "googlevideo.com", "bytes": 1000000 },
    { "domain": "roblox.com", "bytes": 1000 }
  ]
}
```

- `blocks` counts blocks by `reason`, `categories` the domain-list blocks
  by kind of site, `apps` the other blocks by app, and `allowed` the
  lookups a parent's allow let through.
- `bytes` is all the device's traffic to the internet in the hour, both
  directions, from the kernel's connection counters; `top_domains` the ten
  sites that moved the most (by registrable domain, or the server's address
  when FLTR saw no name), the rest summed as `other`. Traffic between
  devices at home isn't counted. From FLTR 0.3.11, a connection that sent
  no name (an app that doesn't, or Encrypted Client Hello with `-ech`) is
  named by the lookup through network protection's resolver that gave its
  server's address.
- `top_lookups` (from FLTR 0.3.11) are the ten sites the device looked up
  most in the hour through network protection's resolver, by registrable
  domain, e.g. `[{"domain": "wikipedia.org", "count": 12}]`, the rest
  summed as `other`. It's how often a site was looked up, not time or
  bytes: apps and pages look up many sites in the background.
- An entry with `user` and no `device` has the user's managed time:
  `used_seconds` in the hour and `used_today_seconds` by its end. From FLTR 0.6.16 it also has `all_seconds` and `all_today_seconds`, the same for time with any activity (see `GET /users`).
- `app_seconds` (from FLTR 0.3.3) is how long each app was in use in the
  hour, by nDPI protocol name, e.g. `{"Roblox": 2400, "YouTube": 600}`:
  on the user's entry (no `device`) for someone's devices, whichever device
  it was, and on the device's entry for devices that aren't anyone's. An
  app was in use during a usage interval (`-usage-interval`) when its
  connections moved at least 64 KiB, as for managed time. `TLS`,
  `QUIC` and `HTTP` are sites nDPI doesn't know as an app. Use
  `GET /protocols` to group apps by category.
- `site_seconds` (from FLTR 0.3.10) breaks that `TLS`, `QUIC` and `HTTP`
  time down by site, the registrable domain FLTR saw (TLS SNI, HTTP
  `Host`, QUIC), e.g. `{"wikipedia.org": 600}`: the 20 used longest in
  the hour, on the same entry as `app_seconds` (from FLTR 0.3.11, also named
  by lookups, as for `top_domains`). Sites used in the same
  interval each count it, so they can add up to more than the apps' time;
  connections FLTR saw no name for aren't in it.
- `device` is `mac ...` when FLTR knows the device's MAC address, else
  `ip ...`; `user` is missing for devices that aren't anyone's.
- The hour in progress is written when it ends (or when FLTR stops).

### `GET /api/v1/metrics`

From FLTR 0.3.3. What network protection blocks, and the internet's speed:

```json
{
  "blocked_domains": {
    "Ads": 310000,
    "Adult content": 950000,
    "Gambling": 180000,
    "Other": 1200
  },
  "blocked_domains_total": 1441200,
  "speed_test": {
    "available": true,
    "running": false,
    "last": {
      "time": "2026-12-07T23:10:00Z",
      "download_mbps": 312.4,
      "upload_mbps": 21.7,
      "latency_ms": 11.8,
      "server": "DEN"
    }
  }
}
```

- `blocked_domains` counts the domains on network protection's lists by
  kind of site (each domain once), `Other` for lists FLTR doesn't know. It's
  `null` until the lists have loaded, or without network protection, and
  is updated each time they're fetched again.
- `speed_test.last` is the last speed test since FLTR started (`null` if
  none), and `error` why a newer one failed. Use over time is in
  `GET /history` (`bytes` and `app_seconds`).

### `POST /api/v1/speedtest`

From FLTR 0.3.3. Starts a speed test of the home internet connection from
the appliance and answers `202` at once, with `speed_test` as in
`GET /metrics`; poll that for the result. It uses LibreSpeed
(librespeed.org), open source: from FLTR 0.3.8 the public LibreSpeed server
with the lowest latency from LibreSpeed's list (before, Cloudflare's speed
test). Only a speed test contacts these servers. It measures the way
LibreSpeed's own clients do: latency is the median of 6 empty requests on a
warm connection; download and upload each run 3 requests at once for 15
seconds, leaving out the first 1.5 seconds of downloading and 3 of uploading
while connections ramp up. A test takes about 40 seconds, and on a fast line
moves a few gigabytes. `server` names the server, e.g. "Denver, USA
(Sharktech)". If no server answers, or one fails mid-test, the test fails with
an `error`. `409` while a test is running.

### `GET /api/v1/blocks`

Returns recent entries from the block log (`-block-log`), oldest first. Each
entry has the same form as a line in that file (see the README). The result
is `[]` without a block log.

| Query   | Meaning                                                          |
| ------- | ---------------------------------------------------------------- |
| `since` | Only entries after this RFC 3339 time                            |
| `until` | Only entries before this RFC 3339 time (from FLTR 0.6.17)        |
| `user`  | Only this user's entries                                         |
| `limit` | At most this many of the newest matches, 1 to 1000 (default 100) |

To page back through a time range, pass the first entry's `time` as the next `until`. From FLTR 0.6.17 the current log file and the one rotated before it (`.1`) are searched, so entries go back as far as the log does; before that, only the last 1 MiB of the current file was.

Each entry's `reason` is one of:

- `rule`: blocked outright.
- `allowance_exhausted`: the user's time ran out. From FLTR 0.4.7, a
  device that tried to go online after that has `proto` `any` and `class`
  `Internet`, logged at most every 15 minutes per device.
- `paused`: the user was paused (the same, from FLTR 0.4.7).
- `bedtime`: a device tried to go online during its user's bedtime. These
  have `proto` `any` and `class` `Bedtime`, and are logged at most every 15
  minutes per device.

From FLTR 0.4.8, a device's packets count as a try only when it also looked up at least 3 different sites (such as `youtube.com`) in the minutes before, leaving out what devices look up by themselves: connection and time checks, push notifications, OS and app updates, certificate checks, iCloud and other sync. A phone checking in from a drawer isn't someone trying to go online. Such entries have `host` (the site looked up most) and `sites` (up to 5, most first). If FLTR doesn't answer the home's DNS, every try counts, as before, without `sites`.

- `blocklist`: network protection's DNS resolver blocked the lookup of
  `host` because a domain list has it. `list` names the list for people
  (e.g. `HaGeZi Gambling`, or `Your blocked sites` for `-block`), `category`
  says what kind of thing it blocks (e.g. `Gambling`, `Adult content`,
  `VPNs & proxies`; missing for a list FLTR doesn't know), and `entry` is
  the listed domain that matched (`host` or a parent). These entries have
  `proto` `dns`, no `rule` and no `mode`, and `user` when the device
  belongs to someone.
- `allowed`: not a block. A domain list has `host`, but a parent allowed it
  (`GET /allowlist`, or a site request), so the lookup went through. Shown
  for the record, with the same fields as `blocklist`. FLTR's page leaves
  these out.
- `change`: not a block. A parent changed what FLTR blocks, from the phone
  at `client`, so no change goes without a trace: `change` says what kind
  (`protocols` for `PUT /protocols`, `allowlist_add` and `allowlist_remove`
  for `/allowlist`, `site_allowed` and `site_disallowed` for site requests
  allowed or taken back, and others named with each call), `detail` says how in words, and `host` names the
  site, if any. These have `proto` `app`, `class` `Settings` and no `user`,
  and (from FLTR 0.3.9) `mac`, the phone's MAC address, when the appliance knows it.
  Changes that change nothing (allowing a site twice) aren't recorded.

```json
{
  "time": "2026-10-12T14:20:05Z",
  "proto": "dns",
  "client": "192.168.1.10",
  "client_port": 0,
  "server": "",
  "server_port": 53,
  "mac": "aa:bb:cc:dd:ee:01",
  "class": "DNS",
  "host": "www.bet365.com",
  "user": "alice",
  "reason": "blocklist",
  "list": "HaGeZi Gambling",
  "category": "Gambling",
  "entry": "bet365.com"
}
```

A device's blocks for the same listed domain are logged once every 10
minutes: devices retry blocked names and look each one up several times.
Lists that block all day in the background, without anyone noticing, aren't
logged: ads and trackers (OISD Big or Small), device and app tracking (HaGeZi's native
tracker lists) and pop-up ads. `fltr network -check=<domain>` still shows
every list that has a domain.

`client` is the address the device used, which can be IPv6. Then
`client_v4` is its IPv4 address, if the appliance knows it (by its MAC address,
from its ARP table or the devices it has seen). Apps should show `client_v4` when it's there: it's the
address parents know the device by, and the one names are given under.

`client_name` (from FLTR 0.3.9) is the name given to the device in the app (`PUT /names`), if any, as it is now: it's worked out when the log is read. To name the device, apps should use `client_name`, then `client_v4`, then `client`.

`routine` is true for blocks nobody asked for, such as a browser or phone
checking on its own for an encrypted DNS resolver (Google, Cloudflare,
OpenDNS, Quad9): blocked on purpose so devices keep using FLTR's DNS, and
worth keeping in the log, but not worth telling a parent about. Apps
should leave them out of alerts and notifications. It's worked out when
the log is read, so older entries have it too; FLTR's page leaves them out.

### `GET /api/v1/requests` and `POST /api/v1/requests/{id}`

Requests made on [FLTR's page](../README.md#fltrs-page) (http://my.fltr.us),
newest first, at most 200. Each new one is also an event of kind `request`
with its `request_id` (see `GET /status`), so the app can notify the parent.

```json
[
  {
    "id": "9f2c4e1a7b3d5f60",
    "time": "2026-10-12T15:02:11Z",
    "kind": "site",
    "status": "pending",
    "ip": "192.168.1.10",
    "mac": "aa:bb:cc:dd:ee:01",
    "name": "Alice's phone",
    "user": "alice",
    "host": "www.history-games.example",
    "domain": "history-games.example",
    "list": "ShadowWhisperer Risk",
    "category": "Risky sites",
    "blocked": 3,
    "message": "It's for my history homework"
  },
  {
    "id": "0b6e8d2c4a1f3e57",
    "time": "2026-10-12T14:40:00Z",
    "kind": "time",
    "status": "allowed",
    "ip": "192.168.1.11",
    "user": "bob",
    "minutes": 30,
    "decided": "2026-10-12T14:45:12Z",
    "decision": "allow"
  }
]
```

- `kind` is `site` (unblock a site a domain list blocks), `time` (more
  screen time today) or `guest` (a device waiting to sign in asks to come
  online as a guest; `guest` is the name they typed, `name` the device's,
  see [Sign-in](#sign-in)) or `device` (from FLTR 0.2.33: a device that's
  nobody's says it's `for`'s, from "Is this your device?" on FLTR's page;
  `for` is a person set up in the app, and `mac` is always set).
- `status` is `pending`, `allowed` or `denied`.
- The device that asked: `ip`, `mac` if known, `name` given in the app,
  and `user` if it belongs to someone.
- For `site`: `host` is the name that was blocked and `domain` the listed
  domain that allowing unblocks, with its subdomains. `list` and `category`
  say why it was blocked, and `blocked` is how often the device was
  blocked from it that day.
- For `time`: `minutes` is 15, 30 or 60.
- `message` is in the asker's words, at most 300 characters on one line.
  Show it as text.
- Once decided: `decided`, `decision`, and for an allowed site `until`
  (missing: until taken back).

`POST /requests/{id}` with `{"decision": "..."}` decides one and returns
it:

| Decision       | For      | Effect                                                                                                                                                     |
| -------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `allow_hour`   | `site`   | Unblocks `domain` for the device that asked, for an hour                                                                                                   |
| `allow_today`  | `site`   | The same, until the daily reset                                                                                                                            |
| `allow_always` | `site`   | The same, until taken back                                                                                                                                 |
| `allow`        | `time`   | Gives the user `minutes` more today, like `POST /users/{name}/extra`                                                                                       |
| `allow`        | `device` | Gives the device to `for`, by its MAC address (it leaves anyone else's devices), like adding it with `PUT /users/{name}`; 409 if `for` is no longer set up |
| `allow`        | `guest`  | Lets the guest in until `until` (`{"decision": "allow", "until": "2026-10-14T20:00:00Z"}`; left out: midnight, appliance time), at most 7 days from now    |
| `deny`         | any      | Says no; for an allowed site, takes the allow back                                                                                                         |

A decided request answers 409, except `deny` on an allowed site. An allowed
site is unblocked only for that device, by its MAC address when known, and
only for DNS blocks: app rules and IP blocks still apply. A `time` request
from a device that doesn't belong to anyone can't be allowed (409).

## Sign-in

With sign-in on, a device with a random (private) MAC address that no rule
matches is held at FLTR's page: it gets no internet, and every name it
looks up answers with FLTR's address, so phones show their sign-in prompt
at `http://my.fltr.us/signin`. There, someone picks a person (everyone with
a PIN is listed) and types their PIN, or asks to come in as a guest, which
is a `guest` request for a parent. Devices with a factory MAC address
(consoles, TVs, smart home gear) are never held, nor is a paired phone that
calls this API (it's a parent's).

- A person's sign-in makes the device theirs until the daily reset: their
  allowance, bedtime and rules apply. 5 wrong PINs for a person lock
  signing in as them for 15 minutes (an event of kind `pin_locked`); each
  sign-in is an event of kind `signin`.
- A guest is let in until the time the parent picked, with only the locked
  categories (adult content, malware, phishing, spyware, filter bypasses,
  VPNs) blocked, and no allowance. A device can ask 3 times a day, and at
  most 10 guest requests wait at once; one unanswered for 30 minutes
  lapses.
- The page leaves a cookie, so a phone that comes back with a new random
  address the same day is signed in again without asking.
- From FLTR 0.6.9, while the appliance has its certificate for
  `my.fltr.us` (`page_https`), signing in is HTTPS only: `/signin` over HTTP
  redirects to `https://my.fltr.us/signin`, and the cookie is `Secure`.
- `GET /devices` marks held devices `"held": true`, and a signed-in
  device's sign-in as `"session"`.

### `GET /api/v1/signin` and `PUT /api/v1/signin`

`{"enabled": true}`: whether sign-in is on. Off by default; turning it off
lets every held device go, and keeps the sign-ins.

### `GET /api/v1/ipv6` and `PUT /api/v1/ipv6`

`{"blocked": true}`: whether IPv6 is blocked on the home network (the app's
Block IPv6 switch). On by default: network protection rejects the IPv6 it
forwards (with one cable it keeps steering IPv6, to reject it) and its
resolver answers no IPv6 addresses, so devices use IPv4. Turned off, FLTR
filters IPv6 like IPv4, with two cables (bridge mode) or one (it steers
devices' IPv6 through itself). It takes effect within seconds. Before 0.4.0
it was off by default; since then IPv6 is blocked unless a parent turned the
switch off again.

### `GET /api/v1/oisd` and `PUT /api/v1/oisd`

From FLTR 0.4.8. `{"big": true}`: whether ads, trackers and malware are blocked with [OISD Big](https://oisd.nl/), the default, rather than OISD Small (the app's **Block malware and trackers** switch). Big blocks ads, phishing, malvertising, malware, spyware, ransomware, cryptojacking and tracking; Small, basic ads mostly. Choosing Small is kept in the settings file (`oisd_small`), and network protection downloads the other list and switches to it within a minute or so. If OISD Big can't be downloaded, OISD Small is loaded instead. It applies only while network protection uses its default lists: a `-blocklists` without OISD Big is left as it is. Changes are logged (reason `change`, `change` `oisd`). In 0.4.8 Small was the default and Big a choice (`oisd_big`); from 0.4.9 Big is the default for every home, and an `oisd_big` left in the settings file is ignored.

### `GET /api/v1/flow-risks`

From FLTR 0.4.12. The flow risks FLTR watches that its devices' connections have had (nDPI's, and from FLTR 0.4.13 matches on its JA4 list of known malware), for working out which are worth an alert. `{"risks": [...]}`, in a fixed order, only risks seen so far, each with `risk` (as in `risky_connection` events, or one of `malicious_fingerprint`, `malware_host`, `binary_transfer`, `self_signed_certificate`, `expired_certificate`, `non_standard_port`, which are only counted), `name` (nDPI's description), `alerts` (whether it raises `risky_connection` events), `count`, `first` and `last` seen, and `recent`, the latest 20 connections with it, oldest first: `time`, `device`, `host`, `server` (address and port) and `class` (nDPI's classification). It's kept in `flow-risks.json` next to the settings, saved at most once a minute.

```json
{
  "risks": [
    {
      "risk": "self_signed_certificate",
      "name": "Self-signed Cert",
      "alerts": false,
      "count": 12,
      "first": "2026-12-20T15:00:00Z",
      "last": "2026-12-21T09:12:00Z",
      "recent": [
        {
          "time": "2026-12-21T09:12:00Z",
          "device": "mac 68:54:5a:54:01:23",
          "host": "nas.example",
          "server": "203.0.113.7:443",
          "class": "TLS"
        }
      ]
    }
  ]
}
```

### `GET /api/v1/threat-alerts` and `PUT /api/v1/threat-alerts`

From FLTR 0.4.11. `{"on": true}`: whether FLTR watches for devices behaving as if something unwanted took them over (the app's **Watch for hacked devices** switch), on by default: a device trying to reach many addresses (`many_addresses` events, and keeping a smart home device that does to its usual sites) and, from FLTR 0.4.12, risky connections (`risky_connection` events) and, from FLTR 0.4.14, smart home devices sending far more than usual (`large_upload` events). Turning it off is kept in the settings file (`threat_alerts_off`) and logged (`change` `threat_alerts`). Devices FLTR already keeps stay kept until let go. `-scan-alerts=false`, `-risk-alerts=false` and `-upload-alerts=false` turn their check off whatever the switch says.

### `GET /api/v1/steer-exclude` and `PUT /api/v1/steer-exclude`

`{"devices": ["192.168.1.3", "aa:bb:cc:dd:ee:ff"]}`: the devices, by IPv4
or MAC address, network protection never steers through FLTR, such as Wi-Fi
extenders and access points, or another router or filtering device. They
aren't protected. `PUT` replaces the list (at most 256), writing each
address one way (`AA-BB-CC-DD-EE-FF` becomes `aa:bb:cc:dd:ee:ff`) and
dropping repeats; anything else is a 400. A steered device added to the
list is handed back to the router within seconds; one removed is steered
again when it next announces itself or the next scan finds it. The appliance's
`-exclude` option adds to this list.

### `POST /api/v1/reset`

`{"confirm": "reset"}` resets the appliance to factory settings, as its RST button does (see [Factory reset](../README.md#factory-reset)), for an appliance sold or given away. It answers 202 `{"resetting": true}`, then FLTR stops within a second and Ramekin starts it again. At that start FLTR forgets every paired app, so the token stops working, and its people, rules, names, allowed sites, allowance use and block log. It then starts as a new appliance, and the first app to tap **Find my FLTR appliance** pairs with it. The reset is recorded before the answer, so it happens at the next start even if the power goes out first. A body without the confirmation is a 400. Appliances from before 0.4.1 answer 404. Like the button, it leaves alone the settings given with `ramekin device set`.

### `PUT /api/v1/users/{name}/pin` and `DELETE /api/v1/users/{name}/pin`

`{"pin": "1234"}` (4 to 6 digits) sets the person's PIN; `DELETE` removes
it, so they're no longer offered on the page. Returns the user. The appliance
keeps only a salted hash.

### `GET /api/v1/sessions`, `PUT` and `DELETE /api/v1/sessions/{id}`

The sign-ins in effect, newest first:

```json
[
  {
    "id": "5a1c9e0f2b7d4e63",
    "kind": "guest",
    "guest": "Sam",
    "start": "2026-10-12T18:00:00Z",
    "end": "2026-10-13T06:00:00Z",
    "latest": "2026-10-19T18:00:00Z",
    "devices": [
      {
        "mac": "06:aa:00:00:00:32",
        "ip": "192.168.1.32",
        "name": "Sam's phone"
      }
    ]
  }
]
```

`kind` is `person` (with `user`), `guest` (with `guest`, the name they
typed, and `latest`, the latest `end` allowed) or `parent` (a paired
phone). `PUT /sessions/{id}` with `{"until": "..."}` changes a guest's
end, up to `latest`. `DELETE /sessions/{id}` signs it out: with sign-in
on, its devices are held again.

## Admin phones

From FLTR 0.6.0, each paired phone has a token of its own, so one phone can be removed without unpairing the others. A phone pairs by sending `POST /api/v1/phones` on the home network with the appliance's token from the QR code (or `POST /pair`), or with an invitation code from another phone, and uses the token it gets back from then on. Apps from before 0.6.0, which send the appliance's token with every request, get 401 until they're updated and pair again. A new token (`-unpair`) or a factory reset unpairs every phone; the phones are in `phones.json` in `-api-dir`, with only a hash of each token.

### `POST /api/v1/phones`

With the appliance's token or an invitation code, and an optional body `{"name": "Pixel 9"}` (at most 64 bytes): pairs this phone. It answers 201:

```json
{ "id": "5a1c9e0f2b7d4e63", "name": "Pixel 9", "token": "<64 hex chars>" }
```

Only on the home network (403 away from home). A phone that's already paired gets 409, and so does a 17th phone. An invitation pairs one phone: used or expired, it's a 401. Logged as a change (`change` `phone`). Pairing with the appliance's token also closes [pairing without the QR code](#pairing-without-the-qr-code).

### `GET /api/v1/phones`

```json
[
  {
    "id": "5a1c9e0f2b7d4e63",
    "name": "Pixel 9",
    "added": "2026-12-21T18:00:00Z",
    "last_seen": "2026-12-21T19:00:00Z",
    "mac": "5c:33:7b:e1:50:a6",
    "this": true,
    "remote": true
  }
]
```

`this` marks the phone asking, and `remote` a phone with remote access on. `last_seen` is updated at most once an hour. `mac` is the phone's MAC address on the home network when it last used the API there (FLTR 0.6.1), so the app can call it by the name it has in `GET /devices`.

### `DELETE /api/v1/phones/{id}`

Unpairs that phone: its token stops working at once, and its remote access is turned off, which cuts it off if it's connected. The other phones stay paired. Answers as `GET /phones`; 404 for an unknown ID. Logged as a change (`change` `phone`).

If the appliance can't save the change, the phone is still cut off at once, but the answer is 500, since the phone would be paired again after a restart. The same `DELETE` then tries saving again: 200 once it's saved, 500 while it still fails, and 404 once there's nothing left to save. A pairing (`POST /phones`) that can't be saved isn't made, and answers 500.

### `POST /api/v1/phones/invite`

Returns an invitation code, `{"token": "<64 hex chars>", "expires": "2026-12-21T18:10:00Z"}` (201), for a pairing QR code that one phone shows another: the same `fltr://pair` URI as the appliance's, with the code as `token`. It pairs one phone within 10 minutes, and does nothing else. At most 4 wait at once (409).

## Linked phones (Roam Companion)

From FLTR 0.6.18, a person's phone with [Roam Companion](https://github.com/ascension-association/RoamCompanion) can be linked to the appliance. It keeps that person's rules on the phone itself, wherever it is. **This can still change.**

A linked phone isn't a parent's phone. Its key only syncs: it can't read or change anything else, and using it neither lets the phone skip [signing in](#sign-in) nor keeps it online while the home is paused. At most 16 phones can be linked. They are in `companions.json` in `-api-dir`, with only a hash of each key.

Unpairing the parents' phones (`-unpair`) doesn't end the links. A factory reset does: it erases the family's key (`family.key`), so a phone that's still locked then needs its recovery code. Release linked phones before a reset.

### `POST /api/v1/users/{name}/companions`

From a parent's phone: a code that links one phone to this person, `{"token": "<64 hex chars>", "expires": "2026-12-24T18:10:00Z"}` (201). It works once, within 10 minutes, and at most 4 wait at once (409). The app shows it as a QR code, `roamcompanion://link?pin=...&token=...&url=...`, with the same `pin` and `url` as in a [pairing URI](#pairing).

### `POST /api/v1/companion/link`

From Roam Companion on the home network, with the link code as the token and an optional body `{"name": "Alice's phone", "app_version": "0.1.0"}`. It answers 201:

```json
{
  "id": "5a1c9e0f2b7d4e63",
  "user": "alice",
  "token": "<64 hex chars>",
  "family_key": "<base64 SPKI, P-384>",
  "rules": { "payload": "<base64>", "signature": "<base64>" }
}
```

`token` is the phone's own key from then on. A code that's been used or has expired is a 401.

### `POST /api/v1/companion/sync`

From Roam Companion, with the phone's key. Every field is optional:

```json
{
  "version": 1798135040846,
  "wait_seconds": 25,
  "app_version": "0.1.0",
  "protected": true,
  "can_lock": true
}
```

It answers `{"rules": {"payload": "...", "signature": "..."}}` as soon as the phone's rules are newer than `version`, or after `wait_seconds` (at most 25) with the rules as they are, so a change reaches a waiting phone within about a second. A phone has one sync waiting at a time: a new one ends the one before it. `protected` is whether the phone's lock and filter are on. `can_lock` (FLTR 0.6.20) is whether Android lets Roam Companion lock the phone, as its device owner: a release ends that, and linking the phone again doesn't bring it back. Unknown fields are ignored here and in `/companion/link`, as Roam Companion may be newer than the appliance. For now it works only on the home network.

`signature` is an ECDSA signature with SHA-384 (Java's `SHA384withECDSA`), by `family_key`, of `fltr-companion-rules-v1`, a newline and the bytes `payload` encodes. Those bytes are JSON:

```json
{
  "phone": "5a1c9e0f2b7d4e63",
  "version": 1798135040846,
  "issued": "2026-12-24T18:00:00Z",
  "user": "alice",
  "timezone": "America/Denver",
  "day_start": "2026-12-24T07:00:00Z",
  "day_end": "2026-12-25T07:00:00Z",
  "allowance_seconds": 7200,
  "allowance_days": { "sat": 10800 },
  "extra_seconds": 900,
  "used_seconds": 3600,
  "paused": false,
  "bedtime": { "from": "21:00", "to": "06:00" },
  "home_pause": {
    "from": "2026-12-24T18:00:00Z",
    "until": "2026-12-24T18:30:00Z"
  },
  "allow": ["school.example"],
  "oisd_small": false
}
```

- A phone must refuse rules with a bad signature, for another `phone`, with a lower `version` than it has, or with the same `version` issued earlier.
- `version` goes up with every change except `used_seconds`, which changes all the time.
- The numbers are for the day from `day_start` to `day_end`. After it, a phone that hasn't synced starts over with that weekday's allowance.
- `bedtime` is in `timezone`, as in [`PUT /users/{name}/bedtime`](#put-apiv1usersnamebedtime-and-delete-apiv1usersnamebedtime). `home_pause` without `until` lasts until a parent resumes it. `allow` is the household's allowed sites.
- With `"release": true`, a parent released the phone: it removes its lock, then syncs once with `{"released": true}`, and its key stops working. Roam Companion sends the same when it's released on the phone with its recovery code.

Once a phone is no longer linked, it gets 401. It keeps its last rules then: only signed ones release it.

### `GET /api/v1/companions` and `DELETE /api/v1/companions/{id}`

`GET` lists the linked phones, for a parent's phone:

```json
[
  {
    "id": "5a1c9e0f2b7d4e63",
    "user": "alice",
    "name": "Alice's phone",
    "linked": "2026-12-24T18:00:00Z",
    "last_seen": "2026-12-24T19:00:00Z",
    "mac": "56:50:a3:0a:1b:f8",
    "app_version": "0.1.0",
    "protected": true,
    "can_lock": true
  }
]
```

`mac` is the phone's MAC address on the home network when it last linked or synced there (FLTR 0.6.19), so the app can find it in `GET /devices`; it's missing until known. `protected` and `can_lock` (FLTR 0.6.20) are what the phone last said, and missing until it says. With `"can_lock": false` the phone is linked but can't be locked until Roam Companion is set up on it again.

`DELETE` releases the phone and answers as `GET`. It stays listed, with `"releasing": true`, until the phone confirms. With `?forget=true` the appliance forgets the phone at once without releasing it, for one that was lost or reset: if it's still locked, it needs its recovery code.

A person with a linked phone can't be deleted (`DELETE /users/{name}` answers 409) until it's released or forgotten. Linking, releasing and forgetting are logged as changes (`change` `companion`).

## Remote access

From FLTR 0.5.0, a phone that turns remote access on (on the home network) reaches the API from anywhere, over [libp2p](https://libp2p.io). The appliance holds a reservation on every relay FLTR runs, listed in the TXT records of `_dnsaddr.relay.fltr.us`, so a phone reaches it through any of them however the home's router is set up; hole punching then often connects the two directly. The appliance connects to the relays only while at least one phone has remote access on, so a family that never turns it on sends nothing to FLTR's relays.

The app opens a libp2p stream to the appliance's peer ID with protocol `/fltr/api/1.0.0`, and runs its usual TLS connection to the API inside it: the same certificate pin, the phone's own token, the same endpoints. The relays see only that TLS connection, wrapped again in libp2p's own TLS 1.3. A relayed connection lasts at most 10 minutes and carries at most 1 MiB; the app dials again after that, and once hole punching connects the phone directly, these limits don't apply.

Away from home, everything works as at home except pairing (`/pair` answers 403) and turning remote access on for a phone. Only phones whose peer IDs are registered may open streams: a connection from any other peer is closed. A peer ID belongs to the paired phone that registered it, and only that phone's token works over its connection. Phones registered before FLTR 0.6.0 turn remote access on again after they pair again. Changes made away from home are logged with "(away from home)" after their detail. A new token (`-unpair`) or a factory reset turns remote access off for every phone.

```
-remote=true                       # default; false turns remote access off
-remote-relays=/dnsaddr/relay.fltr.us  # default; or relay addresses ending in /p2p/<peer ID>, comma-separated
-remote-port=0                     # default: any free UDP and TCP port
```

The appliance's libp2p identity key is `remote.key` in `-api-dir`, and the phones are in `remote.json`.

### `GET /api/v1/remote`

```json
{
  "available": true,
  "peer_id": "12D3KooW…",
  "relays": "/dnsaddr/relay.fltr.us",
  "on": true,
  "reserved": 2,
  "relay_count": 2,
  "phones": [
    {
      "peer_id": "12D3KooW…",
      "name": "Pixel 9",
      "added": "2026-12-21T18:00:00Z",
      "connected": true
    }
  ],
  "away": false
}
```

`available` is false on an appliance started with `-remote=false`. `peer_id` is what the app dials, and `relays` where to find the relays. `on` is true while a phone has remote access on; `reserved` is how many of the `relay_count` relays hold a reservation for the appliance (both 0 while it starts). `connected` marks phones reaching the appliance now, and `away` is true when this request came over remote access.

### `PUT /api/v1/remote/phones/{peer_id}` and `DELETE`

`PUT` turns remote access on for the phone with this libp2p peer ID (the app makes its own key), with an optional body `{"name": "Pixel 9"}` (at most 64 bytes). It works only on the home network (403 away from home). At most 16 phones (409). A paired phone has one peer ID: registering a new one replaces its old one, and another phone's peer ID is a 409. `DELETE` turns it off, and cuts that phone off at once; it works away from home too, and so does removing the paired phone. Both answer as `GET /remote`, and are logged as a change (`change` `remote_phone`). If the appliance can't save the change, a removed or replaced peer ID is still cut off at once, but the answer is 500, since it would have remote access again after a restart; the same `DELETE` again tries saving again, as for `DELETE /phones`.

## Polling

The API doesn't push updates. While the app is open, poll `GET /users` every
30 to 60 seconds; use is measured once per usage interval, so faster polling
shows nothing new. To notify the parent about `events` while the app is
closed, poll `GET /status` in the background (every 15 minutes is enough)
while the phone is on the home network.

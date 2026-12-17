# Network use by device

Part of the [README](../README.md): settings go in `config.json`, described
under its [Configuration](../README.md#configuration).

Set `activity.enabled` to `true` (off by default) and NetSentinel writes
`data/activity.json` every 5 minutes: what each device used the internet for in
the last 24 hours, for another program on this PC to read. A gateway's flow log
names only the flows whose lookups it answered itself; this names them from the
wire. The file is written whole and then swapped in, so a reader never sees half
of one. It records what everyone on the network visits, which is why it is off
until you turn it on, and nothing in it leaves the PC. On a mirror port
([network sensor mode](NETWORK-SENSOR.md)) it covers the network;
otherwise, this PC.

A device is an address on this network: a private one, one of this PC's own, or
on a mirror one whose frames are not the router's. For each, only its traffic
with the internet counts:

- **hostnames**: the names it looked up, the server names in its TLS and QUIC
  handshakes, and the Host of its plaintext HTTP requests, with how many of each
  (`dns`, `tls`, `http`, and `count` for all three), the data sent and received
  on its connections to that name (named by the handshake, or by the address
  its lookup was answered with) and when it was first and last seen. Only names
  the device itself sent count: an internet client's server name, on a
  connection to a server here, is not a site the server visited. The busiest
  `activity.max_hostnames` (300) are kept.
- **protocols**, told apart by their first bytes: `bittorrent` (the peer
  handshake over TCP or uTP, DHT, the UDP tracker and HTTP tracker announces),
  `wireguard` (its handshakes), `openvpn` (a client starting a session, plain,
  with tls-auth or with tls-crypt), `tor` (a connection to a running relay on the
  threat data's list), `stratum` (mining in the clear) and `mining-pool` (a name
  on `rules/mining_pools.json`, which is how mining over TLS shows). Each has the
  connections it was seen on (`count`), how many of those the other end started
  (`inbound`), the data on them, and the signatures that matched (`how`).
  Games have no signature here: they show as their sites' names.

The router's own traffic and the lookups resolvers make for others are left out.
Counts are a floor: above twice `capture.max_pps` the capture drops packets
before they are counted. The hours are kept in memory, so after a restart the
file starts again; `since` says from when. Devices are listed busiest first.

```json
{
  "format": 1, "generator": "NetSentinel 1.19.0",
  "generated": "2026-12-11T15:05:00Z", "since": "2026-12-10T15:00:00Z",
  "window_hours": 24, "sensor_mode": "network", "devices_not_kept": 0,
  "devices": [{
    "ip": "192.0.2.20", "mac": "00:00:5e:00:53:20", "macs": ["00:00:5e:00:53:20"],
    "first": "2026-12-11T08:02:11Z", "last": "2026-12-11T15:04:58Z",
    "bytes_out": 2100000, "bytes_in": 48000000,
    "hostnames_seen": 412, "hostnames_truncated": true,
    "hostnames": [
      {"name": "www.example.com", "count": 14, "dns": 9, "tls": 5, "http": 0,
       "bytes_out": 310000, "bytes_in": 9200000,
       "first": "2026-12-11T08:02:11Z", "last": "2026-12-11T14:40:03Z"}
    ],
    "protocols": [
      {"name": "wireguard", "how": ["handshake initiation"], "count": 1, "inbound": 0,
       "bytes_out": 820000, "bytes_in": 3100000,
       "first": "2026-12-11T09:15:40Z", "last": "2026-12-11T15:04:58Z"}
    ]
  }]
}
```

`mac` is the most recent of `macs` (an address that changed hands in the day has
two), and `null` for a device on another network, whose frames carry the
router's MAC. Times are UTC. `devices_not_kept` counts devices past 4,096 in an
hour, and `hostnames_truncated` says a device's list is not all it named.

## Remote-control tools, tunnels and drop services

`data/remote_services.json` is the memory of the REMOTE-SERVICE rule (see the
README's feature list): for each device and each watched service it has used
(remote-control tools, tunnels and tunnel addresses, bot, chat, paste and
file-drop sites, attack-test callbacks, "what is my IP" services), when it was
first and last used. It is how a device's use of a tool alerts once and not
again after a restart, and it is also there for another program on this PC to
read.

It differs from `activity.json` in four ways:

- It is written whenever the rule is on, which it is by default
  (`remote_services.enabled`); turned off, nothing is recorded and the file is
  not written. `activity.json` is written only with `activity.enabled`.
- It holds only the services on the rule's list, not every site a device
  named.
- It keeps each device and service across restarts, not the last 24 hours:
  up to 10,000 pairs, the longest unused dropped first (`pairs_not_kept` counts
  them, and a dropped pair alerts again if it comes back).
- It is written at most every two minutes when something changed, and at stop,
  whole and then swapped in. A file that cannot be read is set aside as
  `remote_services.json.broken-<date>`, not written over.

A device is its MAC where its frames carry its own, else its address: in host
mode this PC, on a mirror port every device whose frames are not the router's.
A use is the server name in its TLS or QUIC handshake or the Host of its plain
HTTP request, or, for remote control, tunnels and callbacks only, a name it
looked up itself. Nothing in it leaves the PC.

```json
{
  "format": 1, "generator": "NetSentinel 1.20.0",
  "generated": "2026-12-16T15:05:00Z",
  "table": "IDS-Pi bin/ids-analyze.py, commit 505695a (2026-12-16)",
  "pairs_not_kept": 0,
  "devices": [{
    "device": "00:00:5e:00:53:20", "ip": "192.0.2.20", "mac": "00:00:5e:00:53:20",
    "services": [{
      "id": "anydesk.com", "name": "AnyDesk", "kind": "remote-control",
      "class": "remote", "first": "2026-12-16T09:15:40Z",
      "last": "2026-12-16T15:04:58Z", "count": 14,
      "hosts": ["relay-1.net.anydesk.com"], "how": ["dns", "tls"],
      "alerted": true, "baseline": false}]
  }]
}
```

`kind` is `remote-control`, `tunnel`, `drop`, `callback` or `ip-lookup`;
`class` is the finer one from the list (`remote`, `tunnel`, `hosted`, `bot`,
`shared`, `callback`, `iplookup`). `hosts` holds a few of the names that showed
the use, and `how` whether they came from a lookup (`dns`), a handshake
(`tls`) or a plain request (`http`). `alerted` says whether its first use
raised an alert; `baseline`, that it was first used while the baseline was
learning (and so did not). `mac` is `null` for a device whose frames carry the
router's. Times are UTC. Devices are sorted by `device`, services by first
use.

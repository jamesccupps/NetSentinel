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

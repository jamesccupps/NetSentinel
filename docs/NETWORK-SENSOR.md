# Network sensor (SPAN/mirror) mode

Part of the [README](../README.md): settings go in `config.json`, described
under its [Configuration](../README.md#configuration).

NetSentinel normally watches the computer it runs on. Give it an adapter that
receives a switch's mirror (SPAN) port, such as a second network card with no
address of its own plugged into the mirror of the router's uplink, and it sees
the whole network instead: every device's internet traffic and everything
routed between networks (VLANs). It does not see two devices on the same
network talking through the same switch; their packets never reach the port
that is mirrored.

From there several things the rules take for granted stop being true. Both ends
of each connection are other machines, so this computer's listening ports
cannot say which end is the server, and a reply looks like a connection of its
own. Every routed packet carries the router's MAC, and the router has an
address on every network. The router resolves names for everyone. Published
services are probed from the internet all day. Set `sensor.mode` to `network`
for this (in `config.json`; it applies at the next start), and name the
capture adapter in `capture.interface`:

```json
{
  "capture": {"interface": "\\Device\\NPF_{the mirror adapter's GUID}"},
  "sensor": {
    "mode": "network",
    "router_macs": ["00:00:5e:00:53:01"],
    "router_ips": [],
    "dns_servers": ["192.168.10.5"],
    "published_services": ["192.168.10.20:443", "192.168.10.20:25565", "172.17.0.0/16"],
    "inbound_session_min_bytes": 1,
    "dns_tunnel_min_names": 3
  }
}
```

| Setting | Default | What it is |
|---|---|---|
| `mode` | `host` | `host`: this computer's own traffic, as always. `network`: a mirror port |
| `router_macs` | `[]` | The routers' MACs. The gateway MAC NetSentinel pins (this computer's own gateway's) counts without being listed |
| `router_ips` | `[]` | The routers' addresses on each network. Also learnt: every address a router's MAC answers for in ARP |
| `dns_servers` | `[]` | Servers that look names up for other hosts (a domain controller, a Pi-hole). The routers' addresses count too, and so does any host here seen answering the DNS queries of three others (answers no one asked for do not count) |
| `published_services` | `[]` | What the internet can reach here (port forwards, a DMZ): `"address"`, `"address:port"`, `"[IPv6]:port"` or `"network/length"` (a server's container addresses). Empty: whatever accepts a connection from the internet counts |
| `inbound_session_min_bytes` | 1 | Data each end must send before a connection from a listed address counts as a session |
| `dns_tunnel_min_names` | 3 | Different long encoded names one device looks up under one domain in five minutes before DNS tunnelling is reported |

What changes in network mode:

- **Who started each connection.** The capture follows every TCP and UDP
  connection, before the analysis cap: the SYN's sender started it (or a
  SYN-ACK's receiver). For one joined mid-way, an end that has accepted
  connections, or a listed published service, is the server; otherwise the end
  on a service's port (below 1024, or one such as 3478, 8080 or 10001) against
  a port a client picks (32768 and up); otherwise whoever sent the first packet
  seen. It also counts what each end sends, from the headers (Ethernet's
  padding is not data). Bounded by `analysis.max_flows_tracked`.
- **Port scans** count only what the end that started a connection sends. A
  reply never counts: access points answering their controller's checks from
  port 10001, each to a new port of the controller's, were "port scans". A scan
  sent from source port 53 (`nmap -g 53`) counts, in either mode.
- **Alerts read the way the connection went:** source is the end that started
  it. A server's reply to an attacker is not the server reaching out.
- **ARP.** A router's MAC answering for an address on every network is not "One
  MAC Claiming Many IP Addresses". Each address it answers for is pinned to it
  like the gateway's, so another MAC claiming one is "Gateway Impersonation".
- **DNS.** A resolver's lookups are its clients': a host in `dns_servers` (or a
  router, or a learnt resolver) is not judged for DGA bursts, DNS tunnelling,
  suspicious TLDs or query floods, and lookups to it are not a flood. Clients'
  own queries are judged wherever the mirror sees them. A device's tunnelling is
  reported once it has sent `dns_tunnel_min_names` different encoded names (a
  tunnel sends hundreds), not for one: a phone's fraud-check service and a TV's
  voice assistant send one now and then. STUN on port 53 (TURN servers listen
  there) and "names" with control characters in them are not read as DNS.
- **Listed addresses reaching in.** An address on an attacker list connecting to
  a published service without getting a session going (no data both ways) is
  "Listed Address Probing a Published Service", LOW, once an hour per address,
  with what it tried that day. A session (data both ways) is "Known Malicious
  IP" as before, once an hour per service; so is reaching an internal service
  not in `published_services`, when that is set. A device here connecting to a
  listed address is unchanged.
- **Known-bad ports** between two devices of this network (a camera and its
  recorder on 6666) are LOW, once a day per pair. To or from the internet they
  stay HIGH.
- **Frames delivered twice.** A mirror that copies both directions can hand
  over one frame two or three times, microseconds apart. A frame that is byte
  for byte one handed over in the last 3 ms is dropped before anything counts
  it, so floods, brute force and the ARP rules see what happened once. Health
  shows how many were dropped as duplicates. A real repeat (a retransmission,
  an announcement sent again) comes far later and still counts.
- **Rules about every device.** On a mirror the rules below cover the network,
  where on one PC they see only that PC's own traffic:
  - **PORT-SWEEP**: one device trying one port on 24 hosts here in five minutes,
    at least half of them addresses that have sent nothing. **ARP-SWEEP** and **NDP-SPOOF**
    read broadcast and multicast messages, so they see what the mirror carries
    of each network. The routers' MACs (`router_macs`, and the pinned gateway's)
    may answer for the IPv6 router's address without being NDP-SPOOF.
  - **BRUTE-FORCE** between any two devices: logins a service refused, or
    connections no bigger than a refusal from a client with no session there
    in the last hour.
  - **BEACON** and **REMOTE-SERVICE** per device: each device's check-in
    schedules, and its first use of each remote-control tool, tunnel or drop
    service (`data/remote_services.json`).
  - **SYN-FLOOD-TARGET**: over 1,000 SYNs in ten seconds at one host here from
    two or more sources.
  - Each device's own name, from its DHCP, mDNS, LLMNR and NetBIOS messages,
    on the device list.

  The sweeps judge nothing for the first five minutes of a run: an address
  counts as unused only once NetSentinel has listened that long.

`/api/status` shows what the sensor has worked out under `ids.sensor`: the
router addresses, resolvers and published services. Two limits to know: a
resolver on a client's own network forwards that client's lookups out of the
mirror's sight, so tunnelling through it is not attributed; and the uploads
history (`DATA-EXFIL`) still keys uploads by program, which on a sensor is
"Unknown" for every device.

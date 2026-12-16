# NetSentinel

**Network monitor and intrusion detection for Windows, with machine-learning anomaly detection**

NetSentinel is a desktop network security application that monitors all traffic on your machine, detects anomalies using machine learning, and alerts you to suspicious activity in real time. It learns your network automatically — no configuration required.

**[⬇ Download NetSentinel.exe](https://github.com/jamesccupps/NetSentinel/releases/latest/download/NetSentinel.exe)** (Windows; live capture needs [Npcap](https://npcap.com/)) · [All releases](https://github.com/jamesccupps/NetSentinel/releases) · [Website](https://jamesccupps.github.io/NetSentinel/)

![Python](https://img.shields.io/badge/python-3.11+-blue) ![Platform](https://img.shields.io/badge/platform-Windows-lightgrey) ![License](https://img.shields.io/badge/license-MIT-green) [![Tests](https://github.com/jamesccupps/NetSentinel/actions/workflows/test.yml/badge.svg)](https://github.com/jamesccupps/NetSentinel/actions/workflows/test.yml)

![NetSentinel's dashboard while monitoring: packets, bandwidth, active flows and alert counts, traffic and bandwidth charts, the protocol breakdown, and recent alerts for DGA domains, DNS tunneling, a known malicious IP, ARP spoofing and a port scan](site/images/dashboard-dark.png)

## Key Features

**Traffic Monitoring** — Full packet capture with live bandwidth charts, protocol breakdown, bidirectional flow tracking, and process identification.

**TLS Inspection** — Reads the plaintext ClientHello to recover the destination
hostname (SNI) and a JA3/JA4 client fingerprint from *encrypted* connections. The SNI
works even when the host uses DNS-over-HTTPS, because it comes from the handshake
rather than a DNS query. JA4 identifies the client software, so malware using its own
TLS stack stands out even when everything it sends is encrypted.

**Machine Learning** — Isolation Forest anomaly detection trained on your traffic baseline, with Welford's online statistics for O(1) incremental learning.

**Beaconing Detection** — Malware checks in with its server on a timer. NetSentinel keeps each device's check-ins to each destination for a day (a check-in is a burst of packets, however many) and scores how scheduled they are using quartile skew, median absolute deviation and payload-size consistency, which survive the jitter every C2 framework adds. A schedule kept up for an hour (20 check-ins or more, 10 seconds apart or slower) that nothing ordinary explains is a **BEACON** alert: LOW when the destination has a name, MEDIUM for a bare address, once a week per device and destination. Time servers, DNS, STUN, WireGuard and Tailscale keep-alives, a big provider's own services, updaters, whitelisted names and what the baseline learned are not reported. Every program that polls its maker's servers looks like a beacon, so for its first day of monitoring the rule only learns: schedules seen then are this network's own.

**Intrusion Detection** — Rule-based detectors: port scans, brute force (logins a service refused, or connections the size of a refused login), SYN floods from one source or from many at one target, ICMP floods and ping sweeps over IPv4 and IPv6, suspicious DNS and DNS tunneling, data exfiltration, threat intelligence feeds, and more. Since v1.9.0 they also run on the monitoring PC's own traffic, which they used to skip.

**LAN threats** — ARP spoofing (with the gateway's MAC pinned), IPv6 neighbor spoofing of the router (NDP-SPOOF, the IPv6 form of ARP spoofing), rogue DHCP, DHCPv6 and IPv6 router advertisements, LLMNR/NBT-NS/mDNS poisoning, ARP sweeps (one host asking for many addresses nobody uses, as `nmap -sn` does) and port sweeps (one port tried on many hosts here), lateral movement over SMB, RDP, WinRM and RPC, uploads far above a host's baseline, new devices with their vendor, cryptocurrency mining, and self-signed or expired certificates.

**Remote-control tools, tunnels and drop services** — the first time a device uses AnyDesk, TeamViewer, ScreenConnect or another remote-control tool, a tunnel such as ngrok, a bot address, or a paste or file-drop site, NetSentinel raises one **REMOTE-SERVICE** alert: MEDIUM, or LOW for chat, paste and file-drop sites, which people also use by hand. None of them is malware, so threat lists stay quiet, but a first use is how an intruder or a scammer on the phone gets in, and where stolen data goes. It is seen in the names a device looks up (remote control and tunnels only), its TLS and QUIC server names and its plain HTTP requests; reading a remote-control tool's or a tunnel's own website does not count. Tools already in use while the baseline learns are this network's normal and do not alert. Each device's services are remembered in `data/remote_services.json`. Turn it off in Settings → Intrusion detection (`remote_services.enabled`).

**DNS Response Analysis** — Reads the answer section, not just the query. Catches domain-generation-algorithm bursts from the pattern of failed lookups, and fast-flux hosting from address churn against a short TTL. Calibrated against the things that legitimately produce these signals: Chrome's startup hijack probe, Windows search-suffix expansion, and CDN TTLs.

**Network Forensics** — Scans for plaintext credentials (50+ protocol patterns), insecure services, sensitive data in transit. Findings go to an encrypted vault; by default only **masked** values are stored. See [Credential storage](#credential-storage) before enabling raw storage.

**Passive Device Learning** — Automatically discovers and classifies every device on your local network (gateway, workstation, IoT, printer, camera, server, building controller) from ARP, DHCP, mDNS, BACnet, and traffic patterns alone, and shows the name each device gives itself in DHCP, mDNS, LLMNR or NetBIOS, with where it came from. A UniFi console's name, when set up, comes first. Remote internet hosts are not treated as devices.

**Building automation (BACnet)** — Settings → Building automation, or `bacnet.mode`. **Watch it** (the default): BACnet discovery from another computer, writes and device resets are alerts. **This PC runs the building's controls**: its own discovery, polling and writes are expected, and BACnet is not listed as an unencrypted service; resets, and writes from any other computer, still alert. **Off**: BACnet is left out of the capture. A controller announcing itself is listed as a device, not filed as a credential.

**Exposures** — What is set up unsafely, kept apart from what is happening: plaintext logins, unencrypted services, devices answering SNMP's default community, software with known exploited flaws, bad certificates. Each is one entry per device and issue, alerted on once and rated at most HIGH (CRITICAL is for signs of an attack); it alerts again only if it gets worse or comes back after you mark it fixed. Accept one you have decided to live with. In the **Exposures** tab and on the dashboard.

**Uploads judged by their own history** — Large uploads are tracked per program and destination, by day, for 30 days. A program's first large upload to a destination is reported; after that only a day past four times its biggest. The alert names the program, and verification checks its signature (a signed general-purpose tool such as curl or PowerShell gets no credit for it). Mark an upload real and that pair is reported from the start again.

**Verdicts that teach** — **Real** and **False positive** on an alert acknowledge it and record what it was, in the dashboard and in the desktop app's alert window. A false positive stops that rule for what the alert was about: a domain and every name under it (`example.com` for an alert about `cdn7.assets.example.com`), an address, or for REMOTE-SERVICE that service on that device. The question says which before you answer. **Silenced by your verdicts**, on the Alerts tab and the dashboard's Alerts page, lists each one, what it silences and since when, with **Remove** to take it back. **Rule record** shows, per rule, how many alerts were judged real or false, which is where detection needs work next. `test_detection_corpus.py` replays the attacks each rule exists for and the false alarms fixed so far; a change that quiets an attack fails it.

**Alert Correlation** — Groups related alerts into Incidents. Detects escalation chains (Reconnaissance → Attack, Threat Intel → Exfiltration) and presents them as a single narrative instead of 50 individual alerts.

**Baseline Whitelist** — During the initial learning period *only*, records every domain, IP, port, and periodic pattern as "normal for this network." Once that window closes, learning stops — so nothing an attacker does later can whitelist itself. No hardcoded whitelists.

**PCAP Export** — Ring buffer of raw packets with on-demand "save last 5 minutes" export and continuous recording with auto-rotation. Serious alerts automatically save the traffic that triggered them, narrowed to the hosts involved, so every CRITICAL finding opens in Wireshark (**Download capture** on the alert, in the dashboard). Those captures are kept for good, in their own folder.

**Finding an alert** — the Alerts tab and the dashboard's Alerts page search every stored alert (up to 5,000) and its evidence, so the domain, program or device an alert was about finds it. Filter by rule, time range or "Open only", sort, and export what matches to CSV. In the desktop alert window the evidence can be selected, and **Copy details** copies the whole alert.

**Health** — NetSentinel runs for weeks, often unattended, so the dashboard's Overview and the desktop Dashboard tab say what needs attention in one place: saves that keep failing, a capture that stopped, packets lost before inspection (and why), a nearly full disk where alert captures go, a credential vault it cannot write, a settings or state file it could not read (set aside as `<name>.broken-<date>`), notifications failing. Under that: how much traffic was inspected, the driver's drops, folder sizes and free space, the last save, and whether NetSentinel starts at sign-in. While there is a problem the status says how many.

**Browser dashboard** — NetSentinel serves a dashboard at `http://127.0.0.1:8737/` while it runs: live traffic and bandwidth charts with a week of history, protocol and top-talker breakdowns, alerts with search, export and evidence, devices, incidents with their alerts, Health, file scanning, the network audit, and what NetSentinel itself costs in CPU and memory. On this computer it can also start and stop monitoring, acknowledge alerts, record and remove verdicts and mark exposures fixed or accepted; those controls are refused unless the dashboard is bound to localhost. It opens only from NetSentinel: **Open in Browser** in the desktop app, or **Open dashboard** on the tray icon, opens it with a one-time link, so no other program on the computer can read it or use its controls. `--headless` runs the same dashboard with no window, as a server, and prints its link.

**Review mode** — `--review DIR` or Settings → Review mode saves the traffic behind every alert. **Build review bundle** turns it into a small, redacted text bundle (summary, alerts, a line-per-packet digest per group) to upload to Claude chat and ask which alerts are real; no payloads, query strings, cookies, credentials or tokens are written. Import the verdicts back, and confirmed false positives are not raised again.

**Network audit** — on request only, and off until you turn it on: finds the devices on your own networks, checks 83 common ports at a limited rate, flags risky services with how to fix them, reads every TLS certificate, and shows what changed since the last audit. Gentle mode for building and industrial controllers. It never tries a password and only scans private networks this computer is on.

**Tray and restart** — closing the window keeps NetSentinel running in the system tray; the tray icon reopens it, opens the dashboard, starts or stops monitoring, restarts or quits. **Restart** applies settings that take effect at start, and resumes monitoring if it was running. `--monitor`, or Settings → Starting → "Start monitoring when NetSentinel opens", starts monitoring as soon as it opens, and `--minimized` starts it in the tray.

**Start with Windows** — Settings → Starting → "Start NetSentinel when I sign in to Windows" makes a scheduled task that starts it, elevated and without a prompt, at your sign-in, monitoring and in the tray. See [Start with Windows](#start-with-windows).

**Notifications** — off until you turn them on: serious alerts sent to a webhook (Home Assistant, ntfy, Discord, Slack or anything that takes JSON) or by email, for when you are away from the PC or it runs headless. See [Notifications](#notifications).

**GeoIP** — optional country and network operator for destinations, looked up on this machine. IP Geolocation by [DB-IP](https://db-ip.com), CC BY 4.0.

**Threat data** — the lists NetSentinel matches against are downloaded whole and checked on this machine; nothing about your traffic is sent out. Two lookups that would send something are off until you turn them on: reverse DNS of alerts' addresses, in Settings (an attacker's own name server would see the question), and VirusTotal lookups of programs' hashes, with your key in Settings → Threat data (only a program's SHA-256 is sent, never the file). [Notifications](#notifications), also off until you turn them on, send alert text to where you point them. The dashboard's **Threat data** page (and Settings → Threat data → **Threat data status**) shows each one: in use or not, when it last updated, how many entries, and why not when it isn't.

| Source | What it lists | Updated |
|---|---|---|
| abuse.ch Feodo Tracker, SSL Blacklist | Botnet C2 servers, hosts with malicious certificates | 6–12 h |
| abuse.ch URLhaus, ThreatFox, MalwareBazaar | Malware URLs; C2 addresses (with their port), domains and URLs; malware file hashes for file scans. **Need a free [abuse.ch Auth-Key](https://auth.abuse.ch/)** (Settings → Threat data), for not-for-profit use | 6 h; full hash list weekly |
| Emerging Threats, DShield, blocklist.de, CINS Army | Hosts seen attacking or compromised | 4–12 h |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Hijacked and criminal networks. Data: The Spamhaus Project | daily |
| Tor Project relay list | Running Tor relays, so a Tor connection is known for what it is | 6 h |
| WhoisDS | Newly registered domains | daily |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) with NVD's version ranges | Vulnerabilities known to be exploited, matched against what devices here say they run | daily |
| [Tailscale's relay map](https://login.tailscale.com/derpmap/default) | Tailscale's relay (DERP) servers. Fetched only once a device here has been seen using Tailscale | daily |
| Bundled with each release | Cloud and CDN ranges, mining pools, IDS rules | with releases |

Tailscale's clients find their relays through Tailscale's own connection, not ordinary DNS, so without the map each relay looked like a bare address: its keep-alive was a beacon, a night of relayed traffic "off-hours activity", and each relay a new upload destination. With the map, a relay's address counts as Tailscale's, and the map is the same public list for everyone. It is fetched only after a device here looks up a name under `tailscale.com` or uses UDP port 41641, which NetSentinel remembers; a map that fails to refresh is used for up to two weeks. `threat_intel.tailscale_relays` turns it off, and `threat_intel.auto_update` stops it with the other downloads.

**UniFi device names** — with a UniFi console (Network 9 or later), NetSentinel can read its client list so the Devices page and alerts say "Office 3D Printer" instead of an address. Make an API key in UniFi's Integrations settings and enter it, with the console's address, in Settings → UniFi. It is read only (the client list, nothing else), talks only to a console at a private address, pins the console's certificate on first use, and the names stay on this machine: review bundles leave them out.

**Your gateway's traffic log** — a UniFi gateway without a drive won't export its traffic log, but it can send it over syslog as it happens. Turn on Settings → UniFi traffic log over syslog (this PC's LAN address, a UDP port, and the gateway's address as the only sender allowed), then point the gateway's SIEM / remote syslog at this PC. NetSentinel keeps each day as JSON lines (30 days, 500 MB), never answers, and the **Device traffic** page shows what each device tried to reach and exports any day. UniFi sends the connections its firewall policies block (with the device, the domain and the policy), plus Wi-Fi, DHCP, admin and system events, but not the connections it allows: only NetFlow exports those. So block a device from the internet for a day, and the page shows what it needs. In UniFi 10.x the setting is CyberSecure → Traffic Logging → SIEM Server; tick Gateway in its contents to be able to add Firewall Default Policy. Windows Firewall must let the gateway's address in on that UDP port.

**Your gateway's threat detections** — with CyberSecure's IDS/IPS on, the same syslog carries each "Threat Detected" and "Threat Detected and Blocked" event, and NetSentinel raises each as a **UNIFI-IPS** alert: the signature and its number, the policy, UniFi's risk and what it did, and what NetSentinel adds. It says when the gateway's "incoming" is really the reply to something this PC sent first, and names NetSentinel's own alerts about the same address. A reputation-list hit (CINS Army and the like) on a shared Cloudflare, Akamai or Fastly address is checked as likely someone else's listing and rated LOW; an attack signature stays a likely threat. One alert per signature and pair of addresses every ten minutes.

**Known exploited vulnerabilities** — when a device on your network announces its software (a web server's `Server` header, an SSH, FTP or mail server's greeting), in traffic or to the network audit, its version is checked against CISA's list of vulnerabilities being exploited, using NVD's affected-version ranges. A match is a reason to check, not proof: a banner can hide its version, and Linux distributions patch old version numbers in place, which the alert points out. Internet servers are left alone. This product uses the NVD API but is not endorsed or certified by the NVD.

**Scan files for leaks** — drop any files, folders or zips on the dashboard's **Scan Files** page, or use **Scan Files / Zips** and **Scan Folder** in the desktop app's File Analyzer tab. Logs, configs, documents (Word, Excel, PDF), exports and packet captures all work. Archives (zip, 7z, tar, gzip and the like, nested), Windows event logs and Office macros are opened too. You get every IP address, domain, URL, email, MAC address, host name and UNC path in them, which files held each one, any the threat feeds know as bad, every password, key, token or card number that looks leaked, masked, with file and line, suspicious scripts such as encoded PowerShell, and files whose SHA-256 is on your known-bad lists. Anything can be put on an ignore list. Packet captures also get the full traffic analysis. Command line: `python -m src.batch_scan PATH... [--skip GLOB] [--json]`.

## Quick Start

### What you need

- **Windows.**
- **[Npcap](https://npcap.com/)**, the packet capture driver Wireshark and Nmap
  use too. In its installer, tick "Install Npcap in WinPcap API-compatible Mode".
- **Administrator rights.** NetSentinel asks for them when it starts: it needs
  them to name the program behind each connection, and packet capture needs
  them too when Npcap was installed to allow only Administrators to capture.

That's all the exe needs. Python is only for [running from source](#from-source).

### Install

1. Install [Npcap](https://npcap.com/).
2. [Download NetSentinel.exe](https://github.com/jamesccupps/NetSentinel/releases/latest/download/NetSentinel.exe)
   from the latest release and run it. It is code-signed by James Cupps, so the
   administrator prompt names the publisher. A new release can still get a
   SmartScreen warning at first: **More info** shows the publisher, then **Run
   anyway**. Each release lists the exe's SHA-256 in `NetSentinel.exe.sha256`.

There is no installer: the exe is the whole program, and it keeps its settings
and data in `%USERPROFILE%\.netsentinel`.

### Install with Scoop

With [Scoop](https://scoop.sh) (follow the link to install Scoop itself first):

```powershell
scoop bucket add jamesccupps https://github.com/jamesccupps/scoop-bucket
scoop install jamesccupps/netsentinel
```

Scoop installs the same `NetSentinel.exe` as the release, checked against its
SHA-256, and adds it to the Start menu. It does not install Npcap, which live
capture needs, and NetSentinel still asks to run as Administrator. Update with
`scoop update netsentinel`. The in-app **Update** button works too, but Scoop
doesn't see that and keeps listing the version it installed.

### Start with Windows

Settings → Starting → **Start NetSentinel when I sign in to Windows** makes a
scheduled task, "NetSentinel at sign-in", that starts NetSentinel when you sign
in: elevated without a prompt, monitoring, in the tray, with no time limit and
on battery too. The box shows whether the task is there; untick it to remove
the task.

Windows starts the file at that path as Administrator with nobody looking, so
the task is only made for an exe in Program Files, where only an administrator
can write. Run from Downloads or a Scoop folder, any program of yours could
swap the file while NetSentinel is not running, so instead the box offers to
copy NetSentinel to `Program Files\NetSentinel\NetSentinel.exe` and restart
into that copy; then the old one can be deleted. Run from source, the box is
off. To start the window monitoring without the task, tick "Start monitoring
when NetSentinel opens" (`gui.monitor_on_start`). For headless at startup, see
[Running it as a service](#running-it-as-a-service-and-stopping-it).

### First Launch

1. Click **START MONITORING** — NetSentinel begins capturing and learning
2. The ML engine enters **baseline learning mode** (2 hours by default)
3. During learning, it records what's normal for your specific network
4. After learning completes, anomaly detection activates automatically
5. Alerts appear in real-time in the **Alerts** tab
6. The **Devices** tab shows all discovered devices and their classifications
7. The **Incidents** tab groups related alerts into correlated events

### Updates

NetSentinel asks GitHub for a newer release at start and once a day, sending
nothing but its version (turn it off under Settings → Updates). When one is out,
an **Update** button appears in the status bar. Clicking it shows the release
notes, and **Install and restart** does the rest:
1. It checks the release's signature (`NetSentinel.exe.sig`, Ed25519, made by
   the release workflow) against a key built into NetSentinel.
2. It downloads the exe and checks its SHA-256 against the signed one.
3. It swaps the exe, keeping the old one as `NetSentinel.exe.old` until the
   next start, and restarts. Monitoring resumes if it was running. The new copy
   installs only a file with the SHA-256 that was checked, and the old copy
   keeps hold of the file until the new one has it, so nothing can be swapped
   in between. If the install fails, the old copy is started again only if it
   is unchanged; an update started by 1.19.2 or older starts nothing then, so
   start NetSentinel yourself.

Nothing is installed without that click, nor anything that fails a check. Run
from source, NetSentinel only says a new version is out.

### Browser dashboard and headless mode

The desktop app serves a browser dashboard at `http://127.0.0.1:8737/` (or the
next free port), and **Open in Browser** in its top bar, or **Open dashboard** on
the tray icon, opens it. The dashboard opens only that way. The link works
once (the one headless prints, for as long as it runs): it sets a session
cookie in that browser, and its page hands the browser
a token, which a short script keeps for this address and port (so the browser
must allow scripts there). Every request needs both, so another program on the
computer, or another local web page, that asks the port gets nothing but a page
saying how to open it. Both last as long as that NetSentinel runs: after it
restarts, open the dashboard again the same way. Headless, NetSentinel prints a link to its console when it
starts (not to its log). The detection
engine never needed a display, so it can also run as a sensor with no window at
all — on a Raspberry Pi hanging off a SPAN port, in a container, or on a server —
with `NetSentinel.exe --headless` (or `python main.py --headless` from source),
and be read in a browser or over HTTP.

The overview's traffic and bandwidth charts cover the last 15 minutes to 7
days, kept by NetSentinel itself (a minute a row, saved every five minutes), so
they are full the moment the page opens and after a restart. Point at either
one for the time, the average and the peak. Alerts open to their
evidence as labeled fields with the advice first, devices sort by any column,
and the browser tab shows how many alerts are open.

| Endpoint | Returns |
|---|---|
| `GET /open?key=` | a link from NetSentinel: starts the session, then the dashboard |
| `GET /` | the dashboard |
| `GET /api/session` | whether the session is good, and whether it has controls |
| `POST /api/ticket` | a ticket for one download made by address (`?ticket=`), good for a minute |
| `GET /status.txt` | human-readable status summary |
| `GET /api/overview` | what the dashboard's overview shows |
| `GET /api/history?minutes=` | traffic rates for the charts, up to a day |
| `GET /api/sources` | every threat data source and whether it is in use |
| `GET /health` | liveness, for a supervisor or container probe |
| `GET /api/status` | capture, IDS, ML and alert counters |
| `GET /api/alerts` | stored alerts, newest first: `?q=` (searches the alert and its evidence), `?severity=`, `?open=1`, `?since=`, `?until=`, `?limit=`, `?offset=`; says how many match |
| `GET /api/alerts/capture?id=` | the traffic saved around an alert (localhost only) |
| `GET /api/verdicts` | the false-positive verdicts in force, and what each silences |
| `GET /api/exposures` | standing conditions, one per device and issue |
| `GET /api/rules` | per rule: alerts, and how many were judged real or false |
| `GET /api/incidents` | correlated incidents |
| `GET /api/devices` | discovered devices on the local network |
| `GET /api/metrics` | Prometheus text exposition |
| `POST /api/scan/...` | upload files for the dashboard's file scan (localhost only) |

Everything but `/health` and `/api/metrics` needs the session a link from
NetSentinel starts: the cookie, and the token sent in the `X-NetSentinel-Token`
header (or a ticket); scrape metrics without one. The API **binds to localhost by
default** and cannot change configuration. It serves captured credentials,
device inventory and alert history, so `--host 0.0.0.0` logs a warning and
should sit behind a firewall; off localhost the controls and uploads are refused.
While bound to localhost it refuses requests for any other host name, so a web
page cannot read it through DNS rebinding, and the token travels in a header no
other site can send, so no other site can drive it. `--no-api` runs with
no listener and no dashboard.

#### Running it as a service, and stopping it

To run headless at startup on Windows, make a scheduled task whose action starts
`NetSentinel.exe --headless`. The exe unpacks itself and runs NetSentinel in a
second process; when the first one is stopped (the task stopped, or
Stop-Process on it), the second shuts down cleanly, saving alerts and
everything learnt. If the task goes through `cmd.exe` instead (to set a
variable or keep the console output), stopping the task ends only `cmd.exe` and
NetSentinel carries on: stop it with `--stop`.

From a script, such as an upgrade, stop it with:

```powershell
Start-Process NetSentinel.exe -ArgumentList --stop -Wait -PassThru
```

`--stop` asks every running NetSentinel to stop cleanly and waits up to a
minute for them to exit, so the exe can be replaced straight after. Its exit
code is 0 when none is left running, 1 when one still is, and 2 when it was not
run as Administrator (an elevated NetSentinel takes the request only from
Administrators and SYSTEM, which could stop it anyway). On Linux, headless
mode stops cleanly on SIGTERM (`systemctl stop`).

### Notifications

Settings → Notifications sends alerts off this PC, to a webhook or by email,
for when you are away or NetSentinel runs headless. It is off until you tick
"Send alerts to a webhook or by email", and sends only to the address you type.

- **What is sent.** Alerts of `notify.min_severity` (HIGH) and above. By
  default a message holds only the severity, the rule, the alert's title and
  the time, and says to open NetSentinel for the details. "Include addresses,
  names and the description" (`notify.include_details`) adds the alert's two
  addresses and its description. Secrets are masked in alerts before they get
  this far. `notify.label` names this PC in each message.
- **Webhook formats** (`notify.webhook_format`): `json` (the fields as JSON,
  for Home Assistant and anything else), `ntfy` (the text, with a title and a
  priority from the severity), `discord` and `slack` (their message shapes).
  The address must be `https://` unless it is on this network (a private
  address or a `.local` name), and a redirect is not followed.
- **Email** through your mail server (`notify.smtp_host`, port 587 by default)
  with STARTTLS, SSL, or none for a server on this network only.
- **The limit.** At most `notify.max_per_hour` (20) messages an hour, then one
  that says the rest are not being sent.
- **Send test** sends one message with what is in the form, saved or not.
  Whether messages go through shows under Health and on the Threat data page.

The webhook address and the mail password are kept like the other keys, in
`config.json`, and are never written to the log: a failure is named by its kind
or the server's status.

### From source

Running from source needs Python 3.11 or newer, and on Windows Npcap and
Administrator rights as above. It is also how NetSentinel runs on Linux, as a
headless sensor run as root.

```bash
git clone https://github.com/jamesccupps/NetSentinel.git
cd NetSentinel
pip install -r requirements.txt
python main.py                 # desktop interface
python main.py --headless      # no window; the dashboard on 127.0.0.1:8737 (prints its link)
python main.py --help
```

On Windows, `setup.bat` does the install for you: it checks the Python version,
installs the requirements and puts a `NetSentinel.bat` shortcut on the desktop.
`build_exe.bat` builds the standalone exe with PyInstaller. Run from source,
NetSentinel doesn't update itself. The architecture, the tests and the
project layout are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Screenshots

<img width="1897" height="1033" alt="NetSentinel's desktop window while monitoring" src="https://github.com/user-attachments/assets/ced27cca-5803-4f50-b0ed-73edd7dbd627" />

![The Alerts tab with an ARP spoofing alert opened: the connection, a likely-threat verdict, how to fix it, and the evidence](site/images/alerts.png)

## Configuration

Configuration lives in `~/.netsentinel/config.json` (created on first run with defaults). Key settings:

| Section | Setting | Default | Description |
|---------|---------|---------|-------------|
| `capture` | `max_pps` | 2000 | Max packets/sec handed to the analysis pipeline |
| `capture` | `pcap_buffer_packets` | 150000 | Ring buffer size for PCAP export |
| `ml` | `baseline_learning_hours` | 2 | Hours of initial baseline learning |
| `ml` | `contamination` | 0.25 | Isolation Forest contamination (shapes the model) |
| `ml` | `alert_threshold` | 0.25 | Combined anomaly score (0-1) required to alert |
| `ml` | `feature_history_days` | 90 | Days of feature vectors to retain |
| `ids` | `port_scan_threshold` | 15 | Ports in window to trigger scan alert |
| `ids` | `brute_force_threshold` | 10 | Refused logins (or connections the size of one) in the window to trigger brute force alert |
| `ids` | `beaconing_score_threshold` | 0.75 | Beacon score (0-1) required to report a destination |
| `ids` | `dns_nxdomain_threshold` | 15 | Failed lookups in 60s before a DGA burst is reported |
| `ids` | `dns_flux_address_threshold` | 8 | Addresses for one name before fast-flux is reported |
| `ids` | `blocked_ja3` | `[]` | JA3 client fingerprints to alert on |
| `ids` | `blocked_ja4` | `[]` | JA4 client fingerprints to alert on |
| `alerts` | `severity_filter` | LOW | Minimum severity to display |
| `alerts` | `cooldown_sec` | 30 | Min seconds between duplicate alerts |
| `notify` | `enabled` | false | Send alerts to a webhook or by email: see [Notifications](#notifications) |
| `notify` | `min_severity` | HIGH | Lowest severity sent |
| `notify` | `include_details` | false | Add the alert's addresses and description to each message |
| `notify` | `webhook_url` | `""` | Webhook address (https, unless on this network) |
| `notify` | `webhook_format` | json | `json`, `ntfy`, `discord` or `slack` |
| `notify` | `email_to`, `email_from` | `""` | Where mail goes, and who it is from (blank: the mail user name) |
| `notify` | `smtp_host`, `smtp_port` | `""`, 587 | Your mail server |
| `notify` | `smtp_user`, `smtp_password` | `""` | Its sign-in; the password is never logged |
| `notify` | `smtp_security` | starttls | `starttls`, `ssl`, or `none` (a server on this network only) |
| `notify` | `max_per_hour` | 20 | Messages an hour at most |
| `notify` | `label` | `""` | A name for this PC in messages |
| `gui` | `monitor_on_start` | false | Start monitoring as soon as the window opens, as `--monitor` does |
| `remote_services` | `enabled` | true | REMOTE-SERVICE alerts and `data/remote_services.json` |
| `forensics` | `save_credentials` | true | Persist findings to the encrypted vault |
| `forensics` | `store_raw_credentials` | false | Keep full plaintext secrets (opt-in) |
| `forensics` | `vault_passphrase` | `""` | Set for real vault confidentiality (scrypt) |
| `forensics` | `retention_days` | 365 | Findings older than this are pruned at startup |
| `capture` | `pcap_max_files` | 20 | Recordings kept before the oldest are pruned |
| `capture` | `pcap_on_alert` | true | Save the traffic behind serious alerts |
| `capture` | `pcap_on_alert_severity` | CRITICAL | Minimum severity that triggers a save |
| `capture` | `pcap_on_alert_seconds` | 60 | Seconds of buffered traffic to save |
| `capture` | `alert_min_free_mb` | 1024 | Alert captures are never deleted; below this much free disk, new ones are skipped |
| `threat_intel` | `abuse_ch_auth_key` | `""` | Free key from auth.abuse.ch: URLhaus, ThreatFox, MalwareBazaar |
| `threat_intel` | `tailscale_relays` | true | Download Tailscale's relay map, once Tailscale is seen here |
| `file_scan` | `max_seconds_per_file` | 120 | A file still being searched after this is reported as partly scanned; 0 for no limit |
| `vulns` | `enabled` | true | Check devices' software against known exploited vulnerabilities |
| `bacnet` | `mode` | watch | `watch`, `workstation` (this PC runs the building's controls) or `off` |
| `sensor` | `mode` | host | `host`, or `network` on a switch's mirror port: see [Network sensor (SPAN/mirror) mode](docs/NETWORK-SENSOR.md) |
| `activity` | `enabled` | false | Write each device's sites and protocols to `data/activity.json`: see [Network use by device](docs/NETWORK-USE.md) |

An old default that a saved `config.json` kept is replaced once, at start, when a
later version changed it: the capture filter that hid HTTPS until September 2026,
and the 500 packets a second analysis cap. A value you set yourself stays.

Every key in `config.json` is read by the code. If you set something, it takes effect.

You can optionally pre-configure known devices to reduce false positives, but this is entirely optional — NetSentinel learns devices automatically from traffic:

```json
{
  "known_devices": {
    "devices": [
      {"name": "NAS", "ip": "192.168.1.50", "type": "server"},
      {"name": "Printer", "ip": "192.168.1.200", "type": "printer"}
    ]
  }
}
```

## Network sensor (SPAN/mirror) mode

NetSentinel normally watches the computer it runs on. On an adapter that
receives a switch's mirror (SPAN) port, it sees the whole network instead:
every device's internet traffic and everything routed between networks
(VLANs). Set `sensor.mode` to `network` and name the adapter in
`capture.interface`. [docs/NETWORK-SENSOR.md](docs/NETWORK-SENSOR.md) has the
settings and what changes in that mode.

## Network use by device

Set `activity.enabled` to `true` (off by default) and NetSentinel writes
`data/activity.json` every 5 minutes: what each device used the internet for
in the last 24 hours, its sites and protocols such as BitTorrent, WireGuard,
OpenVPN, Tor and mining, for another program on this PC to read. It records
what everyone on the network visits, which is why it is off until you turn it
on, and nothing in it leaves the PC. [docs/NETWORK-USE.md](docs/NETWORK-USE.md)
has what it records and the file's format.

## Data Storage

All runtime data is stored locally in `~/.netsentinel/`:

| Path | Contents |
|------|----------|
| `config.json` | User configuration |
| `data/alerts.json` | Alert history |
| `data/baseline.json` | ML baseline (Welford online statistics) |
| `data/baseline_whitelist.json` | Learned normal domains/IPs/patterns |
| `data/learned_devices.json` | Passive device inventory |
| `data/incidents.json` | Correlated incident history |
| `data/exposures.json` | Exposures, with their state (open, accepted, fixed) |
| `data/upload_history.json` | MB uploaded per program and destination per day, 30 days |
| `data/activity.json` | Each device's sites and protocols, last 24 hours (only with `activity.enabled`) |
| `data/remote_services.json` | Each device's remote-control tools, tunnels and drop services, with first and last use (while `remote_services.enabled`): see [docs/NETWORK-USE.md](docs/NETWORK-USE.md#remote-control-tools-tunnels-and-drop-services) |
| `data/traffic_history.json` | A week of the traffic charts, a minute a row |
| `data/feature_history/` | Daily CSV feature vectors for ML training |
| `models/` | Empty: the model is retrained from the feature history at each start, never saved |
| `captures/` | Exported PCAP files and recordings |
| `captures/alerts/` | The traffic behind each alert, kept for good |
| `review/snippets/` | The same, in review mode, kept for good |
| `review/capture/` | Review mode's rolling full capture (24 hours, 2 GB) |
| `logs/` | Application logs, one a day; those older than 30 days are removed at start |

A file NetSentinel cannot read (a stray comma in a hand-edited `config.json`)
is not overwritten: it is renamed `<name>.broken-<date>` beside it, to be
mended and put back, and Health says so.

## Credential storage

NetSentinel extracts credentials from unencrypted protocols. Understand what it
keeps before you run it on a network you care about.

- The vault (`~/.netsentinel/data/forensics/credentials.enc`) uses **Fernet —
  AES-128-CBC + HMAC-SHA256**. Not AES-256.
- **By default the key is derived from hostname + username.** That ties the file
  to one machine but is *not secret*: anyone holding the file can usually
  reproduce it. It protects against casual inspection, nothing more.
- **By default only masked values are stored.** Set
  `forensics.store_raw_credentials` to `true` to retain full plaintext secrets.
- For genuine confidentiality, set `forensics.vault_passphrase`. Key derivation
  then uses scrypt over a random salt, and the vault cannot be opened without it.
- Set `forensics.enabled` to `false` to turn credential scanning off entirely.

Data files are created `0700`/`0600` where the platform supports it. See
[SECURITY.md](SECURITY.md).

## Uninstalling

NetSentinel has no installer, adds no service and never changes the firewall.
It adds a scheduled task and a copy in Program Files only if you turned on
Start with Windows, and one registry key. To remove it:

1. If you turned on Start with Windows, untick it in Settings → Starting first,
   which removes the "NetSentinel at sign-in" task. Otherwise delete that task
   in Task Scheduler (its library's top folder).
2. Quit it from the tray icon's **Quit**: closing the window only hides it
   there. The exe runs as two processes; check Task Manager that neither is
   left.
3. Delete `NetSentinel.exe`, with any `NetSentinel.exe.old` or
   `NetSentinel.update.exe` an interrupted update left beside it. Installed
   with Scoop, run `scoop uninstall netsentinel` instead: it removes the exe
   and its Start menu shortcut, and leaves your data for the next step. If
   Start with Windows copied it, delete the `Program Files\NetSentinel` folder
   too (an administrator is asked).
4. Delete `~/.netsentinel` (`%USERPROFILE%\.netsentinel` on Windows). It holds
   your settings, alert history, device list, captures, credential vault and
   logs; copy out `captures/alerts/` first if you want the traffic behind past
   alerts. If you ran review mode with `--review DIR`, delete that folder too.
5. The exe unpacks itself into `%TEMP%\_MEI…` each time it starts and removes
   that folder when it exits, so a crash or a forced stop leaves one behind.
   NetSentinel's hold a `src` folder (other programs built the same way use the
   same name), and they are safe to delete while it isn't running.
6. If you ran it listening off localhost (the syslog receiver, or `--host`),
   Windows may have added inbound firewall rules for it when it asked whether
   to allow it. They are under Windows Defender Firewall → Advanced settings →
   Inbound Rules, listed by the exe's file name.
7. NetSentinel keeps a fingerprint (SHA-256) of `config.json`, its known-good
   program hashes and your verdicts each time it writes them, under the
   registry key `HKEY_LOCAL_MACHINE\SOFTWARE\NetSentinel`, which only an
   administrator can change, to notice when another program edits them. In
   Registry Editor, delete that key.
8. Npcap has its own uninstaller in Settings → Apps. Wireshark and Nmap use it
   too, so keep it if you use either.

Run from source, delete the clone and the `NetSentinel.bat` that `setup.bat`
put on the desktop. If you installed `requirements.txt` outside a virtual
environment, `pip uninstall -r requirements.txt` removes those packages; skip
any another program needs.

## Known scope limits

Worth knowing before you rely on a detector:

- **`capture.max_pps` caps processing at 2000 packets per second.** Past it, the
  middle of a download is counted to its flow but not inspected ("Bulk data not
  inspected" on the dashboard), and everything else gets up to twice the cap before
  any is dropped. Raise it if you need full visibility on a busy link; the pipeline
  measures ~72 µs/packet, so 2000 pps is roughly 15% of one core.
- **JA4 fingerprints are not matched against a list.** FoxIO's JA4DB went behind an
  enterprise sign-up in 2026, with terms that forbid copying it; `ids.blocked_ja4`
  takes your own.
- **A desktop sees mostly its own traffic.** Lateral movement, rogue DHCP and the
  like between other machines are only visible with a mirror (SPAN) port; see
  [Network sensor (SPAN/mirror) mode](docs/NETWORK-SENSOR.md).
- **TLS payload stays opaque.** NetSentinel reads the handshake, not the content.
  It can tell you *who* a host talked to and *what software* did the talking, not
  what was said.
- **`DATA-EXFIL` only counts traffic leaving the local network.** Purely internal
  LAN-to-LAN transfers (a NAS backup, for example) are deliberately out of scope.
- **Process attribution needs privileges.** Without them `psutil` cannot map
  sockets to other users' processes and alerts show `process: Unknown`.
- **Brute force against an encrypted service is judged by size.** SSH, RDP and
  databases over TLS do not say in the clear that a login failed, so a short
  connection from a client with no session there in the last hour counts as a
  try. A script that connects over and over and prints next to nothing looks
  the same, and the alert says so.
- **Domain-generation detection reads letters, not meaning.** A DGA that strings
  dictionary words together reads like English and is not caught.
- **The sweeps wait five minutes.** ARP-SWEEP and PORT-SWEEP count addresses
  that have sent nothing since NetSentinel began listening, so a live run
  judges nothing for its first five minutes.
- **Capture files are analyzed one at a time.** Analyzing a capture offline
  keeps nothing between files, so a slow scan split across two files is two
  halves.
- **A first use can be seen late under heavy load.** Above `capture.max_pps`
  some packets are not inspected, so the first lookup or handshake that names
  a remote-control tool may be missed, and REMOTE-SERVICE is raised at a later
  one.

## Development

Running NetSentinel from source is under [From source](#from-source). The
architecture, the tests and the project layout are in
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).
NetSentinel runs with Administrator/root privileges and stores captured
credentials, so treat it as privileged software.

[docs/AUDIT.md](docs/AUDIT.md) documents a full review of the codebase and the
fixes applied in v1.5.0.

## License

MIT — see [LICENSE](LICENSE).

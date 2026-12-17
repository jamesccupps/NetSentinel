"""
Remote-control tools, tunnels and drop services: each device's first use.
=========================================================================
None of these services is malware, so threat lists stay quiet about them.
What matters is a device using one for the FIRST time: remote-control tools
and tunnels are how an intruder, or a scammer on the phone, gets and keeps a
way in, and paste, file-drop and bot services are where stolen data goes.

The table and the rule that a maker's own website is not its tool come from
the owner's other project, IDS-Pi (github.com/jamesccupps/IDS-Pi, MIT, his own
code): WATCHED, SITE_LABELS and the matcher in bin/ids-analyze.py at commit
505695a (2026-12-16), ported unchanged. One line per service:
class | name | server names. A name matches itself and every name under it,
on label boundaries; "=name" matches only that exact host. For remote-control
tools, tunnels and tunnel addresses the maker's website (the bare domain, or
a name whose first label is www, support, docs and the like) does not count:
reading about a tool is not running it. "app:x" names the domain the real app
also talks to (IDS-Pi uses it for Discord; kept for the record).

What counts as a use, per device (an address on this network, as in
src/activity.py: in host mode this PC, on a mirror port every device whose
frames are not the router's):

- the server name it sent in a TLS or QUIC handshake, or the Host of its
  plaintext HTTP request: every class;
- a name it looked up itself (not a resolver asking for others): remote
  control, tunnels and attack-test callbacks only. TeamViewer and AnyDesk name
  no server in their own protocols, and for a callback the lookup is the
  signal; a browser looks up the links on a page it shows, so for web
  services a lookup alone proves nothing.

The device's own claim (its lookup, its server name) is used here only to
raise an alert, never to lower anything.

The first use of each service by each device raises one REMOTE-SERVICE alert:
MEDIUM for remote control, tunnels, tunnel addresses, bot services and
attack-test callbacks, LOW for chat, paste and file-drop sites, which people
also use by hand. The "what is my IP" services are recorded, never alerted on
(IDS-Pi uses them only to raise a leak's rating). While the learned baseline
is still learning, uses are recorded and not alerted: tools already in daily
use when NetSentinel is installed are this network's normal. A device is its
MAC where its frames carry its own, else its address.

data/remote_services.json keeps, for each device and service, when it was
first and last used, how often, a few of the names that showed it and how
(dns, tls, http), so a pair never alerts again across restarts. It is also an
export for another program on this PC, written whole and swapped in, at most
every two minutes and at stop. Its shape, format 1 (times are UTC):

    {"format": 1, "generator": "NetSentinel 1.20.0",
     "generated": "2026-12-16T15:05:00Z", "table": "IDS-Pi ... 505695a ...",
     "pairs_not_kept": 0,
     "devices": [{
       "device": "00:00:5e:00:53:20", "ip": "192.0.2.20", "mac": "00:00:5e:00:53:20",
       "services": [{
         "id": "anydesk.com", "name": "AnyDesk", "kind": "remote-control",
         "class": "remote", "first": "2026-12-16T09:15:40Z",
         "last": "2026-12-16T15:04:58Z", "count": 14,
         "hosts": ["relay-1.net.anydesk.com"], "how": ["dns", "tls"],
         "alerted": true, "baseline": false}]}]}

kind is remote-control, tunnel, drop, callback or ip-lookup; class is
IDS-Pi's finer one (remote, tunnel, hosted, bot, shared, callback,
iplookup). alerted says whether its first use raised an alert; baseline,
that it was first used while the baseline was learning. mac is null for a
device whose frames carry the router's. Devices are sorted by key, services
by first use. At most MAX_PAIRS pairs are kept, the longest unused dropped
first (pairs_not_kept counts them; a dropped pair alerts again if it comes
back). The capture-file analyzer runs the same rule with no file: every
first use in the capture is reported.
"""

import logging
import re
import threading
import time
from collections import OrderedDict, namedtuple
from datetime import datetime, timezone

from src.ipcache import classify

logger = logging.getLogger("NetSentinel.RemoteServices")

__all__ = ['RemoteServiceWatch', 'lookup', 'match', 'SERVICES', 'RULE_ID', 'STATE_FILE',
           'SOURCE']

RULE_ID = 'REMOTE-SERVICE'
STATE_FILE = 'remote_services.json'
FORMAT = 1
SOURCE = 'IDS-Pi bin/ids-analyze.py, commit 505695a (2026-12-16)'
WRITE_EVERY_SEC = 120
MAX_PAIRS = 10000
MAX_HOSTS = 5
MAX_CACHE = 50000

# ─── The table (IDS-Pi, unchanged) ───────────────────────────────────────────

WATCHED = """
remote | AnyDesk | anydesk.com
remote | TeamViewer | teamviewer.com dyngate.com
remote | ScreenConnect (ConnectWise) | screenconnect.com hostedrmm.com control.connectwise.com
remote | Splashtop | splashtop.com splashtop.eu
remote | RustDesk | rustdesk.com
remote | Atera | atera.com atera.pubnubapi.com
remote | LogMeIn / GoTo | logmein.com logmein.eu logmeinrescue.com logmeinrescue.eu logmein-gateway.com gotoassist.com gotoassist.me fastsupport.com gotomypc.com gotoresolve.com
remote | Chrome Remote Desktop | remotedesktop.google.com remotedesktop-pa.googleapis.com
remote | Quick Assist (Windows) | remoteassistance.support.services.microsoft.com remoteassistanceprodacs.communication.azure.com
remote | Zoho Assist | zohoassist.com zohoassist.eu assist.zoho.com assist.zoho.eu
remote | BeyondTrust (Bomgar) | bomgarcloud.com beyondtrustcloud.com
remote | NetSupport | netsupportsoftware.com netsupportmanager.com
remote | NinjaOne | ninjarmm.com ninjaone.com rmmservice.eu rmmservice.ca rmmservice.com.au
remote | Datto RMM | centrastage.net rmm.datto.com
remote | Kaseya | kaseya.net
remote | N-able | remote.management systemmonitor.us systemmonitor.eu.com system-monitor.com n-able.com
remote | Syncro | syncromsp.com syncroapi.com kabutoservices.com kabuto.io
remote | Action1 | action1.com
remote | Level | level.io
remote | PDQ Connect | app.pdq.com cfcdn.pdq.com
remote | Pulseway | pulseway.com
remote | SuperOps | superops.ai
remote | FleetDeck | fleetdeck.io
remote | MeshCentral | meshcentral.com
remote | ITarian (Comodo) | itarian.com cmdm.comodo.com mdmsupport.comodo.com dragonplatform.net
remote | ISL Online | islonline.net islonline.com
remote | DWService | dwservice.net
remote | Getscreen | getscreen.me
remote | HopToDesk | hoptodesk.com
remote | ToDesk | todesk.com
remote | Sunlogin / AweSun | sunlogin.oray.com client.oray.net aweray.com aweray.net
remote | UltraViewer | ultraviewer.net
remote | Supremo | supremocontrol.com
remote | RemotePC | remotepc.com
remote | Ammyy Admin | ammyy.com
remote | AeroAdmin | aeroadmin.com
remote | AnyViewer | anyviewer.com
remote | Iperius Remote | iperiusremote.com iperius-rs.com
remote | LiteManager | litemanager.com litemanager.ru
remote | Remote Utilities | remoteutilities.com internetid.ru rmansys.ru
remote | RuDesktop | rudesktop.ru
remote | Parsec | parsec.app parsecgaming.com
remote | Jump Desktop | jumpdesktop.com jumpto.me
remote | RealVNC | vnc.com
remote | Dataplicity | dataplicity.com
remote | remote.it | remote.it =remote.it
remote | ShellHub | shellhub.io
remote | tmate | tmate.io
tunnel | ngrok | ngrok-agent.com tunnel.ngrok.com tunnel.us.ngrok.com tunnel.eu.ngrok.com tunnel.ap.ngrok.com tunnel.au.ngrok.com tunnel.sa.ngrok.com tunnel.jp.ngrok.com tunnel.in.ngrok.com
tunnel | Cloudflare Tunnel | argotunnel.com cftunnel.com =cftunnel.com =api.trycloudflare.com
tunnel | localtunnel | localtunnel.me =localtunnel.me
tunnel | Pinggy | pinggy.io
tunnel | Serveo | =serveo.net
tunnel | localhost.run | =localhost.run
tunnel | bore | =bore.pub
tunnel | playit.gg | playit.gg
tunnel | zrok | zrok.io
tunnel | LocalXpose | localxpose.io
tunnel | Packetriot | packetriot.com pktriot.net
tunnel | LocalToNet | localtonet.com
tunnel | portmap.io | portmap.io
tunnel | Microsoft dev tunnels (VS Code) | tunnels.api.visualstudio.com devtunnels.ms
tunnel | ZeroTier | zerotier.com
tunnel | NetBird | netbird.io
tunnel | Twingate | twingate.com
hosted | Cloudflare quick tunnels (trycloudflare.com) | trycloudflare.com
hosted | ngrok | ngrok-free.app ngrok-free.dev ngrok.app ngrok.dev ngrok.io ngrok.pizza
hosted | localtunnel (loca.lt) | loca.lt
hosted | Pinggy | pinggy.link pinggy-free.link
hosted | localhost.run | lhr.life lhr.rocks localhost.run
hosted | Serveo | serveousercontent.com serveo.net
hosted | playit.gg | ply.gg joinmc.link
hosted | zrok | share.zrok.io
hosted | LocalXpose | loclx.io
hosted | portmap.io | portmap.host
hosted | LocalToNet | localto.net
bot | Telegram's bot service (api.telegram.org) | api.telegram.org
bot | webhook.site | webhook.site
bot | Pipedream / RequestBin | pipedream.net requestbin.com requestbin.net
bot | Request Catcher | requestcatcher.com
bot | Beeceptor | beeceptor.com
bot | smee.io | smee.io
callback | Interactsh | oast.fun oast.pro oast.live oast.site oast.online oast.me interact.sh interactsh.com
callback | Burp Collaborator | oastify.com burpcollaborator.net
callback | dnslog.cn | dnslog.cn
callback | CEYE | ceye.io
shared | Discord | =discord.com =canary.discord.com =ptb.discord.com app:discord.gg
shared | Discord (old address, discordapp.com) | =discordapp.com app:discord.gg
shared | Pastebin | pastebin.com
shared | paste.ee | paste.ee
shared | Hastebin | hastebin.com
shared | Rentry | rentry.co rentry.org
shared | dpaste | dpaste.com dpaste.org
shared | PrivateBin | privatebin.net
shared | 0bin | 0bin.net
shared | paste.rs | paste.rs
shared | termbin | termbin.com
shared | ix.io | ix.io
shared | sprunge | sprunge.us
shared | pastes.io | pastes.io
shared | JustPaste.it | justpaste.it
shared | ControlC | controlc.com
shared | paste.gg | paste.gg
shared | transfer.sh | transfer.sh
shared | file.io | file.io
shared | Gofile | gofile.io
shared | Catbox | catbox.moe
shared | 0x0.st | 0x0.st
shared | temp.sh | temp.sh
shared | bashupload | bashupload.com
shared | OSHI | oshi.at
shared | tmpfiles.org | tmpfiles.org
shared | Uguu | uguu.se
shared | Pixeldrain | pixeldrain.com
shared | Filebin | filebin.net
shared | MEGA | mega.nz mega.co.nz mega.io
iplookup | ipify | ipify.org
iplookup | ifconfig.me | ifconfig.me ifconfig.co ifconfig.io
iplookup | ip-api.com | ip-api.com
iplookup | icanhazip | icanhazip.com
iplookup | ipinfo.io | ipinfo.io
iplookup | Amazon's checkip | checkip.amazonaws.com
iplookup | Dyn's checkip | checkip.dyndns.org checkip.dyndns.com
iplookup | myexternalip | myexternalip.com
iplookup | wtfismyip | wtfismyip.com
iplookup | ipecho | ipecho.net
iplookup | ident.me | ident.me
iplookup | myip.com | myip.com
iplookup | ip.sb | ip.sb
iplookup | seeip | seeip.org
iplookup | ipwho.is | ipwho.is ipwhois.app
iplookup | ipapi.co | ipapi.co
iplookup | geoplugin | geoplugin.net
iplookup | jsonip | jsonip.com
iplookup | ip.me | ip.me
iplookup | DB-IP's API | api.db-ip.com
iplookup | whatismyipaddress | whatismyipaddress.com
"""

# A maker's website, not its tool (remote / tunnel / hosted names only)
SITE_LABELS = frozenset({
    "www", "support", "help", "docs", "doc", "documentation", "blog", "community", "kb",
    "status", "store", "shop", "forum", "forums", "learn", "university", "academy", "news",
    "careers", "developer", "developers"})
_MAKER_SITE_CLASSES = frozenset({'remote', 'tunnel', 'hosted'})
# IDS-Pi's registrable domain: the last two labels, or three under a
# two-letter country's co., com., net. and the like.
_TWO_PART = frozenset({"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"})

KINDS = {'remote': 'remote-control', 'tunnel': 'tunnel', 'hosted': 'tunnel',
         'bot': 'drop', 'shared': 'drop', 'callback': 'callback', 'iplookup': 'ip-lookup'}
# None: recorded, never alerted on.
SEVERITY = {'remote': 'MEDIUM', 'tunnel': 'MEDIUM', 'hosted': 'MEDIUM', 'bot': 'MEDIUM',
            'callback': 'MEDIUM', 'shared': 'LOW', 'iplookup': None}
# The classes a device's own lookup counts for (see the module's notes).
_LOOKUP_CLASSES = frozenset({'remote', 'tunnel', 'callback'})

Service = namedtuple('Service', 'id name cls kind app')


def _load(text):
    exact, suffix, services = {}, {}, []
    for line in text.strip().splitlines():
        cls, name, pats = (x.strip() for x in line.split("|"))
        pats = pats.split()
        app = next((p[4:] for p in pats if p.startswith("app:")), None)
        pats = [p for p in pats if not p.startswith("app:")]
        svc = Service(pats[0].lstrip("="), name, cls, KINDS[cls], app)
        services.append(svc)
        for p in pats:
            (exact if p.startswith("=") else suffix)[p.lstrip("=")] = svc
    return exact, suffix, tuple(services)


_EXACT, _SUFFIX, SERVICES = _load(WATCHED)
BY_ID = {s.id: s for s in SERVICES}
_ADDRESS = re.compile(r"[0-9.]+|[0-9a-f:]+")
_cache = {}


def _reg_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _TWO_PART:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def lookup(host):
    """The watched Service a server name belongs to, or None. A dictionary
    look-up per label of the name, and remembered: it runs on every lookup,
    server name and HTTP Host the capture sees."""
    h = str(host or '').strip().strip(".").lower()
    found = _cache.get(h, False)
    if found is not False:
        return found
    svc = _EXACT.get(h)
    if svc is None and h and not _ADDRESS.fullmatch(h):
        parts = h.split(".")
        for i in range(len(parts) - 1):  # the longest name first: share.zrok.io before zrok.io
            svc = _SUFFIX.get(".".join(parts[i:]))
            if svc is not None:
                if svc.cls in _MAKER_SITE_CLASSES and (h == _reg_domain(h) or parts[0] in SITE_LABELS):
                    svc = None  # the maker's website
                break
    if len(_cache) >= MAX_CACHE:
        _cache.clear()
    _cache[h] = svc
    return svc


def match(host):
    """(service name, kind) for a server name, or None."""
    svc = lookup(host)
    return (svc.name, svc.kind) if svc is not None else None


# ─── What each kind means ────────────────────────────────────────────────────

_WHAT = {
    'remote': 'a remote-control program',
    'tunnel': 'a tunnel service',
    'hosted': 'an address served through a tunnel',
    'bot': 'a service only programs talk to',
    'shared': 'a chat, paste or file-drop service',
    'callback': 'an attack-test callback service',
}

_WHY = {
    'remote': ("Someone outside can see or control this device with it. Expected if someone "
               "here set it up or is being helped by a person they know; a stranger who asked "
               "for it is a scam."),
    'tunnel': ("A tunnel lets the internet reach a program on this device, or this device join "
               "a private network, around the router's firewall. Expected for a game server or "
               "developer tool someone here runs; it is also how an intruder keeps a way back "
               "in."),
    'hosted': ("Anyone can create such an address in seconds: often a friend's demo or game "
               "server, and a favourite for phishing pages and malware downloads."),
    'bot': ("People don't browse there: it is a script or smart-home integration someone here "
            "set up, or malware sending out what it collected."),
    'shared': ("Fine if someone here just uploaded or pasted something there; it is also how "
               "stolen files and passwords leave."),
    'callback': ("These addresses exist to prove that a command ran on a device. Security "
                 "testers use them, and so do attackers checking that a break-in worked. "
                 "Expected only if someone here ran a security scan from this device."),
}

_CHECK = {
    'remote': "Did someone here install or run {name}? If nobody did, or a caller asked for it, "
              "disconnect this device from the network and remove the program.",
    'tunnel': "Did someone here install or run {name}? If nobody did, find the program on this "
              "device that opened it and remove it.",
    'hosted': "Did someone here open a link to this address? If nobody did, find the program "
              "on this device that went there.",
    'bot': "Did someone here set up a script or integration that uses {name}? If nobody did, "
           "look for the program on this device that talks to it.",
    'shared': "Did someone here use {name}? If nobody did, look for the program on this device "
              "that sent data there.",
    'callback': "Did someone here run a security scan from this device? If nobody did, treat "
                "this device as broken into.",
}

_HOW = {'dns': 'a DNS lookup', 'tls': 'a TLS server name', 'http': 'an HTTP Host header'}


# ─── The rule ────────────────────────────────────────────────────────────────

def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _from_iso(value):
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()


def _mac(value):
    return str(value or '').strip().lower().replace('-', ':')


def _group_mac(mac):
    try:
        return bool(int(mac[:2], 16) & 1)
    except ValueError:
        return True


def _http_host(value):
    host = str(value or '')
    if host.count(':') == 1:
        host = host.split(':', 1)[0]
    return host


class RemoteServiceWatch:
    """
    Each device's first use of a watched service (see the module's notes).
    observe() is the packet path's and returns the alerts to raise;
    write() and maybe_write() are for another thread.
    """

    def __init__(self, sensor=None, own_addresses=None, learning=None, path=None,
                 version='', clock=time.time):
        self.sensor = sensor
        self.path = path
        self.version = version
        self._own_addresses = own_addresses or (lambda: ())
        self._own = frozenset()
        self._own_at = None
        self._learning = learning or (lambda: False)
        self._clock = clock
        self._lock = threading.Lock()
        self._pairs = OrderedDict()     # (device, service id) -> record, least recently used first
        self._dropped = 0
        self._dirty = False
        self._last_write = 0.0
        self._errors_logged = set()
        if path:
            self._read(path)

    # Packets

    def observe(self, p):
        """The alerts this packet raises (a list, usually empty). Never raises."""
        try:
            if not (p.tls_sni or p.http_host or p.dns_query):
                return []
            return self._observe(p)
        except Exception as e:
            kind = type(e).__name__
            if kind not in self._errors_logged and len(self._errors_logged) < 20:
                self._errors_logged.add(kind)
                logger.warning("Remote services: a packet could not be checked: %s", e)
            return []

    def _observe(self, p):
        ts = float(p.timestamp) if p.timestamp else self._clock()
        if self._own_at is None or abs(ts - self._own_at) >= 60:
            self._own_at = ts
            try:
                self._own = frozenset(self._own_addresses() or ())
            except Exception:
                pass
        if p.tls_sni:
            host, how = p.tls_sni, 'tls'
        elif p.http_host and p.http_method:
            host, how = _http_host(p.http_host), 'http'
        elif p.dns_query and p.dns_rcode < 0 and p.dst_port == 53:
            host, how = p.dns_query, 'dns'
        else:
            return []
        svc = lookup(host)
        if svc is None or (how == 'dns' and svc.cls not in _LOOKUP_CLASSES):
            return []
        ip = p.src_ip
        if not self._is_device(ip, p.src_mac):
            return []
        if how == 'dns' and self.sensor is not None and self.sensor.is_dns_forwarder(ip):
            return []                       # a resolver asking for someone else
        mac = self._device_mac(p.src_mac)
        device = mac or ip
        host = str(host).strip().strip('.').lower()
        key = (device, svc.id)
        with self._lock:
            rec = self._pairs.get(key)
            if rec is not None:
                self._pairs.move_to_end(key)
                rec['last'] = max(rec['last'], ts)
                rec['count'] += 1
                rec['ip'] = ip
                rec['how'].add(how)
                if host not in rec['hosts'] and len(rec['hosts']) < MAX_HOSTS:
                    rec['hosts'].append(host)
                self._dirty = True
                return []
            learning = bool(self._learning())
            alert = not learning and SEVERITY[svc.cls] is not None
            self._pairs[key] = {'first': ts, 'last': ts, 'count': 1, 'ip': ip,
                                'mac': mac or None, 'hosts': [host], 'how': {how},
                                'alerted': alert, 'baseline': learning}
            while len(self._pairs) > MAX_PAIRS:
                self._pairs.popitem(last=False)
                self._dropped += 1
            self._dirty = True
        if not alert:
            return []
        return [self._alert(svc, device, ip, mac, host, how, p, ts)]

    def _is_device(self, ip, mac):
        """An address on this network (src/activity.py: ActivityTracker._local),
        and not one of the router's."""
        valid, private, multicast, link_local, loopback = classify(ip)
        if not valid or multicast or link_local or loopback:
            return False
        sensor = self.sensor
        if sensor is not None and sensor.is_router_ip(ip):
            return False
        if private or ip in self._own:
            return True
        return bool(sensor is not None and sensor.router_macs and mac
                    and not sensor.is_router_mac(mac) and not _group_mac(_mac(mac)))

    def _device_mac(self, mac):
        mac = _mac(mac)
        if not mac or _group_mac(mac):
            return ''
        if self.sensor is not None and self.sensor.is_router_mac(mac):
            return ''          # routed from another network: the router's, not its
        return mac

    def _alert(self, svc, device, ip, mac, host, how, p, ts):
        from src.ids_engine import Alert
        who = f"{ip} ({mac})" if mac else ip
        what = _WHAT[svc.cls]
        name = svc.name
        lead = {
            'remote': f"{who} started using {name}, a remote-control program",
            'tunnel': f"{who} opened a tunnel through {name}",
            'hosted': f"{who} connected to an address served through {name}",
            'callback': f"{who} contacted {name}, an attack-test callback service",
            'bot': f"{who} talked to {name} for the first time",
            'shared': f"{who} used {name} for the first time",
        }[svc.cls]
        web = how in ('tls', 'http')
        evidence = {
            'device': device,
            'device_ip': ip,
            'device_mac': mac or None,
            'service': name,
            'service_id': svc.id,
            'kind': svc.kind,
            'service_class': svc.cls,
            'host_name': host,
            'seen_in': how.upper(),
            'why_it_matters': _WHY[svc.cls],
            'recommendation': _CHECK[svc.cls].format(name=name),
            'table': SOURCE,
        }
        if web and p.dst_ip:
            evidence['server'] = f"{p.dst_ip}:{p.dst_port}" if p.dst_port else p.dst_ip
        return Alert(
            rule_id=RULE_ID,
            severity=SEVERITY[svc.cls],
            title=f"First use of {name} ({what}) by {ip}",
            description=(f"{lead}: {_HOW[how]} named {host}. {_WHY[svc.cls]} "
                         f"This is the first time NetSentinel has seen this device use it."),
            src_ip=ip,
            dst_ip=p.dst_ip if web else '',
            src_port=p.src_port,
            dst_port=p.dst_port if web else 0,
            protocol=p.protocol,
            evidence=evidence,
            category='Remote Service',
            timestamp=ts,
        )

    # The file

    def _read(self, path):
        import json
        try:
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data, dict) or not isinstance(data.get('devices'), list):
                raise ValueError('the file does not hold a list of devices')
        except FileNotFoundError:
            return
        except Exception as e:
            # Set aside, or the next write puts an empty list over it and every
            # tool in use alerts again as new.
            from src.config import set_aside
            set_aside(path, e, 'remote-control tools and tunnels each device has used')
            return
        pairs = []
        for d in data['devices']:
            try:
                device = str(d['device'])
                for s in d.get('services') or ():
                    rec = {'first': _from_iso(s['first']), 'last': _from_iso(s['last']),
                           'count': int(s['count']), 'ip': str(d.get('ip') or ''),
                           'mac': d.get('mac') or None,
                           'hosts': [str(h) for h in (s.get('hosts') or ())][:MAX_HOSTS],
                           'how': {str(h) for h in (s.get('how') or ()) if h in _HOW},
                           'alerted': bool(s.get('alerted')),
                           'baseline': bool(s.get('baseline'))}
                    pairs.append(((device, str(s['id'])), rec))
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
        pairs.sort(key=lambda kv: kv[1]['last'])
        with self._lock:
            loaded = OrderedDict(pairs[-MAX_PAIRS:])
            loaded.update(self._pairs)
            self._pairs = loaded
            dropped = data.get('pairs_not_kept')
            self._dropped = dropped if isinstance(dropped, int) and dropped >= 0 else 0

    def snapshot(self, now=None):
        """The file's contents."""
        now = self._clock() if now is None else now
        with self._lock:
            items = [(k, dict(v, hosts=list(v['hosts']), how=set(v['how'])))
                     for k, v in self._pairs.items()]
            dropped = self._dropped
        devices = {}
        for (device, sid), rec in items:
            d = devices.get(device)
            if d is None:
                d = devices[device] = {'device': device, 'ip': rec['ip'], 'mac': rec['mac'],
                                       'services': [], '_last': rec['last']}
            if rec['last'] >= d['_last']:
                d['_last'], d['ip'], d['mac'] = rec['last'], rec['ip'], rec['mac']
            svc = BY_ID.get(sid)
            d['services'].append({
                'id': sid,
                'name': svc.name if svc else sid,
                'kind': svc.kind if svc else 'unknown',
                'class': svc.cls if svc else 'unknown',
                'first': _iso(rec['first']), 'last': _iso(rec['last']),
                'count': rec['count'],
                'hosts': rec['hosts'],
                'how': sorted(rec['how']),
                'alerted': rec['alerted'],
                'baseline': rec['baseline'],
                '_first': rec['first'],
            })
        out = []
        for device in sorted(devices):
            d = devices[device]
            del d['_last']
            d['services'].sort(key=lambda s: (s['_first'], s['id']))
            for s in d['services']:
                del s['_first']
            out.append(d)
        return {
            'format': FORMAT,
            'generator': f'NetSentinel {self.version}'.strip(),
            'generated': _iso(now),
            'table': SOURCE,
            'pairs_not_kept': dropped,
            'devices': out,
        }

    def write(self, now=None):
        """Replace the file (atomically). False if there is none or it failed."""
        if not self.path:
            return False
        from src.config import atomic_write_json
        now = self._clock() if now is None else now
        with self._lock:
            self._dirty = False
        try:
            atomic_write_json(self.path, self.snapshot(now), indent=1)
        except Exception as e:       # the analysis loop calls this: never raise into it
            with self._lock:
                self._dirty = True
            logger.warning("Remote services: %s could not be written: %s", self.path, e)
            return False
        self._last_write = now
        return True

    def maybe_write(self, now=None):
        """write(), when something changed, at most every WRITE_EVERY_SEC."""
        now = self._clock() if now is None else now
        if not self._dirty or now - self._last_write < WRITE_EVERY_SEC:
            return False
        return self.write(now)

    def known(self, device, service_id):
        """Whether this device has used this service before."""
        with self._lock:
            return (device, service_id) in self._pairs

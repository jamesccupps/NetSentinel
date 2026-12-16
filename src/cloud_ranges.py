"""
Published cloud and CDN address ranges.
========================================
Clouds and CDNs publish the address blocks they own. Addresses in them are
shared and recycled: today's attacker VM is tomorrow's customer website, and a
CDN edge serves thousands of unrelated sites from one address. Feeds that list
attacking hosts (blocklist.de, the Emerging Threats compromised list, DShield)
are right that a scan came from such an address, and wrong to imply that
connecting *to* it is a compromise.

The ranges ship as a dated file, rules/cloud_ranges.json, so nothing is fetched
at run time. Refresh it with:

    python -m src.cloud_ranges --update

which downloads each provider's own published list and writes the file again.
A copy in ~/.netsentinel/rules/ overrides the bundled one.

Tailscale's relay (DERP) servers are the exception: their map is downloaded
daily by the threat-data updater (src/threat_intel.py), and only on a network
where Tailscale was seen. Its addresses count as the provider 'tailscale'.
"""

import argparse
import bisect
import csv
import io
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import urllib.request
from datetime import date
from urllib.parse import urlsplit

logger = logging.getLogger("NetSentinel.CloudRanges")

__all__ = ['CloudRanges', 'get_cloud_ranges', 'TailscaleRelays', 'get_tailscale_relays',
           'parse_derp_map', 'fetch_derp_map']

FILE_NAME = 'cloud_ranges.json'

# Each provider's own publication. `kind` separates CDNs (one address, many
# unrelated sites) from clouds (rented machines); both are shared.
SOURCES = {
    'cloudflare': {
        'kind': 'cdn',
        'urls': ['https://www.cloudflare.com/ips-v4', 'https://www.cloudflare.com/ips-v6'],
        'format': 'lines',
    },
    'fastly': {
        'kind': 'cdn',
        'urls': ['https://api.fastly.com/public-ip-list'],
        'format': 'fastly',
    },
    'aws-cloudfront': {
        'kind': 'cdn',
        'urls': ['https://ip-ranges.amazonaws.com/ip-ranges.json'],
        'format': 'aws-cloudfront',
    },
    'aws': {
        'kind': 'cloud',
        'urls': ['https://ip-ranges.amazonaws.com/ip-ranges.json'],
        'format': 'aws',
    },
    'google': {
        'kind': 'cloud',
        'urls': ['https://www.gstatic.com/ipranges/goog.json'],
        'format': 'google',
    },
    'oracle': {
        'kind': 'cloud',
        'urls': ['https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json'],
        'format': 'oracle',
    },
    'digitalocean': {
        'kind': 'cloud',
        'urls': ['https://digitalocean.com/geo/google.csv'],
        'format': 'csv-first-column',
    },
    'linode': {
        'kind': 'cloud',
        'urls': ['https://geoip.linode.com/'],
        'format': 'csv-first-column',
    },
}


def _candidates():
    paths = []
    try:
        from src.config import RULES_DIR
        paths.append(os.path.join(RULES_DIR, FILE_NAME))
    except Exception:
        pass
    base = getattr(sys, '_MEIPASS', None) or os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))
    paths.append(os.path.join(base, 'rules', FILE_NAME))
    return paths


class CloudRanges:
    """
    Address -> provider lookups. One sorted, non-overlapping table per provider
    (each provider's list is collapsed when built), searched with bisect. CDNs
    are searched first, since a CDN's block can sit inside its cloud's.
    """

    def __init__(self, data=None, relays=None):
        data = data or {}
        # Tailscale's relays (TailscaleRelays), downloaded rather than bundled.
        self.relays = relays
        self.generated = data.get('generated', '')
        self.providers = {}
        self._tables = {}          # name -> {version: (starts, ends)}
        self.prefix_count = 0
        for name, entry in (data.get('providers') or {}).items():
            self.providers[name] = entry.get('kind', 'cloud')
            per_version = {4: [], 6: []}
            for key in ('v4', 'v6'):
                for cidr in entry.get(key, ()):
                    try:
                        net = ipaddress.ip_network(cidr, strict=False)
                    except ValueError:
                        continue
                    per_version[net.version].append(
                        (int(net.network_address), int(net.broadcast_address)))
            table = {}
            for version, items in per_version.items():
                items.sort()
                table[version] = ([s for s, _ in items], [e for _, e in items])
                self.prefix_count += len(items)
            self._tables[name] = table
        self._order = sorted(self._tables, key=lambda n: self.providers[n] != 'cdn')

    def provider(self, ip):
        """The provider whose published range holds `ip`, or None."""
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return None
        if self.relays is not None and addr in self.relays:
            return TAILSCALE
        value = int(addr)
        for name in self._order:
            starts, ends = self._tables[name].get(addr.version, ((), ()))
            idx = bisect.bisect_right(starts, value) - 1
            # Collapsed ranges do not overlap, so only the nearest start can hold it.
            if idx >= 0 and value <= ends[idx]:
                return name
        return None

    def kind(self, ip):
        name = self.provider(ip)
        if name == TAILSCALE:
            return 'relay'
        return self.providers.get(name) if name else None

    def is_cdn(self, ip):
        return self.kind(ip) == 'cdn'

    def __contains__(self, ip):
        return self.provider(ip) is not None


_lock = threading.Lock()
_shared = None


def load_data():
    for path in _candidates():
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError) as e:
            logger.error("Could not load %s: %s", path, e)
    return {}


def get_cloud_ranges():
    """The process-wide table, loaded once."""
    global _shared
    with _lock:
        if _shared is None:
            _shared = CloudRanges(load_data(), relays=get_tailscale_relays())
            if _shared.prefix_count:
                logger.info("Cloud/CDN ranges: %d prefixes, generated %s",
                            _shared.prefix_count, _shared.generated or 'unknown')
        return _shared


# ─── Tailscale's relay map ───────────────────────────────────────────────────
#
# Tailscale clients reach its relays without ordinary DNS (the map comes over
# the control connection), so a relay appears as a bare address, named only by
# its TLS server name, derpN.tailscale.com: something new, off-hours, beaconing.
# The map is public and the same for everyone, so downloading it whole says
# nothing about this network. It is still untrusted: only https from the one
# host, a megabyte at most, and only what parses as an address or as a host
# name under tailscale.com is taken from it.

TAILSCALE = 'tailscale'
DERP_MAP_URL = 'https://login.tailscale.com/derpmap/default'
DERP_MAP_HOST = 'login.tailscale.com'
DERP_MAP_MAX_BYTES = 1024 * 1024
DERP_MAP_MAX_NODES = 1000       # about 30 regions of a few nodes each today
_RELAY_SUFFIX = '.tailscale.com'
_HOST_NAME = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
_ULA = ipaddress.ip_network('fc00::/7')


def _relay_address(value):
    """An address from the map, or None. Not one that could be on this
    network or nowhere: a hostile map naming the gateway a relay would
    exempt the gateway's traffic."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if addr.version == 4:
        return addr if addr.is_global else None
    if (addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local
            or addr.is_site_local or addr in _ULA or addr.ipv4_mapped is not None):
        return None
    return addr


def _relay_host(value):
    if not isinstance(value, str) or len(value) > 253:
        return None
    name = value.strip().lower().rstrip('.')
    if not name.endswith(_RELAY_SUFFIX) or not _HOST_NAME.match(name):
        return None
    return name


def parse_derp_map(text):
    """
    {'addresses': [...], 'hosts': [...], 'regions': n, 'nodes': n} from the
    map's JSON. A node counts only with a host name under tailscale.com, and
    its IPv4 and IPv6 only if they parse. Raises ValueError for a map with no
    relay in it, so a broken answer never replaces a good one.
    """
    if isinstance(text, bytes):
        text = text.decode('utf-8', errors='replace')
    doc = json.loads(text)
    regions = doc.get('Regions') if isinstance(doc, dict) else None
    if not isinstance(regions, dict):
        raise ValueError('no Regions in the relay map')
    addresses, hosts, used_regions, nodes = set(), set(), set(), 0
    for key, region in regions.items():
        if not isinstance(region, dict) or not isinstance(region.get('Nodes'), list):
            continue
        for node in region['Nodes']:
            if nodes >= DERP_MAP_MAX_NODES:
                break
            if not isinstance(node, dict):
                continue
            host = _relay_host(node.get('HostName'))
            if host is None:
                continue
            found = [a for a in (_relay_address(node.get('IPv4')),
                                 _relay_address(node.get('IPv6'))) if a is not None]
            if not found:
                continue
            nodes += 1
            hosts.add(host)
            addresses.update(str(a) for a in found)
            used_regions.add(str(key)[:16])
    if not addresses:
        raise ValueError('no relay in the relay map')
    return {'addresses': sorted(addresses), 'hosts': sorted(hosts),
            'regions': len(used_regions), 'nodes': nodes}


def check_derp_url(url):
    """Raises ValueError unless url is https on the map's own host."""
    parts = urlsplit(str(url or ''))
    try:
        port = parts.port
    except ValueError:
        port = -1
    if parts.scheme.lower() != 'https' or (parts.hostname or '').lower() != DERP_MAP_HOST \
            or port not in (None, 443) or parts.username or parts.password:
        raise ValueError(f'not the relay map: {parts.scheme}://{parts.hostname}')
    return url


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to https on the map's own host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_derp_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_derp_map(url=DERP_MAP_URL, opener=None, timeout=20):
    """The map's bytes: https from its host only, after any redirect too,
    and at most DERP_MAP_MAX_BYTES. `opener` is for tests."""
    check_derp_url(url)
    if opener is None:
        opener = urllib.request.build_opener(_SameHostRedirects())
    req = urllib.request.Request(url, headers={'User-Agent': 'NetSentinel relay-map update',
                                               'Accept': 'application/json'})
    with opener.open(req, timeout=timeout) as response:
        check_derp_url(response.geturl())
        data = response.read(DERP_MAP_MAX_BYTES + 1)
    if len(data) > DERP_MAP_MAX_BYTES:
        raise ValueError('relay map over 1 MB')
    return data


class TailscaleRelays:
    """The relay addresses in use: a frozen set swapped whole, so lookups
    from the capture threads need no lock."""

    def __init__(self, addresses=(), hosts=(), updated=None, regions=0):
        self.replace(addresses, hosts, updated, regions)

    def replace(self, addresses=(), hosts=(), updated=None, regions=0):
        parsed = set()
        for a in addresses:
            try:
                parsed.add(ipaddress.ip_address(a))
            except (ValueError, TypeError):
                continue
        self.hosts = tuple(hosts)
        self.updated = updated
        self.regions = regions
        self._addresses = frozenset(parsed)

    def __contains__(self, ip):
        if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            try:
                ip = ipaddress.ip_address(ip)
            except (ValueError, TypeError):
                return False
        return ip in self._addresses

    def __len__(self):
        return len(self._addresses)


_relays = TailscaleRelays()


def get_tailscale_relays():
    """The process-wide relay set, filled by the threat-data updater."""
    return _relays


# ─── Building the file ───────────────────────────────────────────────────────

def _parse(fmt, text):
    """CIDR strings from one provider document."""
    if fmt == 'lines':
        return [line.strip() for line in text.splitlines() if line.strip()]
    if fmt == 'fastly':
        doc = json.loads(text)
        return list(doc.get('addresses', [])) + list(doc.get('ipv6_addresses', []))
    if fmt in ('aws', 'aws-cloudfront'):
        doc = json.loads(text)
        want = (lambda s: s == 'CLOUDFRONT') if fmt == 'aws-cloudfront' else (lambda s: True)
        out = [p['ip_prefix'] for p in doc.get('prefixes', []) if want(p.get('service'))]
        out += [p['ipv6_prefix'] for p in doc.get('ipv6_prefixes', []) if want(p.get('service'))]
        return out
    if fmt == 'google':
        doc = json.loads(text)
        return [p.get('ipv4Prefix') or p.get('ipv6Prefix') for p in doc.get('prefixes', [])]
    if fmt == 'oracle':
        doc = json.loads(text)
        return [c['cidr'] for region in doc.get('regions', []) for c in region.get('cidrs', [])]
    if fmt == 'csv-first-column':
        out = []
        for row in csv.reader(io.StringIO(text)):
            if row and not row[0].startswith('#'):
                out.append(row[0].strip())
        return out
    raise ValueError(f'unknown format {fmt}')


def _collapse(cidrs):
    v4, v6 = [], []
    for cidr in cidrs:
        if not cidr or not re.match(r'^[0-9a-fA-F:.]+/\d{1,3}$', cidr):
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        (v4 if net.version == 4 else v6).append(net)
    return ([str(n) for n in ipaddress.collapse_addresses(v4)],
            [str(n) for n in ipaddress.collapse_addresses(v6)])


def build(fetch, sources=None, today=None):
    """
    Build the file's contents. `fetch(url) -> str` does the downloading, so this
    is testable without a network. A provider that fails is left out and named
    in `failed`, rather than failing the whole file.
    """
    sources = sources or SOURCES
    providers, failed, cache = {}, {}, {}
    for name, spec in sources.items():
        cidrs = []
        try:
            for url in spec['urls']:
                if url not in cache:
                    cache[url] = fetch(url)
                cidrs.extend(_parse(spec['format'], cache[url]))
        except Exception as e:
            failed[name] = str(e)[:200]
            continue
        v4, v6 = _collapse(cidrs)
        if v4 or v6:
            providers[name] = {'kind': spec['kind'], 'v4': v4, 'v6': v6}
    return {
        'generated': (today or date.today()).isoformat(),
        'note': 'Published address ranges of clouds and CDNs. Regenerate with '
                'python -m src.cloud_ranges --update',
        'sources': {name: spec['urls'] for name, spec in sources.items() if name in providers},
        'failed': failed,
        'providers': providers,
    }


def _http_fetch(url, limit=32 * 1024 * 1024):
    import urllib.request
    req = urllib.request.Request(url, headers={'User-Agent': 'NetSentinel cloud-range update'})
    with urllib.request.urlopen(req, timeout=60) as response:
        if not response.geturl().lower().startswith('https://'):
            raise ValueError(f'redirected off HTTPS: {response.geturl()}')
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('document too large')
    return data.decode('utf-8', errors='replace')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--update', action='store_true',
                        help="download each provider's published ranges")
    parser.add_argument('--out', default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'rules', FILE_NAME))
    args = parser.parse_args(argv)
    if not args.update:
        table = CloudRanges(load_data())
        print(f"{table.prefix_count} prefixes, generated {table.generated or 'unknown'}")
        return 0
    data = build(_http_fetch)
    tmp = args.out + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=0, sort_keys=True)
    os.replace(tmp, args.out)
    counts = {n: len(p['v4']) + len(p['v6']) for n, p in data['providers'].items()}
    print(f"Wrote {args.out}: {counts}; failed: {data['failed'] or 'none'}")
    return 0


if __name__ == '__main__':
    sys.exit(main())

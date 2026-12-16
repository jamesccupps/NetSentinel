"""
Network Environment Auto-Detection
====================================
Automatically detects local network infrastructure and builds a smart
whitelist to reduce false positives from normal network activity.

Detects and whitelists:
- Default gateway / router
- DNS servers (system-configured)
- DHCP servers
- Local machine's own IPs
- Broadcast / multicast addresses
- Known cloud infrastructure (CDNs, Microsoft, Apple, Google)
- Common Windows services (SSDP, LLMNR, mDNS, NetBIOS)

Also detects common noisy traffic patterns and adjusts alert thresholds.
"""

import re
import socket
import logging
import subprocess
import ipaddress

from src.ipcache import is_multicast_addr, is_link_local_addr, is_private
from src.winpaths import system_tool

logger = logging.getLogger("NetSentinel.NetDetect")

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


def gateways_from_route_print(text):
    """
    The gateways of the default routes in `route print` output.

    A default route reads "0.0.0.0  0.0.0.0  <gateway>  <interface>  <metric>"
    (persistent routes: "... <gateway>  <metric>"). Taking every address on the
    line also took the interface, so this computer's own address was treated as
    a gateway, and its traffic as infrastructure's.
    """
    gateways = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] != '0.0.0.0' or parts[1] != '0.0.0.0':
            continue
        try:
            addr = ipaddress.ip_address(parts[2])   # "On-link" is not an address
        except ValueError:
            continue
        if not addr.is_unspecified and not addr.is_loopback:
            gateways.append(str(addr))
    return gateways


_INTERFACES_KEY = r'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'


def _addresses_in(value):
    """IPv4 addresses in a registry value: a string (space or comma separated) or a list."""
    text = ' '.join(value) if isinstance(value, (list, tuple)) else str(value or '')
    found = []
    for part in re.split(r'[\s,;]+', text):
        try:
            addr = ipaddress.IPv4Address(part)
        except ValueError:
            continue
        if not addr.is_unspecified:
            found.append(str(addr))
    return found


def registry_settings(local_ips=None, winreg=None):
    """
    {'dns': [...], 'dhcp': [...], 'gateways': [...]} from Windows' TCP/IP
    settings, for the adapters holding one of local_ips. These read the same
    in every language; ipconfig's output was matched in English and German
    only, so on any other Windows no DNS or DHCP server was found (outside
    review, 2026-11-14, N9). Empty lists off Windows. A static NameServer
    wins over the one DHCP gave.
    """
    found = {'dns': [], 'dhcp': [], 'gateways': []}
    if winreg is None:
        try:
            import winreg
        except ImportError:
            return found
    local = set(detect_local_ips() if local_ips is None else local_ips)
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _INTERFACES_KEY)
    except OSError:
        return found
    with root:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            values = {}
            try:
                with winreg.OpenKey(root, name) as key:
                    for value in ('DhcpIPAddress', 'IPAddress', 'NameServer', 'DhcpNameServer',
                                  'DhcpServer', 'DhcpDefaultGateway', 'DefaultGateway'):
                        try:
                            values[value] = winreg.QueryValueEx(key, value)[0]
                        except OSError:
                            pass
            except OSError:
                continue
            mine = set(_addresses_in(values.get('DhcpIPAddress'))
                       + _addresses_in(values.get('IPAddress')))
            if not mine & local:
                continue        # an adapter that is not connected keeps its last settings
            found['dns'] += (_addresses_in(values.get('NameServer'))
                             or _addresses_in(values.get('DhcpNameServer')))
            found['dhcp'] += _addresses_in(values.get('DhcpServer'))
            found['gateways'] += (_addresses_in(values.get('DefaultGateway'))
                                  + _addresses_in(values.get('DhcpDefaultGateway')))
    return {k: list(dict.fromkeys(v)) for k, v in found.items()}


def detect_default_gateway():
    """Detect the default gateway IP address."""
    gateways = list(registry_settings()['gateways'])

    # Method 1: psutil + route table
    if PSUTIL_AVAILABLE:
        try:
            # Parse 'route print' on Windows. Every tool is run by absolute path
            # (src/winpaths.py): a bare name is looked up first in the exe's folder.
            route = system_tool('ROUTE.EXE')
            if not route:
                raise FileNotFoundError('route')
            result = subprocess.run(
                [route, 'print', '0.0.0.0'],
                capture_output=True, text=True, timeout=5,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            )
            gateways.extend(gateways_from_route_print(result.stdout))
        except Exception as e:
            logger.debug("route print failed: %s", e)

    # Method 2: ipconfig on Windows
    try:
        ipconfig = system_tool('ipconfig.exe')
        if not ipconfig:
            raise FileNotFoundError('ipconfig')
        result = subprocess.run(
            [ipconfig],
            capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        )
        for line in result.stdout.split('\n'):
            if 'Default Gateway' in line or 'Standardgateway' in line:
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    gw = match.group(1)
                    if gw != '0.0.0.0':
                        gateways.append(gw)
    except Exception as e:
        logger.debug("ipconfig failed: %s", e)

    # Method 3: netifaces-style using socket
    if not gateways:
        try:
            # Connect to a public IP to find which interface is default
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            # Guess gateway as .1 on the subnet
            parts = local_ip.split('.')
            parts[3] = '1'
            gateways.append('.'.join(parts))
        except Exception:
            pass

    # Deduplicate
    seen = set()
    unique = []
    for gw in gateways:
        if gw not in seen and gw != '0.0.0.0':
            seen.add(gw)
            unique.append(gw)

    return unique


# Public resolvers, recorded so their addresses are recognised as DNS servers.
# Not the same as configured ones: a host that is set to use the router but sends
# queries to 8.8.8.8 is bypassing local DNS, which is worth seeing.
PUBLIC_DNS = (
    ('Google', ('8.8.8.8', '8.8.4.4')),
    ('Cloudflare', ('1.1.1.1', '1.0.0.1')),
    ('Quad9', ('9.9.9.9', '149.112.112.112')),
    ('OpenDNS', ('208.67.222.222', '208.67.220.220')),
)
WELL_KNOWN_DNS = tuple(address for _, addresses in PUBLIC_DNS for address in addresses)


def _with_public_dns(configured):
    """The configured servers first, then the public ones, each once and in order."""
    return list(dict.fromkeys(list(configured) + list(WELL_KNOWN_DNS)))


def detect_dns_servers():
    """Detect configured DNS servers, plus the well-known public resolvers."""
    return _with_public_dns(detect_configured_dns_servers())


def detect_configured_dns_servers():
    """The DNS servers this machine is actually configured to use."""
    dns_servers = list(registry_settings()['dns'])

    # Method 1: Parse ipconfig /all
    try:
        ipconfig = system_tool('ipconfig.exe')
        if not ipconfig:
            raise FileNotFoundError('ipconfig')
        result = subprocess.run(
            [ipconfig, '/all'],
            capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        )
        in_dns_section = False
        for line in result.stdout.split('\n'):
            if 'DNS Servers' in line or 'DNS-Server' in line:
                in_dns_section = True
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    dns_servers.append(match.group(1))
            elif in_dns_section:
                match = re.search(r'^\s+(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    dns_servers.append(match.group(1))
                else:
                    in_dns_section = False
    except Exception as e:
        logger.debug("DNS detection failed: %s", e)

    return list(dict.fromkeys(dns_servers))


def detect_local_ips():
    """Detect all IP addresses assigned to this machine."""
    local_ips = ['127.0.0.1', '::1']

    if PSUTIL_AVAILABLE:
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family in (socket.AF_INET, socket.AF_INET6):
                        local_ips.append(addr.address)
        except Exception:
            pass

    # Fallback
    try:
        hostname = socket.gethostname()
        for ip in socket.getaddrinfo(hostname, None):
            local_ips.append(ip[4][0])
    except Exception:
        pass

    return list(set(local_ips))


def detect_dhcp_server():
    """Try to detect the DHCP server IP."""
    dhcp_servers = list(registry_settings()['dhcp'])
    try:
        ipconfig = system_tool('ipconfig.exe')
        if not ipconfig:
            raise FileNotFoundError('ipconfig')
        result = subprocess.run(
            [ipconfig, '/all'],
            capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        )
        for line in result.stdout.split('\n'):
            if 'DHCP Server' in line or 'DHCP-Server' in line:
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    dhcp_servers.append(match.group(1))
    except Exception:
        pass
    return list(dict.fromkeys(dhcp_servers))


def get_local_subnet():
    """Get the local subnet in CIDR notation."""
    if PSUTIL_AVAILABLE:
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.netmask:
                        ip = addr.address
                        if ip.startswith('127.') or ip.startswith('169.254.'):
                            continue
                        net = ipaddress.IPv4Network(f"{ip}/{addr.netmask}", strict=False)
                        return str(net)
        except Exception:
            pass
    return None


# Special addresses that should never trigger alerts
SPECIAL_ADDRESSES = {
    # Broadcast
    '255.255.255.255',
    '0.0.0.0',
    # IPv6
    '::',
    '::1',
    'ff02::1',          # All nodes multicast
    'ff02::2',          # All routers multicast
    'ff02::fb',         # mDNS multicast
    'ff02::1:3',        # LLMNR multicast
}

# Multicast ranges (224.0.0.0/4). Both of these are called twice per packet from
# should_skip_ids, so they go through the shared address cache.
def is_multicast(ip):
    return is_multicast_addr(ip)


# Link-local (169.254.x.x)
def is_link_local(ip):
    return is_link_local_addr(ip)

# Well-known noisy but benign ports
NOISY_BENIGN_PORTS = {
    5353,    # mDNS (Bonjour, Avahi)
    1900,    # SSDP / UPnP discovery
    3702,    # WS-Discovery
    5355,    # LLMNR (Link-Local Multicast Name Resolution)
    137,     # NetBIOS Name Service
    138,     # NetBIOS Datagram
    139,     # NetBIOS Session
    547,     # DHCPv6
    546,     # DHCPv6 client
    67,      # DHCP server
    68,      # DHCP client
    10001,   # UniFi device discovery / inform
    8008,    # Chromecast HTTP control API
    8443,    # UniFi controller HTTPS
}

# Known cloud/CDN domains — first-party services from major providers.
# These are used by the threat intel engine to differentiate between
# "your connection to docs.google.com hit a flagged GCP IP" (false positive)
# vs "unknown-malware.appspot.com is hosted on GCP" (real threat).
#
# NOTE: Cloud HOSTING domains (appspot.com, azurewebsites.net, herokuapp.com)
# are listed separately as CLOUD_HOSTING_DOMAINS — they get flagged at reduced
# severity because legitimate and malicious sites both live there.
#
# This list answers "is this a cloud's or a CDN's name", which is all the
# fast-flux check, the DNS heuristics and forensics ask. It does not answer
# "is the provider itself at the other end": see TENANT_NAMED_DOMAINS below
# and tenant_named_suffix(), which anything that lowers an alert must ask too.

KNOWN_CLOUD_DOMAINS = {
    # ─── Google ──────────────────────────────────────────────
    'google.com', 'googleapis.com', 'gstatic.com', 'googlevideo.com',
    'youtube.com', 'ytimg.com', 'googleusercontent.com', 'ggpht.com',
    'google-analytics.com', 'googleadservices.com', 'googlesyndication.com',
    'googletagmanager.com', 'gvt1.com', 'gvt2.com', 'doubleclick.net',
    'gmail.com', 'android.com', 'chromium.org', 'withgoogle.com',
    'googleplex.com', 'google.co', 'googledomains.com', 'recaptcha.net',

    # ─── Microsoft ───────────────────────────────────────────
    'microsoft.com', 'windows.com', 'windowsupdate.com', 'msftconnecttest.com',
    'office.com', 'office365.com', 'live.com', 'bing.com', 'msn.com',
    'outlook.com', 'hotmail.com', 'skype.com', 'microsoftonline.com',
    'azure.com', 'azure.net', 'azureedge.net', 'msedge.net',
    'msauth.net', 'msftauth.net', 'visualstudio.com', 'microsoft365.com',
    'onenote.com', 'sharepoint.com', 'onedrive.com', 'live.net',
    'windows.net', 'trafficmanager.net', 'msecnd.net', 'aspnetcdn.com',
    'xbox.com', 'xboxlive.com', 'linkedin.com', 'licdn.com',
    # Microsoft's own hosts under suffixes its customers also name hosts
    # under (TENANT_NAMED_DOMAINS): the sign-in page and the Azure portal.
    'login.windows.net', 'portal.azure.com', 'management.azure.com',
    # Microsoft 365's own domain. .microsoft is Microsoft's brand TLD: nobody
    # else can have a name under it.
    'cloud.microsoft',

    # ─── Apple ───────────────────────────────────────────────
    'apple.com', 'icloud.com', 'mzstatic.com', 'apple-dns.net',
    'cdn-apple.com', 'itunes.com', 'aaplimg.com', 'apple.news',
    'icloud-content.com', 'me.com', 'swcdn.apple.com',

    # ─── Amazon / AWS ────────────────────────────────────────
    'amazon.com', 'amazonaws.com', 'cloudfront.net', 'amazonws.com',
    'awsstatic.com', 'amazon-adsystem.com', 'media-amazon.com',
    'ssl-images-amazon.com', 'images-amazon.com', 'amazon.co.uk',
    'primevideo.com', 'twitch.tv', 'twitchcdn.net', 'twitchsvc.net',
    'alexa.com',

    # ─── CDN / Infrastructure ────────────────────────────────
    'akamai.net', 'akamaized.net', 'akamaiedge.net', 'akamaitechnologies.com',
    'cloudflare.com', 'cloudflare-dns.com', 'cloudflareinsights.com',
    'fastly.net', 'fastlylb.net', 'edgecastcdn.net', 'stackpathdns.com',
    'limelight.com', 'llnwd.net', 'edgekey.net', 'edgesuite.net',
    'jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com',

    # ─── Social Media ────────────────────────────────────────
    'facebook.com', 'fbcdn.net', 'fb.com', 'instagram.com', 'cdninstagram.com',
    'whatsapp.com', 'whatsapp.net',
    'twitter.com', 'x.com', 'twimg.com', 't.co',
    'tiktok.com', 'tiktokcdn.com', 'byteoversea.com', 'musical.ly',
    'snapchat.com', 'snapkit.co', 'sc-cdn.net',
    'pinterest.com', 'pinimg.com',
    'reddit.com', 'redd.it', 'redditstatic.com', 'redditmedia.com',
    'tumblr.com',

    # ─── Communication / Collaboration ───────────────────────
    'discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net',
    'slack.com', 'slack-edge.com', 'slack-imgs.com',
    'zoom.us', 'zoom.com', 'zoomgov.com',
    'teams.microsoft.com', 'teams.cdn.office.net',
    'webex.com', 'wbx2.com',
    'signal.org', 'whispersystems.org',
    'telegram.org', 't.me',
    # Tailscale's own control servers and relays. Its customers' names are
    # under ts.net, not here.
    'tailscale.com',

    # ─── Cloud Storage / Productivity ────────────────────────
    'dropbox.com', 'dropboxstatic.com', 'dropboxusercontent.com',
    'box.com', 'boxcdn.net',
    'notion.so', 'notion.com',
    'evernote.com',
    'airtable.com',

    # ─── Streaming / Media ───────────────────────────────────
    'netflix.com', 'nflxvideo.net', 'nflximg.net', 'nflxext.com', 'nflxso.net',
    'spotify.com', 'scdn.co', 'spotifycdn.com', 'audio-ak-spotify-com.akamaized.net',
    'hulu.com', 'hulustream.com',
    'disneyplus.com', 'disney-plus.net', 'bamgrid.com', 'dssott.com',
    'hbomax.com', 'hbonow.com',
    'pandora.com', 'soundcloud.com', 'sndcdn.com',
    'vimeo.com', 'vimeocdn.com',
    'dailymotion.com',

    # ─── Dev / Tech ──────────────────────────────────────────
    # github.io, vercel.app, now.sh and netlify.app used to be listed here too.
    # They are hosting where anyone picks the subdomain, so being on this list
    # silently exempted every site on them from the threat feeds. They are in
    # CLOUD_HOSTING_DOMAINS, which flags with context instead.
    'github.com', 'githubusercontent.com', 'githubassets.com',
    'gitlab.com', 'bitbucket.org', 'atlassian.com', 'atlassian.net',
    'jira.com', 'confluence.com', 'trello.com',
    'stackoverflow.com', 'stackexchange.com', 'sstatic.net',
    'npmjs.com', 'npmjs.org', 'yarnpkg.com',
    'pypi.org', 'pythonhosted.org',
    'docker.com', 'docker.io',
    'vercel.com',
    'netlify.com',
    'heroku.com',
    'digitalocean.com',

    # ─── Gaming ──────────────────────────────────────────────
    'steam.com', 'steampowered.com', 'steamcontent.com', 'steamstatic.com',
    'epicgames.com', 'unrealengine.com', 'epicgames.dev',
    'riotgames.com', 'riotcdn.net',
    'blizzard.com', 'battle.net', 'blzstatic.cn',
    'ea.com', 'origin.com',
    'playstation.com', 'playstation.net', 'sonyentertainmentnetwork.com',
    'nintendo.com', 'nintendo.net',
    'ubisoft.com',
    'unity3d.com', 'unity.com',
    'roblox.com', 'rbxcdn.com',

    # ─── Business / SaaS ────────────────────────────────────
    'salesforce.com', 'force.com', 'sfdc.net',
    'zendesk.com', 'zdassets.com',
    'hubspot.com', 'hsforms.com', 'hubspotusercontent.com',
    'shopify.com', 'myshopify.com', 'shopifycdn.com',
    'stripe.com', 'stripe.network',
    'paypal.com', 'paypalobjects.com',
    'squarespace.com', 'sqspcdn.com',
    'wix.com', 'wixstatic.com',
    'wordpress.com', 'wp.com',
    'godaddy.com',
    'okta.com', 'oktacdn.com',
    'auth0.com',
    'sentry.io',
    'datadog.com', 'datadoghq.com',
    'newrelic.com', 'nr-data.net',
    'pagerduty.com',

    # ─── Security / Anti-virus (don't flag your own AV) ─────
    'norton.com', 'symantec.com', 'nortonlifelock.com',
    'mcafee.com',
    'avast.com', 'avcdn.net',
    'avg.com',
    'kaspersky.com',
    'bitdefender.com', 'bitdefender.net',
    'malwarebytes.com',
    'sophos.com',
    'eset.com',
    'trendmicro.com',
    'crowdstrike.com',
    'windowsdefender.com',

    # ─── Ad / Analytics (noisy but not malicious) ────────────
    'googletagservices.com',
    'facebook.net', 'fbsbx.com',
    'hotjar.com', 'hotjar.io',
    'segment.com', 'segment.io',
    'mixpanel.com',
    'amplitude.com',
    'fullstory.com',
    'crazyegg.com',
    'optimizely.com',

    # ─── DNS providers ───────────────────────────────────────
    'opendns.com',
    'quad9.net',
}

# Cloud HOSTING domains — anyone can deploy sites here.
# Legitimate AND malicious. Used to add context to alerts, not to whitelist.
CLOUD_HOSTING_DOMAINS = {
    'appspot.com',           # Google App Engine
    'web.app',               # Firebase Hosting
    'firebaseapp.com',       # Firebase
    'cloudfunctions.net',    # Google Cloud Functions
    'run.app',               # Google Cloud Run
    'azurewebsites.net',     # Azure App Service
    'cloudapp.net',          # Azure VMs
    'azurefd.net',           # Azure Front Door
    'blob.core.windows.net', # Azure Blob Storage
    'herokuapp.com',         # Heroku
    'netlify.app',           # Netlify
    'vercel.app',            # Vercel
    'now.sh',                # Vercel (legacy)
    'pages.dev',             # Cloudflare Pages
    'workers.dev',           # Cloudflare Workers
    'r2.dev',                # Cloudflare R2
    'onrender.com',          # Render
    'fly.dev',               # Fly.io
    'railway.app',           # Railway
    'deno.dev',              # Deno Deploy
    's3.amazonaws.com',      # AWS S3
    'execute-api.amazonaws.com',  # AWS API Gateway
    'elasticbeanstalk.com',  # AWS Elastic Beanstalk
    'amplifyapp.com',        # AWS Amplify
    'github.io',             # GitHub Pages
    'gitlab.io',             # GitLab Pages
    'bitbucket.io',          # Bitbucket Pages
    'blogspot.com',          # Google Blogger
    'wordpress.com',         # WordPress.com hosting
    'wixsite.com',           # Wix hosted sites
    'squarespace.com',       # Squarespace
    'myshopify.com',         # Shopify stores
    'webflow.io',            # Webflow
    'carrd.co',              # Carrd
    'notion.site',           # Notion public pages
}

# The entries of KNOWN_CLOUD_DOMAINS under which a customer of the provider, or
# anyone with an account, decides what a name points at or serves. A name there
# says whose platform it is and nothing about who is at the other end:
# ec2-203-0-113-66.compute-1.amazonaws.com is whoever rented that machine. A
# feed-listed C2 address reached under such a name was a LOW "Shared Cloud IP",
# "probably a false positive".
#
# Left as first-party: a provider's own application with an account per
# customer (sharepoint.com, slack.com, zendesk.com), where the provider's
# servers and software answer whichever customer it is; and Akamai's, Edgecast's
# and Limelight's names, which are sold by contract rather than to anyone with
# a card.
TENANT_NAMED_DOMAINS = frozenset({
    # A customer's own machine, load balancer, storage account or endpoint
    'amazonaws.com', 'googleusercontent.com', 'azure.com', 'azure.net',
    'windows.net', 'trafficmanager.net',
    # A CDN endpoint in front of whatever server its customer chose
    'cloudfront.net', 'azureedge.net', 'msecnd.net', 'fastly.net', 'fastlylb.net',
    'stackpathdns.com',
    # Sites their authors name
    'wordpress.com', 'squarespace.com', 'myshopify.com', 'tumblr.com',
    # Anyone's files, served to anyone, and bots anyone can run
    'githubusercontent.com', 'dropboxusercontent.com', 'hubspotusercontent.com',
    'discordapp.com', 'discordapp.net', 'telegram.org', 't.me',
})

_TENANT_NAMED = TENANT_NAMED_DOMAINS | CLOUD_HOSTING_DOMAINS


def tenant_named_suffix(domain):
    """
    The suffix of a name under which anyone can have a name of their own
    ('cloudfront.net' for 'd111.cloudfront.net'), or None: for a name that is
    not a cloud's at all, and for one only its provider can hold
    (docs.google.com). The most specific listed suffix decides, so the
    provider's own host under a shared suffix (login.windows.net) is still the
    provider's, and s3.amazonaws.com is hosting whatever amazonaws.com is.
    """
    name = (domain or '').lower().strip('.')
    while name:
        if name in _TENANT_NAMED:
            return name
        if name in KNOWN_CLOUD_DOMAINS:
            return None
        _, _, name = name.partition('.')
    return None


def is_first_party_cloud_domain(domain):
    """
    Whether a name is one only a cloud or CDN provider itself can hold
    (docs.google.com, login.windows.net), not a name its customers choose.
    The question to ask before a cloud name lowers an alert; "is this a
    cloud's or a CDN's name at all" is KNOWN_CLOUD_DOMAINS, through
    NetworkEnvironment.is_known_cloud_domain.
    """
    return bool(NetworkEnvironment._domain_in_suffix_set(domain, KNOWN_CLOUD_DOMAINS)
                and not tenant_named_suffix(domain))


class NetworkEnvironment:
    """
    Detects and stores information about the local network environment.
    Provides smart whitelisting to reduce false positives.
    """

    def __init__(self):
        self.gateways = []
        self.dns_servers = []
        self.configured_dns_servers = []
        self.local_ips = []
        self.dhcp_servers = []
        self.local_subnet = None
        self.auto_whitelist_ips = set()
        self.auto_whitelist_ports = set()
        self.detected = False
        # Pre-built suffix sets for O(k) domain lookups (k = label count)
        self._cloud_domain_set = set()
        self._hosting_domain_set = set()
        # Known devices registry
        self.known_devices = {}       # {ip: device_info_dict}
        self.known_device_macs = {}   # {mac_lower: device_info_dict}
        self.known_device_ips = set()
        self._addresses = frozenset()   # local_ips when last detected

    def detect(self):
        """Run full network environment detection."""
        logger.info("Detecting network environment...")

        # Each value is built whole and then assigned: detect() runs again while
        # the packet threads read these (refresh_if_changed).
        gateways = detect_default_gateway()
        configured = detect_configured_dns_servers()
        dns_servers = _with_public_dns(configured)
        local_ips = detect_local_ips()
        dhcp_servers = detect_dhcp_server()
        subnet = get_local_subnet()
        whitelist = set(gateways) | set(dns_servers) | set(local_ips) | set(dhcp_servers)
        whitelist |= SPECIAL_ADDRESSES

        self.gateways = gateways
        self.configured_dns_servers = configured
        self.dns_servers = dns_servers
        self.local_ips = local_ips
        self.dhcp_servers = dhcp_servers
        self.local_subnet = subnet
        self.auto_whitelist_ips = whitelist
        self._addresses = frozenset(local_ips)

        self.auto_whitelist_ports = set(NOISY_BENIGN_PORTS)

        # Pre-build suffix sets for fast domain matching
        # Instead of O(n) linear scan per lookup, we check O(k) suffixes
        self._cloud_domain_set = set(KNOWN_CLOUD_DOMAINS)
        self._hosting_domain_set = set(CLOUD_HOSTING_DOMAINS)

        self.detected = True

        logger.info("Network environment detected:")
        logger.info("  Gateways:    %s", self.gateways)
        logger.info("  DNS servers: %s", self.dns_servers[:5])
        logger.info("  Local IPs:   %s", self.local_ips[:5])
        logger.info("  DHCP:        %s", self.dhcp_servers)
        logger.info("  Subnet:      %s", self.local_subnet)
        logger.info("  Auto-whitelisted IPs: %d", len(self.auto_whitelist_ips))

        return self

    def refresh_if_changed(self):
        """
        Detect again if this machine's addresses have changed since: a new
        network, a VPN coming up, a cable plugged in. It was detected once, at
        start, so afterwards this PC's addresses, gateway and subnet were the
        first network's, and its own traffic on the new one looked like another
        host's (outside review, 2026-11-14, N9). Cheap when nothing changed: an
        address list, no programs run. True when it detected again.
        """
        if frozenset(detect_local_ips()) == self._addresses:
            return False
        logger.info("This machine's addresses changed; detecting the network again.")
        self.detect()
        return True

    def should_skip_ids(self, src_ip, dst_ip, dst_port=0, protocol=""):
        """
        Check if a packet should be excluded from IDS heuristic rules
        (port scan, brute force, etc.) based on network environment.

        This used to skip everything to or from auto_whitelist_ips: this PC's own
        addresses, its gateway, its DHCP servers and every DNS server including
        8.8.8.8 and 1.1.1.1. On a PC that sees mostly its own traffic, that was
        nearly all of it, so port scans, DNS tunnels, exfiltration and the rest
        never ran on the machine NetSentinel was protecting. Now only traffic that
        is noise by its nature is skipped, plus devices the user listed as known;
        the few rules that misfire on infrastructure exempt it themselves (see
        is_configured_resolver and is_gateway).

        Note: This does NOT skip threat intel checks — if your gateway IP
        shows up in a botnet feed, you still want to know about that.

        A link-local address at either end used to be skipped as well, which is
        every fe80:: conversation on the LAN: a port scan or a SYN flood between
        two such addresses raised nothing. Discovery from those addresses goes
        to multicast or to the ports below, and is still skipped as that.
        """
        # Always skip multicast and broadcast
        if is_multicast(src_ip) or is_multicast(dst_ip):
            return True
        if src_ip in SPECIAL_ADDRESSES or dst_ip in SPECIAL_ADDRESSES:
            return True

        # Devices the user named in known_devices: their expected behaviour is a
        # choice the user made, not something detection inferred.
        if src_ip in self.known_device_ips or dst_ip in self.known_device_ips:
            # Exception: still check for truly suspicious stuff, like known
            # malware ports
            if dst_port in {4444, 5555, 6666, 1337, 31337, 12345}:
                return False
            return True

        # Skip noisy benign discovery protocols, where they are that: between
        # addresses of this network. By port alone, 150 MB to an address on the
        # internet was never judged as an upload because it went to port 8443.
        if dst_port in NOISY_BENIGN_PORTS and is_private(src_ip) and is_private(dst_ip):
            return True

        return False

    def is_gateway(self, ip):
        return bool(ip) and ip in self.gateways

    def is_configured_resolver(self, ip):
        """A DNS server this machine is set to use (not merely a public one)."""
        return bool(ip) and (ip in self.configured_dns_servers
                             or (not self.configured_dns_servers and ip in self.gateways))

    def is_dhcp_server(self, ip):
        return bool(ip) and ip in self.dhcp_servers

    def is_own_address(self, ip):
        return bool(ip) and ip in self.local_ips

    @staticmethod
    def _domain_in_suffix_set(domain, suffix_set):
        """Check if domain matches any entry in suffix_set in O(k) time.
        Walks up the label hierarchy: for 'sub.example.com' checks
        'sub.example.com', 'example.com', 'com' against the set.
        """
        if not domain:
            return False
        domain = domain.lower().strip('.')
        # Check exact match first
        if domain in suffix_set:
            return True
        # Walk up labels: 'a.b.c.com' → check 'b.c.com' → 'c.com' → 'com'
        idx = 0
        while True:
            idx = domain.find('.', idx)
            if idx == -1:
                break
            idx += 1  # skip the dot
            if domain[idx:] in suffix_set:
                return True
        return False

    def is_known_cloud_domain(self, domain):
        """
        Whether a name is a cloud's or a CDN's, the provider's own or one its
        customers chose (d111.cloudfront.net is both). Enough to skip
        heuristics that cloud traffic trips; not enough to lower an alert:
        ask is_first_party_cloud_domain for that.
        """
        return self._domain_in_suffix_set(domain, self._cloud_domain_set)

    def is_first_party_cloud_domain(self, domain):
        """A cloud's name that only its provider can hold (see the module's
        is_first_party_cloud_domain and tenant_named_suffix)."""
        return bool(self.is_known_cloud_domain(domain) and not tenant_named_suffix(domain))

    def is_cloud_hosting_domain(self, domain):
        """
        Check if a domain is on a cloud hosting platform (anyone can deploy here).
        These need extra scrutiny — legitimate AND malicious sites use them.
        """
        return self._domain_in_suffix_set(domain, self._hosting_domain_set)

    def load_known_devices(self, devices_list):
        """
        Load known device registry from config.
        Each device: {"name": "...", "ip": "...", "mac": "...", "type": "...",
                       "expected_ports": [...], "expected_protocols": [...]}

        Known devices get auto-whitelisted for heuristic rules (not threat intel).
        """
        for dev in devices_list:
            if dev.get('ip'):
                self.known_devices[dev['ip']] = dev
                self.known_device_ips.add(dev['ip'])
                # Add to auto-whitelist so heuristic rules skip them
                self.auto_whitelist_ips.add(dev['ip'])
            if dev.get('mac'):
                self.known_device_macs[dev['mac'].lower()] = dev

        if devices_list:
            logger.info("Loaded %d known devices into network environment: %s",
                        len(devices_list),
                        ', '.join(d.get('name', d.get('ip', '?')) for d in devices_list))

    def get_device_name(self, ip=None, mac=None):
        """Look up a known device by IP or MAC. Returns name or None."""
        if ip and ip in self.known_devices:
            return self.known_devices[ip].get('name')
        if mac and mac.lower() in self.known_device_macs:
            return self.known_device_macs[mac.lower()].get('name')
        return None

    def get_summary(self):
        """Return a summary dict for display in GUI."""
        return {
            'gateways': self.gateways,
            'dns_servers': list(self.dns_servers),
            # Apart, for "This network": the servers this PC uses, and the public
            # ones it only recognises (presentation.network_rows).
            'configured_dns_servers': list(self.configured_dns_servers),
            'public_dns': [[name, list(addresses)] for name, addresses in PUBLIC_DNS],
            'local_ips': [ip for ip in self.local_ips
                          if not ip.startswith('127.') and ip != '::1'][:5],
            'dhcp_servers': self.dhcp_servers,
            'local_subnet': self.local_subnet,
            'auto_whitelisted_ips': len(self.auto_whitelist_ips),
            'auto_whitelisted_ports': sorted(self.auto_whitelist_ports),
            'known_devices': [
                {'name': d.get('name', '?'), 'ip': d.get('ip', '?'), 'type': d.get('type', '?')}
                for d in self.known_devices.values()
            ],
            'detected': self.detected,
        }

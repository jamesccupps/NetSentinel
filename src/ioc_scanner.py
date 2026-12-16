"""
Indicators of Compromise (IOC) Scanner
========================================
Detects signs that a system may ALREADY be compromised, which would
poison the ML baseline if not caught.

This runs independently of the ML engine using static, absolute rules
that fire regardless of what the baseline looks like. The idea is:
certain behaviors are NEVER normal, no matter how long they've been
happening.

Checks:
1. Connections to TOR exit nodes / anonymizing proxies
2. Active connections to known C2 ports
3. Processes with suspicious network behavior
4. Scheduled tasks / persistence mechanisms making network calls
5. Connections to IPs in threat feeds that are already established
6. Unusual listening ports
7. DNS over HTTPS to non-standard providers (potential DNS bypass)
8. Connections during times the user is idle
9. Lookups of random-looking domain names (DGA indicators)
10. Outbound connections on non-standard protocols
"""

import time
import logging
import re
from collections import defaultdict

from src.config import as_list
from src.public_suffix import registrable_domain

logger = logging.getLogger("NetSentinel.IOC")

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

# ─── Known Suspicious Patterns (absolute rules, not baseline-relative) ──────

# Ports that are almost never used legitimately by desktop software
SUSPICIOUS_LISTENING_PORTS = {
    4444, 5555, 6666, 6667, 1337, 31337, 12345, 27374, 3127, 9999,
    7777, 65535, 1234, 8888, 9090, 2222, 3333,
}

# Ports a Tor *client* listens on (SOCKS 9050/9150, control 9051). Reaching one on
# another machine means someone is using it as a Tor proxy. 9001 and 9030, the
# relay defaults, used to be here too: plenty of unrelated software uses 9001,
# and relays commonly listen on 443 anyway, so they added noise and little Tor.
TOR_PORTS = {9050, 9051, 9150}

# A finding about a connection that stays open (Tor, DNS-over-HTTPS) is raised
# once per source and destination per hour, not once per packet.
CONNECTION_HOLD_SEC = 3600

# DGA: distinct high-entropy names from one host inside this window.
DGA_WINDOW_SEC = 600
DGA_MIN_DOMAINS = 5

# DNS over HTTPS providers (non-system, potential DNS bypass)
DOH_ENDPOINTS = {
    '1.1.1.1', '1.0.0.1',       # Cloudflare (if not configured as system DNS)
    '8.8.8.8', '8.8.4.4',       # Google
    '9.9.9.9', '149.112.112.112', # Quad9
    '208.67.222.222', '208.67.220.220',  # OpenDNS
    '94.140.14.14', '94.140.15.15',      # AdGuard
}

# Processes commonly associated with malware or hacking tools.
# EXACT filename matches only — never substring match these against paths or cmdlines.
SUSPICIOUS_PROCESS_NAMES_EXACT = {
    # Netcat variants
    'nc.exe', 'nc64.exe', 'ncat.exe', 'netcat.exe',
    # Metasploit
    'meterpreter.exe', 'metsrv.dll', 'msfconsole.exe', 'msfvenom.exe',
    # Credential theft
    'mimikatz.exe', 'sekurlsa.exe', 'lazagne.exe', 'procdump64.exe',
    # Remote execution / lateral movement
    'psexec.exe', 'psexec64.exe', 'psexesvc.exe', 'paexec.exe',
    # Cobalt Strike
    'beacon.exe', 'cobaltstrike.exe',
    # RATs and trojans
    'darkcomet.exe', 'poisonivy.exe', 'njrat.exe', 'quasar.exe',
    'asyncrat.exe', 'remcos.exe', 'warzone.exe', 'orcusrat.exe',
    # Crypto miners
    'xmrig.exe', 'cpuminer.exe', 'cryptominer.exe', 'minerd.exe',
    'minergate.exe', 'nicehash.exe', 'ethminer.exe', 'phoenixminer.exe',
    # Network scanners
    'masscan.exe', 'nmap.exe', 'zenmap.exe', 'angry_ip_scanner.exe',
    # Brute force tools
    'hydra.exe', 'medusa.exe', 'thc-hydra.exe',
    # Password crackers
    'hashcat.exe', 'hashcat64.exe', 'john.exe',
    # TOR (standalone, not the Tor Browser bundle)
    'tor.exe',
    # Proxy / tunnel tools
    'proxychains.exe', 'chisel.exe', 'ligolo.exe', 'ngrok.exe',
    'frpc.exe', 'frps.exe', 'socat.exe', 'plink.exe',
    # Reverse shells / implants
    'powercat.exe', 'reverseshell.exe', 'bind_shell.exe',
    # Exfiltration tools
    'rclone.exe', 'winscp_portable.exe',
}

# Known safe Windows processes that should NEVER be flagged.
# These often have names that could false-positive on substring matching.
WINDOWS_SYSTEM_PROCESSES = {
    'csrss.exe', 'svchost.exe', 'lsass.exe', 'services.exe',
    'smss.exe', 'winlogon.exe', 'wininit.exe', 'dwm.exe',
    'explorer.exe', 'taskhostw.exe', 'taskhost.exe',
    'runtimebroker.exe', 'shellexperiencehost.exe', 'shellhost.exe',
    'startmenuexperiencehost.exe', 'searchhost.exe', 'searchui.exe',
    'sihost.exe', 'ctfmon.exe', 'fontdrvhost.exe', 'dllhost.exe',
    'conhost.exe', 'cmd.exe', 'powershell.exe', 'pwsh.exe',
    'wudfhost.exe', 'dashost.exe', 'wmiprvse.exe',
    'spoolsv.exe', 'msiexec.exe', 'trustedinstaller.exe',
    'tiworker.exe', 'audiodg.exe', 'searchindexer.exe',
    'securityhealthservice.exe', 'securityhealthsystray.exe',
    'sgrmbroker.exe', 'mpcmdrun.exe', 'msmpeng.exe',
    'smartscreen.exe', 'applicationframehost.exe',
    'systemsettings.exe', 'settingssynchost.exe',
    'backgroundtaskhost.exe', 'backgroundtransferhost.exe',
    'aggregatorhost.exe', 'monotificationux.exe',
    'officeclicktorun.exe', 'appvshnotify.exe',
    'msedge.exe', 'msedgewebview2.exe', 'widgets.exe',
    'lockapp.exe', 'logonui.exe', 'consent.exe',
    'lsaiso.exe', 'registry.exe', 'memory compression',
    # Common legitimate software
    'chrome.exe', 'firefox.exe', 'brave.exe', 'opera.exe',
    'code.exe', 'devenv.exe', 'rider64.exe',
    'spotify.exe', 'discord.exe', 'slack.exe', 'teams.exe',
    'onedrive.exe', 'dropbox.exe',
    'steam.exe', 'steamwebhelper.exe',
    'epicgameslauncher.exe', 'unrealcefsubprocess.exe',
    'acrobat.exe', 'acrord32.exe',
    'outlook.exe', 'winword.exe', 'excel.exe', 'powerpnt.exe',
    'onenote.exe', 'msteams.exe',
    # Adobe
    'creative cloud.exe', 'creative cloud ui helper.exe',
    'adobeipcbroker.exe', 'coresync.exe', 'ccxprocess.exe',
    'node.exe', 'adobecollabsync.exe', 'adobenotificationclient.exe',
    # Antivirus / security
    'eraagent.exe', 'ekrn.exe', 'egui.exe',  # ESET
    'mbam.exe', 'mbamservice.exe',            # Malwarebytes
    'savservice.exe',                          # Sophos
    # Drivers / hardware services
    'intelcphdcpsvc.exe', 'ipf_helper.exe', 'ipf_uf.exe',
    'ipfsvc.exe', 'lms.exe', 'jhi_service.exe',
    'logi_lamparray_service.exe', 'wmiregistrationservice.exe',
    'igfxem.exe', 'igfxhk.exe', 'igfxcuiservice.exe',
    'nahimicservice.exe', 'raikiservice.exe',
}

# Whether a registered label was generated is judged by its letter pairs: how
# much likelier each pair is in English than among random letters (log2 of
# that ratio, in bits), summed over the label. Words and names made of words
# score above zero; random letters about 2.3 bits a pair below it. Shannon
# entropy could not tell them apart at these lengths: an n-letter label cannot
# score above log2(n), so 3.8 bits needed 14 letters all different, and no
# typical generated name of 8 to 13 letters could reach it, while a long
# readable name ("mycompanyintranetwebsite2024", 3.94) did.
#
# The table: one row per first letter, one letter per second, 'a' for -6 bits
# (the floor, so one odd pair in a brand name does not decide it) up to 'u'
# for +4, in half bits. Counted from 4.6 million letters of English prose (the
# project's documentation and the comments and documentation of the Python
# packages it uses), words run together as labels run them, with half a count
# added to every pair. Measured on random labels, 8, 10, 12, 16 and 20 letters
# long: 72, 82, 90, 96 and 99% score as generated (85, 94, 97, 99.5 and 100%
# with digits among the letters). Of the registered labels of the names in
# net_detect's lists and those in the source and tests, none.
_PAIR_ROWS = (
    'dlnmbhkamaiqmqclapoqkkegla', 'odhgreaaolaqgeofamlhqcaapa',
    'qcjgqeapmaondcrgalipldcaha', 'omkmrlghqddkijojaknonilaha',
    'nioplmjgmbdmlpkliqqohkjkga', 'ogkhnnddraclhiriaolpnehaja',
    'njkjrkipoacmjnnjaonongkafc', 'qfggtfbdpaafhgpfajinhcfafa',
    'llollmlabafnmrojakqpakaiai', 'oaehtgbclbdebfpiackdsaeaea',
    'oijislgfpaelimliaippifmaia', 'pijnrifeqabpgfokaimmnihana',
    'rlggsgccoabhlipqafmkmdfaea', 'ninpokpfmbhkhjojahpqljiaja',
    'kklmjoidjbhmnrkmcrlonkmdab', 'qehiqfbjmabpkdpnapjnobeaoa',
    'ndeddecfgaahiebhdkgnvacaad', 'phklrjjfpajjmlpjamnokijala',
    'nimjqlfmpaijjkomdiormfkaha', 'nijhqidspabjhhpianmmkfkala',
    'lmlkoilalaaqnpfnapqqaaafaa', 'raeeubaapaadealcabhbbabaaa',
    'qegfqfaqsaagflofalljddgaaa', 'ohpjpjeiqccgkhjqahjrggjmha',
    'nlmlllhiodgklloqcopqihmadf', 'qabfueafnaaghdkgadifeddakg',
)
_PAIR_BITS = {
    chr(97 + i) + chr(97 + j): (ord(code) - 97) / 2 - 6
    for i, row in enumerate(_PAIR_ROWS) for j, code in enumerate(row)
}
# A letter next to a digit: a name has a number on the end or two, a random
# string of letters and digits changes between them at every other character.
_DIGIT_EDGE_BITS = -3.0
# Below this a label is taken for generated: four or five bad pairs. The
# worst real names measured are at or above it: "crazyegg" -10, "buzzfeed"
# -9.5, "sophosxl" -8.5, "nflxvideo" -8.
DGA_SCORE_THRESHOLD = -10.0
DGA_MIN_LABEL_LENGTH = 8
# A name of words with their vowels left out ("crwdcntrl", crowd control) is
# all consonant pairs, which score as random. Read with the vowel that suits
# each pair best put back between them, its pairs average this many bits or
# more; random letters without a vowel seldom do. Measured on random labels
# of 8, 10, 12, 16 and 20 letters, it spares 0.06, 0.03, 0.01, 0.01 and 0
# points of those caught; it spares "crwdcntrl", "cntrlpnl", "pstmrkcdn".
_VOWELLESS_BITS_PER_PAIR = 1.2
# Not names on the internet, so no DGA's: a home router's search suffix makes
# a browser's random probes for DNS hijacking (three at each start and each
# change of network) "xkqzvbnmq.lan", and the lan label scores as random.
_LOCAL_SUFFIXES = ('.lan', '.home', '.localdomain', '.internal', '.intranet',
                   '.corp', '.private', '.localhost', '.home.arpa', '.test',
                   '.invalid', '.example')
_LETTERS_OR_DIGITS = re.compile(r'[a-z]+|[0-9]+')


def dga_score(label):
    """
    How English-like a label's letter pairs are, in bits: below zero is less
    so than random letters (_PAIR_ROWS). None when there is nothing to judge.
    Hyphens separate words, so no pair is taken across one.
    """
    label = (label or '').lower()
    if label.startswith('xn--'):
        return None             # an internationalized name, in punycode
    bits, judged = 0.0, 0
    for part in label.split('-'):
        runs = _LETTERS_OR_DIGITS.findall(part)
        for i, run in enumerate(runs):
            if run[0].isdigit():
                continue
            for pair in zip(run, run[1:]):
                bits += _PAIR_BITS[pair[0] + pair[1]]
                judged += 1
            edges = (i > 0) + (i < len(runs) - 1)
            bits += edges * _DIGIT_EDGE_BITS
            judged += edges
    return bits if judged else None


def _words_without_vowels(label):
    """Whether a label of consonants alone reads as words with their vowels
    left out (_VOWELLESS_BITS_PER_PAIR)."""
    if len(label) < 2 or not (label.isascii() and label.isalpha()) or \
            any(c in 'aeiou' for c in label):
        return False
    bits = 0.0
    for a, b in zip(label, label[1:]):
        bits += max(_PAIR_BITS[a + b],
                    max(min(_PAIR_BITS[a + v], _PAIR_BITS[v + b]) for v in 'aeiou'))
    return bits / (len(label) - 1) >= _VOWELLESS_BITS_PER_PAIR


def looks_generated(label):
    """Whether a registered label reads as random letters rather than words."""
    if len(label) < DGA_MIN_LABEL_LENGTH:
        return False
    score = dga_score(label)
    return score is not None and score < DGA_SCORE_THRESHOLD and \
        not _words_without_vowels(label.lower())

# Domains/patterns that look like DGA but are legitimate.
# These generate high-entropy subdomains by design.
DGA_WHITELIST_SUFFIXES = {
    # mDNS / local network discovery (never DGA)
    '.local',
    '._tcp.local',
    '._udp.local',

    # Home Assistant cloud
    '.nabu.casa',
    '.ui.nabu.casa',

    # ESET antivirus cloud scanning
    '.ecaserver.eset.com',
    '.eset.com',

    # Google Cast / Chromecast (UUIDs in mDNS names)
    '._googlecast._tcp.local',
    '._googlezone._tcp.local',
    '._googlerpc._tcp.local',

    # Apple / Bonjour
    '._airplay._tcp.local',
    '._raop._tcp.local',
    '._homekit._tcp.local',
    '._hap._tcp.local',
    '._companion-link._tcp.local',

    # Spotify Connect
    '._spotify-connect._tcp.local',

    # Amazon / Alexa
    '.amazonaws.com',
    '.amazon-dss.com',
    '.arcus-uswest.amazon.com',

    # CDN / cloud hashes (tracking IDs in subdomains)
    '.cloudfront.net',
    '.akamaized.net',
    '.fastly.net',
    '.azureedge.net',
    '.edgekey.net',
    '.edgesuite.net',

    # Telemetry / analytics (hashed identifiers)
    '.datadoghq.com',
    '.browser-intake-datadoghq.com',
    '.gvt2.com',
    '.gvt1.com',
    '.1e100.net',

    # Steam
    '.steamserver.net',
    '.steamcontent.com',

    # Samsung SmartThings
    '.samsungcloudsolution.com',
    '.samsungelectronics.com',

    # Microsoft telemetry
    '.events.data.microsoft.com',
    '.microsoft.com',

    # Let's Encrypt / ACME
    '.letsencrypt.org',

    # UniFi
    '.ubnt.com',
    '.ui.com',
}

# Full domain exact matches that are legitimate
DGA_WHITELIST_EXACT = set()

# Registered domains whose names mean nothing on purpose, or read as random
# letters: an affiliate network's link domains, a tracker's, a brand's. A page
# of affiliate links looks up five in a minute. Matched on the registered
# domain alone: a DGA cannot register a name that is taken, and a name that
# merely ends in one of these is another domain.
DGA_MEANINGLESS_DOMAINS = frozenset({
    # Commission Junction (CJ Affiliate)'s link domains
    'anrdoezrs.net', 'awltovhc.com', 'dpbolvw.net', 'jdoqocy.com', 'kqzyfj.com',
    'tkqlhce.com', 'ftjcfx.com', 'lduhtrp.net', 'tqlkg.com', 'yceml.net', 'apmebf.com',
    'emjcd.com',
    # Lotame's audience data ("crowd control")
    'crwdcntrl.net',
    # EZVIZ cameras' cloud
    'ezvizlife.com',
})

# OneDrive keeps files in numbered Azure storage accounts
# (onedriveclubproddm20046.blob.core.windows.net), and a sync looks up several
# in a minute. blob.core.windows.net is a public suffix, where anyone can name
# an account, so the account name is what gets scored, and these score 3.85 to
# 3.97: readable words and a number.
DGA_ONEDRIVE_STORAGE = re.compile(r'^onedrive[a-z]+prod[a-z]+\d+\.blob\.core\.windows\.net$')

# Patterns in domain that indicate mDNS service records (not DGA)
DGA_WHITELIST_PATTERNS = [
    '_tcp.local',
    '_udp.local',
    '.in-addr.arpa',
    '.ip6.arpa',
    '_services._dns-sd.',
]

# Known services with high-entropy second-level domains (hyphenated names)
# These won't match the suffix list because the entropy is in the base domain itself
DGA_WHITELIST_REGISTERED_KEYWORDS = {
    'datadoghq', 'cloudflare', 'akamai', 'fastly', 'amazonaws',
    'googleusercontent', 'googlevideo', 'gstatic', 'googleapis',
    'azurewebsites', 'cloudfront', 'samsungcloudsolution',
    'steamserver', 'steamcontent', 'steampowered',
}


def _registered_label(domain):
    """
    The label someone registered: 'example' in a.b.example.co.uk, the account
    name in x.blob.core.windows.net. Empty for a public suffix itself.
    """
    registered = registrable_domain(domain)
    return registered.split('.', 1)[0] if registered else ''


class IOCScanner:
    """
    Scans for indicators of compromise that are suspicious regardless
    of baseline. Designed to catch pre-existing infections.
    """

    def __init__(self, config, threat_intel=None, alert_callback=None, net_env=None):
        self.config = config
        self.threat_intel = threat_intel
        self.alert_callback = alert_callback
        # Optional: lets the DoH check leave this machine's own resolvers alone.
        self.net_env = net_env
        # Network sensor mode (src/sensor.py: SensorContext), set by the app: a
        # resolver's lookups for its clients are not its own DGA.
        self.sensor = None
        self.enabled = True
        self._holds = {}                 # {key: until}

        # Track findings
        self.findings = []
        self.scan_count = 0
        self.last_scan_time = 0

        # DGA tracking: high-entropy names per source, inside DGA_WINDOW_SEC. It
        # used to be one dict for the whole session that was never emptied, so
        # after five such names (a CDN hash here, a tracker there, over days),
        # every later one raised IOC-DGA.
        self._high_entropy_domains = {}                 # {domain: last seen}
        self._dga_by_source = defaultdict(dict)         # {src_ip: {domain: ts}}

        # Merge config-driven DGA whitelist with built-in defaults. Through
        # as_list: a suffix list typed as one string was a set of its characters
        # here, and every name ending in one of them (the m of .com) went unscored.
        extra_suffixes = as_list(
            config.get('whitelists', 'dga_whitelist_suffixes', default=[]),
            name='whitelists.dga_whitelist_suffixes')
        self._dga_whitelist_suffixes = DGA_WHITELIST_SUFFIXES | {s.lower() for s in extra_suffixes}
        extra_exact = as_list(config.get('whitelists', 'dga_whitelist_exact', default=[]),
                              name='whitelists.dga_whitelist_exact')
        self._dga_whitelist_exact = DGA_WHITELIST_EXACT | {d.lower() for d in extra_exact}

        # Build known device IP/MAC sets for fast lookup
        self._known_device_ips = set()
        self._known_device_macs = set()
        self._known_devices = {}
        devices = as_list(config.get('known_devices', 'devices', default=[]), dict,
                          name='known_devices.devices')
        for dev in devices:
            ip, mac = dev.get('ip'), dev.get('mac')
            if ip and isinstance(ip, str):
                self._known_device_ips.add(ip)
                self._known_devices[ip] = dev
            if mac and isinstance(mac, str):
                self._known_device_macs.add(mac.lower())

        logger.info("IOC Scanner initialized. DGA whitelist: %d suffixes, %d exact, %d known devices.",
                     len(self._dga_whitelist_suffixes), len(self._dga_whitelist_exact),
                     len(self._known_devices))

    def run_startup_scan(self):
        """
        Run a comprehensive scan at startup before ML baseline training.
        Checks current system state for signs of compromise.
        """
        logger.info("Running startup IOC scan...")
        self.findings = []
        self.scan_count += 1

        if PSUTIL_AVAILABLE:
            self._scan_listening_ports()
            self._scan_active_connections()
            self._scan_suspicious_processes()

        self._scan_established_threat_intel()

        if self.findings:
            logger.warning("IOC scan found %d potential indicators of compromise!",
                          len(self.findings))
            for f in self.findings:
                logger.warning("  IOC: [%s] %s", f['severity'], f['title'])
                if self.alert_callback:
                    from src.ids_engine import Alert
                    alert = Alert(
                        rule_id=f['rule_id'],
                        severity=f['severity'],
                        title=f['title'],
                        description=f['description'],
                        category="IOC - Pre-existing Compromise",
                        evidence=f.get('evidence', {}),
                    )
                    self.alert_callback(alert)
        else:
            logger.info("IOC startup scan clean — no indicators found.")

        self.last_scan_time = time.time()
        return self.findings

    def check_packet_ioc(self, pkt_info):
        """
        Check a single packet against absolute IOC rules.
        These fire regardless of ML baseline.
        Called from the IDS engine for every packet.

        Returns list of finding dicts (may be empty).
        """
        findings = []
        now = getattr(pkt_info, 'timestamp', 0) or time.time()

        # ─── TOR / Anonymizer Detection ──────────────────────
        # Only when 9050 is the server's end (capture.TcpRoles): replies to this
        # computer's own outgoing port 9050, from a Raspberry Pi, were "Tor".
        # And only TCP, which Tor's SOCKS and control ports are: one UDP packet to
        # a WireGuard or BitTorrent peer listening on 9050 was "Tor" as well.
        server = getattr(pkt_info, 'server_port', 0)
        if pkt_info.protocol == 'TCP' and pkt_info.dst_port in TOR_PORTS \
                and server in (0, pkt_info.dst_port) and self._hold(
                    f"IOC-TOR:{pkt_info.src_ip}:{pkt_info.dst_ip}", now):
            findings.append({
                'rule_id': 'IOC-TOR',
                'severity': 'HIGH',
                'title': 'Possible TOR Connection',
                'description': f'Connection to TOR-associated port {pkt_info.dst_port} '
                               f'on {pkt_info.dst_ip}',
                'evidence': {
                    'destination': f'{pkt_info.dst_ip}:{pkt_info.dst_port}',
                    'port_association': 'TOR network (anonymizing proxy)',
                    'process': pkt_info.process_name or 'Unknown',
                    'description': 'TOR connections from a regular workstation may indicate '
                        'malware using TOR for anonymous C2 communication, or data '
                        'exfiltration through anonymizing networks.',
                    'recommendation': 'If you are intentionally using TOR, this is expected. '
                        'If not, investigate which process is connecting to this port. '
                        'Malware commonly uses TOR to hide C2 traffic.',
                },
            })

        # A connection to a running relay's OR port is Tor, whatever the port:
        # relays listen on 443 and 9001 alike. Only from the relay list, and only
        # where the relay is the server.
        is_tor_relay = getattr(self.threat_intel, 'is_tor_relay', None)
        if (pkt_info.protocol == 'TCP' and is_tor_relay is not None
                and server in (0, pkt_info.dst_port)
                and is_tor_relay(pkt_info.dst_ip, pkt_info.dst_port)
                and self._hold(f"IOC-TOR:{pkt_info.src_ip}:{pkt_info.dst_ip}", now)):
            findings.append({
                'rule_id': 'IOC-TOR',
                'severity': 'HIGH',
                'title': 'Connection to the Tor Network',
                'description': (f'{pkt_info.src_ip} connected to a Tor relay at '
                                f'{pkt_info.dst_ip}:{pkt_info.dst_port}'),
                'evidence': {
                    'destination': f'{pkt_info.dst_ip}:{pkt_info.dst_port}',
                    'relay': 'on the Tor Project\'s list of running relays (Onionoo)',
                    'process': pkt_info.process_name or 'Unknown',
                    'description': 'This is Tor itself, not a guess from a port: the '
                        'address is a running relay. Tor Browser does this, and so '
                        'does malware hiding its command server.',
                    'recommendation': 'If you or someone here uses Tor Browser, this is '
                        'expected. If not, find the process making the connection.',
                },
            })

        # ─── DGA Detection (high-entropy domains) ────────────
        # Queries only: a response repeats the name, which counted it twice.
        sensor = getattr(self, 'sensor', None)
        if pkt_info.dns_query and getattr(pkt_info, 'dns_rcode', -1) < 0 and not (
                sensor is not None and sensor.is_dns_forwarder(pkt_info.src_ip)):
            domain = pkt_info.dns_query.lower()

            # Skip whitelisted domains (known-good high-entropy patterns)
            is_whitelisted = False

            # Check suffix whitelist (instance-level, includes config overrides)
            for suffix in self._dga_whitelist_suffixes:
                if domain.endswith(suffix):
                    is_whitelisted = True
                    break

            # Check pattern whitelist
            if not is_whitelisted:
                for pattern in DGA_WHITELIST_PATTERNS:
                    if pattern in domain:
                        is_whitelisted = True
                        break

            # Check exact whitelist (instance-level, includes config overrides)
            if not is_whitelisted and domain in self._dga_whitelist_exact:
                is_whitelisted = True

            # Check if registered domain (last 2 labels) contains a known service keyword
            # Catches cases like "browser-intake-us5-datadoghq.com"
            if not is_whitelisted:
                parts = domain.rsplit('.', 1)
                if len(parts) >= 2:
                    base_label = parts[0].rsplit('.', 1)[-1]  # rightmost subdomain label
                    for keyword in DGA_WHITELIST_REGISTERED_KEYWORDS:
                        if keyword in base_label:
                            is_whitelisted = True
                            break

            if not is_whitelisted and DGA_ONEDRIVE_STORAGE.match(domain):
                is_whitelisted = True

            if not is_whitelisted and domain.rstrip('.').endswith(_LOCAL_SUFFIXES):
                is_whitelisted = True

            if not is_whitelisted and \
                    registrable_domain(domain.rstrip('.')) in DGA_MEANINGLESS_DOMAINS:
                is_whitelisted = True

            if not is_whitelisted:
                # Only the label someone registered. A DGA's names have to be
                # registered to be of use, so its randomness is there; random
                # labels under a domain someone else owns are that owner's
                # naming: SharePoint's and Azure SignalR's hosts, Google's ad
                # frames, Claude's artifact frames. Scoring every label made a
                # OneDrive sync and an evening of web pages HIGH alerts.
                label = _registered_label(domain)
                if looks_generated(label):
                    score = dga_score(label)
                    recent = self._note_high_entropy(pkt_info.src_ip, domain, now)
                    # Only alert if one host produced several in a short time
                    # (one-off could be a CDN hash, but a pattern = DGA)
                    total_dga = len(recent)
                    if total_dga >= DGA_MIN_DOMAINS:
                        # Reset, so the next alert needs a fresh burst.
                        self._dga_by_source.pop(pkt_info.src_ip, None)
                        findings.append({
                            'rule_id': 'IOC-DGA',
                            'severity': 'HIGH',
                            'title': 'Domain Generation Algorithm Detected',
                            'description': f'{total_dga} random-looking domains looked up — '
                                           f'possible DGA malware',
                            'evidence': {
                                'latest_domain': domain,
                                # Bits; real names score above zero (dga_score).
                                'name_score_bits': round(score, 1),
                                'total_dga_domains': total_dga,
                                'window_seconds': DGA_WINDOW_SEC,
                                'requesting_ip': pkt_info.src_ip,
                                'sample_domains': recent[:15],
                                'description': 'Domain Generation Algorithms (DGA) are used by '
                                    'malware to generate random-looking domain names for C2 '
                                    'communication. Many random-looking names from one host are '
                                    'a strong indicator of an active DGA-based infection.',
                                'recommendation': 'This is a strong malware indicator. '
                                    'Check running processes, scan with anti-malware tools, '
                                    'and consider isolating this machine from the network.',
                            },
                        })

        # ─── DNS bypass (DoH to non-configured providers) ─────
        if pkt_info.dst_port == 443 and pkt_info.dst_ip in DOH_ENDPOINTS and not (
                self.net_env and self.net_env.is_configured_resolver(pkt_info.dst_ip))                 and self._hold(f"IOC-DOH-BYPASS:{pkt_info.src_ip}:{pkt_info.dst_ip}", now):
            # Only flag if this IP isn't our configured DNS
            findings.append({
                'rule_id': 'IOC-DOH-BYPASS',
                'severity': 'LOW',
                'title': 'DNS-over-HTTPS Detected',
                'description': f'HTTPS connection to known DoH provider {pkt_info.dst_ip}',
                'evidence': {
                    'destination': pkt_info.dst_ip,
                    'process': pkt_info.process_name or 'Unknown',
                    'description': 'DNS over HTTPS bypasses your local DNS configuration. '
                        'This is used legitimately by browsers for privacy, but malware '
                        'also uses it to bypass DNS-based security monitoring.',
                    'recommendation': 'If your browser has DoH enabled, this is normal. '
                        'If you see an unknown process making DoH connections, investigate.',
                },
            })

        # ─── Suspicious process making network connections ────
        if pkt_info.process_name:
            proc_lower = pkt_info.process_name.lower().strip()
            # Exact match on process filename only — never substring match
            if proc_lower in SUSPICIOUS_PROCESS_NAMES_EXACT and \
               proc_lower not in WINDOWS_SYSTEM_PROCESSES:
                findings.append({
                    'rule_id': 'IOC-SUSPICIOUS-PROC',
                    'severity': 'CRITICAL',
                    'title': f'Suspicious Process: {pkt_info.process_name}',
                    'description': f'Known hacking/malware tool "{pkt_info.process_name}" '
                                   f'is making network connections',
                    'evidence': {
                        'process_name': pkt_info.process_name,
                        'connection': f'{pkt_info.src_ip}:{pkt_info.src_port} → '
                                      f'{pkt_info.dst_ip}:{pkt_info.dst_port}',
                        'description': f'The process "{pkt_info.process_name}" matches '
                            f'a known hacking tool, remote access trojan, or malware. '
                            f'This should never appear on a normal workstation.',
                        'recommendation': 'Immediately investigate this process. '
                            'Kill the process, check how it got on the system, '
                            'and run a full malware scan.',
                    },
                })

        return findings

    def _hold(self, key, now, hold=CONNECTION_HOLD_SEC):
        """True the first time `key` is seen in `hold` seconds (and starts the hold)."""
        if self._holds.get(key, -1.0) >= now:
            return False
        self._holds[key] = now + hold
        if len(self._holds) > 4096:
            self._holds = {k: t for k, t in self._holds.items() if t >= now}
        return True

    def _note_high_entropy(self, src_ip, domain, now):
        """Record one high-entropy name; the distinct ones this host looked up recently."""
        names = self._dga_by_source[src_ip]
        names[domain] = now
        for old in [d for d, t in names.items() if now - t > DGA_WINDOW_SEC]:
            del names[old]
        self._high_entropy_domains[domain] = now
        if len(self._high_entropy_domains) > 2000:
            cutoff = now - DGA_WINDOW_SEC
            self._high_entropy_domains = {d: t for d, t in self._high_entropy_domains.items()
                                          if t >= cutoff}
        if len(self._dga_by_source) > 1024:
            self._dga_by_source.clear()
            self._dga_by_source[src_ip] = names
        return list(names)

    # ─── Startup Scan Methods ────────────────────────────────

    def _scan_listening_ports(self):
        """Check for processes listening on suspicious ports."""
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN' and conn.laddr:
                    port = conn.laddr.port
                    if port in SUSPICIOUS_LISTENING_PORTS:
                        proc_name = "Unknown"
                        try:
                            if conn.pid:
                                proc_name = psutil.Process(conn.pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass

                        self.findings.append({
                            'rule_id': 'IOC-LISTEN-PORT',
                            'severity': 'HIGH',
                            'title': f'Suspicious Listening Port: {port}',
                            'description': f'Process "{proc_name}" (PID {conn.pid}) '
                                           f'is listening on suspicious port {port}',
                            'evidence': {
                                'port': port,
                                'process': proc_name,
                                'pid': conn.pid,
                                'address': f"{conn.laddr.ip}:{conn.laddr.port}",
                                'description': f'Port {port} is commonly used by malware, '
                                    f'backdoors, or hacking tools. Legitimate software '
                                    f'rarely listens on this port.',
                                'recommendation': f'Investigate process "{proc_name}" (PID {conn.pid}). '
                                    f'Check its file location, digital signature, and when it was installed.',
                            },
                        })
        except (psutil.AccessDenied, PermissionError):
            logger.debug("Insufficient permissions for port scan")

    def _scan_active_connections(self):
        """Check active connections against threat intel."""
        if not self.threat_intel:
            return

        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    remote_ip = conn.raddr.ip
                    result = self.threat_intel.check_ip(remote_ip)
                    if result:
                        proc_name = "Unknown"
                        try:
                            if conn.pid:
                                proc_name = psutil.Process(conn.pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass

                        self.findings.append({
                            'rule_id': 'IOC-ACTIVE-THREAT',
                            'severity': 'CRITICAL',
                            'title': 'Active Connection to Threat Intel IP',
                            'description': f'"{proc_name}" has an ESTABLISHED connection to '
                                           f'{remote_ip} ({result["category"]})',
                            'evidence': {
                                'remote_ip': remote_ip,
                                'remote_port': conn.raddr.port,
                                'local_port': conn.laddr.port,
                                'process': proc_name,
                                'pid': conn.pid,
                                'threat_feed': result['feed'],
                                'threat_category': result['category'],
                                'connection_state': 'ESTABLISHED (active)',
                                'description': 'This machine currently has an active connection '
                                    'to an IP in a threat intelligence feed. This is the '
                                    'strongest possible indicator of compromise.',
                                'recommendation': 'IMMEDIATE ACTION: Identify this process, '
                                    'kill it, disconnect from network if possible, and run '
                                    'a full malware scan. This connection was already active '
                                    'before NetSentinel started monitoring.',
                            },
                        })
        except (psutil.AccessDenied, PermissionError):
            logger.debug("Insufficient permissions for connection scan")

    def _scan_suspicious_processes(self):
        """Check running processes against known malware/tool names."""
        try:
            for proc in psutil.process_iter(['pid', 'name', 'exe']):
                try:
                    info = proc.info
                    proc_name = (info.get('name') or '').lower().strip()

                    # Skip known safe Windows processes
                    if proc_name in WINDOWS_SYSTEM_PROCESSES:
                        continue

                    # Exact match on process filename
                    if proc_name in SUSPICIOUS_PROCESS_NAMES_EXACT:
                        self.findings.append({
                            'rule_id': 'IOC-PROC-NAME',
                            'severity': 'CRITICAL',
                            'title': f'Suspicious Process Running: {info.get("name", "?")}',
                            'description': f'Process matching known malware/tool '
                                           f'"{proc_name}" is currently running',
                            'evidence': {
                                'process_name': info.get('name', 'Unknown'),
                                'pid': info.get('pid'),
                                'executable': info.get('exe', 'Unknown'),
                                'description': 'This process name exactly matches a known '
                                    'hacking tool, RAT, or malware component.',
                                'recommendation': 'Investigate immediately. Check the '
                                    'executable path, digital signature, and how it was '
                                    'installed on the system.',
                            },
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            logger.debug("Process scan error: %s", e)

    def _scan_established_threat_intel(self):
        """Check if threat intel feeds loaded, warn if not."""
        if not self.threat_intel:
            self.findings.append({
                'rule_id': 'IOC-NO-THREAT-INTEL',
                'severity': 'MEDIUM',
                'title': 'Threat Intelligence Not Available',
                'description': 'Threat intel feeds did not load. IOC scanning is limited.',
                'evidence': {
                    'description': 'Without threat intelligence feeds, the IOC scanner '
                        'cannot check active connections against known malicious IPs.',
                    'recommendation': 'Ensure internet connectivity for feed downloads. '
                        'Feeds are cached and will work offline after first download.',
                },
            })

    def get_stats(self):
        return {
            'enabled': self.enabled,
            'scan_count': self.scan_count,
            'last_scan_time': self.last_scan_time,
            'findings_count': len(self.findings),
            'dga_domains_tracked': len(self._high_entropy_domains),
        }

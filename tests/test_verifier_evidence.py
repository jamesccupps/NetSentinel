"""
Evidence an attacker chooses must not clear an alert.
=====================================================
A host name under a cloud provider's suffix, a program's name or signature, a
first DNS label: each may explain an alert, and each used to take one to LOW or
to "false positive" on its own. Addresses are documentation ones, names are
made up, and no program is ever really checked: the process verifier is a stub.
"""

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from test_lan_threats import pkt  # noqa: E402

PC = '192.168.10.32'
RESOLVER = '192.168.10.1'
C2 = '203.0.113.66'

# Names anyone can have: a virtual machine, a CDN endpoint, a storage account,
# a traffic-manager profile, a store of anyone's files.
TENANT_NAMES = (
    'ec2-203-0-113-66.compute-1.amazonaws.com',
    'd1a2b3c4example.cloudfront.net',
    'example-cdn.azureedge.net',
    'example-vm.eastus.cloudapp.azure.com',
    'example-profile.trafficmanager.net',
    'exampleaccount.blob.core.windows.net',
    '66.113.0.203.bc.googleusercontent.com',
    'raw.githubusercontent.com',
    'cdn.discordapp.com',
    'api.telegram.org',
)


def sev(alert):
    return str(getattr(alert.severity, 'name', alert.severity))


def cloud_env():
    from src.net_detect import CLOUD_HOSTING_DOMAINS, KNOWN_CLOUD_DOMAINS, NetworkEnvironment
    env = NetworkEnvironment()
    env._cloud_domain_set = set(KNOWN_CLOUD_DOMAINS)
    env._hosting_domain_set = set(CLOUD_HOSTING_DOMAINS)
    return env


class _Feed:
    """A threat feed with one C2 address and the domains it is given."""

    def __init__(self, domains=()):
        self.domains = set(domains)

    def check_ip(self, ip):
        return ({'feed': 'feodo_c2', 'category': 'Botnet C2', 'description': 'x'}
                if ip == C2 else None)

    def check_domain(self, domain):
        return ({'feed': 'threatfox', 'category': 'Malware', 'description': 'x',
                 'confidence': 'HIGH', 'match_type': 'exact'}
                if domain in self.domains else None)


def engine(feed=None):
    from src.ids_engine import IDSEngine
    alerts = []
    ids = IDSEngine(reset_config(), alert_callback=alerts.append,
                    threat_intel=feed or _Feed(), net_env=cloud_env())
    if getattr(ids, 'lan', None) is not None:
        ids.lan.state_path = None
    return ids, alerts


def resolve(ids, name, address=C2, port=53001):
    """This PC asks its resolver for name and is told address."""
    ids.inspect_packet(pkt(src_ip=PC, dst_ip=RESOLVER, src_port=port, dst_port=53,
                           protocol='UDP', dns_query=name))
    ids.inspect_packet(pkt(src_ip=RESOLVER, dst_ip=PC, src_port=53, dst_port=port,
                           protocol='UDP', dns_query=name, dns_rcode=0,
                           dns_answers=(address,), dns_response=address))


def connect(ids, sni='', address=C2):
    ids.inspect_packet(pkt(src_ip=PC, dst_ip=address, src_port=51000, dst_port=443,
                           protocol='TCP', flags='PA', tls_sni=sni))


class _Signature:
    """A process verifier that answers with the signature it is given. Nothing
    is run: no PowerShell, no file is read."""

    def __init__(self, publisher='', valid=True, trusted=False, verdict='LIKELY_SAFE'):
        signed = bool(publisher)
        self.asked = []
        self.result = {'verdict': verdict, 'summary': '', 'checks': {
            'digital_signature': {'signed': signed, 'valid': signed and valid,
                                  'publisher': publisher},
            'trusted_publisher': signed and valid and trusted}}

    def verify_process(self, process_name=None, pid=None, exe_path=None):
        self.asked.append((process_name, pid))
        return self.result


MICROSOFT = dict(publisher='CN=Microsoft Corporation, O=Microsoft Corporation', trusted=True)
GOOGLE = dict(publisher='CN=Google LLC, O=Google LLC', trusted=True)
UNSIGNED = dict(publisher='')


class _Names:
    """An engine whose DNS answers gave the destination these names."""

    def __init__(self, *names):
        self.names = set(names)

    def _vouched_domains_for_ip(self, ip):
        return set(self.names)

    def _get_domains_for_ip(self, ip):
        return set(self.names)


def checked_upload(process, mb, *names, signature=None, **evidence):
    """A DATA-EXFIL alert for process's first large upload to an address with
    these names, after the verifier has been over it."""
    from src.alert_verify import AlertVerifier
    from src.ids_engine import Alert
    alert = Alert('DATA-EXFIL', 'HIGH', 'Large Data Transfer', 'd', src_ip=PC, dst_ip=C2,
                  evidence={'destination_ip': C2, 'megabytes_transferred': mb,
                            'process': process, 'pid': 4242, 'first_large_upload': True,
                            **evidence})
    verifier = AlertVerifier(reset_config(), net_env=cloud_env(),
                             process_verifier=_Signature(**signature) if signature else None)
    verifier.verify_alert(alert, ids_engine=_Names(*names))
    return alert


def verdict_of(alert):
    return alert.evidence['alert_verification']['verdict']


def reasons(alert):
    return ' '.join(alert.evidence['alert_verification']['reasoning'])


SIGNED_MICROSOFT = {'signed': True, 'valid': True, 'publisher': 'Microsoft Corporation'}
SIGNED_GOOGLE = {'signed': True, 'valid': True, 'publisher': 'Google LLC'}
NOT_SIGNED = {'signed': False, 'valid': False, 'publisher': ''}
SYSTEM32, PROGRAM_FILES, TEMP = ({'is_system_dir': True}, {'is_program_dir': True},
                                 {'is_suspicious_dir': True})


def program_checker(case, signature, location):
    """The real process verifier, with what it would learn from PowerShell and
    the file system answered here, and a made-up file for it to hash: (verifier,
    path). No signature is really checked, no program is run, and nothing is
    kept as known-good for the tests that share this data folder."""
    from src.process_verify import ProcessVerifier
    handle, exe = tempfile.mkstemp(suffix='.exe')
    os.write(handle, os.urandom(32))
    os.close(handle)
    case.addCleanup(os.remove, exe)
    verifier = ProcessVerifier(reset_config())
    for method, answer in (('_check_signature', signature), ('_check_location', location),
                           ('_get_file_metadata', {'age_days': 400}),
                           ('_add_known_good', None)):
        patcher = mock.patch.object(verifier, method, return_value=answer)
        patcher.start()
        case.addCleanup(patcher.stop)
    return verifier, exe


def checked_connection(case, process, signature, location, rule='IOC-ACTIVE-THREAT',
                       feed=None, ids=None, remote_port=443, local_port=51000):
    """An alert about process's open connection to the listed address, after
    the verifier has been over it."""
    from src.alert_verify import AlertVerifier
    from src.ids_engine import Alert
    checker, exe = program_checker(case, signature, location)
    alert = Alert(rule, 'CRITICAL', 'Active Connection to Threat Intel IP', 'd', evidence={
        'remote_ip': C2, 'remote_port': remote_port, 'local_port': local_port,
        'process': process, 'pid': 0, 'executable': exe,
        'threat_feed': 'feodo_c2', 'threat_category': 'Botnet C2'})
    verifier = AlertVerifier(reset_config(), threat_intel=feed or _Feed(),
                             process_verifier=checker)
    verifier.verify_alert(alert, ids_engine=ids)
    return alert


def scanner_list():
    """A feed of hosts seen attacking (CINS, DShield) that names the address."""
    feed = _Feed()
    feed.check_ip = lambda ip: ({'feed': 'cins_army', 'category': 'Active Attacker',
                                 'description': 'x', 'attacker_feed': True}
                                if ip == C2 else None)
    return feed


def shared_edge():
    """An engine that knows the address as one of Cloudflare's published ones."""
    from src.cloud_ranges import CloudRanges
    ranges = CloudRanges({'providers': {'cloudflare': {'kind': 'cdn',
                                                       'v4': ['203.0.113.0/24']}}})
    return SimpleNamespace(cloud_ranges=ranges, edge_network=lambda ip: None)


def checked_bad_port(process, signature=None, connection=None, port=4444):
    """A BAD-PORT alert for process's connection to a port malware is known for,
    after the verifier has been over it: (alert, what the process verifier was
    asked). connection is what the capture's table has for the alert's own
    connection, (program, pid), or None."""
    from src.alert_verify import AlertVerifier
    from src.ids_engine import Alert
    alert = Alert('BAD-PORT', 'HIGH', 'Known Malicious Port', 'd', src_ip=PC, src_port=51000,
                  dst_ip=C2, dst_port=port, protocol='TCP',
                  evidence={'port': port, 'process': process})
    checker = _Signature(**signature) if signature else None
    verifier = AlertVerifier(reset_config(), process_verifier=checker)
    with mock.patch('src.capture.process_for_connection', return_value=connection):
        verifier.verify_alert(alert)
    return alert, (checker.asked if checker else [])


def hex_tunnel(prefix=''):
    """52 hex characters of data under a made-up domain, as dnscat2 sends them."""
    return prefix + bytes((i * 131 + 7) % 256 for i in range(26)).hex() + '.exfil.example'


def raised(alerts, rule):
    return [a for a in alerts if a.rule_id == rule]


def verify(alert, **verifier_args):
    from src.alert_verify import AlertVerifier
    AlertVerifier(reset_config(), **verifier_args).verify_alert(alert)
    return alert.evidence['alert_verification']


class TestTenantNamedCloudNames(unittest.TestCase):
    """A feed-listed C2 address was LOW "Shared Cloud IP in Threat Feed" when its
    DNS name ended in a suffix the "first-party" list held, and that list holds
    suffixes under which anyone names a host."""

    def test_the_two_kinds_of_name(self):
        from src.net_detect import tenant_named_suffix
        for name in TENANT_NAMES:
            with self.subTest(name=name):
                self.assertTrue(tenant_named_suffix(name))
        for name in ('docs.google.com', 'outlook.office365.com', 'www.icloud.com',
                     'github.com', 'evil.example.org', ''):
            with self.subTest(name=name):
                self.assertIsNone(tenant_named_suffix(name))

    def test_the_most_specific_listed_name_decides(self):
        """One company's own host under a shared suffix is still that company's."""
        from src.net_detect import KNOWN_CLOUD_DOMAINS, TENANT_NAMED_DOMAINS, tenant_named_suffix
        self.assertIn('windows.net', TENANT_NAMED_DOMAINS)
        self.assertIn('login.windows.net', KNOWN_CLOUD_DOMAINS)
        self.assertIsNone(tenant_named_suffix('login.windows.net'))
        self.assertEqual(tenant_named_suffix('example.servicebus.windows.net'), 'windows.net')
        self.assertEqual(tenant_named_suffix('my-bucket.s3.amazonaws.com'), 's3.amazonaws.com')

    def test_the_question_to_ask_before_lowering(self):
        """Other code asks one helper, not the two-part test spelled out."""
        from src.net_detect import is_first_party_cloud_domain
        env = cloud_env()
        for name in TENANT_NAMES + ('evil.example.org', ''):
            with self.subTest(name=name):
                self.assertFalse(is_first_party_cloud_domain(name))
                self.assertFalse(env.is_first_party_cloud_domain(name))
        for name in ('docs.google.com', 'login.windows.net', 'outlook.office365.com'):
            with self.subTest(name=name):
                self.assertTrue(is_first_party_cloud_domain(name))
                self.assertTrue(env.is_first_party_cloud_domain(name))

    def test_every_tenant_named_suffix_is_still_a_known_cloud_name(self):
        """The fast-flux check, the DNS heuristics and forensics ask only whether
        a name is a cloud's or a CDN's, and must go on seeing all of them."""
        from src.dns_analysis import _default_cdn_check
        from src.net_detect import KNOWN_CLOUD_DOMAINS, TENANT_NAMED_DOMAINS
        self.assertEqual(TENANT_NAMED_DOMAINS - KNOWN_CLOUD_DOMAINS, set())
        env = cloud_env()
        for name in TENANT_NAMES:
            with self.subTest(name=name):
                self.assertTrue(env.is_known_cloud_domain(name))
                self.assertTrue(_default_cdn_check(name, []))

    def test_a_c2_address_under_a_tenants_name_is_not_shared_cloud(self):
        for name in TENANT_NAMES:
            with self.subTest(name=name):
                ids, alerts = engine()
                resolve(ids, name)
                connect(ids)
                [hit] = raised(alerts, 'THREAT-INTEL-IP')
                self.assertEqual(sev(hit), 'CRITICAL')
                self.assertIn('Known Malicious IP', hit.title)
                self.assertFalse(hit.evidence['is_shared_cloud_ip'])
                self.assertIn(name, hit.evidence['associated_domains'], 'still shown')
                self.assertEqual(verify(hit, threat_intel=_Feed())['verdict'],
                                 'VERIFIED_THREAT')
                self.assertEqual(sev(hit), 'CRITICAL')

    def test_a_providers_own_name_still_makes_it_shared_cloud(self):
        ids, alerts = engine()
        resolve(ids, 'docs.google.com')
        connect(ids)
        [hit] = raised(alerts, 'THREAT-INTEL-IP')
        self.assertEqual(sev(hit), 'LOW')
        self.assertIn('Shared Cloud IP', hit.title)

    def test_a_tenants_name_beside_a_providers_is_not_low(self):
        ids, alerts = engine()
        resolve(ids, 'docs.google.com')
        resolve(ids, 'd1a2b3c4example.cloudfront.net', port=53002)
        connect(ids)
        [hit] = raised(alerts, 'THREAT-INTEL-IP')
        self.assertEqual(sev(hit), 'MEDIUM')
        self.assertEqual(hit.evidence['unknown_domains'], ['d1a2b3c4example.cloudfront.net'])

    def test_a_listed_tenant_domain_is_not_skipped_as_first_party(self):
        """s3.amazonaws.com and blob.core.windows.net are cloud hosting, but
        amazonaws.com and windows.net were tested first, as first-party."""
        for name in ('malware-drop.s3.amazonaws.com', 'exampleaccount.blob.core.windows.net',
                     'd1a2b3c4example.cloudfront.net'):
            with self.subTest(name=name):
                ids, alerts = engine(_Feed(domains={name}))
                ids.inspect_packet(pkt(src_ip=PC, dst_ip=RESOLVER, src_port=53001,
                                       dst_port=53, protocol='UDP', dns_query=name))
                [hit] = raised(alerts, 'THREAT-INTEL-DOMAIN')
                self.assertEqual(sev(hit), 'HIGH')
                self.assertTrue(hit.evidence['hosted_on_cloud'])
                out = verify(hit, net_env=cloud_env())
                self.assertIn(out['verdict'], ('LIKELY_THREAT', 'VERIFIED_THREAT'))
                self.assertEqual(sev(hit), 'HIGH')

    def test_a_listed_first_party_domain_is_still_skipped(self):
        ids, alerts = engine(_Feed(domains={'docs.google.com'}))
        ids.inspect_packet(pkt(src_ip=PC, dst_ip=RESOLVER, src_port=53001, dst_port=53,
                               protocol='UDP', dns_query='docs.google.com'))
        self.assertEqual(raised(alerts, 'THREAT-INTEL-DOMAIN'), [])


class TestWhereAnUploadWent(unittest.TestCase):
    """DATA-EXFIL was a false positive on the destination's name alone: a known
    transfer service was -3 and a "known cloud" name -2, and nothing an upload
    tool or an unsigned program scored outweighed both."""

    LOWERED = ('FALSE_POSITIVE', 'LIKELY_FALSE_POSITIVE')

    def assertStillLoud(self, alert):
        self.assertNotIn(verdict_of(alert), self.LOWERED, reasons(alert))
        self.assertEqual(sev(alert), 'HIGH')
        self.assertEqual(alert.title, alert.title.replace('[FALSE POSITIVE]', '')
                         .replace('[LIKELY SAFE]', ''))

    def test_the_four_uploads_the_review_found(self):
        tool = dict(MICROSOFT)
        for process, mb, name, signature in (
                ('updater_x.exe', 4000, 'www.dropbox.com', UNSIGNED),
                ('rclone.exe', 6000, 'd1a2b3c4example.cloudfront.net', UNSIGNED),
                ('powershell.exe', 900, 'media.discordapp.net', tool),
                ('curl.exe', 3000, 'objects.githubusercontent.com', tool)):
            with self.subTest(process=process):
                self.assertStillLoud(checked_upload(process, mb, name, signature=signature))

    def test_a_name_alone_never_lowers_an_upload(self):
        """The attacker's own Dropbox or Google Drive account has the same name."""
        for process, signature in (('Unknown', None), ('', MICROSOFT), ('chrome.exe', None),
                                   ('svchost.exe', None)):
            for name in ('www.dropbox.com', 'drive.google.com', 'onedrive.live.com'):
                with self.subTest(process=process, name=name):
                    alert = checked_upload(process, 150, name, signature=signature)
                    self.assertStillLoud(alert)
                    self.assertEqual(verdict_of(alert), 'INCONCLUSIVE')

    def test_a_name_anyone_can_have_gives_no_credit(self):
        signed = dict(publisher='CN=Example Backup Ltd')
        for name in ('d1a2b3c4example.cloudfront.net', 'malware-drop.s3.amazonaws.com',
                     'exampleaccount.blob.core.windows.net', 'cdn.discordapp.com',
                     'objects.githubusercontent.com'):
            with self.subTest(name=name):
                alert = checked_upload('backup.exe', 1500, name, signature=signed)
                self.assertNotIn('known service', reasons(alert))
                self.assertNotIn('recognized cloud', reasons(alert))
                self.assertIn('anyone can have', reasons(alert))
                self.assertStillLoud(alert)
        own = checked_upload('backup.exe', 1500, 'www.dropbox.com', signature=signed)
        self.assertIn(verdict_of(own), self.LOWERED, 'a name only Dropbox holds still counts')

    def test_a_sync_client_to_its_makers_service_stays_quiet(self):
        """Its signature verifies and the name is one only its maker holds."""
        for process, name, signature in (
                ('OneDrive.exe', 'example-my.sharepoint.com', MICROSOFT),
                ('OneDrive.exe', 'skyapi.onedrive.live.com', MICROSOFT),
                ('Dropbox.exe', 'block.dropbox.com', dict(publisher='CN="Dropbox, Inc"')),
                ('GoogleDriveFS.exe', 'www.googleapis.com', GOOGLE)):
            for mb in (150, 2500, 6000):
                with self.subTest(process=process, name=name, mb=mb):
                    alert = checked_upload(process, mb, name, signature=signature)
                    self.assertIn(verdict_of(alert), self.LOWERED, reasons(alert))
                    self.assertEqual(sev(alert), 'LOW')

    def test_a_tool_or_an_unsigned_program_is_never_lowered(self):
        for process, signature in (('rclone.exe', GOOGLE), ('python.exe', MICROSOFT),
                                   ('sync_helper.exe', UNSIGNED),
                                   ('sync_helper.exe', dict(publisher='CN=Google LLC',
                                                            valid=False))):
            for name in ('www.dropbox.com', 'drive.google.com', 'www.icloud.com'):
                with self.subTest(process=process, name=name):
                    self.assertStillLoud(checked_upload(process, 150, name,
                                                        signature=signature))

    def test_a_name_still_explains_what_it_cannot_clear(self):
        alert = checked_upload('Unknown', 150, 'www.dropbox.com')
        self.assertIn('known service', reasons(alert))
        self.assertIn('Not lowered', reasons(alert))


class TestAConnectionToAListedAddress(unittest.TestCase):
    """IOC-ACTIVE-THREAT, a connection open to a feed-listed address, was judged
    only by the program file's signature and folder: rundll32.exe in System32
    was "[FALSE POSITIVE]" LOW at 90%, and so were PowerShell, mshta and a
    browser. A signature says who made a program, not where it should connect."""

    def open_connection(self, process, signature, location, **kw):
        return checked_connection(self, process, signature, location, **kw)

    def test_a_signed_program_that_runs_other_peoples_code_gets_no_credit(self):
        for process in ('rundll32.exe', 'powershell.exe', 'mshta.exe', 'regsvr32.exe',
                        'MSBuild.exe', 'certutil.exe', 'bitsadmin.exe', 'curl.exe',
                        'wscript.exe'):
            with self.subTest(process=process):
                alert = self.open_connection(process, SIGNED_MICROSOFT, SYSTEM32)
                self.assertEqual(alert.evidence['verification']['verdict'], 'VERIFIED_SAFE',
                                 'the file itself is what it says it is')
                self.assertEqual(verdict_of(alert), 'LIKELY_THREAT')
                self.assertEqual(sev(alert), 'CRITICAL')
                self.assertIn('LIKELY THREAT', alert.title)
                self.assertNotIn('No action needed',
                                 alert.evidence['verification']['recommendation'])

    def test_a_signed_browser_explains_nothing_about_the_connection(self):
        alert = self.open_connection('chrome.exe', SIGNED_GOOGLE, PROGRAM_FILES)
        self.assertEqual(verdict_of(alert), 'INCONCLUSIVE')
        self.assertEqual(sev(alert), 'CRITICAL')
        self.assertEqual(alert.title, 'Active Connection to Threat Intel IP')
        self.assertIn('Google LLC', reasons(alert), 'who made it is still shown')
        self.assertIn('not where it should connect', reasons(alert))
        self.assertNotIn('No action needed', alert.evidence['verification']['recommendation'])

    def test_an_unsigned_program_in_a_temp_folder_is_still_a_threat(self):
        alert = self.open_connection('svch0st.exe', NOT_SIGNED, TEMP)
        self.assertIn(verdict_of(alert), ('LIKELY_THREAT', 'VERIFIED_THREAT'))
        self.assertEqual(sev(alert), 'CRITICAL')

    def test_the_rules_about_the_program_itself_are_judged_as_before(self):
        """A listening port and a tool's name are about the program, which its
        signature does speak to."""
        alert = self.open_connection('svchost.exe', SIGNED_MICROSOFT, SYSTEM32,
                                     rule='IOC-LISTEN-PORT')
        self.assertEqual(verdict_of(alert), 'FALSE_POSITIVE')

    # What may still lower it: what is known about the listing, as the engine's
    # own rule for packets to a listed address already has it.

    def test_a_list_of_scanners_naming_a_shared_edge_this_pc_called(self):
        """Discord's servers on Cloudflare addresses that are on the CINS list:
        the packet rule does not alert on them at all."""
        alert = self.open_connection('Discord.exe', NOT_SIGNED, {}, feed=scanner_list(),
                                     ids=shared_edge())
        self.assertEqual(verdict_of(alert), 'LIKELY_FALSE_POSITIVE')
        self.assertEqual(sev(alert), 'LOW')
        self.assertIn('cloudflare', reasons(alert).lower())

    def test_a_listed_scanner_connected_to_this_pc_is_not_lowered(self):
        alert = self.open_connection('sshd.exe', SIGNED_MICROSOFT, SYSTEM32,
                                     feed=scanner_list(), ids=shared_edge(),
                                     remote_port=50222, local_port=22)
        self.assertEqual(sev(alert), 'CRITICAL')
        self.assertNotIn('FALSE_POSITIVE', verdict_of(alert))

    def test_a_c2_listing_on_a_shared_edge_is_not_lowered(self):
        alert = self.open_connection('chrome.exe', SIGNED_GOOGLE, PROGRAM_FILES,
                                     ids=shared_edge())
        self.assertEqual(sev(alert), 'CRITICAL')

    def test_a_c2_listed_on_another_port_is_another_service(self):
        feed = _Feed()
        feed.check_ip = lambda ip: ({'feed': 'threatfox', 'category': 'Botnet C2',
                                     'description': 'x', 'ports': {8443}}
                                    if ip == C2 else None)
        other = self.open_connection('chrome.exe', SIGNED_GOOGLE, PROGRAM_FILES, feed=feed)
        self.assertEqual(verdict_of(other), 'LIKELY_FALSE_POSITIVE')
        self.assertIn('8443', reasons(other))
        same = self.open_connection('chrome.exe', SIGNED_GOOGLE, PROGRAM_FILES, feed=feed,
                                    remote_port=8443)
        self.assertEqual(sev(same), 'CRITICAL')


class TestStringsTheSenderChooses(unittest.TestCase):
    """A process name and a first DNS label, both the sender's to choose, each
    took a HIGH alert to "[LIKELY SAFE]" LOW."""

    BY_NAME = ('svchost.exe', 'System', 'chrome.exe', 'firefox.exe', 'msedge.exe', 'steam.exe')

    def test_a_trusted_name_alone_does_not_lower_a_bad_port(self):
        for process in self.BY_NAME:
            with self.subTest(process=process):
                alert, _ = checked_bad_port(process)
                self.assertNotIn('FALSE_POSITIVE', verdict_of(alert))
                self.assertEqual(sev(alert), 'HIGH')
                self.assertNotIn('LIKELY SAFE', alert.title)

    def test_a_browser_whose_signature_verifies_still_does(self):
        alert, asked = checked_bad_port('chrome.exe', signature=GOOGLE,
                                        connection=('chrome.exe', 4242))
        self.assertEqual(asked, [('chrome.exe', 4242)])
        self.assertEqual(verdict_of(alert), 'LIKELY_FALSE_POSITIVE')
        self.assertEqual(sev(alert), 'LOW')
        self.assertIn('signed by Google LLC', reasons(alert))
        self.assertEqual(alert.evidence['program_check']['signed_by'], 'Google LLC')

    def test_a_program_only_named_like_a_browser_does_not(self):
        for signature in (UNSIGNED, dict(publisher='CN=Google LLC', valid=False),
                          dict(publisher='CN=Example Software Ltd')):
            with self.subTest(signature=signature):
                alert, _ = checked_bad_port('chrome.exe', signature=signature,
                                            connection=('chrome.exe', 4242))
                self.assertEqual(verdict_of(alert), 'LIKELY_THREAT')
                self.assertEqual(sev(alert), 'HIGH')

    def test_a_program_that_cannot_be_checked_is_not_lowered(self):
        """The connection is gone from the table, or its port is another
        program's by now: nobody is asked, and nothing is lowered."""
        for connection in (None, ('other.exe', 999)):
            with self.subTest(connection=connection):
                alert, asked = checked_bad_port('chrome.exe', signature=GOOGLE,
                                                connection=connection)
                self.assertEqual(asked, [])
                self.assertEqual(sev(alert), 'HIGH')
                self.assertIn('could not be checked', reasons(alert))

    def test_a_signed_script_host_on_a_bad_port_gets_no_credit(self):
        alert, _ = checked_bad_port('powershell.exe', signature=MICROSOFT,
                                    connection=('powershell.exe', 4242))
        self.assertEqual(verdict_of(alert), 'LIKELY_THREAT')
        self.assertEqual(sev(alert), 'HIGH')

    def test_the_bad_port_check_runs_off_the_packet_path(self):
        """It reads a program's signature now, which takes PowerShell seconds."""
        from src import app
        self.assertIn('BAD-PORT', app._SLOW_VERIFY_RULES)

    def tunnel(self, query):
        from src.dns_analysis import domain_entropy
        from src.ids_engine import Alert
        alert = Alert('DNS-TUNNEL', 'HIGH', 'Possible DNS Tunneling', 'd', src_ip=PC, evidence={
            'full_query': query, 'query_length': len(query),
            'subdomain_entropy': round(domain_entropy(query.rsplit('.', 2)[0].replace('.', '')),
                                       2)})
        verify(alert, net_env=cloud_env())
        return alert

    def test_a_first_label_does_not_excuse_the_data_behind_it(self):
        plain = self.tunnel(hex_tunnel())
        self.assertEqual(sev(plain), 'HIGH')
        for prefix in ('v1.', 'us.', 'eu2.', 'cdn-eu.', 'static.', 'edge-7.'):
            with self.subTest(prefix=prefix):
                alert = self.tunnel(hex_tunnel(prefix))
                self.assertEqual(verdict_of(alert), verdict_of(plain))
                self.assertEqual(sev(alert), 'HIGH')
                self.assertNotIn('CDN', reasons(alert))

    def test_a_cdn_label_that_is_the_whole_subdomain_still_counts(self):
        alert = self.tunnel('cdn-03.assets.example')
        self.assertIn('CDN', reasons(alert))

    def flood(self, process, unique):
        from src.ids_engine import Alert
        alert = Alert('DNS-FLOOD', 'MEDIUM', 'Excessive DNS Queries', 'd', src_ip=PC, evidence={
            'query_count': 60, 'unique_domains': unique, 'process': process})
        verify(alert)
        return alert

    def test_a_browsers_name_does_not_explain_a_burst_of_new_names(self):
        named, unnamed = self.flood('chrome.exe', 58), self.flood('updater_x.exe', 58)
        self.assertEqual(verdict_of(named), 'LIKELY_THREAT')
        self.assertEqual(verdict_of(named), verdict_of(unnamed))
        self.assertNotIn('browser', reasons(named).lower())

    def test_repeated_lookups_are_still_an_app_polling(self):
        for process in ('chrome.exe', 'updater_x.exe', 'Unknown'):
            with self.subTest(process=process):
                alert = self.flood(process, 12)
                self.assertEqual(verdict_of(alert), 'LIKELY_FALSE_POSITIVE')
                self.assertEqual(sev(alert), 'LOW')


if __name__ == '__main__':
    unittest.main()

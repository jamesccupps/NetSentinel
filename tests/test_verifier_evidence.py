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
import unittest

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


if __name__ == '__main__':
    unittest.main()

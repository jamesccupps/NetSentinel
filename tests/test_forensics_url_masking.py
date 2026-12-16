"""
A password in a URL is hidden wherever the URL goes.
====================================================
`GET /login?user=bob&password=...` over plain HTTP is a credential finding,
and the finding showed the password masked. It also kept the request's URL
beside it, as it came: in the alert's evidence, so in alerts.json, on
/api/alerts and in the alert window. A Digest login's `uri` went the same
way, and so did the URL an attack-pattern finding quotes.

Every credential here is a made-up dummy.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401

from test_third_review import T0, http_get, tcp  # noqa: E402

PC = '192.168.10.32'
NAS = '192.168.10.21'
SECRET = 'DUMMY-PASSWORD-123456'
LOGIN = f'/login?user=bob&password={SECRET}'
AGENT = 'Mozilla/5.0 (X11; Linux x86_64)'


def forensics():
    from src.forensics import NetworkForensics
    return NetworkForensics()


def everything(f):
    """All that the engine keeps of what it found, and every alert made from it,
    as text: what a capture's report, the vault and alerts.json are written from."""
    from src.forensics import credential_alert, sensitive_alert
    alerts = ([credential_alert(c).to_dict() for c in f.credentials_found]
              + [sensitive_alert(s).to_dict() for s in f.sensitive_data])
    return json.dumps([alerts, f.finalize()], default=str)


class _Vault:
    """Stands where the encrypted vault does, and keeps what it is given."""

    def __init__(self):
        self.kept = []

    def store_credential(self, protocol, cred_type, value_raw, value_masked, *rest, extra=None):
        # value_raw is the secret itself, kept only if store_raw_credentials is on.
        self.kept.append((protocol, cred_type, value_masked, rest, extra))

    def store_sensitive_data(self, *args):
        self.kept.append(args)


class TestAPasswordInAUrl(unittest.TestCase):

    def get(self, path, agent=AGENT, host='nas.example'):
        from src.forensics import NetworkForensics
        self.vault = _Vault()
        f = NetworkForensics(forensics_db=self.vault)
        f.analyze_packet(tcp(PC, 50000, NAS, 80, http_get(host, path, agent), server=80))
        return f

    def assertHidden(self, f):
        self.assertNotIn(SECRET, everything(f))
        self.assertNotIn(SECRET, json.dumps(self.vault.kept, default=str))

    def test_the_form_finding_keeps_the_url_masked(self):
        f = self.get(LOGIN)
        [cred] = [c for c in f.credentials_found if c['protocol'] == 'HTTP Form']
        self.assertEqual(cred['extra'],
                         {'host': 'nas.example',
                          'url': '/login?user=********&password=DUMM********'})
        self.assertHidden(f)

    def test_the_alert_made_from_it(self):
        from src.forensics import credential_alert
        f = self.get(LOGIN)
        [cred] = [c for c in f.credentials_found if c['protocol'] == 'HTTP Form']
        saved = json.dumps(credential_alert(cred).to_dict())
        self.assertNotIn(SECRET, saved)
        self.assertIn('/login?user=', saved)

    def test_a_password_that_is_a_short_number(self):
        """The file scanner's URL masking leaves a number under ten digits as
        it is, whatever it is called: a page number, or here a PIN."""
        f = self.get('/login?user=bob&password=482913&page=2')
        [cred] = [c for c in f.credentials_found if c['protocol'] == 'HTTP Form']
        self.assertEqual(cred['extra']['url'], '/login?user=********&password=********&page=2')
        self.assertNotIn('482913', everything(f))

    def test_a_url_inside_the_url(self):
        """A target with "://" in its query was taken for an absolute URL, which
        it is not, and came through unmasked."""
        from src.forensics import http_request_details
        path = f'/go?next=http://other.example/&password={SECRET}'
        f = self.get(path, agent='sqlmap/1.8')
        self.assertHidden(f)
        shown = http_request_details(http_get('nas.example', path, AGENT))['request']
        self.assertTrue(shown.startswith('http://nas.example/go?next='), shown)

    def test_a_request_through_a_proxy(self):
        from src.forensics import http_request_details
        target = f'http://shop.example{LOGIN}'
        self.assertHidden(self.get(target))
        self.assertEqual(http_request_details(http_get('shop.example', target))['request'],
                         'http://shop.example/login?user=********&password=DUMM********')

    def test_a_digest_logins_uri(self):
        from src.forensics import NetworkForensics
        self.vault = _Vault()
        f = NetworkForensics(forensics_db=self.vault)
        for host in ('camera.example', 'update.eset.com'):
            request = (f'GET /cgi-bin/set HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\n'
                       f'Authorization: Digest username="demo", realm="cam", nonce="00", '
                       f'uri="/cgi-bin/set?key={SECRET}", response="00"\r\n\r\n').encode()
            f.analyze_packet(tcp(PC, 50000, NAS, 80, request, server=80))
        camera, updater = [c for c in f.credentials_found if 'Digest' in c['protocol']]
        self.assertEqual(camera['extra']['uri'], '/cgi-bin/set?key=DUMM********')
        self.assertEqual(camera['value'], 'demo@cam (uri: /cgi-bin/set?key=DUMM********)')
        self.assertEqual(updater['extra']['uri'], '/cgi-bin/set?key=DUMM********')
        self.assertHidden(f)

    def test_an_attack_patterns_url(self):
        f = self.get(f'/item?id=1+union+select+1&session={SECRET}')
        [attack] = [d for d in f.sensitive_data if d['data_type'] == 'HTTP Attack Pattern']
        self.assertIn('/item?id=', attack['value'])
        [finding] = [s for s in f.security_findings if s['type'] == 'http_attack']
        self.assertTrue(finding['details']['full_request'].startswith('GET /item?id='))
        self.assertTrue(finding['details']['url'].startswith('/item?id='))
        self.assertHidden(f)

    def test_a_malicious_agents_url(self):
        self.assertHidden(self.get(LOGIN, agent='sqlmap/1.8'))

    def test_a_long_url_is_cut_where_a_value_ends(self):
        """Cut in the middle, the start of a long number could pass for a page number."""
        from src.forensics import masked_target
        target = '/a?' + 'x=1&' * 98 + 'card=1234567890123456'
        self.assertEqual(len(target), 416)
        shown = masked_target(target)
        self.assertNotIn('1234', shown)
        self.assertTrue(shown.endswith('x=1&'), shown[-20:])

    def test_what_is_not_a_credential_is_still_readable(self):
        from src.forensics import masked_target
        self.assertEqual(masked_target('/search?q=red+shoes&page=2'), '/search?q=red+shoes&page=2')
        self.assertEqual(masked_target('/index.html'), '/index.html')
        self.assertEqual(masked_target('*'), '/*')
        self.assertEqual(masked_target('/a?token=********&auth=ab********'),
                         '/a?token=********&auth=ab********')


class TestWhatWasKeptBefore(unittest.TestCase):
    """The vault and the alert history hold URLs from before they were masked."""

    OLD_FORM = {'protocol': 'HTTP Form', 'credential_type': 'password_field',
                'value': 'DUMM********', 'extra': {'host': 'nas.example', 'url': LOGIN}}
    OLD_DIGEST = {'protocol': 'HTTP Digest Auth', 'credential_type': 'digest_credentials',
                  'value': f'demo@cam (uri: /set?key={SECRET})',
                  'extra': {'host': 'camera.example', 'realm': 'cam',
                            'uri': f'/set?key={SECRET}'}}
    OLD_ATTACK = {'attack_type': 'SQL Injection attempt', 'destination': 'nas.example:80',
                  'url': f'/item?id=1+union+select+1&session={SECRET}',
                  'full_request': f'GET /item?id=1+union+select+1&session={SECRET} HTTP'}

    def test_saved_alert_evidence_is_masked(self):
        from src.forensics import mask_kept_urls
        for old in (self.OLD_FORM, self.OLD_DIGEST, self.OLD_ATTACK):
            evidence = json.loads(json.dumps(old))
            self.assertTrue(mask_kept_urls(evidence))
            self.assertNotIn(SECRET, json.dumps(evidence))
        # Every value but a plain one, as the alert's own 'request' has it.
        self.assertEqual(evidence['full_request'],
                         'GET /item?id=1+un********&session=DUMM******** HTTP')

    def test_a_request_masked_before_the_gaps_were_closed(self):
        """The 'request' of a FORENSICS-SENSITIVE-DATA alert (an attack pattern, a
        malicious user agent) and a capture's FORENSICS-USER-AGENT 'url' were
        masked by mask_url alone: a target with "://" inside it came through
        whole, and so did a credential that was a short number."""
        from src.forensics import mask_kept_urls
        for evidence in ({'data_type': 'HTTP Attack Pattern', 'host': 'nas.example',
                          'method': 'GET', 'request': '/go?next=http://203.0.113.9/&password='
                                                      + SECRET},
                         {'data_type': 'Suspicious User Agent', 'host': 'nas.example',
                          'request': 'http://nas.example/login?user=bob&password=482913'},
                         {'matched_signature': 'sqlmap', 'destination': 'nas.example:80',
                          'url': 'http://nas.example/login?user=bob&password=482913'}):
            self.assertTrue(mask_kept_urls(evidence), evidence)
            self.assertNotIn(SECRET, json.dumps(evidence))
            self.assertNotIn('482913', json.dumps(evidence))
            self.assertFalse(mask_kept_urls(evidence), evidence)

    def test_what_is_masked_is_left_alone(self):
        from src.forensics import mask_kept_urls
        for old in (self.OLD_FORM, self.OLD_DIGEST, self.OLD_ATTACK,
                    {'protocol': 'FTP', 'value': 'demo (uri: x)', 'extra': {}},
                    {'data_type': 'Credit Card', 'value': '****1111 (HIGH)'}):
            evidence = json.loads(json.dumps(old))
            mask_kept_urls(evidence)
            once = json.dumps(evidence)
            self.assertFalse(mask_kept_urls(evidence), once)
            self.assertEqual(json.dumps(evidence), once)

    def test_the_vault_masks_the_urls_it_kept(self):
        from test_masking import on_disk, vault_config
        from src.forensics_db import ForensicsDB
        cfg = vault_config()
        self.addCleanup(vault_config)
        db = ForensicsDB(cfg)
        for old in (self.OLD_FORM, self.OLD_DIGEST):
            db.store_credential(old['protocol'], old['credential_type'], '', old['value'],
                                PC, NAS, 80, T0, extra=dict(old['extra']))
        db.store_sensitive_data('HTTP Attack Pattern',
                                f'Log4Shell (CVE-2021-44228) exploit attempt: {PC} → '
                                f'nas.example:80 (/a?x=${{jndi:&session={SECRET})',
                                PC, NAS, 80, T0, 'CRITICAL')
        db.flush()
        self.assertIn(SECRET, on_disk(db, db._creds_file))

        reopened = ForensicsDB(cfg)
        form, digest = reopened.search_credentials()
        self.assertEqual(form['extra']['url'], '/login?user=********&password=DUMM********')
        self.assertEqual(digest['value'], 'demo@cam (uri: /set?key=DUMM********)')
        [attack] = reopened.get_all_sensitive()
        self.assertTrue(attack['value'].startswith(
            f'Log4Shell (CVE-2021-44228) exploit attempt: {PC} → nas.example:80 (/a?x='))
        for path in (reopened._creds_file, reopened._sensitive_file):
            self.assertNotIn(SECRET, on_disk(reopened, path))

        # And once is enough: a third start finds nothing to do.
        before = [os.stat(p).st_mtime_ns for p in (reopened._creds_file,
                                                   reopened._sensitive_file)]
        again = ForensicsDB(cfg)
        self.assertEqual([os.stat(p).st_mtime_ns for p in (again._creds_file,
                                                           again._sensitive_file)], before)
        self.assertEqual(again.search_credentials()[0]['extra'], form['extra'])


if __name__ == '__main__':
    unittest.main()

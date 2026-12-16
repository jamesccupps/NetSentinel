"""
The DGA check scores the label someone registered, not every label.

A work laptop raised HIGH "Domain Generation Algorithm Detected" twice: once
for a OneDrive sync (numbered storage accounts, a SharePoint host and an Azure
SignalR relay) and once for an evening of web pages (Claude's artifact frames
and Google's ad frames, a UUID or a hash under each). A DGA has to register the
names it generates, so its randomness is in the registered label.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401
from _test_support import reset_config  # noqa: E402

from test_lan_threats import pkt  # noqa: E402
from test_third_review import T0  # noqa: E402

PC = '192.168.10.32'

ONEDRIVE_SYNC = [
    'signalrp2-relayhub-prod-eu01-3.service.signalr.net',
    '481207-ipv4fdsmte.gr.global.aa-rt.sharepoint.com',
    'onedriveclucprodbn20031.blob.core.windows.net',
    'onedriveclubproddm20012.blob.core.windows.net',
    'onedriveclucprodbn20058.blob.core.windows.net',
    'onedriveclubproddm20077.blob.core.windows.net',
]
WEB_PAGES = [
    '4f0b2a91-7c3e-4d58-9a16-2be0c4d7f3a8.frame.claudeusercontent.com',
    '9e41c7d2a08b5f36e17c4a29d0b8f5e3.safeframe.googlesyndication.com',
    'onedriveclubproddm20019.blob.core.windows.net',
    'onedriveclubproddm20044.blob.core.windows.net',
    '7d2c9b06e5a14f83b0c6d1e9a2f47b58.safeframe.googlesyndication.com',
]
GENERATED = ['xkqzvbnmtrwplh.com', 'qwrtzpsdfghjkl.co.uk', 'zxcvbnmlkjhgfd.org',
             'xj4k9wqzp2mvb7.duckdns.org', 'plkmnjuhbvgytf.biz']


def dga_findings(names, src=PC):
    from src.ioc_scanner import IOCScanner
    scanner = IOCScanner(reset_config())
    found = []
    for i, name in enumerate(names):
        found += [f for f in scanner.check_packet_ioc(pkt(src_ip=src, dns_query=name,
                                                          timestamp=T0 + i * 20))
                  if f['rule_id'] == 'IOC-DGA']
    return found


class TestDgaNames(unittest.TestCase):

    def test_a_onedrive_sync_is_not_a_dga(self):
        self.assertEqual(dga_findings(ONEDRIVE_SYNC), [])

    def test_random_labels_under_known_services_are_not_a_dga(self):
        self.assertEqual(dga_findings(WEB_PAGES), [])

    def test_generated_registered_names_still_are(self):
        """Including under co.uk and a dynamic-DNS suffix, where the account is the name."""
        found = dga_findings(GENERATED)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]['evidence']['total_dga_domains'], 5)

    def test_generated_storage_account_names_still_count(self):
        """blob.core.windows.net is a public suffix: the account name is the registered label."""
        names = [n.split('.')[0] + '.blob.core.windows.net' for n in GENERATED]
        self.assertEqual(len(dga_findings(names)), 1)

    def test_the_registered_label(self):
        from src.ioc_scanner import _registered_label
        self.assertEqual(_registered_label('a.b.example.co.uk'), 'example')
        self.assertEqual(_registered_label('acct1.blob.core.windows.net'), 'acct1')
        self.assertEqual(_registered_label('co.uk'), '')


def random_names(count, length, seed=20261216, alphabet='abcdefghijklmnopqrstuvwxyz',
                 suffix='.com'):
    """Made-up generated names, as a DGA draws them."""
    import random
    r = random.Random(seed)
    return [''.join(r.choices(alphabet, k=length)) + suffix for _ in range(count)]


# Readable names longer than a DGA's, and names of the kind a person reads as
# a brand: whole words run together, a number on the end, a hyphen.
READABLE = ['mycompanyintranetwebsite2024.com', 'gardensupplyoutlet.net',
            'thebackgroundcheckers.org', 'northwindtraders.com', 'contosopharmacy.com',
            'cloudphotostorage.net', 'fabrikamgroup-portal.com', 'learnwithpictures.org']


class TestGeneratedNamesOfTypicalLength(unittest.TestCase):
    """
    Shannon entropy needed 3.8 bits, and an n-letter label cannot score above
    log2(n): no name under 14 letters could reach it, so a DGA of the usual
    8 to 13 letters raised nothing, while readable long names did.
    """

    def test_forty_random_twelve_letter_names(self):
        found = dga_findings(random_names(40, 12))
        self.assertGreaterEqual(len(found), 1)
        self.assertGreaterEqual(found[0]['evidence']['total_dga_domains'], 5)
        self.assertLess(found[0]['evidence']['name_score_bits'], -10)

    def test_eight_and_ten_letters_and_with_digits(self):
        for names in (random_names(20, 8), random_names(20, 10),
                      random_names(20, 10, alphabet='abcdefghijklmnopqrstuvwxyz0123456789')):
            self.assertTrue(dga_findings(names), names[:3])

    def test_readable_names_are_not_generated(self):
        from src.ioc_scanner import looks_generated
        self.assertEqual([n for n in READABLE if looks_generated(n.split('.')[0])], [])
        self.assertEqual(dga_findings(READABLE), [])

    def test_ordinary_words_are_not_random(self):
        """What dividing entropy by log2(n) got wrong: "background" scored as random."""
        from src.ioc_scanner import looks_generated
        for word in ('background', 'questionnaire', 'housekeeping', 'jukebox',
                     'microsoftonline', 'office365', 'xda-developers', 'w3schools'):
            self.assertFalse(looks_generated(word), word)

    def test_random_letters_score_below_words(self):
        from src.ioc_scanner import dga_score
        self.assertLess(dga_score('xkqzvbnmtrwplh'), -10)
        self.assertGreater(dga_score('mycompanyintranetwebsite'), 0)
        self.assertLess(dga_score('xj4k9wqzp2mvb7'), dga_score('xjkwqzpmvb'))
        self.assertIsNone(dga_score(''))
        self.assertIsNone(dga_score('2024'))

    def test_a_browsers_hijack_probes_under_the_routers_suffix(self):
        """Three random names at each start and change of network, which
        Windows sends with the router's search suffix: two network changes
        and a second browser made nine."""
        names = [n.replace('.com', suffix) for n, suffix in zip(
            random_names(9, 10), ('.lan', '.home', '.localdomain') * 3)]
        self.assertEqual(dga_findings(names), [])

    def test_internationalized_names(self):
        self.assertEqual(dga_findings([f'xn--{n}' for n in random_names(8, 12)]), [])

    def test_too_short_to_judge(self):
        self.assertEqual(dga_findings(random_names(20, 7)), [])


# A page of affiliate links and a camera app: Commission Junction's link
# domains are meaningless on purpose, Lotame's is "crowd control" without its
# vowels, and EZVIZ's is a brand.
AFFILIATE_PAGE = ['www.anrdoezrs.net', 'www.awltovhc.com', 'bcp.crwdcntrl.net',
                  'tags.crwdcntrl.net', 'apiius.ezvizlife.com', 'www.dpbolvw.net',
                  'www.jdoqocy.com', 'www.kqzyfj.com', 'www.tkqlhce.com', 'click.anrdoezrs.net']


class TestNamesThatAreMeaninglessOnPurpose(unittest.TestCase):

    def test_a_page_of_affiliate_links(self):
        """Four of these scored as generated, and five in ten minutes is a HIGH."""
        self.assertEqual(dga_findings(AFFILIATE_PAGE), [])

    def test_the_allowance_is_for_those_domains_only(self):
        """A generated name that ends in one of them is another registered
        domain, and still judged."""
        names = [n.replace('.com', '-anrdoezrs.com') for n in random_names(10, 12)]
        self.assertTrue(dga_findings(names))
        self.assertTrue(dga_findings(GENERATED + ['www.anrdoezrs.net']))

    def test_words_with_their_vowels_left_out(self):
        from src.ioc_scanner import looks_generated
        for label in ('crwdcntrl', 'cntrlpnl', 'pstmrkcdn'):
            self.assertFalse(looks_generated(label), label)
        for label in ('xkqzvbnmtrwplh', 'qwrtzpsdfghjkl', 'zxcvbnmlkjhgfd', 'bcdfghjklmnp'):
            self.assertTrue(looks_generated(label), label)

    def test_the_catch_rate_for_random_labels(self):
        """What the pair score caught when it was brought in (70, 82, 90, 97 and
        99% at 8, 10, 12, 16 and 20 letters), less no more than a tenth of a
        point for the names that read as words without their vowels."""
        import random
        from src.ioc_scanner import looks_generated
        r = random.Random(7)
        for length, floor in ((8, 0.695), (10, 0.82), (12, 0.89), (16, 0.96), (20, 0.985)):
            labels = [''.join(r.choices('abcdefghijklmnopqrstuvwxyz', k=length))
                      for _ in range(20000)]
            caught = sum(map(looks_generated, labels)) / len(labels)
            self.assertGreaterEqual(caught, floor, length)


if __name__ == '__main__':
    unittest.main()

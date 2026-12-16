"""
What the QUIC hello reassembler holds.
======================================
A whole-program review found: it kept a chunk per distinct CRYPTO offset with
no cap on the bytes, so one connection ID sent overlapping chunks at every
offset held hundreds of megabytes, and its timeout was applied only when a
new connection ID arrived. Decryption is stood in for here: these feed the
frames an Initial would carry.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))  # tests/, for _test_support

import _test_support  # noqa: E402,F401


def reassembler():
    from src.tls_inspect import QuicHelloReassembler
    r = QuicHelloReassembler()
    # A "datagram" here is what decryption returns: (dcid, [(offset, data)]).
    patch = mock.patch('src.tls_inspect.decrypt_quic_initial', side_effect=lambda d: d)
    patch.start()
    return r, patch


def held(r):
    return sum(len(c) for entry in r._pending.values() for c in entry[1].values())


class TestQuicReassemblyIsBounded(unittest.TestCase):

    def setUp(self):
        from src.tls_inspect import MAX_HELLO_BYTES
        self.r, patch = reassembler()
        self.addCleanup(patch.stop)
        self.max = MAX_HELLO_BYTES

    def test_one_connection_cannot_hold_more_than_a_hello_or_two(self):
        """No chunk at offset 0, so it never completes; each overlaps the last."""
        from src.tls_inspect import QuicHelloReassembler
        dcid = b'\x01' * 8
        most = 0
        for offset in range(1, 2000):
            self.r.feed((dcid, [(offset, b'x' * (self.max - offset))]), now=1.0)
            most = max(most, held(self.r))
        self.assertLessEqual(most, QuicHelloReassembler.MAX_BYTES)

    def test_all_connections_together_are_capped(self):
        from src.tls_inspect import QuicHelloReassembler
        most = 0
        for i in range(500):
            dcid = i.to_bytes(8, 'big')
            self.r.feed((dcid, [(100, b'x' * (self.max - 200))]), now=1.0)
            most = max(most, held(self.r))
        self.assertLessEqual(most, QuicHelloReassembler.MAX_TOTAL_BYTES)

    def test_a_stale_connection_expires_without_a_new_one(self):
        from src.tls_inspect import QuicHelloReassembler
        self.r.feed((b'\xaa' * 8, [(10, b'x' * 100)]), now=0.0)
        self.r.feed((b'\xbb' * 8, [(10, b'x' * 100)]), now=1.0)
        late = 1.0 + QuicHelloReassembler.TIMEOUT_SEC + 5
        self.r.feed((b'\xbb' * 8, [(200, b'x' * 100)]), now=late)
        self.assertNotIn(b'\xaa' * 8, self.r._pending)
        self.r.feed(None, now=late + QuicHelloReassembler.TIMEOUT_SEC + 5)
        self.assertEqual(len(self.r), 0)

    def test_a_hello_still_completes(self):
        hello = bytes([1, 0, 0, 6]) + b'abcdef'
        with mock.patch('src.tls_inspect.parse_client_hello_message',
                        return_value='hello') as parse:
            self.assertIsNone(self.r.feed((b'\xcc' * 8, [(5, hello[5:])]), now=0.0))
            self.assertEqual(self.r.feed((b'\xcc' * 8, [(0, hello[:5])]), now=0.5), 'hello')
        self.assertEqual(parse.call_args[0][0], hello)
        self.assertEqual(held(self.r), 0)


if __name__ == '__main__':
    unittest.main()

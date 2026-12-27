"""Pinned private trace bytes must never trigger an ordinary second path open."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core import audit
import test_reconciliation as fixtures


class TraceBytesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='agentguard-trace-bytes-')
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'trace.jsonl'
        self.trace = audit.TraceLog(self.path)
        self.first = self.trace.append(dict(type='source', agent_id='main', text='public fixture'))
        self.first_head = self.trace.head
        self.trace.append(dict(type='decision', agent_id='main', parents=[self.first]))
        self.raw = self.path.read_bytes()

    def verify(self, raw, *, expected_head=None, prefix=False):
        method = getattr(audit, 'verify_trace_bytes', None)
        self.assertTrue(callable(method), 'byte-based independent trace verification is missing')
        return method(raw, expected_head=expected_head or self.trace.head, prefix=prefix)

    def test_real_trace_bytes_verify_without_any_filesystem_access(self):
        with patch.object(Path, 'open', side_effect=AssertionError('unexpected path open')):
            rows = self.verify(self.raw)
        self.assertEqual([row['type'] for row in rows], ['source', 'decision'])

    def test_prefix_stops_before_untrusted_partial_suffix(self):
        rows = self.verify(self.raw+b'{untrusted', expected_head=self.first_head, prefix=True)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['event_id'], self.first)

    def test_full_verification_rejects_partial_tampered_wrong_head_and_nonbytes(self):
        for raw, head in [(self.raw[:-1], self.trace.head),
                (self.raw.replace(b'public fixture', b'forged fixture'), self.trace.head),
                (self.raw, 'f'*64), (self.raw.decode(), self.trace.head),
                (b'x'*(16*1024**2+1), self.trace.head)]:
            with self.subTest(kind=type(raw).__name__, size=len(raw)), self.assertRaises(ValueError):
                self.verify(raw, expected_head=head)

    def test_private_reconciliation_uses_only_the_already_opened_bytes(self):
        fixture = fixtures.ReconciliationTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        original = Path.open
        def guarded(path, *args, **kwargs):
            if Path(path) == fixture.trace_path:
                raise AssertionError('ordinary private trace path reopen escaped the pinned reader')
            return original(path, *args, **kwargs)
        with patch.object(Path, 'open', guarded):
            marker = fixture.pending()
        self.assertTrue(marker.is_file())


if __name__ == '__main__':
    unittest.main()

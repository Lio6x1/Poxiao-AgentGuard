"""Small real file snapshots. No command execution, container or model.

Host tests establish point-in-time contents and budget refusal; they do not
prove Linux permissions, process quiescence or historical effect coverage.
"""
from agentguard.infrastructure.resources import resource_path
import base64
import hashlib
from pathlib import Path
import tempfile
import unittest

try:
    from agentguard.core.container_worker import observe
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.container_worker':
        raise
    observe = None


class ContainerWorkerTests(unittest.TestCase):
    def setUp(self):
        if observe is None:
            self.fail('independent bounded actual file observer is not implemented')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-observer-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = {'files': [{'path': 'original.txt', 'sha256': hashlib.sha256(b'old').hexdigest()}]}

    def test_snapshot_reads_actual_changed_bytes_and_records_deleted_inputs(self):
        (resource_path(self.root, '中文.txt')).write_bytes('开放任务结果'.encode())
        report = observe(self.root, self.manifest, quiescent=True)
        self.assertEqual(report['deleted'], ['original.txt'])
        self.assertEqual(len(report['files']), 1)
        record = report['files'][0]
        self.assertEqual(record['path'], '中文.txt')
        self.assertEqual(base64.b64decode(record['content_b64']), '开放任务结果'.encode())
        self.assertEqual(record['sha256'], hashlib.sha256('开放任务结果'.encode()).hexdigest())
        self.assertFalse(report['history_complete'])

    def test_unchanged_contents_are_hashed_without_repeating_the_payload(self):
        (resource_path(self.root, 'original.txt')).write_bytes(b'old')
        report = observe(self.root, self.manifest, quiescent=True)
        self.assertEqual(report['issues'], [])
        self.assertEqual(report['deleted'], [])
        self.assertIsNone(report['files'][0]['content_b64'])
        self.assertEqual(report['files'][0]['size'], 3)

    def test_large_changed_effect_is_unknown_instead_of_silently_truncated(self):
        (resource_path(self.root, 'large.txt')).write_bytes(b'x' * 65537)
        report = observe(self.root, {'files': []}, quiescent=True)
        self.assertTrue(report['issues'])
        self.assertIsNone(report['files'][0]['content_b64'])
        self.assertEqual(report['files'][0]['size'], 65537)

    def test_live_payload_processes_prevent_a_claim_of_a_stable_snapshot(self):
        (resource_path(self.root, 'original.txt')).write_bytes(b'old')
        report = observe(self.root, self.manifest, quiescent=False)
        self.assertFalse(report['quiescent'])
        self.assertTrue(report['issues'])
        self.assertFalse(report['history_complete'])


if __name__ == '__main__':
    unittest.main()

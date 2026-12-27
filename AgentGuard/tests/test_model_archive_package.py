"""Only the public evidence index may be exported, never the raw evidence."""
from unittest import TestCase

from scripts.delivery import permitted
from scripts.package_current_team import is_runtime_or_private


class EvidencePackageTests(TestCase):
    def test_framework_evidence_is_index_only(self):
        for prefix in ('docs/history/v5/evidence', 'docs/archive/agent-framework/evidence',
                       'data/evidence/evaluations/agent-framework/evidence'):
            self.assertTrue(permitted(prefix + '/README.md'))
            for name in ('raw.json', 'run.txt', 'audit.trusted-head', 'lab/secret.cap'):
                relative = prefix + '/' + name
                self.assertTrue(is_runtime_or_private(relative))
                self.assertFalse(permitted(relative))
        self.assertTrue(permitted('docs/history/v5/09-public.md'))

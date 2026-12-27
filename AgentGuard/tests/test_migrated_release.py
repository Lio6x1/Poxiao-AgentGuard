"""Check rejection based on names alone, without creating sensitive files."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from scripts.delivery import permitted
from scripts.package_current_team import is_runtime_or_private


class PublicReleaseFilteringTests(TestCase):
    def test_reject_runtime_and_private_names_before_any_io(self):
        refused = (
            'data/v5/full-agent-workspace/control/sessions/run-1/state/aa.json',
            'data/v5/full-agent-workspace/control/sessions/run-1/session-head.json',
            'data/v5/full-agent-workspace/business/delegation/audit-child.json',
            'data/fixtures/framework/full-agent-workspace/tmp.json',
            'data/v5/team-credentials.json',
            'docs/.env',
            'docs/.tmp/scratch.json',
            'docs/.agentguard-private/memory-dsn.env',
            'docs/history/专题研究/in-progress/snapshot.md',
        )
        kept = ('agentguard/shared/migrated/cases.py', 'data/fixtures/development-cases.json',
                'docs/README.md', 'docs/current/TEST_AND_UI_GUIDE.md')
        with patch.object(Path, 'open', side_effect=AssertionError('unexpected I/O')), \
             patch.object(Path, 'stat', side_effect=AssertionError('unexpected metadata access')):
            for relative in refused:
                self.assertTrue(is_runtime_or_private(relative), relative)
                self.assertFalse(permitted(relative), relative)
            for relative in kept:
                self.assertFalse(is_runtime_or_private(relative), relative)
                self.assertTrue(permitted(relative), relative)

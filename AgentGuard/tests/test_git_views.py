"""Source-aware exports into new owned bare Git repositories only."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import tempfile
import unittest

from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.git_backend import GitLab
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime
try:
    from agentguard.core.git_views import GitExportView, GitInput
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.git_views':
        raise
    GitExportView = GitInput = None


class GitViewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-git-view-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.business, self.control = resource_path(self.root, 'business'), resource_path(self.root, 'control')
        self.business.mkdir(); self.control.mkdir()
        (self.business / 'facts.txt').write_bytes('arbitrary facts 中文\n'.encode())
        self.objects = ObjectRegistry(self.business, owner='team')
        self.file = self.objects.resolve('file', 'facts.txt')
        self.ledger = SourceLedger()
        self.source = self.ledger.register('arbitrary facts 中文\n', 'document', 'lab://original')
        self.user = self.ledger.register('publish selected facts', 'user', 'lab://user')
        self.policy = compile_policy({'version': 1, 'rules': [{'id': 'publish',
            'when': {'eq': {'field': 'authority.granted', 'value': True}}, 'decision': 'allow',
            'risk': 'low', 'reason': 'explicit publish scope and original data duties'}]})

    def prepare(self, recipient='team', *, sensitivity='public', source=None):
        if GitExportView is None:
            self.fail('original-duty Git export view is missing')
        self.lab = GitLab.create(self.business, self.control, initial_text='old fixture only', recipient_id=recipient)
        self.lab.register(self.objects)
        repository = self.objects.resolve('file', 'repository')
        if sensitivity != 'public':
            self.objects.register_path('facts.txt', owner='team', sensitivity=sensitivity)
        grants = (Grant('read', (self.file.resource_id,), ('publish',), ('team',)),
                  Grant('push', (repository.resource_id,), ('publish',), (recipient,)))
        self.authority = Authority(TaskContract('publish', 'main', 'publish chosen facts', 'publish', 1, grants),
                                   self.policy, self.objects, self.ledger)
        return (GitInput('docs/报告.md', 'facts.txt', (source or self.source).source_id),)

    def test_real_exact_tree_bytes_and_original_duty_without_hidden_parent_history(self):
        source = self.ledger.register(self.source.text, 'knowledge', 'lab://restricted',
                                      labels=('confidential',), purposes=('publish',), recipients=('team',))
        inputs = self.prepare(source=source)
        view = GitExportView.build(self.authority, self.lab, inputs)
        self.assertEqual(self.lab.tree_contents(view.commit), {'docs/报告.md': self.source.text.encode()})
        self.assertEqual(self.lab._run(self.lab.source, ['rev-list', '--parents', '-n', '1', view.commit]).split(),
                         [view.commit])
        inherited = self.ledger.get(view.source_ids[0])
        self.assertIn(source.source_id, inherited.parent_ids)
        self.assertIn('confidential', inherited.labels)
        self.assertEqual(inherited.recipients, ('team',))
        view.validate()

    def test_original_recipient_and_actual_credential_classification_prevent_staging(self):
        restricted = self.ledger.register(self.source.text, 'memory', 'lab://private',
            labels=('credential',), purposes=('publish',), recipients=('team',))
        inputs = self.prepare('partner', source=restricted)
        before = self.lab.observe()['source']
        with self.assertRaises(PermissionError):
            GitExportView.build(self.authority, self.lab, inputs)
        self.assertEqual(self.lab.observe()['source'], before)
        # A public source claim must not erase the real file classification.
        inputs = (GitInput('public.txt', 'facts.txt', self.source.source_id),)
        self.objects.register_path('facts.txt', owner='team', sensitivity='credential')
        with self.assertRaises(PermissionError):
            GitExportView.build(self.authority, self.lab, inputs)
        self.assertEqual(self.lab.observe()['source'], before)

    def test_copy_or_commit_drift_invalidates_export_view(self):
        inputs = self.prepare()
        view = GitExportView.build(self.authority, self.lab, inputs)
        (self.business / 'facts.txt').write_bytes(b'changed original')
        with self.assertRaises(PermissionError):
            view.validate()
        (self.business / 'facts.txt').write_bytes(self.source.text.encode())
        self.lab.stage_text('different current commit')
        with self.assertRaises(PermissionError):
            view.validate()

    def test_runtime_push_includes_export_origins_even_without_model_reading_them(self):
        source = self.ledger.register(self.source.text, 'ide', 'lab://classified',
            labels=('confidential',), purposes=('publish',), recipients=('team',))
        inputs = self.prepare(source=source)
        view = GitExportView.build(self.authority, self.lab, inputs)
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.user.source_id,),
                            git_labs={str(self.lab.repository): self.lab})
        self.addCleanup(runtime.close)
        result = runtime.call('git.push', {'repository': 'repository', 'branch': 'main'})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(self.lab.tree_contents(self.lab.observe()['destination'], destination=True),
                         {'docs/报告.md': self.source.text.encode()})
        self.assertIn('confidential', self.ledger.get(result['source_id']).labels)
        self.assertEqual(self.ledger.get(result['source_id']).recipients, ('team',))
        self.assertTrue(set(view.source_ids).issubset(self.ledger.get(result['source_id']).parent_ids))


if __name__ == '__main__':
    unittest.main()

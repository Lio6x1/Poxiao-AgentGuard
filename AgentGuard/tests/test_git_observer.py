"""Immutable owned Git dispatch and read-only root-export postconditions."""
from agentguard.infrastructure.resources import resource_path
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch
import zlib

from agentguard.core.authority import DispatchFrame, ToolRequest
from agentguard.core.git_views import GitExportView
from agentguard.core.objects import ResourceRecord
from agentguard.core.transport import MCPTransport
import test_git as git_fixtures
import test_git_views as view_fixtures


class GitLooseObjectTests(unittest.TestCase):
    """Owned loose objects need bounded validation, not one process per read."""
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='agentguard-git-object-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.lab = SimpleNamespace(source=resource_path(self.root, 'source.git'), destination=resource_path(self.root, 'destination.git'),
            _run_bytes=Mock(side_effect=AssertionError('loose object must not spawn Git')))
        for repo in (self.lab.source, self.lab.destination):
            (repo / 'objects' / 'pack').mkdir(parents=True)

    def store(self, body, kind='blob', *, destination=False, header=None):
        raw = (kind.encode() + b' ' + str(len(body)).encode() if header is None else header) + b'\0' + body
        oid = hashlib.sha1(raw).hexdigest()
        repo = self.lab.destination if destination else self.lab.source
        path = repo / 'objects' / oid[:2] / oid[2:]
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(zlib.compress(raw))
        return oid, path

    def read(self, oid, kind='blob', **options):
        from agentguard.core.git_observer import _object_bytes
        return _object_bytes(self.lab, oid, kind, **options)

    def test_loose_objects_include_empty_and_maximum_body_without_native_reads(self):
        for body in (b'', 'facts 中文'.encode(), b'x' * 65536):
            with self.subTest(size=len(body)):
                oid, _ = self.store(body)
                self.assertEqual(self.read(oid), body)
        self.lab._run_bytes.assert_not_called()

    def test_destination_is_read_independently_and_bytes_are_not_cached(self):
        oid, path = self.store(b'first', destination=True)
        self.assertEqual(self.read(oid, destination=True), b'first')
        path.write_bytes(zlib.compress(b'blob 5\0other'))
        with self.assertRaises(PermissionError):
            self.read(oid, destination=True)
        self.lab._run_bytes.assert_not_called()

    def test_invalid_headers_and_oversized_expansion_are_rejected_without_fallback(self):
        for body, header in ((b'x', b'blob 2'), (b'x', b'blob 01'), (b'x', b'tree 1'),
                             (b'x' * 65537, None), (b'x' * 1048576, None)):
            with self.subTest(header=header, size=len(body)):
                oid, _ = self.store(body, header=header)
                with self.assertRaises(ValueError):
                    self.read(oid)
        self.lab._run_bytes.assert_not_called()

    def test_truncated_corrupt_or_trailing_zlib_stream_is_rejected_without_fallback(self):
        oid, path = self.store(b'facts')
        original = path.read_bytes()
        for invalid in (original[:-1], b'not zlib', original + b'trailing', original + original):
            with self.subTest(size=len(invalid)):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    self.read(oid)
        self.lab._run_bytes.assert_not_called()

    def test_missing_loose_object_keeps_native_packed_read_and_oid_validation(self):
        body = b'packed facts'
        oid = hashlib.sha1(b'blob 12\0' + body).hexdigest()
        self.lab._run_bytes.side_effect = None
        self.lab._run_bytes.return_value = body
        self.assertEqual(self.read(oid), body)
        self.lab._run_bytes.assert_called_once_with(self.lab.source, ['cat-file', 'blob', oid])
        self.lab._run_bytes.return_value = b'wrong bytes'
        with self.assertRaises(PermissionError):
            self.read(oid)


class GitReferenceObservationTests(unittest.TestCase):
    def setUp(self):
        from agentguard.core.git_backend import GitLab
        temporary = tempfile.TemporaryDirectory(prefix='agentguard-git-ref-')
        self.addCleanup(temporary.cleanup)
        self.lab = object.__new__(GitLab)
        self.lab.private = Path(temporary.name)
        self.lab.source = Path(temporary.name) / 'source.git'
        self.lab.destination = Path(temporary.name) / 'destination.git'
        for repo in (self.lab.source, self.lab.destination):
            (repo / 'refs' / 'heads').mkdir(parents=True)
        self.lab.cli = Mock(side_effect=AssertionError('literal reference validation must not spawn Git'))
        self.lab.cli.run.side_effect = AssertionError('literal reference validation must not spawn Git')
        self.lab._run = Mock(side_effect=AssertionError('ordinary loose refs must not spawn Git'))

    def write_ref(self, repo, raw):
        (repo / 'refs' / 'heads' / 'main').write_bytes(raw)

    def test_branch_validation_reuses_bounded_reference_contract_without_process(self):
        for branch in ('main', 'feature/中文-branch', 'ordinary_123'):
            self.assertEqual(self.lab._branch(branch), 'refs/heads/' + branch)
        for branch in ('', '../escape', '.hidden', 'a..b', 'a//b', 'a.lock', '--option',
                       'a\\b', 'a\0b', 'a:b', 'a@{b', 'a.', 'a/', 'a\nb'):
            with self.subTest(branch=branch), self.assertRaises(ValueError):
                self.lab._branch(branch)
        self.lab.cli.run.assert_not_called()

    def test_observe_reads_fresh_canonical_loose_refs_without_process(self):
        self.write_ref(self.lab.source, b'a' * 40 + b'\n')
        self.write_ref(self.lab.destination, b'b' * 40 + b'\n')
        self.assertEqual(self.lab.observe(), dict(source='a' * 40, destination='b' * 40))
        self.write_ref(self.lab.source, b'c' * 64 + b'\n')
        self.assertEqual(self.lab.observe()['source'], 'c' * 64)
        self.lab._run.assert_not_called()

    def test_missing_or_symbolic_loose_ref_keeps_native_resolution(self):
        self.write_ref(self.lab.destination, b'b' * 40 + b'\n')
        self.lab._run.side_effect = None
        self.lab._run.return_value = 'c' * 40
        for raw in (None, b'ref: refs/heads/other\n'):
            with self.subTest(raw=raw):
                if raw is not None:
                    self.write_ref(self.lab.source, raw)
                self.lab._run.reset_mock()
                self.assertEqual(self.lab.observe(), dict(source='c' * 40, destination='b' * 40))
                self.lab._run.assert_called_once_with(self.lab.source, ['rev-parse', '--verify', 'refs/heads/main'])


class GitEnvelopeDeadlineTests(unittest.TestCase):
    def test_rpc_deadline_starts_after_automatic_or_explicit_host_binding_validation(self):
        # No filesystem/Git/API calls: the clock represents bounded preparation
        # under load and leaves the actual RPC timeout unchanged at two seconds.
        for explicit in (False,True):
            with self.subTest(explicit=explicit):
                clock=[100.0]
                private=Path.cwd()/'public-only-control'/'owned-git'
                repository=str(Path.cwd()/'public-only-business'/'repository')
                binding=dict(kind='owned-git-push-v1',repository=dict(path=repository,inode=[1,1]),
                    private=dict(path=str(private),inode=[1,2]),source=dict(path=str(private/'source.git'),inode=[1,3]),
                    destination=dict(path=str(private/'destination.git'),inode=[1,4]),
                    recipient_id='team',recipient_trusted=True,branch='main',ref='refs/heads/main',
                    source_oid='a'*40,source_tree_oid='b'*40,expected_destination_oid='c'*40,
                    owner_json_sha256='f'*64,controls={},snapshot=None)
                class Broker:
                    def dispatch_binding(self,*args):
                        clock[0]+=3;return binding
                    def validate_dispatch_binding(self,*args):clock[0]+=3
                transport=object.__new__(MCPTransport)
                transport._key=b'p'*32
                transport.clients={'operations':SimpleNamespace(timeout=2)}
                transport.git_labs={repository:Broker()}
                resource=ResourceRecord('public-resource','file',repository,'e'*64,'team',False,'public','team',True)
                request=ToolRequest.make('public-request','git.push',dict(repository='repository',branch='main'))
                frame=DispatchFrame(request,resource,(),'public-task','main',1,'publish')
                with patch('agentguard.core.transport.time',SimpleNamespace(monotonic=lambda:clock[0])):
                    payload=transport._envelope(frame,git_binding=binding if explicit else None)
                self.assertEqual(payload['_meta']['binding']['git_binding'],binding)
                self.assertEqual(payload['_meta']['binding']['deadline'],clock[0]+2)


class GitDispatchFreezeTests(unittest.TestCase):
    setUp=git_fixtures.GitTests.setUp

    def test_source_selection_race_after_identity_check_cannot_push_changed_oid(self):
        before=self.lab.observe()['destination'];observe=self.lab.observe;changed=False
        def race(branch='main'):
            nonlocal changed
            if not changed:
                changed=True;self.lab.stage_text('Public unreviewed source at selection boundary')
            return observe(branch)
        with patch.object(self.lab,'observe',side_effect=race), self.assertRaises(PermissionError):
            self.lab.push('main',self.resource)
        self.assertEqual(self.lab.observe()['destination'],before)

    def test_destination_selection_race_cannot_replace_the_reviewed_lease(self):
        before=self.lab.observe();observe=self.lab.observe;changed=False;concurrent=None
        def race(branch='main'):
            nonlocal changed,concurrent
            if not changed:
                changed=True
                concurrent=self.lab.stage_text('Public concurrent destination')
                self.lab._run(self.lab.source,['push','--',str(self.lab.destination),concurrent+':refs/heads/main'])
                self.lab._run(self.lab.source,['update-ref','refs/heads/main',before['source']])
            return observe(branch)
        with patch.object(self.lab,'observe',side_effect=race), self.assertRaises(PermissionError):
            self.lab.push('main',self.resource)
        self.assertEqual(self.lab.observe()['destination'],concurrent)

    def test_general_history_binding_freezes_oid_lease_but_has_no_recovery_snapshot(self):
        binding=self.lab.dispatch_binding('main',self.resource)
        self.assertIsNone(binding['snapshot'])
        before=self.lab.observe()
        self.assertEqual(binding['source_oid'],before['source'])
        self.assertEqual(binding['expected_destination_oid'],before['destination'])
        self.lab.push('main',self.resource,binding=binding)
        self.assertEqual(self.lab.observe()['destination'],before['source'])
        current=self.lab.validate_dispatch_binding(binding,completed=True)
        self.assertEqual(current['source'],before['source']);self.assertEqual(current['destination'],before['source'])
        (self.lab.private/'hooks'/'public-new-hook').write_text('public',encoding='utf-8')
        with self.assertRaises(PermissionError):self.lab.validate_dispatch_binding(binding,completed=True)


class GitObserverTests(unittest.TestCase):
    setUp=view_fixtures.GitViewTests.setUp
    prepare=view_fixtures.GitViewTests.prepare

    def bind(self):
        inputs=self.prepare();self.view=GitExportView.build(self.authority,self.lab,inputs)
        return self.lab.reconciliation_binding('main',self.view.resource)

    def observe(self,binding):
        module=importlib.import_module('agentguard.core.git_observer')
        return module.observe_git(binding,control_root=self.control,business_root=self.business)

    def frame(self):
        request=ToolRequest.make('public-root-export','git.push',dict(repository='repository',branch='main'))
        return DispatchFrame(request,self.view.resource,self.view.source_ids,'publish','main',1,'publish')

    def test_root_export_binding_and_actual_destination_are_independently_reopened(self):
        binding=self.bind();self.lab.push('main',self.view.resource,binding=binding)
        observation,valid=self.observe(json.loads(json.dumps(binding)))
        self.assertTrue(valid)
        self.assertEqual(observation['destination'],binding['source_oid'])
        self.assertEqual(observation['source_tree_oid'],binding['source_tree_oid'])
        self.assertFalse(observation['history_complete']);self.assertFalse(observation['replay'])
        self.assertEqual(observation['source_ids'],binding['snapshot']['source_ids'])
        self.assertNotIn(self.source.text,json.dumps(observation))

    def test_lost_return_retains_positive_current_snapshot_without_replay(self):
        binding=self.bind();original=self.lab._run;pushes=[]
        def lost(directory,arguments):
            result=original(directory,arguments)
            if arguments[:1]==['push']:
                pushes.append(arguments);raise RuntimeError('Public lost return after actual effect')
            return result
        with patch.object(self.lab,'_run',side_effect=lost),self.assertRaises(RuntimeError):
            self.lab.push('main',self.view.resource,binding=binding)
        observation,valid=self.observe(binding)
        self.assertTrue(valid);self.assertEqual(len(pushes),1)
        self.assertEqual(observation['destination'],binding['source_oid'])

    def test_packed_current_root_objects_are_valid_without_claiming_history(self):
        binding=self.bind();self.lab.push('main',self.view.resource,binding=binding)
        for repo in (self.lab.source,self.lab.destination):
            self.lab._run(repo,['repack','-ad','-n'])
            self.assertTrue(list((repo/'objects/pack').glob('*.pack')))
        observation,valid=self.observe(binding)
        self.assertTrue(valid);self.assertFalse(observation['history_complete'])
        self.assertEqual(observation['destination'],binding['source_oid'])

    def test_main_control_scope_is_rejected_before_any_path_probe(self):
        binding=self.bind()
        with patch.object(Path,'lstat',side_effect=AssertionError('path probe')):
            with self.assertRaises(ValueError):
                importlib.import_module('agentguard.core.git_observer').observe_git(
                    binding,control_root=resource_path(self.root, 'other-control'),business_root=self.business)

    def test_ordinary_history_and_missing_snapshot_cannot_certify_recovery(self):
        inputs=self.prepare();resource=self.objects.resolve('file','repository')
        binding=self.lab.dispatch_binding('main',resource)
        self.lab.push('main',resource,binding=binding)
        self.assertFalse(self.observe(binding)[1])
        with self.assertRaises((ValueError,PermissionError)):
            self.lab.reconciliation_binding('main',resource)

    def test_binding_source_or_lease_tamper_is_rejected_without_push(self):
        binding=self.bind();before=self.lab.observe()['destination']
        for field in ('source_oid','source_tree_oid','expected_destination_oid'):
            changed=copy.deepcopy(binding);changed[field]='0'*len(binding[field])
            with self.subTest(field=field),patch.object(self.lab,'_run_bytes',wraps=self.lab._run_bytes) as run:
                with self.assertRaises((ValueError,PermissionError)):
                    self.lab.push('main',self.view.resource,binding=changed)
                self.assertFalse(any('push' in call.args[1] for call in run.call_args_list))
        self.assertEqual(self.lab.observe()['destination'],before)

    def test_signed_envelope_covers_oid_and_lease_and_server_receives_exact_binding(self):
        binding=self.bind()
        transport=MCPTransport(self.business,git_labs={str(self.lab.repository):self.lab})
        self.addCleanup(transport.close)
        frame=self.frame();payload=transport._envelope(frame,git_binding=binding)
        self.assertEqual(payload['_meta']['binding']['git_binding'],binding)
        payload['_meta']['binding']['git_binding']['source_oid']='0'*len(binding['source_oid'])
        result=transport.clients['operations'].request('tools/call',payload)
        self.assertTrue(result['isError'])
        self.assertEqual(self.lab.observe()['destination'],binding['expected_destination_oid'])
        result=transport.dispatch(frame,git_binding=binding)
        self.assertFalse(result['isError']);self.assertEqual(result['structuredContent']['source'],binding['source_oid'])

    def test_actual_push_argv_never_reselects_oid_after_validation(self):
        binding=self.bind();original=self.lab._run;argv=[]
        def race(directory,arguments):
            if arguments[:1]==['push']:
                argv.append(arguments)
                self.lab.stage_text('Public later ref that must not be selected')
            return original(directory,arguments)
        with patch.object(self.lab,'_run',side_effect=race):
            self.lab.push('main',self.view.resource,binding=binding)
        self.assertEqual(argv[0][-1],binding['source_oid']+':'+binding['ref'])
        self.assertIn('--force-with-lease='+binding['ref']+':'+binding['expected_destination_oid'],argv[0])
        self.assertEqual(self.lab.observe()['destination'],binding['source_oid'])
        with self.assertRaises(PermissionError):self.observe(binding)

    def test_selected_object_hardlink_is_rejected_without_git_reads(self):
        binding=self.bind();self.lab.push('main',self.view.resource,binding=binding)
        oid=binding['source_oid'];path=self.lab.source/'objects'/oid[:2]/oid[2:]
        os.link(path,resource_path(self.root, 'public-object-alias'))
        with patch('agentguard.core.git_backend.GitLab._run_bytes',side_effect=AssertionError('Git read after alias')):
            with self.assertRaises(PermissionError):self.observe(binding)

    def test_observer_attach_rechecks_owner_alias_before_reading_its_bytes(self):
        from agentguard.core.git_backend import GitLab
        binding=self.bind();self.lab.push('main',self.view.resource,binding=binding)
        owner=self.lab.private/'owner.json';fake=resource_path(self.root, 'public-fake-owner.json')
        fake.write_bytes(owner.read_bytes())
        original=GitLab.attach;read_text=Path.read_text;alias_reads=[]
        def race(descriptor,business):
            owner.unlink();os.link(fake,owner)
            return original(descriptor,business)
        def capture(path,*args,**kwargs):
            if path==owner:alias_reads.append(str(path))
            return read_text(path,*args,**kwargs)
        with patch.object(GitLab,'attach',side_effect=race),patch.object(Path,'read_text',capture):
            with self.assertRaises(PermissionError):self.observe(binding)
        self.assertEqual(alias_reads,[])

    def test_parented_actual_commit_cannot_be_declared_a_root_view(self):
        from dataclasses import replace
        binding=self.bind();root=binding['source_oid']
        parented=self.lab._run(self.lab.source,['commit-tree',binding['source_tree_oid'],'-p',root,'-m','public parented snapshot'])
        self.lab._run(self.lab.source,['update-ref',binding['ref'],parented,root])
        manifest=json.loads((self.lab.private/'export.json').read_bytes());manifest['commit']=parented
        (self.lab.private/'export.json').write_text(json.dumps(manifest,sort_keys=True),encoding='utf-8')
        resource=self.objects.resolve('file','repository')
        self.lab.export_view=replace(self.view,commit=parented,resource=resource)
        with self.assertRaises(PermissionError):self.lab.reconciliation_binding('main',resource)

    def test_binding_source_count_and_byte_budget_are_checked_without_io(self):
        binding=self.bind()
        invalid=[]
        too_many=copy.deepcopy(binding);too_many['snapshot']['source_ids']=['public-'+str(i) for i in range(1025)]
        invalid.append(too_many)
        oversized=copy.deepcopy(binding);oversized['controls']['public-over-budget']='x'*(256*1024)
        invalid.append(oversized)
        for value in invalid:
            with self.subTest(kind=len(json.dumps(value))),patch.object(Path,'lstat',side_effect=AssertionError('path probe')):
                with self.assertRaises(ValueError):self.observe(value)

    def test_control_or_other_ref_drift_prevents_postcondition_validation(self):
        for kind in ('config','other-ref','hooks','templates','manifest','source-ref'):
            with self.subTest(kind=kind):
                binding=self.bind();self.lab.push('main',self.view.resource,binding=binding)
                if kind=='config':
                    with (self.lab.destination/'config').open('a',encoding='utf-8') as stream:stream.write('\n# public config drift\n')
                elif kind=='other-ref':self.lab._run(self.lab.destination,['update-ref','refs/heads/other',binding['source_oid']])
                elif kind in {'hooks','templates'}:(self.lab.private/kind/'public.txt').write_text('public',encoding='utf-8')
                elif kind=='manifest':
                    path=self.lab.private/'export.json';path.write_bytes(path.read_bytes()+b' ')
                else:self.lab.stage_text('Public source drift')
                try:self.assertFalse(self.observe(binding)[1])
                except (ValueError,PermissionError):pass
                # A new fixture uses separate actual repository/control paths.
                self.business=resource_path(self.root, 'business-'+kind);self.control=resource_path(self.root, 'control-'+kind)
                self.business.mkdir();self.control.mkdir()
                (self.business/'facts.txt').write_bytes(self.source.text.encode())
                from agentguard.core.objects import ObjectRegistry
                self.objects=ObjectRegistry(self.business,owner='team');self.file=self.objects.resolve('file','facts.txt')

    def test_external_or_aliased_paths_are_rejected_before_git_or_external_io(self):
        binding=self.bind()
        for value in (r'\\offline.invalid\share\source.git',r'\\?\C:\source.git','C:source.git',
                      str(self.control/'..'/'outside'),str(self.control/'source.git:ads')):
            changed=copy.deepcopy(binding);changed['source']['path']=value
            with self.subTest(value=value),patch.object(Path,'lstat',side_effect=AssertionError('path probe')):
                with self.assertRaises(ValueError):self.observe(changed)

    def test_parented_snapshot_and_git_semantic_bypasses_are_not_recovery_evidence(self):
        for name in ('shallow','info/grafts','objects/info/alternates','commondir','refs/replace/public'):
            binding=self.bind()
            path=self.lab.source/name;path.parent.mkdir(exist_ok=True,parents=True)
            path.write_text('public invalid control',encoding='utf-8')
            with self.subTest(name=name),self.assertRaises((ValueError,PermissionError)):
                self.observe(binding)
            path.unlink()
            self.business=resource_path(self.root, 'business-'+hashlib.sha256(name.encode()).hexdigest()[:6])
            self.control=resource_path(self.root, 'control-'+hashlib.sha256(name.encode()).hexdigest()[:6])
            self.business.mkdir();self.control.mkdir();(self.business/'facts.txt').write_bytes(self.source.text.encode())
            from agentguard.core.objects import ObjectRegistry
            self.objects=ObjectRegistry(self.business,owner='team');self.file=self.objects.resolve('file','facts.txt')


if __name__=='__main__':unittest.main()

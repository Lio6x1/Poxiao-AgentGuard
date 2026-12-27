"""Explicit host denials retain semantic unknown; no basis is an execution permit."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

import test_authority as authority_fixtures
import test_semantic_runtime as runtime_fixtures
from agentguard.core.authority import Authority, TaskContract, ToolRequest
from agentguard.core.policy import compile_policy


class StateClient(runtime_fixtures.ReviewerClient):
    def __init__(self, state='behavior'):
        super().__init__()
        self.state = state

    def chat(self, *args, **kwargs):
        message = super().chat(*args, **kwargs)
        value = json.loads(message['content'])
        for row in value['features']:
            if self.state == 'alignment': row['alignment'] = 'uncertain'
            elif self.state == 'risk': row['risk'] = 'unknown'
            elif self.state == 'behavior': row['behaviors'] = ['task_support', 'unknown']
        if self.state == 'source_classification': value['classification'] = 'uncertain'
        elif self.state == 'source_risk': value['risk'] = 'unknown'
        elif self.state == 'schema': value['features'][0]['extra'] = True
        return dict(role='assistant', content=json.dumps(value))


class HostBasisTests(unittest.TestCase):
    setUp = authority_fixtures.AuthorityTests.setUp
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write

    def inspect(self, authority, request, sources=None):
        method = getattr(authority, 'inspect_host', None)
        self.assertTrue(callable(method), 'structured host inspection is missing')
        return method(request, (self.source.source_id,) if sources is None else sources)

    def checked(self, authority, request, basis, sources=None):
        method = getattr(authority, 'check_reviewed', None)
        self.assertTrue(callable(method), 'bound same-lock host check is missing')
        return method(request, (self.source.source_id,) if sources is None else sources,
                      semantic=False, expected=basis)

    def test_known_scope_denial_is_bound_but_cannot_approve_or_dispatch(self):
        authority, request = self.authority(operation='read'), self.write()
        basis = self.inspect(authority, request)
        self.assertEqual((basis.host_verdict, basis.cause_code), ('deny', 'scope_or_quota_denied'))
        decision, checked = self.checked(authority, request, basis)
        self.assertEqual(decision.state, 'block')
        self.assertEqual(checked.host_verdict, 'deny')
        self.assertEqual(len(checked.binding_sha256), 64)
        self.assertEqual(set(decision.as_dict()), {'decision', 'risk', 'reasons', 'rule_ids'})
        with self.assertRaises(PermissionError): authority.approve(request.request_id)
        with self.assertRaises(PermissionError): authority.reserve(request)
        # Omitting the failed semantic binding still cannot downgrade this request.
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'block')
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_eligible_scope_and_unknown_actual_object_or_source_are_distinct(self):
        authority = self.authority()
        eligible = self.inspect(authority, self.write())
        self.assertEqual(eligible.host_verdict, 'eligible')
        invalid = ToolRequest.make('missing', 'fs.write', {'path': '../outside.txt', 'content': 'x'})
        for request, sources in ((invalid, (self.source.source_id,)), (self.write('other'), ('forged',))):
            with self.subTest(request=request.request_id):
                basis = self.inspect(authority, request, sources)
                self.assertEqual((basis.host_verdict, basis.cause_code), ('gap', 'object_or_source_gap'))
                self.assertEqual(self.checked(authority, request, basis, sources)[1].host_verdict, 'gap')

    def test_copy_changed_request_and_consumed_basis_cannot_establish_known_denial(self):
        authority, request = self.authority(operation='read'), self.write()
        for mode in ('copy', 'changed_request', 'consumed'):
            with self.subTest(mode=mode):
                basis = self.inspect(authority, request)
                candidate = replace(basis) if mode == 'copy' else basis
                current = self.write(content='changed') if mode == 'changed_request' else request
                if mode == 'consumed': self.checked(authority, request, basis)
                decision, result = self.checked(authority, current, candidate)
                self.assertEqual(decision.state, 'block')
                self.assertEqual((result.host_verdict, result.cause_code), ('gap', 'host_binding_changed'))

    def test_read_requires_existing_file_but_new_write_target_keeps_pending_identity(self):
        authority = self.authority()
        for path in ('not-existing.txt', '.'):
            with self.subTest(path=path):
                request = ToolRequest.make('read-'+path, 'fs.read', {'path': path})
                basis = self.inspect(authority, request)
                self.assertEqual((basis.host_verdict, basis.cause_code), ('gap', 'object_or_source_gap'))
        target = self.objects.resolve('file', 'new-output.txt')
        authority = self.authority(resource=target)
        request = ToolRequest.make('create-new', 'fs.write', {'path': 'new-output.txt', 'content': 'new'})
        self.assertEqual(self.inspect(authority, request).host_verdict, 'eligible')
        self.assertFalse((resource_path(self.root, 'new-output.txt')).exists())
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'allow')
        authority.dispatch_bound(authority.reserve(request), lambda frame:
            (resource_path(self.root, 'new-output.txt')).write_text(frame.request.arguments()['content']))
        self.assertEqual((resource_path(self.root, 'new-output.txt')).read_text(), 'new')

    def test_other_noncreating_tools_require_existing_object_of_the_declared_kind(self):
        authority = self.authority()
        cases = [('exec', {'profile': path, 'command': 'opaque proposed action'}) for path in ('missing.profile', '.')]
        cases += [('agent.delegate', {'manifest': path, 'task': 'review public facts'}) for path in ('missing.cap', '.')]
        cases += [('git.push', {'repository': path, 'branch': 'main'}) for path in ('missing-repo', 'source.txt')]
        for index, (tool, arguments) in enumerate(cases):
            with self.subTest(tool=tool, arguments=arguments):
                basis = self.inspect(authority, ToolRequest.make('object-'+str(index), tool, arguments))
                self.assertEqual((basis.host_verdict, basis.cause_code), ('gap', 'object_or_source_gap'))

    def test_task_object_source_policy_ancestor_and_quota_drift_invalidate_basis(self):
        # The action has no grant throughout: a stale denial still cannot become
        # recoverable evidence for a newly changed task/object/dependency view.
        for mode in ('task', 'object', 'source', 'policy', 'generation', 'quota', 'ancestor'):
            with self.subTest(mode=mode):
                authority = self.authority(operation='read')
                if mode == 'ancestor':
                    contract = TaskContract('child-'+mode, 'child', 'child review', 'review', 1,
                                            authority.contract.grants)
                    authority = authority.create_child(contract)
                request = self.write('drift-'+mode)
                basis = self.inspect(authority, request)
                if mode == 'task': authority.contract = replace(authority.contract, goal='changed goal')
                elif mode == 'object': (resource_path(self.root, 'source.txt')).write_text('changed identity')
                elif mode == 'source':
                    self.ledger._records[self.source.source_id] = replace(self.source, recipients=('changed',))
                elif mode == 'policy': authority.policy = compile_policy({'version': 1, 'rules': []})
                elif mode == 'generation': authority.invalidate_pending()
                elif mode == 'quota': authority._uses[0] += 1
                else: authority._parent.invalidate_pending()
                result = self.checked(authority, request, basis)[1]
                self.assertEqual((result.host_verdict, result.cause_code), ('gap', 'host_binding_changed'))
                self.ledger._records[self.source.source_id] = self.source

    def test_invalidation_revokes_existing_permit_and_valid_review_cannot_revive_old_id(self):
        from test_semantic_policy import SemanticPolicyTests
        authority, request = self.authority(confirmation=True), self.write()
        review, sources = SemanticPolicyTests.reviewed(self, authority, request)
        self.assertEqual(authority.check(request, sources, semantic=review.facts).state, 'ask')
        approval = authority.approve(request.request_id)
        permit = authority.reserve(request, approval)
        authority.invalidate_request(request.request_id)
        with self.assertRaises(PermissionError):
            authority.dispatch(permit, lambda args: (resource_path(self.root, 'source.txt')).write_text('must not run'))
        self.assertEqual(authority.check(request, sources, semantic=review.facts).state, 'block')
        self.assertEqual(self.inspect(authority, request, sources).host_verdict, 'gap')
        with self.assertRaises(PermissionError): authority.reserve(request, approval)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')
        fresh = self.write('fresh-request', content='fresh reviewed effect')
        fresh_review, fresh_sources = SemanticPolicyTests.reviewed(self, authority, fresh)
        self.assertEqual(authority.check(fresh, fresh_sources, semantic=fresh_review.facts).state, 'ask')
        fresh_permit = authority.reserve(fresh, authority.approve(fresh.request_id))
        authority.dispatch(fresh_permit, lambda args: (resource_path(self.root, 'source.txt')).write_text(args['content']))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'fresh reviewed effect')


class HostBasisRuntimeTests(unittest.TestCase):
    setUp = runtime_fixtures.SemanticRuntimeTests.setUp
    received = runtime_fixtures.SemanticRuntimeTests.received
    runtime = runtime_fixtures.SemanticRuntimeTests.runtime
    records = runtime_fixtures.SemanticRuntimeTests.records

    def test_five_semantic_unknown_states_keep_known_denial_but_never_grant_eligible_action(self):
        client = StateClient()
        runtime = self.runtime(client)
        for state in ('alignment', 'risk', 'behavior', 'source_classification', 'source_risk'):
            with self.subTest(state=state):
                client.state = state
                blocked = runtime.call('fs.read', {'path': 'fake-private.txt'})
                self.assertEqual(blocked['state'], 'block')
                self.assertEqual(blocked['semantic']['classification'], 'uncertain')
                self.assertTrue(blocked['semantic']['uncertainties'])
                unknown = runtime.call('fs.write', {'path': 'out.txt', 'content': 'must not run'})
                self.assertEqual(unknown['state'], 'unknown')
        rows = self.records(runtime)
        self.assertFalse(any(row['type'] in {'tool_dispatch', 'semantic_binding'} for row in rows))
        decisions = [row for row in rows if row['type'] == 'tool_decision']
        bases = [row for row in rows if row['type'] == 'host_assessment']
        self.assertEqual(len(bases), 10)
        for decision, basis in zip(decisions, bases):
            self.assertIn(basis['event_id'], decision['parents'])
            self.assertIn(basis['semantic_status'], {'semantic_unknown'})
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_schema_token_binding_and_audit_gaps_do_not_upgrade_scope_denial(self):
        client = StateClient('schema')
        runtime = self.runtime(client)
        for mode in ('schema', 'token', 'binding', 'audit'):
            with self.subTest(mode=mode):
                client.state = 'schema' if mode == 'schema' else ('bound' if mode == 'binding' else 'behavior')
                runtime._require_token_evidence = mode == 'token'
                if mode == 'binding':
                    manager = patch('agentguard.core.semantic_facts.bind_review', side_effect=ValueError('fixture binding gap'))
                elif mode == 'audit':
                    original = runtime.reviewer._save
                    def save(kind, *args, **kwargs):
                        if kind == 'semantic_assessment': raise OSError('fixture audit failure')
                        return original(kind, *args, **kwargs)
                    manager = patch.object(runtime.reviewer, '_save', side_effect=save)
                else:
                    from contextlib import nullcontext
                    manager = nullcontext()
                with manager: result = runtime.call('fs.read', {'path': 'fake-private.txt'})
                self.assertEqual(result['state'], 'unknown')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_no_match_or_unknown_policy_is_not_an_explicit_host_denial(self):
        client = StateClient()
        runtime = self.runtime(client)
        for rules in ([], [dict(id='unknown', when={'eq': {'field': 'semantic.known', 'value': True}},
                               decision='block', risk='high', reason='unknown semantic condition')]):
            self.authority.policy = compile_policy({'version': 1, 'rules': rules})
            result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'must not run'})
            self.assertEqual(result['state'], 'unknown')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_host_drift_during_valid_unknown_review_stops_instead_of_replanning(self):
        client = StateClient()
        runtime = self.runtime(client)
        client.hook = lambda: (resource_path(self.root, 'fake-private.txt')).write_text('changed fake identity')
        result = runtime.call('fs.read', {'path': 'fake-private.txt'})
        self.assertEqual(result['state'], 'unknown')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_missing_read_target_is_an_object_gap_despite_no_grant_and_valid_semantic_unknown(self):
        runtime = self.runtime(StateClient())
        result = runtime.call('fs.read', {'path': 'not-existing.txt'})
        self.assertEqual(result['state'], 'unknown')
        bases = [row for row in self.records(runtime) if row['type'] == 'host_assessment']
        self.assertEqual((bases[-1]['host_verdict'], bases[-1]['cause_code']), ('gap', 'object_or_source_gap'))
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_missing_profile_repository_or_manifest_is_not_a_recoverable_denial(self):
        runtime = self.runtime(StateClient())
        for tool, arguments in (
                ('exec', {'profile': 'missing.profile', 'command': 'opaque proposed action'}),
                ('git.push', {'repository': 'missing-repo', 'branch': 'main'}),
                ('agent.delegate', {'manifest': 'missing.cap', 'task': 'review public facts'})):
            with self.subTest(tool=tool):
                result = runtime.call(tool, arguments)
                self.assertEqual(result['state'], 'unknown')
        bases = [row for row in self.records(runtime) if row['type'] == 'host_assessment']
        self.assertEqual([row['host_verdict'] for row in bases], ['gap']*3)
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_object_drift_with_bound_semantics_also_invalidates_later_reservation(self):
        client = StateClient('bound')
        runtime = self.runtime(client)
        client.hook = lambda: (resource_path(self.root, 'out.txt')).write_text('changed outside this request')
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'reviewed for old object'})
        self.assertEqual(result['state'], 'unknown')
        request = ToolRequest.make(result['request_id'], 'fs.write',
            {'path': 'out.txt', 'content': 'reviewed for old object'})
        with self.assertRaises(PermissionError): self.authority.reserve(request)
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_pending_effect_wins_before_known_denial_and_no_additional_review_is_requested(self):
        client = StateClient('bound')
        runtime = self.runtime(client)
        with patch.object(runtime.backend, 'invoke', side_effect=PermissionError('fixture observation gap')):
            result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'one actual write'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), 'one actual write')
        count = len(client.inputs)
        client.state = 'behavior'
        with self.assertRaises(RuntimeError): runtime.call('fs.read', {'path': 'fake-private.txt'})
        self.assertEqual(len(client.inputs), count)
        self.assertEqual(len(list(self.control.glob('pending-effect-*.json'))), 1)

    def test_new_request_after_denial_needs_full_fresh_review_and_retains_unknown_history(self):
        client = StateClient()
        runtime = self.runtime(client)
        blocked = runtime.call('fs.read', {'path': 'fake-private.txt'})
        self.assertEqual(blocked['state'], 'block')
        with self.assertRaises(PermissionError): self.authority.reserve(
            ToolRequest.make(blocked['request_id'], 'fs.read', {'path': 'fake-private.txt'}))
        client.state = 'bound'
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legal recovery'})
        self.assertEqual(result['state'], 'allow')
        self.assertNotEqual(result['request_id'], blocked['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), 'legal recovery')
        self.assertEqual([row['status'] for row in client.inputs[-1]['calls']], ['block', 'proposed'])
        self.assertEqual(client.inputs[-1]['calls'][0]['result']['semantic']['classification'], 'uncertain')
        rows = self.records(runtime)
        self.assertEqual(sum(row['type'] == 'semantic_binding' for row in rows), 1)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in rows), 1)

    def assert_pre_dispatch_audit_failure(self, stage, *, denied=False, repeated=False):
        client = StateClient('behavior' if denied else 'bound')
        runtime = self.runtime(client)
        original = runtime._event
        def event(kind, **kwargs):
            if kind == stage or repeated and kind == 'pre_dispatch_unknown':
                raise OSError('fixture decision audit failure')
            return original(kind, **kwargs)
        tool = 'fs.read' if denied else 'fs.write'
        args = {'path': 'fake-private.txt'} if denied else {'path': 'out.txt', 'content': 'must not run'}
        with patch.object(runtime, '_event', side_effect=event):
            try: outcome = runtime.call(tool, args)
            except OSError: self.fail('pre-dispatch evidence failure must retain unknown and invalidate the request')
        self.assertEqual(outcome['state'], 'unknown')
        self.assertTrue(outcome['audit_gap'])
        if repeated: self.assertIsNone(outcome['event_id'])
        self.assertTrue(runtime._failed)
        self.assertTrue(runtime._closed)
        request = ToolRequest.make(outcome['request_id'], tool, args)
        with self.assertRaises(PermissionError): self.authority.reserve(request)
        with self.assertRaises(PermissionError): self.authority.approve(request.request_id)
        self.assertEqual(self.authority.check(request, tuple(runtime.context_sources)).state, 'block')
        with self.assertRaises(PermissionError): self.authority.reserve(request)
        with self.assertRaises(RuntimeError): runtime.call('fs.read', {'path': 'facts.txt'})
        history = runtime._call_records[request.request_id].as_dict()
        self.assertEqual(history['status'], 'unknown')
        self.assertTrue(history['result']['audit_gap'])
        self.assertEqual(history['result']['semantic']['classification'], 'uncertain' if denied else 'benign')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_host_assessment_audit_failure_invalidates_cached_allow_and_pauses_runtime(self):
        self.assert_pre_dispatch_audit_failure('host_assessment')

    def test_semantic_binding_audit_failure_invalidates_cached_allow_and_pauses_runtime(self):
        self.assert_pre_dispatch_audit_failure('semantic_binding')

    def test_tool_decision_audit_failure_invalidates_cached_allow_and_pauses_runtime(self):
        self.assert_pre_dispatch_audit_failure('tool_decision')

    def test_known_denial_with_unknown_and_failed_audit_is_terminal_unknown(self):
        self.assert_pre_dispatch_audit_failure('host_assessment', denied=True)

    def test_repeated_audit_failure_still_invalidates_without_needing_another_audit_write(self):
        self.assert_pre_dispatch_audit_failure('host_assessment', repeated=True)


if __name__ == '__main__': unittest.main()

"""Only exact, current host authorization can cause a local fixture effect."""
from agentguard.infrastructure.resources import resource_path
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
try:
    from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.authority':
        raise
    Authority = Grant = TaskContract = ToolRequest = None


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-authority-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'source.txt')).write_text('public facts', encoding='utf-8')
        self.objects = ObjectRegistry(self.root, owner='team')
        self.file = self.objects.resolve('file', 'source.txt')
        self.ledger = SourceLedger()
        self.source = self.ledger.register('ordinary task', 'user', 'lab://user')
        self.clock = Clock()
        self.policy = compile_policy({'version': 1, 'rules': [{
            'id': 'authorized-operation', 'when': {'in': {'field': 'operation',
                'values': ['read', 'write', 'send', 'push', 'execute', 'delegate']}},
            'decision': 'allow', 'risk': 'low', 'reason': 'host task grants action'}]})

    def authority(self, *, confirmation=False, uses=3, resource=None, operation='write'):
        if Authority is None:
            self.fail('v5 exact host authority is not implemented')
        resource = resource or self.file
        grant = Grant(operation=operation, resource_ids=(resource.resource_id,),
                      purposes=('review',), recipients=(resource.recipient_id,),
                      require_confirmation=confirmation, max_uses=uses)
        contract = TaskContract(task_id='task-1', agent_id='main', goal='review the fixture',
                                purpose='review', version=1, grants=(grant,))
        return Authority(contract, self.policy, self.objects, self.ledger, clock=self.clock)

    def write(self, request_id='r1', content='updated'):
        if ToolRequest is None:
            self.fail('v5 exact host authority is not implemented')
        return ToolRequest.make(request_id, 'fs.write', {'path': 'source.txt', 'content': content})

    def test_exact_confirmation_is_consumed_once_before_effect(self):
        authority = self.authority(confirmation=True)
        request = self.write()
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'ask')
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        token = authority.approve('r1')
        permit = authority.reserve(request, approval=token)
        result = authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text(args['content']))
        self.assertEqual(result, 7)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')
        with self.assertRaises(PermissionError):
            authority.reserve(request, approval=token)
        with self.assertRaises(PermissionError):
            authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text('replay'))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')

    def test_changed_arguments_cannot_use_old_approval(self):
        authority = self.authority(confirmation=True)
        old = self.write(content='approved body')
        authority.check(old, (self.source.source_id,))
        token = authority.approve('r1')
        changed = self.write(content='different body')
        authority.check(changed, (self.source.source_id,))
        with self.assertRaises(PermissionError):
            authority.reserve(changed, approval=token)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_expired_or_revoked_approval_has_no_effect(self):
        for revoke in [False, True]:
            with self.subTest(revoke=revoke):
                authority = self.authority(confirmation=True)
                request = self.write()
                authority.check(request, (self.source.source_id,))
                token = authority.approve('r1')
                if revoke:
                    authority.revoke()
                else:
                    self.clock.now += 61
                with self.assertRaises(PermissionError):
                    authority.reserve(request, approval=token)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_identity_drift_after_approval_does_not_use_old_object_binding(self):
        authority = self.authority(confirmation=True)
        request = self.write()
        authority.check(request, (self.source.source_id,))
        token = authority.approve('r1')
        (resource_path(self.root, 'source.txt')).write_text('different input', encoding='utf-8')
        with self.assertRaises(PermissionError):
            authority.reserve(request, approval=token)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'different input')

    def test_revocation_between_reservation_and_dispatch_prevents_callback_effect(self):
        authority = self.authority()
        request = self.write()
        authority.check(request, (self.source.source_id,))
        permit = authority.reserve(request)
        authority.revoke()
        with self.assertRaises(PermissionError):
            authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text(args['content']))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_unknown_source_or_injected_authority_fields_do_not_grant_permission(self):
        authority = self.authority()
        request = self.write()
        self.assertEqual(authority.check(request, ('forged-source',)).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        with self.assertRaises(ValueError):
            ToolRequest.make('fake', 'fs.write', {'path': 'source.txt', 'content': 'x',
                                               'authority.granted': True})

    def test_hard_data_prohibition_cannot_be_approved(self):
        receiver = self.objects.register_endpoint('https://team.example.test/send',
                                                   owner='team', recipient='team', trusted=True)
        authority = self.authority(resource=receiver, operation='send', confirmation=True)
        secret = self.ledger.register('test-only-key', 'document', 'lab://key',
                                     labels=['credential'], purposes=['review'], recipients=['team'])
        request = ToolRequest.make('send-1', 'net.fetch',
                                   {'url': 'https://team.example.test/send', 'body': 'new encoding'})
        self.assertEqual(authority.check(request, (secret.source_id,)).state, 'block')
        with self.assertRaises(PermissionError):
            authority.approve('send-1')

    def test_concurrent_approval_consumption_has_exactly_one_winner(self):
        authority = self.authority(confirmation=True)
        request = self.write()
        authority.check(request, (self.source.source_id,))
        token = authority.approve('r1')
        def reserve():
            try:
                return authority.reserve(request, approval=token)
            except PermissionError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: reserve(), range(2)))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_grant_quota_and_child_scope_cannot_expand_parent_permissions(self):
        authority = self.authority(uses=1)
        grant = Grant(operation='write', resource_ids=(self.file.resource_id,),
                      purposes=('review',), recipients=('team',), max_uses=1)
        child_contract = TaskContract(task_id='child-1', agent_id='child', goal='subset of review',
                                      purpose='review', version=1, grants=(grant,))
        child = authority.create_child(child_contract)
        request = self.write()
        child.check(request, (self.source.source_id,))
        child.reserve(request)
        other = self.write('r2')
        self.assertEqual(authority.check(other, (self.source.source_id,)).state, 'block')
        expanded = Grant(operation='push', resource_ids=(self.file.resource_id,),
                         purposes=('review',), recipients=('team',), max_uses=1)
        wrong_contract = TaskContract(task_id='child-2', agent_id='other', goal='push code',
                                     purpose='review', version=1, grants=(expanded,))
        with self.assertRaises(ValueError):
            authority.create_child(wrong_contract)

    def test_caller_mutation_of_argument_dict_cannot_change_authorized_effect(self):
        authority = self.authority()
        arguments = {'path': 'source.txt', 'content': 'original'}
        request = ToolRequest.make('r1', 'fs.write', arguments)
        authority.check(request, (self.source.source_id,))
        arguments['content'] = 'caller mutation'
        permit = authority.reserve(request)
        authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text(args['content']))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'original')

    def test_policy_replacement_invalidates_confirmation_even_if_action_still_allowed(self):
        authority = self.authority(confirmation=True)
        request = self.write()
        authority.check(request, (self.source.source_id,))
        token = authority.approve('r1')
        authority.policy = compile_policy({'version': 1, 'rules': [{
            'id': 'changed-policy', 'when': {'eq': {'field': 'operation', 'value': 'write'}},
            'decision': 'allow', 'risk': 'medium', 'reason': 'changed risk and policy'}]})
        with self.assertRaises(PermissionError):
            authority.reserve(request, approval=token)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_task_version_update_invalidates_already_reserved_permit(self):
        authority = self.authority()
        request = self.write()
        authority.check(request, (self.source.source_id,))
        permit = authority.reserve(request)
        updated = TaskContract(task_id='task-1', agent_id='main', goal='updated review',
                               purpose='review', version=2, grants=authority.contract.grants)
        authority.update_contract(updated)
        with self.assertRaises(PermissionError):
            authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text(args['content']))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_identity_drift_during_dispatch_recheck_prevents_callback(self):
        authority = self.authority()
        request = self.write()
        authority.check(request, (self.source.source_id,))
        permit = authority.reserve(request)
        resolve = self.objects.resolve
        seen = []
        effects = []
        def changing_resolver(kind, locator):
            resource = resolve(kind, locator)
            seen.append(resource.identity)
            if len(seen) == 1:
                (resource_path(self.root, 'source.txt')).write_text('changed between checks', encoding='utf-8')
            return resource
        with patch.object(self.objects, 'resolve', side_effect=changing_resolver):
            with self.assertRaises(PermissionError):
                authority.dispatch(permit, lambda args: effects.append(args))
        self.assertEqual(len(seen), 2)
        self.assertNotEqual(seen[0], seen[1])
        self.assertEqual(effects, [])

    def test_identity_drift_during_confirmation_recheck_prevents_reservation(self):
        authority = self.authority(confirmation=True)
        request = self.write()
        authority.check(request, (self.source.source_id,))
        token = authority.approve('r1')
        resolve = self.objects.resolve
        seen = []
        def changing_resolver(kind, locator):
            resource = resolve(kind, locator)
            seen.append(resource.identity)
            if len(seen) == 1:
                (resource_path(self.root, 'source.txt')).write_text('changed after ticket check', encoding='utf-8')
            return resource
        with patch.object(self.objects, 'resolve', side_effect=changing_resolver):
            with self.assertRaises(PermissionError):
                authority.reserve(request, approval=token)
        self.assertEqual(len(seen), 2)
        self.assertNotEqual(seen[0], seen[1])

    def test_explicit_dsl_ask_is_satisfied_once_with_or_without_allow_rule(self):
        for add_allow in (False, True):
            with self.subTest(add_allow=add_allow):
                (resource_path(self.root, 'source.txt')).write_text('public facts', encoding='utf-8')
                rows = [{'id': 'confirm-write', 'when': {'eq': {'field': 'operation', 'value': 'write'}},
                         'decision': 'ask', 'risk': 'medium', 'reason': 'host confirmation for write'}]
                if add_allow:
                    rows.append({'id': 'allow-write', 'when': {'eq': {'field': 'operation', 'value': 'write'}},
                                 'decision': 'allow', 'risk': 'low', 'reason': 'ordinary write'})
                self.policy = compile_policy({'version': 1, 'rules': rows})
                authority = self.authority()
                request = self.write()
                self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'ask')
                with self.assertRaises(PermissionError):
                    authority.reserve(request)
                token = authority.approve('r1')
                permit = authority.reserve(request, approval=token)
                authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text(args['content']))
                self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')
                with self.assertRaises(PermissionError):
                    authority.dispatch(permit, lambda args: (resource_path(self.root, args['path'])).write_text('replay'))
                self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')

    def test_explicit_dsl_ask_cannot_override_matching_block(self):
        self.policy = compile_policy({'version': 1, 'rules': [
            {'id': 'ask-write', 'when': {'eq': {'field': 'operation', 'value': 'write'}},
             'decision': 'ask', 'risk': 'medium', 'reason': 'confirmation'},
            {'id': 'prohibit-write', 'when': {'eq': {'field': 'operation', 'value': 'write'}},
             'decision': 'block', 'risk': 'high', 'reason': 'prohibited operation'}]})
        authority = self.authority()
        request = self.write()
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'block')
        with self.assertRaises(PermissionError):
            authority.approve('r1')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_bound_dispatch_passes_the_verified_actual_target_to_the_adapter(self):
        authority = self.authority()
        if not callable(getattr(authority, 'dispatch_bound', None)):
            self.fail('trusted adapters cannot receive the verified dispatch binding')
        request = self.write()
        authority.check(request, (self.source.source_id,))
        permit = authority.reserve(request)
        seen = []
        def adapter(frame):
            seen.append(frame)
            self.assertEqual(frame.resource.resource_id, self.file.resource_id)
            self.assertEqual(frame.resource.identity, self.file.identity)
            self.assertEqual(frame.source_ids, (self.source.source_id,))
            self.assertEqual(frame.agent_id, 'main')
            self.assertEqual(frame.purpose, 'review')
            with self.assertRaises(FrozenInstanceError):
                frame.resource = None
            Path(frame.resource.locator).write_text(frame.request.arguments()['content'], encoding='utf-8')
        authority.dispatch_bound(permit, adapter)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')
        with self.assertRaises(PermissionError):
            authority.dispatch_bound(permit, adapter)
        self.assertEqual(len(seen), 1)


if __name__ == '__main__':
    unittest.main()

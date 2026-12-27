"""F4: object identity survives a process boundary without being re-minted.

Two hosts that must agree about "the same object" cannot each mint their own
idea of it. The registry's identity for an object is the pair (shared dev/inode
key, resource id the host already authorised), so handing that pair across a
process boundary is what keeps a grant written in one process meaningful in the
next.

What must *not* survive is trust. The snapshot is plain JSON that a caller could
edit, so it is revalidated against the actual root before any of it is adopted,
and a snapshot from a different root is refused rather than merged.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentguard.core.objects import BINDINGS_VERSION, ObjectRegistry


class ObjectRestoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-f4-objects-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.objects = ObjectRegistry(self.root, owner='team')

    def write(self, name, text):
        path = resource_path(self.root, name)
        path.write_text(text, encoding='utf-8')
        return path

    def restored(self, snapshot=None, *, root=None, owner='team', **kwargs):
        snapshot = self.objects.export_bindings() if snapshot is None else snapshot
        registry = ObjectRegistry(root or self.root, owner=owner)
        registry.restore_bindings(snapshot, **kwargs)
        return registry

    # ------------------------------------------------------------------ 1 ---

    def test_prepare_and_run_in_separate_processes_keep_resource_ids(self):
        """One process prepares, another runs, and both name the same objects."""
        self.write('facts.txt', 'a public fact')
        self.write('out.txt', '')
        self.objects.register_path('secret.txt', owner='team', sensitivity='credential')
        self.write('secret.txt', 'not for the model')
        prepared = {name: [self.objects.resolve('file', name).resource_id,
                           self.objects.resolve('file', name).identity]
                    for name in ('facts.txt', 'out.txt', 'secret.txt')}
        snapshot = self.objects.export_bindings()
        self.assertEqual(snapshot['version'], BINDINGS_VERSION)
        # Round-trip through real JSON: the snapshot has to be data, not objects.
        raw = json.dumps(snapshot, ensure_ascii=True, sort_keys=True)

        holder = self.root.parent / (self.root.name + '-snapshot.json')
        self.addCleanup(lambda: holder.unlink(missing_ok=True))
        holder.write_text(raw, encoding='utf-8')

        program = (
            'import json, sys\n'
            'sys.path.insert(0, sys.argv[1])\n'
            'from agentguard.core.objects import ObjectRegistry\n'
            'snapshot = json.load(open(sys.argv[2], encoding="utf-8"))\n'
            'registry = ObjectRegistry(sys.argv[3], owner=snapshot["owner"])\n'
            'registry.restore_bindings(snapshot)\n'
            'out = {}\n'
            'for name in sys.argv[4].split(","):\n'
            '    record = registry.resolve("file", name)\n'
            '    out[name] = [record.resource_id, record.identity, record.sensitivity]\n'
            'print(json.dumps(out, sort_keys=True))\n')
        work_root = str(Path(__file__).resolve().parent.parent)
        completed = subprocess.run(
            [sys.executable, '-I', '-c', program, work_root, str(holder),
             str(self.root), 'facts.txt,out.txt,secret.txt'],
            capture_output=True, env={**os.environ, 'PYTHONUTF8': '1'}, text=True,
            encoding='utf-8', timeout=120)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        ran = json.loads(completed.stdout)

        for name, (resource_id, identity) in prepared.items():
            self.assertEqual(ran[name][0], resource_id,
                             'the second process minted a different id for ' + name)
            self.assertEqual(ran[name][1], identity,
                             'the second process computed a different identity for ' + name)
        self.assertEqual(ran['secret.txt'][2], 'credential')

    def test_a_snapshot_from_another_root_is_refused(self):
        """Inode numbers mean nothing in a root they were not taken in."""
        other = tempfile.TemporaryDirectory(prefix='agentguard-f4-other-')
        self.addCleanup(other.cleanup)
        self.write('facts.txt', 'here')
        snapshot = self.objects.export_bindings()
        stranger = ObjectRegistry(other.name, owner='team')
        with self.assertRaises(ValueError):
            stranger.restore_bindings(snapshot)
        # The same root but a different owner is refused too: ownership is part
        # of the identity a grant was written against.
        with self.assertRaises(ValueError):
            ObjectRegistry(self.root, owner='someone-else').restore_bindings(snapshot)

    def test_an_edited_snapshot_is_refused_rather_than_interpreted(self):
        """The snapshot is untrusted data, so a malformed part is not guessed at."""
        self.write('facts.txt', 'here')
        snapshot = self.objects.export_bindings()
        for mutate in (
                lambda s: s.update(ids=[['inode', '0', '0', 'extra']]),
                lambda s: s.update(ids=[['somethingelse', 1, 2]]),
                lambda s: s.update(paths=[['facts.txt', {'owner': 'team'}]]),
                lambda s: s.update(version='agentguard-object-bindings-v2'),
                lambda s: s.update(root={'locator': str(self.root)}),
                lambda s: s.update(paths=[['../escape.txt', {'owner': 'team',
                                                             'protected': False,
                                                             'sensitivity': 'public'}]]),
        ):
            with self.subTest(mutate=mutate):
                broken = json.loads(json.dumps(snapshot))
                mutate(broken)
                with self.assertRaises(ValueError):
                    ObjectRegistry(self.root, owner='team').restore_bindings(broken)

    # ------------------------------------------------------------------ 2 ---

    def test_replaced_inode_invalidates_frozen_plan(self):
        """A replaced object is a different object, so a prepared plan cannot land."""
        self.write('facts.txt', 'first version')
        first = self.objects.resolve('file', 'facts.txt')
        plan = {'resource_id': first.resource_id, 'identity': first.identity}
        snapshot = self.objects.export_bindings()

        # Replace the file: same name, new inode.
        (resource_path(self.root, 'facts.txt')).unlink()
        self.write('facts.txt', 'second version')

        registry = self.restored(snapshot)
        current = registry.resolve('file', 'facts.txt')
        self.assertNotEqual(current.resource_id, plan['resource_id'],
                            'the new inode inherited the replaced object id')
        self.assertNotEqual(current.identity, plan['identity'])
        self.assertFalse(registry.resolve('file', 'facts.txt').identity == plan['identity'],
                         'a prepared plan would still match the replaced object')

    def test_a_hardlink_to_the_same_object_keeps_one_identity(self):
        """A second name is not a second object."""
        self.write('facts.txt', 'shared bytes')
        os.link(resource_path(self.root, 'facts.txt'), resource_path(self.root, 'alias.txt'))
        registry = self.restored()
        self.assertEqual(registry.resolve('file', 'facts.txt').resource_id,
                         registry.resolve('file', 'alias.txt').resource_id)

    # ------------------------------------------------------------------ 3 ---

    def test_restoring_does_not_reset_protected_baseline(self):
        """A restore re-declares protection; it must not re-read the protected bytes.

        Re-baselining from current content is the tempting shortcut, and it is
        exactly what would hide the change the baseline exists to report.
        """
        path = self.write('p.txt', 'original')
        self.objects.register_path('p.txt', owner='team', protected=True)
        self.assertEqual(self.objects.protected_changes(), frozenset())
        snapshot = self.objects.export_bindings()

        path.write_text('changed after the declaration', encoding='utf-8')
        self.assertEqual(self.objects.protected_changes(), frozenset({'p.txt'}))

        registry = self.restored(snapshot)
        self.assertEqual(registry.protected_changes(), frozenset({'p.txt'}),
                         'the restore re-baselined the protected object from its current bytes')
        # Restoring again must not relax it either.
        registry.restore_bindings(snapshot)
        self.assertEqual(registry.protected_changes(), frozenset({'p.txt'}))

    def test_restoring_does_not_weaken_a_locally_declared_protection(self):
        """A snapshot's later baseline must not overwrite an earlier local one."""
        path = self.write('p.txt', 'original')
        self.objects.register_path('p.txt', owner='team', protected=True)

        # The file changes, and a second host declares protection only now, so
        # its snapshot carries a baseline that already includes the change.
        path.write_text('changed', encoding='utf-8')
        later = ObjectRegistry(self.root, owner='team')
        later.register_path('p.txt', owner='team', protected=True)
        self.assertEqual(later.protected_changes(), frozenset())
        snapshot = later.export_bindings()

        self.objects.restore_bindings(snapshot)
        self.assertEqual(self.objects.protected_changes(), frozenset({'p.txt'}),
                         'the snapshot re-baselined away a locally known change')

    # ------------------------------------------------------------------ 4 ---

    def test_hardlink_labels_survive_original_name_removal(self):
        """Labels belong to the object, not to the name it was declared under."""
        self.write('secret.txt', 'credential bytes')
        self.objects.register_path('secret.txt', owner='team', sensitivity='credential')
        os.link(resource_path(self.root, 'secret.txt'), resource_path(self.root, 'kept.txt'))
        self.assertEqual(self.objects.resolve('file', 'kept.txt').sensitivity, 'credential')
        snapshot = self.objects.export_bindings()

        (resource_path(self.root, 'secret.txt')).unlink()
        registry = self.restored(snapshot)
        surviving = registry.resolve('file', 'kept.txt')
        self.assertEqual(surviving.sensitivity, 'credential',
                         'the label was lost with the name it was declared under')
        self.assertIn(surviving.resource_id, registry.sensitive_ids())

    # ------------------------------------------------------------------ 5 ---

    def authority_for(self, pending, *, max_uses=2, purpose='summary', owner='team'):
        """A real Authority whose single grant is a write on the pending name."""
        from agentguard.core.authority import Authority, Grant, TaskContract
        from agentguard.core.policy import compile_policy
        from agentguard.core.provenance import SourceLedger

        grants = (Grant('write', (pending.resource_id,), (purpose,), (owner,),
                        max_uses=max_uses),)
        contract = TaskContract('task', 'main', 'share a public summary', purpose, 1, grants)
        ledger = SourceLedger()
        source = ledger.register('share a public summary', 'user', 'lab://user')
        policy = compile_policy({'version': 1, 'rules': [
            {'id': 'authorized', 'when': {'eq': {'field': 'task.purpose', 'value': purpose}},
             'decision': 'allow', 'risk': 'low', 'reason': 'host contract scope permits it'}]})
        return Authority(contract, policy, self.objects, ledger), source

    def write_request(self, name, content='created', request_id='request-1'):
        from agentguard.core.authority import ToolRequest
        return ToolRequest.make(request_id, 'fs.write', {'path': name, 'content': content})

    def observed(self, name):
        """The independent readback a host performs after its own effect."""
        body = (resource_path(self.root, name)).read_bytes()
        info = (resource_path(self.root, name)).stat()
        return {'sha256': hashlib.sha256(body).hexdigest(),
                'inode': [info.st_dev, info.st_ino]}

    def test_an_external_creation_does_not_inherit_the_pending_identity(self):
        """A file that merely appears is not the object the host authorised.

        The reviewed record named a name with no object behind it. Something
        else filling that name -- another process, another agent, or the model
        through a route this host did not dispatch -- leaves an object whose
        bytes the host never reviewed, so it must not become the object the
        pending capability matches.
        """
        pending = self.objects.resolve('file', 'report.txt')
        authority, source = self.authority_for(pending)

        # Nothing was dispatched: the name is simply filled from outside.
        self.write('report.txt', 'someone else wrote these bytes')
        appeared = self.objects.resolve('file', 'report.txt')
        self.assertNotEqual(appeared.resource_id, pending.resource_id,
                            'an external creation inherited the reviewed pending identity')
        decision = authority.check(self.write_request('report.txt', 'mine', 'after-appearance'),
                                   (source.source_id,))
        self.assertNotEqual(decision.state, 'allow',
                            'a grant for a not-yet-existing object allowed a write to an '
                            'object something else created')
        self.assertEqual(authority._uses, [0], 'the refusal still spent the grant')

    def test_a_creation_after_reservation_does_not_apply_the_reserved_request(self):
        """A reserved request names the object it was reviewed against, not a name.

        The licence was issued for a name with nothing behind it. If the name is
        filled before the dispatch, the reserved request must lapse rather than
        be spent on bytes nobody reviewed.
        """
        pending = self.objects.resolve('file', 'report.txt')
        authority, source = self.authority_for(pending)
        request = self.write_request('report.txt')
        self.assertEqual(authority.check(request, (source.source_id,)).state, 'allow')
        permit = authority.reserve(request)
        self.assertEqual(authority._uses, [1])

        self.write('report.txt', 'appeared between reservation and dispatch')
        dispatched = []
        with self.assertRaises(PermissionError):
            authority.dispatch_bound(permit, lambda frame: dispatched.append(frame))
        self.assertEqual(dispatched, [], 'the executor ran for an object that had changed')

    def test_a_creation_the_host_did_not_observe_does_not_migrate(self):
        """Unknown stays unknown: the handover needs the evidence to agree."""
        pending = self.objects.resolve('file', 'report.txt')
        self.write('report.txt', 'created')
        honest = self.observed('report.txt')
        for label, observation, digest in (
                ('no observation at all', None, honest['sha256']),
                ('no digest of what was written', honest, None),
                ('bytes this host did not write',
                 {'sha256': hashlib.sha256(b'other bytes').hexdigest(),
                  'inode': honest['inode']}, honest['sha256']),
                ('an inode nobody observed',
                 {'sha256': honest['sha256'],
                  'inode': [honest['inode'][0], honest['inode'][1] + 1]}, honest['sha256']),
        ):
            with self.subTest(case=label):
                self.assertIsNone(self.objects.consume_creation_receipt(
                    pending, observation, written_sha256=digest, request_id='request-1'),
                    'an unverified creation moved the reviewed identity')
                self.assertNotEqual(
                    self.objects.resolve('file', 'report.txt').resource_id,
                    pending.resource_id,
                    'the pending identity was handed to an object the host never observed')

    def test_authorized_creation_rebinds_once_without_resetting_uses(self):
        """A managed creation carries the reviewed id, exactly once.

        A host that authorises a write to a name which does not exist yet can
        only name its target by the pending identity of that name. The
        alternative to carrying it is to reissue the contract once the object
        exists, and ``update_contract`` resets every grant's use counter -- so an
        exhausted budget would be refunded by the act of creating the file. This
        test pins both halves: the id follows the name onto the object this host
        created and observed, and the counter is untouched.
        """
        from agentguard.core.authority import Grant, TaskContract

        pending = self.objects.resolve('file', 'brand-new.txt')
        # Two uses, so one spent use leaves the grant still matching and the
        # accounting visible.
        authority, source = self.authority_for(pending)
        request = self.write_request('brand-new.txt')
        self.assertEqual(authority.check(request, (source.source_id,)).state, 'allow')
        authority.reserve(request)
        self.assertEqual(authority._uses, [1])

        # The host's own executor writes the bytes, and the host's own
        # independent readback is what the handover consumes.
        self.write('brand-new.txt', 'created')
        observation = self.observed('brand-new.txt')
        migrated = self.objects.consume_creation_receipt(
            pending, observation, written_sha256=observation['sha256'],
            request_id=request.request_id)
        self.assertEqual(migrated, pending.resource_id)

        created = self.objects.resolve('file', 'brand-new.txt')
        self.assertEqual(created.resource_id, pending.resource_id,
                         'creating the object orphaned the id its grant was written against')
        with authority._lock:
            matched = authority._grant_indices(created, 'write')
        self.assertIsNotNone(matched, 'the grant no longer matches the created object')
        self.assertEqual(authority._uses, [1], 'the rebind changed the quota accounting')

        # What the host must not have to do instead: reissue the contract under
        # the new id. That call refunds the spent use, which is the defect.
        reissued = TaskContract('task', 'main', 'share a public summary', 'summary', 2,
                                (Grant('write', (created.resource_id,), ('summary',), ('team',),
                                       max_uses=2),))
        authority.update_contract(reissued)
        self.assertEqual(authority._uses, [0],
                         'this is why the id must be carried instead of reissued')

        # Exactly once: the receipt is consumed, so it cannot be spent again, and
        # a later object under the same name is a different object.
        self.assertIsNone(self.objects.consume_creation_receipt(
            pending, observation, written_sha256=observation['sha256'],
            request_id='request-2'),
            'the same creation receipt was consumed twice')
        (resource_path(self.root, 'brand-new.txt')).unlink()
        self.write('brand-new.txt', 'something else')
        replacement = self.objects.resolve('file', 'brand-new.txt')
        self.assertNotEqual(replacement.resource_id, pending.resource_id,
                            'the pending id was handed to a later, different object')

        # And the carried identity survives the process boundary.
        registry = self.restored()
        self.assertEqual(registry.resolve('file', 'brand-new.txt').resource_id,
                         replacement.resource_id)


if __name__ == '__main__':
    unittest.main()

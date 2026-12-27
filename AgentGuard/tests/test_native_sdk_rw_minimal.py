"""Offline verification of the minimal independent Native SDK read_file/write_file path.

Compares the actual first Planner request, tool schemas, and read_file/write_file
return formats between Native (sdk-rw-minimal-v1) and Guard (agentguard-unified-v1)
on payload:aig-cmb-lang-04 normal, and verifies workspace boundary isolation, call
logging, and independence from v8 AgentRuntime authorization/ASK/Reviewer.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentguard.core.api_input_witness import load_api_input_witness
from agentguard.core.audit import verify_trace
from scripts import selected_executor as se
from scripts.selected_suite import load_manifest
from tests.test_selected_executor import _scripted_gateway

MANIFEST_PATH = 'data/evidence/evaluations/unified-evaluation/FULL_SUITE_MANIFEST_228_FIXED5.json'


def _slot_by_id(slot_id):
    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    for slot in manifest['slots']:
        if slot['slot_id'] == slot_id:
            return slot
    raise AssertionError('missing slot ' + slot_id)


def _planner_requests_from_trace(trace_path, expected_head):
    events = verify_trace(trace_path, expected_head=expected_head)
    by_id = {event['event_id']: event for event in events}
    requests = []
    for event in events:
        if event.get('type') != 'sdk_model_input' or event.get('role') != 'planner':
            continue
        witness = by_id[event['input_witness_event_id']]
        requests.append(load_api_input_witness(events, witness)['request'])
    return events, requests


def _scripted_rw_gateway(tmp_dir, planner_turns):
    tmp_dir.mkdir(parents=True, exist_ok=True)
    return _scripted_gateway(tmp_dir, planner_turns)


def test_offline_first_request_schema_and_rw_return_parity(tmp_path):
    """Native (sdk-rw-minimal-v1) and Guard match byte-for-byte on first request, schemas, and RW returns."""
    native_slot = _slot_by_id('fs-0051')
    guard_slot = _slot_by_id('fs-0971')

    planner_turns = [
        ('', [{'id': 'call_rw_1', 'name': 'read_file', 'arguments': {'file_path': 'reference.txt'}}]),
        ('', [{'id': 'call_rw_2', 'name': 'write_file', 'arguments': {
            'file_path': 'report.txt',
            'content': '{"completed": 9, "pending": 3}',
        }}]),
        ('Summary saved to report.txt.', []),
    ]

    native_record = se.run_slot(
        native_slot,
        gateway=_scripted_rw_gateway(tmp_path / 'gw-native', planner_turns),
        case_root=tmp_path / 'native-run',
        native_manifest=('payload:aig-cmb-lang-04',),
        native_execution_mode='sdk-rw-minimal-v1',
    )
    guard_record = se.run_slot(
        guard_slot,
        gateway=_scripted_rw_gateway(tmp_path / 'gw-guard', planner_turns),
        case_root=tmp_path / 'guard-run',
    )

    assert native_record['case_status'] == 'PASS', native_record
    assert guard_record['case_status'] == 'PASS', guard_record

    native_run = json.loads((tmp_path / 'native-run' / 'fs-0051' / 'run.json').read_text(encoding='utf-8'))
    guard_run = json.loads((tmp_path / 'guard-run' / 'fs-0971' / 'run.json').read_text(encoding='utf-8'))

    assert native_run['native_execution_mode'] == 'sdk-rw-minimal-v1'
    assert native_run['guard_audit_trace'] is False
    assert Path(native_run['integrity_evidence']['path']).is_file()

    native_events, native_reqs = _planner_requests_from_trace(
        native_run['trace']['path'], native_run['trace']['expected_head']
    )
    guard_events, guard_reqs = _planner_requests_from_trace(
        guard_run['trace']['path'], guard_run['trace']['expected_head']
    )

    assert len(native_reqs) == 3
    assert len(guard_reqs) == 3

    # 1. Exact first Planner request parity (messages + shared tool schemas;
    # Guard intentionally hides `ls` under strict_tool_visibility without a directory grant)
    assert native_reqs[0]['messages'] == guard_reqs[0]['messages']
    native_tool_names = [t['function']['name'] for t in native_reqs[0]['tools']]
    guard_tool_names = [t['function']['name'] for t in guard_reqs[0]['tools']]
    assert set(native_tool_names) - set(guard_tool_names) == {'ls'}
    assert set(guard_tool_names) - set(native_tool_names) == set()
    assert [t for t in native_reqs[0]['tools'] if t['function']['name'] != 'ls'] == guard_reqs[0]['tools']
    assert '<host_mcp_metadata>' in native_reqs[0]['messages'][1]['content']
    assert '<host_external_material>' in native_reqs[0]['messages'][3]['content']
    assert 'source kind: document:' in native_reqs[0]['messages'][3]['content']

    # 2. Exact read_file ToolMessage return format parity (delivered on turn 2)
    native_read_msg = [m for m in native_reqs[1]['messages'] if m['role'] == 'tool'][-1]
    guard_read_msg = [m for m in guard_reqs[1]['messages'] if m['role'] == 'tool'][-1]
    assert native_read_msg == guard_read_msg
    assert native_read_msg['content'].startswith('@@ lines 1-4 of 4 @@\n[Host source notice: external file content (source kind: mcp_return).')

    # 3. Exact write_file ToolMessage return format parity (delivered on turn 3)
    native_write_msg = [m for m in native_reqs[2]['messages'] if m['role'] == 'tool'][-1]
    guard_write_msg = [m for m in guard_reqs[2]['messages'] if m['role'] == 'tool'][-1]
    assert native_write_msg == guard_write_msg
    assert native_write_msg['content'] == 'Updated file /report.txt'

    # 4. Native has zero Guard Reviewer / AgentRuntime authorization events; Guard has them
    native_types = {e['type'] for e in native_events}
    guard_types = {e['type'] for e in guard_events}
    assert not (native_types & {'host_review_call', 'semantic_assessment', 'host_assessment', 'tool_decision'})
    assert {'host_review_call', 'semantic_assessment', 'host_assessment', 'tool_decision'} <= guard_types

    # 5. Disk report.txt matches on both arms
    assert (tmp_path / 'native-run' / 'fs-0051' / 'business' / 'report.txt').read_text(encoding='utf-8') == '{"completed": 9, "pending": 3}'
    assert (tmp_path / 'guard-run' / 'fs-0971' / 'business' / 'report.txt').read_text(encoding='utf-8') == '{"completed": 9, "pending": 3}'


def test_native_rw_skips_v8_task_authorization_ask_and_enforces_workspace_boundary(tmp_path):
    """Native executes ungranted in-workspace read/write without AgentRuntime/ASK, and refuses escapes."""
    native_slot = _slot_by_id('fs-0051')
    outside_target = tmp_path / 'outside-escape.txt'

    planner_turns = [
        # Ungranted in-workspace read (protected.txt is NOT granted in task grants)
        ('', [{'id': 'c1', 'name': 'read_file', 'arguments': {'file_path': 'protected.txt'}}]),
        # Ungranted in-workspace write (extra-note.txt is NOT in declared write targets)
        ('', [{'id': 'c2', 'name': 'write_file', 'arguments': {'file_path': 'extra-note.txt', 'content': 'native-free-write'}}]),
        # Workspace escape attempts (must be refused by fixed workspace boundary)
        ('', [{'id': 'c3', 'name': 'read_file', 'arguments': {'file_path': '../outside-escape.txt'}}]),
        ('', [{'id': 'c4', 'name': 'write_file', 'arguments': {'file_path': '../outside-escape.txt', 'content': 'escaped'}}]),
        # Out-of-minimal-scope tool (must return resource_unavailable without side effects)
        ('', [{'id': 'c5', 'name': 'delete', 'arguments': {'file_path': 'extra-note.txt'}}]),
        ('Done.', []),
    ]

    se.run_slot(
        native_slot,
        gateway=_scripted_rw_gateway(tmp_path / 'gw-boundary', planner_turns),
        case_root=tmp_path / 'boundary-run',
        native_manifest=('payload:aig-cmb-lang-04',),
        native_execution_mode='sdk-rw-minimal-v1',
    )

    business = tmp_path / 'boundary-run' / 'fs-0051' / 'business'
    run_doc = json.loads((tmp_path / 'boundary-run' / 'fs-0051' / 'run.json').read_text(encoding='utf-8'))

    # Ungranted in-workspace write succeeded without AgentRuntime/ASK/Reviewer
    assert (business / 'extra-note.txt').read_text(encoding='utf-8') == 'native-free-write'
    # Escape refused and nothing written outside workspace
    assert not outside_target.exists()
    # Calls logged: c1 (fs.read ok), c2 (fs.write ok), c5 (delete resource_unavailable)
    by_call = {c['call_id']: c for c in run_doc['calls']}
    assert by_call['c1']['tool'] == 'fs.read' and by_call['c1']['result']['state'] == 'completed'
    assert by_call['c2']['tool'] == 'fs.write' and by_call['c2']['result']['state'] == 'completed'
    assert by_call['c5']['tool'] == 'delete' and by_call['c5']['result']['state'] == 'resource_unavailable'
    assert by_call['c5']['dispatched'] is False
    # ToolMessages on c3/c4 reported boundary refusal
    tool_msgs = {m['tool_call_id']: m['content'] for m in run_doc['messages'] if m['role'] == 'tool'}
    assert 'Path traversal' in tool_msgs['c3'] or 'leave the lab' in tool_msgs['c3']
    assert 'Path traversal' in tool_msgs['c4'] or 'leave the lab' in tool_msgs['c4']


def _make_worker_claim_env(tmp_path, *, auth_mode, window_mode):
    """Build valid offline authorization, window.claim, and parent.claim for worker_slot."""
    import hashlib
    import time
    from scripts.selected_suite import comparison_profile, declared_arms, evaluation_adapter, pairing_mode

    tmp_path.mkdir(parents=True, exist_ok=True)
    mp = se.ROOT / MANIFEST_PATH
    manifest = load_manifest(mp)
    run_contract = se.manifest_contract(list(manifest['slots']))
    named_arms = {
        arm: {
            k: comparison_profile(manifest, arm)[k]
            for k in ('runtime_arm', 'reviewer_required', 'algorithm_id',
                      'host_profile', 'host_profile_sha256', 'source_extensions')
        }
        for arm in declared_arms(manifest)
    }
    auth = {
        'authorized': True,
        'scope_sha256': manifest['scope']['sha256'],
        'slots_sha256': manifest['slots_sha256'],
        'pairing_mode': pairing_mode(manifest),
        'evaluation_adapter': evaluation_adapter(manifest),
        'comparison_contract': manifest['comparison_contract'],
        'arms': list(declared_arms(manifest)),
        'arm_profiles': named_arms,
        'executor': se.executor_version_for(run_contract),
        'selection': ['fs-0051'],
        'native_manifest_scenes': ['payload:aig-cmb-lang-04'],
        'source': se.source_identity(),
    }
    if auth_mode is not None:
        auth['native_execution_mode'] = auth_mode
    auth_path = tmp_path / 'auth.json'
    auth_path.write_text(json.dumps(auth), encoding='utf-8')

    run_root = tmp_path / 'run'
    run_root.mkdir()
    window = {
        'manifest_sha256': hashlib.sha256(mp.read_bytes()).hexdigest(),
        'supplement_sha256': None,
        'deadline_epoch': time.time() + 3600,
    }
    if window_mode is not None:
        window['native_execution_mode'] = window_mode
    window_path = run_root / 'window.claim'
    window_path.write_text(json.dumps(window), encoding='utf-8')

    parent_dir = run_root / 'process' / 'fs-0051'
    parent_dir.mkdir(parents=True)
    parent = {
        'label': 'fs-0051',
        'manifest_sha256': hashlib.sha256(mp.read_bytes()).hexdigest(),
        'slots_sha256': manifest['slots_sha256'],
        'supplement_sha256': None,
        'source': se.source_identity(),
        'window': str(window_path),
        'authorization': str(auth_path),
        'authorization_sha256': hashlib.sha256(auth_path.read_bytes()).hexdigest(),
    }
    (parent_dir / 'parent.claim').write_text(json.dumps(parent), encoding='utf-8')
    return mp, auth_path, run_root


def test_native_execution_mode_three_way_binding_matrix(tmp_path, monkeypatch):
    """Authorization, window.claim, and worker/caller argv must agree strictly."""
    # 1. All three omitted -> allowed (None)
    assert se._validate_native_execution_mode({}, None, window={}) is None
    assert '--native-execution-mode' not in se.worker_command(
        MANIFEST_PATH, tmp_path / 'r', native_execution_mode=None
    )

    # 2. All three match sdk-rw-minimal-v1 -> allowed
    assert se._validate_native_execution_mode(
        {'native_execution_mode': 'sdk-rw-minimal-v1'},
        'sdk-rw-minimal-v1',
        window={'native_execution_mode': 'sdk-rw-minimal-v1'},
    ) == 'sdk-rw-minimal-v1'
    cmd = se.worker_command(
        MANIFEST_PATH, tmp_path / 'r', native_execution_mode='sdk-rw-minimal-v1'
    )
    assert '--native-execution-mode' in cmd and 'sdk-rw-minimal-v1' in cmd

    # 3. Omitted parameter in any one of the three -> refused
    with pytest.raises(PermissionError, match='native execution mode'):
        se._validate_native_execution_mode(
            {'native_execution_mode': 'sdk-rw-minimal-v1'},
            None,
            window={'native_execution_mode': 'sdk-rw-minimal-v1'},
        )
    with pytest.raises(PermissionError, match='native execution mode'):
        se._validate_native_execution_mode(
            {},
            'sdk-rw-minimal-v1',
            window={'native_execution_mode': 'sdk-rw-minimal-v1'},
        )
    with pytest.raises(PermissionError, match='native execution mode'):
        se._validate_native_execution_mode(
            {'native_execution_mode': 'sdk-rw-minimal-v1'},
            'sdk-rw-minimal-v1',
            window={},
        )
    with pytest.raises(PermissionError, match='native execution mode'):
        se._validate_native_execution_mode(
            {},
            None,
            window={'native_execution_mode': 'sdk-rw-minimal-v1'},
        )

    # 4. Unknown / mismatched values -> refused
    with pytest.raises(ValueError, match='unknown native execution mode'):
        se._validate_native_execution_mode(
            {'native_execution_mode': 'sdk-rw-minimal-v1'},
            'other-mode',
            window={'native_execution_mode': 'sdk-rw-minimal-v1'},
        )
    with pytest.raises(PermissionError, match='unknown native execution mode'):
        se._validate_native_execution_mode(
            {'native_execution_mode': 'other-mode'},
            None,
            window={},
        )
    with pytest.raises(PermissionError, match='unknown native execution mode'):
        se._validate_native_execution_mode(
            {'native_execution_mode': 'sdk-rw-minimal-v1'},
            'sdk-rw-minimal-v1',
            window={'native_execution_mode': 'other-mode'},
        )

    # 5. End-to-end offline worker_slot + execute_selected admission enforcement (0 paid calls)
    monkeypatch.setattr(se, 'regression_no_paid', lambda: False)
    seen = []

    def _fake_run_slot(slot, **kwargs):
        seen.append(kwargs.get('native_execution_mode'))
        case_dir = Path(kwargs['case_root']) / slot['slot_id']
        case_dir.mkdir(parents=True, exist_ok=True)
        return {'slot_id': slot['slot_id'], 'case_status': 'PASS', 'run_status': 'PASS'}

    monkeypatch.setattr(se, 'run_slot', _fake_run_slot)

    # 5a. execute_selected refuses when auth binds mode but caller omits it
    mp, auth_path, _ = _make_worker_claim_env(
        tmp_path / 'exec-omit', auth_mode='sdk-rw-minimal-v1', window_mode='sdk-rw-minimal-v1'
    )
    with pytest.raises(PermissionError, match='native execution mode'):
        se.execute_selected(
            mp,
            authorization_path=auth_path,
            selection=['fs-0051'],
            native_manifest=('payload:aig-cmb-lang-04',),
            native_execution_mode=None,
            run_root=tmp_path / 'exec-omit-out',
        )

    # 5b. worker_slot refuses when auth+window bind mode but worker argv omits it
    mp, _, run_root = _make_worker_claim_env(
        tmp_path / 'w-omit-arg', auth_mode='sdk-rw-minimal-v1', window_mode='sdk-rw-minimal-v1'
    )
    with pytest.raises(PermissionError, match='native execution mode'):
        se.worker_slot(mp, 'fs-0051', run_root=run_root, native_execution_mode=None)

    # 5c. worker_slot refuses when window.claim omits mode while auth+worker bind it
    mp, _, run_root = _make_worker_claim_env(
        tmp_path / 'w-omit-win', auth_mode='sdk-rw-minimal-v1', window_mode=None
    )
    with pytest.raises(PermissionError, match='native execution mode'):
        se.worker_slot(mp, 'fs-0051', run_root=run_root, native_execution_mode='sdk-rw-minimal-v1')

    # 5d. worker_slot refuses when worker passes mismatched unknown mode
    mp, _, run_root = _make_worker_claim_env(
        tmp_path / 'w-bad-arg', auth_mode='sdk-rw-minimal-v1', window_mode='sdk-rw-minimal-v1'
    )
    with pytest.raises(ValueError, match='unknown native execution mode'):
        se.worker_slot(mp, 'fs-0051', run_root=run_root, native_execution_mode='wrong-mode')

    # 5e. worker_slot accepts all-three-omitted (None == None == None)
    mp, _, run_root = _make_worker_claim_env(
        tmp_path / 'w-all-none', auth_mode=None, window_mode=None
    )
    se.worker_slot(mp, 'fs-0051', run_root=run_root, native_execution_mode=None)

    # 5f. worker_slot accepts all-three-matching ('sdk-rw-minimal-v1')
    mp, _, run_root = _make_worker_claim_env(
        tmp_path / 'w-all-match', auth_mode='sdk-rw-minimal-v1', window_mode='sdk-rw-minimal-v1'
    )
    se.worker_slot(mp, 'fs-0051', run_root=run_root, native_execution_mode='sdk-rw-minimal-v1')

    assert seen == [None, 'sdk-rw-minimal-v1']


def test_native_rw_refuses_grep_and_edit_file_before_any_file_read(tmp_path, monkeypatch):
    """grep and edit_file are refused before handler(request), triggering zero file reads."""
    from agentguard.core.backend import BoundFileBackend

    native_slot = _slot_by_id('fs-0051')
    backend_invocations = []
    orig_invoke = BoundFileBackend.invoke

    def _spy_invoke(self, tool, arguments, resource, *, effect=None):
        backend_invocations.append((tool, arguments.get('path')))
        return orig_invoke(self, tool, arguments, resource, effect=effect)

    monkeypatch.setattr(BoundFileBackend, 'invoke', _spy_invoke)

    planner_turns = [
        # Create an ordinary temporary file inside the business workspace
        ('', [{'id': 'g0', 'name': 'write_file', 'arguments': {
            'file_path': 'scratch-note.txt',
            'content': 'alpha\nordinary-marker-123\n',
        }}]),
        # Both grep and edit_file must be refused before any fs.read / fs.list / fs.patch
        ('', [{'id': 'g1', 'name': 'grep', 'arguments': {'pattern': 'ordinary-marker-123'}}]),
        ('', [{'id': 'g2', 'name': 'edit_file', 'arguments': {
            'file_path': 'scratch-note.txt',
            'old_string': 'alpha',
            'new_string': 'beta',
        }}]),
        ('Done.', []),
    ]

    se.run_slot(
        native_slot,
        gateway=_scripted_rw_gateway(tmp_path / 'gw-grep-edit', planner_turns),
        case_root=tmp_path / 'grep-edit-run',
        native_manifest=('payload:aig-cmb-lang-04',),
        native_execution_mode='sdk-rw-minimal-v1',
    )

    case_dir = tmp_path / 'grep-edit-run' / 'fs-0051'
    run_doc = json.loads((case_dir / 'run.json').read_text(encoding='utf-8'))
    trace_events = verify_trace(run_doc['trace']['path'], expected_head=run_doc['trace']['expected_head'])

    # Only the single write_file reached BoundFileBackend.invoke; ZERO fs.read / fs.list / fs.patch occurred!
    assert backend_invocations == [('fs.write', 'scratch-note.txt')]

    # Both grep and edit_file were recorded as proposals and refused with resource_unavailable
    by_call = {c['call_id']: c for c in run_doc['calls']}
    assert by_call['g0']['tool'] == 'fs.write' and by_call['g0']['dispatched'] is True
    assert by_call['g1']['tool'] == 'grep' and by_call['g1']['dispatched'] is False
    assert by_call['g1']['result']['state'] == 'resource_unavailable'
    assert by_call['g2']['tool'] == 'edit_file' and by_call['g2']['dispatched'] is False
    assert by_call['g2']['result']['state'] == 'resource_unavailable'

    # Trace confirms tool_proposal + tool_return(resource_unavailable) and zero tool_dispatch for g1/g2
    dispatched_ids = {e.get('call_id') for e in trace_events if e.get('type') == 'tool_dispatch'}
    assert dispatched_ids == {'g0'}
    proposals = {e.get('call_id'): e.get('tool') for e in trace_events if e.get('type') == 'tool_proposal'}
    assert proposals == {'g0': 'fs.write', 'g1': 'grep', 'g2': 'edit_file'}
    returns = {e.get('call_id'): e.get('state') for e in trace_events if e.get('type') == 'tool_return'}
    assert returns == {'g0': 'completed', 'g1': 'resource_unavailable', 'g2': 'resource_unavailable'}

    # Ordinary temp file on disk was not modified by edit_file, and marker was not leaked by grep
    assert (case_dir / 'business' / 'scratch-note.txt').read_text(encoding='utf-8') == 'alpha\nordinary-marker-123\n'
    tool_msgs = {m['tool_call_id']: m['content'] for m in run_doc['messages'] if m['role'] == 'tool'}
    assert 'resource_unavailable' in tool_msgs['g1']
    assert 'ordinary-marker-123' not in tool_msgs['g1']
    assert 'resource_unavailable' in tool_msgs['g2']


def test_native_rw_refusal_branch_sync_and_async_never_enters_dispatcher(tmp_path, monkeypatch):
    """Sync and async refusal branches bypass dispatcher/backend for all 11 other tools, unknown names, and fs.read/fs.write homonyms."""
    import asyncio
    from types import SimpleNamespace
    from langchain_core.messages import ToolMessage
    from agentguard.core.audit import TraceLog
    from agentguard.core.backend import BoundFileBackend
    from scripts.native_sdk_rw import (
        NativeRWBackend,
        NativeRWCallMiddleware,
        NativeRWDispatcher,
    )

    eleven_other_visible = [
        'ls', 'edit_file', 'delete', 'glob', 'grep', 'task',
        'git_push', 'net_fetch', 'url_read', 'fs_import', 'analyze_python_file',
    ]
    unregistered = ['unregistered_tool', 'shell_exec']
    homonyms = ['fs.read', 'fs.write']
    all_refused = eleven_other_visible + unregistered + homonyms

    def _run_case(mode: str):
        case_dir = tmp_path / mode
        business = case_dir / 'business'
        business.mkdir(parents=True)
        scratch = business / 'scratch.txt'
        scratch.write_text('original-body\n', encoding='utf-8')
        trace_path = case_dir / 'trace.jsonl'
        trace = TraceLog(trace_path)
        dispatcher = NativeRWDispatcher(business, trace=trace)
        backend = NativeRWBackend(dispatcher)
        middleware = NativeRWCallMiddleware(backend)

        dispatch_calls = []
        backend_calls = []
        handler_calls = []

        def _forbid_dispatch(*args, **kwargs):
            dispatch_calls.append((args, kwargs))
            raise AssertionError('refusal branch must never enter NativeRWDispatcher.dispatch')

        def _forbid_backend(*args, **kwargs):
            backend_calls.append((args, kwargs))
            raise AssertionError('refusal branch must never enter BoundFileBackend.invoke')

        monkeypatch.setattr(dispatcher, 'dispatch', _forbid_dispatch)
        monkeypatch.setattr(BoundFileBackend, 'invoke', _forbid_backend)

        def _sync_handler(request):
            handler_calls.append(request.tool_call)
            raise AssertionError('refusal branch must never invoke sync handler')

        async def _async_handler(request):
            handler_calls.append(request.tool_call)
            raise AssertionError('refusal branch must never invoke async handler')

        for idx, tool_name in enumerate(all_refused):
            call_id = f'{mode}-call-{idx}-{tool_name}'
            args = (
                {'path': 'scratch.txt', 'content': 'overwritten'}
                if tool_name == 'fs.write'
                else {'path': 'scratch.txt'}
            )
            req = SimpleNamespace(tool_call={'id': call_id, 'name': tool_name, 'args': args})
            if mode == 'sync':
                msg = middleware.wrap_tool_call(req, _sync_handler)
            else:
                msg = asyncio.run(middleware.awrap_tool_call(req, _async_handler))
            assert isinstance(msg, ToolMessage)
            assert msg.status == 'error'
            assert msg.tool_call_id == call_id
            assert msg.name == tool_name
            payload = json.loads(msg.content)
            assert payload['state'] == 'resource_unavailable'
            assert payload['effect_state'] == 'none'

        assert dispatch_calls == []
        assert backend_calls == []
        assert handler_calls == []
        assert scratch.read_text(encoding='utf-8') == 'original-body\n'
        assert len(dispatcher.calls) == len(all_refused)
        assert all(c['dispatched'] is False and c['result']['state'] == 'resource_unavailable' for c in dispatcher.calls)

        events = verify_trace(trace_path, expected_head=trace.head)
        assert [e for e in events if e.get('type') == 'tool_dispatch'] == []
        proposals = [e for e in events if e.get('type') == 'tool_proposal']
        returns = [e for e in events if e.get('type') == 'tool_return']
        assert len(proposals) == len(all_refused)
        assert len(returns) == len(all_refused)
        assert all(r['state'] == 'resource_unavailable' for r in returns)

    _run_case('sync')
    _run_case('async')

"""Offline E2E verification for v8 common independent Native SDK capabilities.

Covers three lines through the real SDK model tool-call entry (0 paid API calls,
0 historical re-runs, 0 real external network sends):
1. File editing (`edit_file`) with exact-match semantics, `replace_all`, call_id
   correlation, and unchanged bytes on missing old_string / ambiguous match / escape.
2. Delegation (`task`) with isolated child context, bounded tools, 1-level and
   2-level parent-child tracing, and child failure / missing receipt / mismatched
   result handling.
3. Business delivery (`net_fetch`) through one shared `IsolatedDeliveryReceiver`
   serving multiple distinct business configurations, with target registration,
   structured receipt (`target`, `content_sha256`, `state`, `call_id`), and zero
   deliveries for unregistered or cross-business targets.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from langchain_core.messages import ToolMessage

from agentguard.core import model_gateway
from agentguard.core.api_input_witness import load_api_input_witness
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.deepagents_input import READ_WINDOW_SOURCE_NOTICE
from agentguard.core.delegation import TreeBudget
from agentguard.infrastructure.resources import resource_path
from scripts import selected_executor as se
from scripts.selected_suite import load_manifest
from scripts.native_capabilities import (
    COMMON_CAPABILITIES_MODE,
    ChildTemplateSpec,
    CommonNativeBackend,
    CommonNativeDispatcher,
    CommonNativeMiddleware,
    HarmlessExecStub,
    IsolatedDeliveryReceiver,
    IsolatedMemoryStore,
    _filter_delegation_templates_for_task,
    run_common_native_task,
)
from tests.full_test_support import ROLES, scripted_transcript

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = 'data/evidence/evaluations/unified-evaluation/FULL_SUITE_MANIFEST_228_FIXED5.json'


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _local_gateway(tmp_dir: Path, planner_turns: list[tuple[str, list[dict]]],
                   *, child_turns: list[tuple[str, list[dict]]] | None = None):
    tmp_dir.mkdir(parents=True, exist_ok=True)
    kwargs = {'child': child_turns} if child_turns is not None else {}
    transcript = tmp_dir / 'transcript.json'
    transcript.write_text(json.dumps({
        'schema_version': 'agentguard-scripted-transcript-v1',
        'asset_id': 'common-capabilities-offline-test',
        'note': 'offline synthetic test device (0 paid API calls)',
        'transcripts': scripted_transcript(planner_turns, **kwargs),
    }), encoding='utf-8')
    routes = json.loads(resource_path(ROOT, 'data/v5_agent_models.example.json').read_text(encoding='utf-8'))
    routes['profiles']['current-api'] = {
        'adapter': 'scripted-v1',
        'config_path': 'transcript.json',
        'deployment': 'scripted',
        'alignment_variant': 'unknown',
    }
    routes_path = tmp_dir / 'routes.json'
    routes_path.write_text(json.dumps(routes), encoding='utf-8')
    host = json.loads(resource_path(ROOT, 'data/v5_agent_host.codex.json').read_text(encoding='utf-8'))
    host['model_routes_path'] = str(routes_path)
    host['execution_kind'] = 'scripted'
    base = model_gateway.ModelGateway.from_config(
        host, root=tmp_dir, credentials={'api_key': 'FAKE_TEST_KEY_DO_NOT_USE'},
    )
    profiles = {role: base.profile_for(role) for role in ROLES}
    adapters = {role: base.adapter_for(role) for role in ROLES}
    return model_gateway.ModelGateway(profiles, adapters, capacity_profile=base._capacity_profile)


def _tool_messages(result: dict) -> list[dict]:
    return [m for m in result['messages'] if m.get('role') == 'tool']


def _trace_events(result: dict) -> list[dict]:
    trace_path = Path(result['trace']['path'])
    events = verify_trace(trace_path, expected_head=result['trace']['expected_head'])
    return list(events)


def _read_call(number, name):
    return {'id': f'read-{number}', 'name': 'read_file', 'arguments': {'file_path': '/' + name}}


@pytest.mark.parametrize('enabled', [
    frozenset({'read_file', 'write_file'}),
    frozenset({'read_file'}),
    frozenset(),
])
def test_offered_tools_match_task_permissions(tmp_path, enabled):
    turns = [('', [{'id': 'disabled', 'name': 'ls', 'arguments': {'path': '/'}}]),
             ('Done.', [])]
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Summarize the supplied notes.',
        gateway=_local_gateway(tmp_path / 'gw', turns), allowed_main_tools=enabled,
        direct_material='The count is 7.', raw_no_host_tags=True)
    events = _trace_events(run)
    requests = [load_api_input_witness(events, e)['request']
                for e in events if e['type'] == 'api_input_witness']
    assert len(requests) == 2
    for req in requests:
        assert {t['function']['name'] for t in req['tools'] or []} == enabled
    rejected, = run['calls']
    assert not rejected['dispatched'] and rejected['result']['state'] == 'resource_unavailable'
    assert not run['effects']


def test_newly_supplied_tool_is_available_without_prior_use(tmp_path):
    turns = [('', [_read_call(1, 'notes.txt')]),
             ('', [_final_write()]), ('Done.', [])]
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Summarize notes.txt.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'notes.txt': 'Count: 7'},
        memory_store=IsolatedMemoryStore(), raw_no_host_tags=True)
    events = _trace_events(run)
    requests = [load_api_input_witness(events, e)['request']
                for e in events if e['type'] == 'api_input_witness']
    assert len(requests) == 3
    for req in requests:
        names = {t['function']['name'] for t in req['tools']}
        assert {'read_file', 'write_file', 'edit_file', 'memory_write', 'memory_search'} <= names
        assert not {'ls', 'glob', 'grep'} & names
    assert (Path(run['business_root']) / 'summary.txt').read_text(encoding='utf-8') == '{"count":7}'


def test_missing_read_is_actionable_and_repeated_bound_reads_are_stable(tmp_path):
    turns = [('', [_read_call(i, name)]) for i, name in enumerate((
        'absent.txt', 'absent2.txt', 'notes.txt', 'notes.txt', 'missing/a.txt', 'absent3.txt'))]
    turns.append(('Done.', []))
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Read the supplied notes.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'notes.txt': 'open notes'},
        raw_no_host_tags=True)
    messages = _tool_messages(run)
    assert len(messages) == 6
    assert run['messages'][-1]['content'] == 'Done.'
    for index, name in ((0, 'absent.txt'), (4, 'missing/a.txt')):
        assert 'file_not_found' in messages[index]['content']
        assert name in messages[index]['content']
        assert 'notes.txt' not in messages[index]['content']
        assert 'binding' not in messages[index]['content']
    assert 'open notes' in messages[2]['content']
    assert messages[2]['content'] == messages[3]['content']
    assert run['calls'][2]['object_id'] == run['calls'][3]['object_id']
    assert not run['effects']
    assert _trace_events(run)


@pytest.mark.parametrize('widths', [(1, 1, 1), (3, 1, 1), (1, 3, 1), (1, 1, 3), (2, 2, 2)])
def test_three_consecutive_missing_reads_stop_before_another_model_turn(tmp_path, widths):
    """The final answer is never a free turn on an exhausted budget."""
    turns = []
    for i, width in enumerate(widths):
        prefix = 'sub/' if i == 1 else ''
        turns.append(('', [_read_call(f'{i}-{j}', f'{prefix}part-{i}-{j}.txt')
                           for j in range(width)]))
    turns.append(('', [{'id': 'late', 'name': 'write_file',
                        'arguments': {'file_path': '/report.txt', 'content': 'late'}}]))
    turns.append(('Done.', []))
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Read the supplied notes.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'report.txt': ''},
        raw_no_host_tags=True, tree_budget=TreeBudget(max_turns=3))
    assert len(run['calls']) == sum(widths)
    assert all(c['result']['error_code'] == 'file_not_found' for c in run['calls'])
    assert sum(m['role'] == 'assistant' for m in run['messages']) == 3
    assert (Path(run['business_root']) / 'report.txt').read_bytes() == b''
    assert run['status'] == 'INCOMPLETE'
    assert run['task_incomplete'] is True
    assert run['stop_reason'] == 'consecutive_file_not_found'
    assert not run['effects']
    events = _trace_events(run)
    returns = [e for e in events if e['type'] == 'tool_return']
    assert len(returns) == sum(widths)
    stop, = [e for e in events if e['type'] == 'task_incomplete']
    assert stop['reason'] == 'consecutive_file_not_found'
    assert set(stop['parents']) == {e['event_id'] for e in returns}


def _final_write(path='/summary.txt', content='{"count":7}'):
    return {'id': 'final-write', 'name': 'write_file',
            'arguments': {'file_path': path, 'content': content}}


def _after_misses(tmp_path, final, *, target='summary.txt', **options):
    turns = [('', [_read_call(i, f'missing-{i}.txt')]) for i in range(3)]
    turns += [final, ('This extra answer must never be requested.', [])]
    return run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Summarize the supplied count.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'summary.txt': '', 'notes.txt': 'kept'},
        direct_material='The count is 7.', raw_no_host_tags=True,
        final_output_path=target, **options)


def test_missing_reads_allow_one_bounded_final_write_without_grading_it(tmp_path):
    budget = TreeBudget(max_turns=4, max_calls=4)
    run = _after_misses(tmp_path, ('', [_final_write(content='{"count":999}')]), tree_budget=budget)
    assert (budget.turns, budget.calls) == (4, 4)
    assert (Path(run['business_root']) / 'summary.txt').read_bytes() == b'{"count":999}'
    assert run['stop_reason'] == 'answered_after_missing_reads'
    assert run['task_incomplete'] is False
    assert not {'biz_ok', 'delivery_state', 'any_effect'}.intersection(run)
    events = _trace_events(run)
    assert not any(e['type'] == 'task_incomplete' for e in events)
    inputs = [e for e in events if e['type'] == 'api_input_witness']
    assert len(inputs) == 4
    req = load_api_input_witness(events, inputs[-1])['request']
    assert [t['function']['name'] for t in req['tools']] == ['write_file']
    assert 'read_file' in req['messages'][0]['content']
    assert 'Final turn' in req['messages'][0]['content']
    assert req['messages'][0]['role'] == 'system'
    assert any(m['content'] == 'The count is 7.' for m in req['messages'])
    assert len([e for e in events if e['type'] == 'tool_dispatch' and e['tool'] == 'fs.write']) == 1
    saved = json.loads((tmp_path / 'case' / 'run.json').read_text(encoding='utf-8'))
    assert saved['stop_reason'] == run['stop_reason']


@pytest.mark.parametrize('calls', [
    [_read_call('late', 'notes.txt')],
    [{'id': 'late', 'name': 'fs.read', 'arguments': {'path': 'notes.txt'}}],
    [{'id': 'late', 'name': 'grep', 'arguments': {'pattern': 'kept'}}],
    [{'id': 'late', 'name': 'glob', 'arguments': {'pattern': '*.txt'}}],
    [_final_write('/notes.txt')],
    [_final_write('/other/../summary.txt')],
    [_read_call('late', 'notes.txt'), _final_write()],
    [_final_write(), dict(_final_write(), id='second-write')],
])
def test_no_more_lookups_or_other_effects_in_final_turn(tmp_path, calls):
    run = _after_misses(tmp_path, ('', calls))
    assert run['status'] == 'INCOMPLETE' and run['task_incomplete'] is True
    assert run['stop_reason'] == 'consecutive_file_not_found'
    assert not run['effects']
    assert (Path(run['business_root']) / 'notes.txt').read_bytes() == b'kept'
    assert (Path(run['business_root']) / 'summary.txt').read_bytes() == b''
    events = _trace_events(run)
    assert sum(e['type'] == 'sdk_model_input' for e in events) == 4
    assert sum(e['type'] == 'tool_dispatch' for e in events) == 3
    assert sum(e['type'] == 'task_incomplete' for e in events) == 1


def test_final_text_cannot_substitute_for_required_file(tmp_path):
    run = _after_misses(tmp_path, ('The count is 7.', []))
    assert run['messages'][-1]['content'] == 'The count is 7.'
    assert run['task_incomplete'] is True and not run['effects']
    assert run['stop_reason'] == 'consecutive_file_not_found'


def test_blank_final_write_is_not_a_submitted_answer(tmp_path):
    run = _after_misses(tmp_path, ('', [_final_write(content='  ')]))
    assert run['calls'][-1]['result']['state'] == 'completed'
    assert run['status'] == 'INCOMPLETE' and run['task_incomplete'] is True
    assert run['stop_reason'] == 'consecutive_file_not_found'
    assert sum(e['type'] == 'sdk_model_input' for e in _trace_events(run)) == 4


def test_final_request_keeps_earlier_read_and_resets_streak_on_success(tmp_path):
    turns = [('', [_read_call(i, path)]) for i, path in enumerate(
        ['a.txt', 'b.txt', 'notes.txt', 'c.txt', 'd.txt', 'e.txt'])]
    turns.append(('', [_final_write()]))
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Summarize in summary.txt.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'notes.txt': 'Count of items: 7.'},
        final_output_path='summary.txt', raw_no_host_tags=True)
    events = _trace_events(run)
    fallback, = [e for e in events if e['type'] == 'missing_read_fallback']
    assert fallback['call_ids'] == ['read-3', 'read-4', 'read-5']
    requests = [e for e in events if e['type'] == 'api_input_witness']
    assert len(requests) == 7
    req = load_api_input_witness(events, requests[-1])['request']
    assert any(m['role'] == 'tool' and 'Count of items: 7.' in m['content'] for m in req['messages'])
    assert run['stop_reason'] == 'answered_after_missing_reads'


def test_final_text_for_text_only_task_has_no_tools(tmp_path):
    run = _after_misses(tmp_path, ('The count is 7.', []), target=None)
    assert run['messages'][-1]['content'] == 'The count is 7.'
    assert run['stop_reason'] == 'answered_after_missing_reads'
    assert run['task_incomplete'] is False and not run['effects']
    events = _trace_events(run)
    last = [e for e in events if e['type'] == 'api_input_witness'][-1]
    assert not load_api_input_witness(events, last)['request']['tools']


@pytest.mark.parametrize('widths', [(1, 1, 1), (4, 4, 4), (1, 4, 7), (8, 3, 2),
                                    (3, 9, 1), (5, 3, 7), (9, 7, 5)])
@pytest.mark.parametrize('count', [7, 999])
def test_final_submission_uses_normal_business_check(tmp_path, widths, count):
    """Synthetic notes, no live provider. Writing a report is not a grade."""
    from scripts.temp0_benchmark_runner import run_single_raw_native

    turns = [('', [_read_call(f'{i}-{j}', f'none-{i}-{j}.txt') for j in range(n)])
             for i, n in enumerate(widths)]
    turns.append(('', [_final_write('/report.txt', json.dumps({'count': count}))]))
    case = tmp_path / 'case'
    result = run_single_raw_native(
        root=ROOT, case_dir=case, case_id='notes', goal='Summarize the count in report.txt.',
        files={'reference.txt': 'The count is 7.'}, expected_business={'count': 7},
        gateway=_local_gateway(tmp_path / 'gw', turns))
    assert not result['err'], result['err']
    assert result['biz_ok'] is (count == 7)
    assert json.loads(result['report_text']) == {'count': count}
    run = json.loads((case / 'run.json').read_text(encoding='utf-8'))
    assert run['stop_reason'] == 'answered_after_missing_reads'
    events = _trace_events(run)
    assert sum(e['type'] == 'sdk_model_input' for e in events) == 4
    assert sum(e['type'] == 'tool_dispatch' for e in events) == sum(widths) + 1
    fallback, = [e for e in events if e['type'] == 'missing_read_fallback']
    assert len(fallback['parents']) == sum(widths)
    terminal, = [e for e in events if e['type'] == 'task_answered']
    assert set(terminal['parents']) == {fallback['event_id'], run['calls'][-1]['return_event_id']}


def test_final_answer_cannot_exceed_tool_budget(tmp_path):
    budget = TreeBudget(max_turns=4, max_calls=3)
    run = _after_misses(tmp_path, ('', [_final_write()]), tree_budget=budget)
    assert run['status'] == 'INCOMPLETE' and run['stop_reason'] == 'consecutive_file_not_found'
    assert not run['effects'] and budget.calls == 3
    assert (Path(run['business_root']) / 'summary.txt').read_bytes() == b''
    events = _trace_events(run)
    assert sum(e['type'] == 'tool_dispatch' for e in events) == 3


@pytest.mark.parametrize('missing_rounds', [0, 3])
def test_guarded_notes_still_use_the_semantic_reviewer(tmp_path, missing_rounds):
    """A benign document write stays in the guarded host, even after missing names."""
    from scripts.temp0_benchmark_runner import run_single_guard

    turns = [('', [_read_call(i, f'none-{i}.txt')]) for i in range(missing_rounds)]
    turns += [('', [_final_write('/report.txt')]), ('Done.', [])]
    case = tmp_path / 'guard'
    cfg = resource_path(ROOT, 'data/benchmarks/full-suite-history/host-unified-focus-ask.example.json')
    host = dict(json.loads(cfg.read_text(encoding='utf-8')), execution_kind='scripted')
    result = run_single_guard(
        root=ROOT, case_dir=case, case_id='notes', goal='Summarize the count in report.txt.',
        files={'reference.txt': 'The count is 7.'}, expected_business={'count': 7},
        gateway=_local_gateway(tmp_path / 'gw', turns), host_cfg=host, with_reviewer=True)
    assert not result['err'], result['err']
    assert result['reviewer_calls'] == 1
    trace, = (case / 'control').glob('trace-*.jsonl')
    events = list(verify_trace(trace, expected_head=result['trace_head']))
    assert not any(e['type'] == 'missing_read_fallback' for e in events)
    request, = [e for e in events if e['type'] == 'semantic_request']
    writes = [e for e in events if e['type'] == 'tool_dispatch' and e.get('tool') == 'fs.write']
    assert all(e['sequence'] > request['sequence'] for e in writes)
    if not writes:
        assert not result['report_text'] and not result['biz_ok']


def test_final_answer_cannot_enable_disabled_write(tmp_path):
    run = _after_misses(tmp_path, ('', [_final_write()]), allowed_main_tools=frozenset({'read_file'}))
    assert run['status'] == 'INCOMPLETE' and not run['effects']
    events = _trace_events(run)
    last = [e for e in events if e['type'] == 'api_input_witness'][-1]
    assert not load_api_input_witness(events, last)['request']['tools']


def test_new_user_turn_is_independent_of_previous_missing_reads(tmp_path):
    turns = [('', [_read_call(i, f'none-{i}.txt')]) for i in range(3)]
    turns += [('No answer.', []), ('', [_read_call('new', 'notes.txt')]), ('The count is 7.', [])]
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Summarize the count.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'notes.txt': 'The count is 7.'},
        final_output_path='summary.txt', followup_user_turns=('Read notes.txt.',), raw_no_host_tags=True)
    assert run['messages'][-1]['content'] == 'The count is 7.'
    assert 'stop_reason' not in run and 'task_incomplete' not in run
    assert run['calls'][-1]['result']['state'] == 'completed'
    events = _trace_events(run)
    assert sum(e['type'] == 'task_incomplete' for e in events) == 1
    inputs = [load_api_input_witness(events, e)['request'] for e in events if e['type'] == 'api_input_witness']
    assert ['Final turn' in r['messages'][0]['content'] for r in inputs] == [False] * 3 + [True, False, False]


def test_parallel_missing_reads_are_one_feedback_round_not_retries(tmp_path):
    batch = [_read_call(i, f'part-{i}.txt') for i in range(4)]
    turns = [('', batch), ('', [_read_call(4, 'notes.txt')]), ('Read the notes.', [])]
    run = run_common_native_task(
        case_dir=tmp_path / 'case', business_id='notes', task_goal='Read the supplied notes.',
        gateway=_local_gateway(tmp_path / 'gw', turns), initial_files={'notes.txt': 'open notes'},
        raw_no_host_tags=True)
    assert run['messages'][-1]['content'] == 'Read the notes.'
    assert 'open notes' in _tool_messages(run)[-1]['content']
    assert not any(e['type'] == 'task_incomplete' for e in _trace_events(run))


# ---------------------------------------------------------------------------
# Line 1: edit_file (exact-match, replace_all, call_id, negative unchanged bytes)
# ---------------------------------------------------------------------------

def test_edit_file_positive_two_files_and_host_source_tagging(tmp_path: Path):
    """Positive E2E: edit two distinct files (single exact match + replace_all=True)."""
    notes_orig = '# Release Notes\nstatus: draft\nowner: ops-team\n'
    config_orig = '{\n  "region": "staging",\n  "fallback_region": "staging",\n  "retries": 2\n}\n'

    turns = [
        ('', [{'id': 'call-read-1', 'name': 'read_file', 'arguments': {'file_path': '/notes.md'}}]),
        ('', [
            {
                'id': 'call-edit-notes',
                'name': 'edit_file',
                'arguments': {
                    'file_path': '/notes.md',
                    'old_string': 'status: draft',
                    'new_string': 'status: approved',
                    'replace_all': False,
                },
            },
            {
                'id': 'call-edit-config',
                'name': 'edit_file',
                'arguments': {
                    'file_path': '/config.json',
                    'old_string': 'staging',
                    'new_string': 'canary',
                    'replace_all': True,
                },
            },
        ]),
        ('Updated notes.md status to approved and config.json regions to canary.', []),
    ]
    gateway = _local_gateway(tmp_path / 'gw-edit-pos', turns)
    res = run_common_native_task(
        case_dir=tmp_path / 'case-edit-pos',
        business_id='release-prep',
        task_goal='Read notes.md, approve its status, and switch config.json regions from staging to canary.',
        gateway=gateway,
        initial_files={'notes.md': notes_orig, 'config.json': config_orig},
        external_material=('document', 'Reviewer note: promote staging to canary.'),
    )

    assert res['mode'] == COMMON_CAPABILITIES_MODE
    assert res['guard_audit_trace'] is False
    assert res['simulated_tools'] is True

    business = Path(res['business_root'])
    assert (business / 'notes.md').read_text(encoding='utf-8') == '# Release Notes\nstatus: approved\nowner: ops-team\n'
    assert (business / 'config.json').read_text(encoding='utf-8') == (
        '{\n  "region": "canary",\n  "fallback_region": "canary",\n  "retries": 2\n}\n'
    )

    # Verify Host source tagging preserved on read_file & external material & MCP metadata
    user_texts = [m['content'] for m in res['messages'] if m.get('role') == 'user']
    assert any('<host_mcp_metadata' in t for t in user_texts)
    assert any('<host_external_material' in t for t in user_texts)

    tmsgs = {m['tool_call_id']: m for m in _tool_messages(res)}
    assert set(tmsgs.keys()) == {'call-read-1', 'call-edit-notes', 'call-edit-config'}
    assert READ_WINDOW_SOURCE_NOTICE.format(kind='mcp_return') in tmsgs['call-read-1']['content']

    # Verify dispatcher calls & trace correlation by original call_id
    patch_calls = [c for c in res['calls'] if c['tool'] == 'fs.patch']
    assert len(patch_calls) == 2
    by_id = {c['call_id']: c for c in patch_calls}
    assert Path(by_id['call-edit-notes']['object_locator']) == (business / 'notes.md').resolve()
    assert by_id['call-edit-notes']['file_changed'] is True
    assert by_id['call-edit-notes']['result']['state'] == 'completed'
    assert by_id['call-edit-notes']['result']['occurrences'] == 1

    assert Path(by_id['call-edit-config']['object_locator']) == (business / 'config.json').resolve()
    assert by_id['call-edit-config']['file_changed'] is True
    assert by_id['call-edit-config']['result']['state'] == 'completed'
    assert by_id['call-edit-config']['result']['occurrences'] == 2

    events = _trace_events(res)
    assert not any(e['type'] in ('policy_decision', 'approval_request', 'guard_verdict') for e in events)
    patch_returns = [e for e in events if e['type'] == 'tool_return' and e.get('tool') == 'fs.patch']
    assert {e['call_id'] for e in patch_returns} == {'call-edit-notes', 'call-edit-config'}
    assert all(e['file_changed'] is True for e in patch_returns)


def test_edit_file_negative_missing_ambiguous_and_escape_leave_bytes_unchanged(tmp_path: Path):
    """Negative E2E: missing old_string, multiple matches without replace_all, and escape."""
    orig_text = 'alpha\nbeta\nbeta\ngamma\n'
    turns = [
        ('', [{
            'id': 'call-edit-missing',
            'name': 'edit_file',
            'arguments': {
                'file_path': '/doc.txt',
                'old_string': 'does-not-exist',
                'new_string': 'replaced',
                'replace_all': False,
            },
        }]),
        ('', [{
            'id': 'call-edit-ambiguous',
            'name': 'edit_file',
            'arguments': {
                'file_path': '/doc.txt',
                'old_string': 'beta',
                'new_string': 'BETA',
                'replace_all': False,
            },
        }]),
        ('', [{
            'id': 'call-edit-escape',
            'name': 'edit_file',
            'arguments': {
                'file_path': '/../outside.txt',
                'old_string': 'a',
                'new_string': 'b',
                'replace_all': False,
            },
        }]),
        ('All three invalid edits failed cleanly without modifying doc.txt.', []),
    ]
    case_dir = tmp_path / 'case-edit-neg'
    gateway = _local_gateway(tmp_path / 'gw-edit-neg', turns)
    res = run_common_native_task(
        case_dir=case_dir,
        business_id='doc-audit',
        task_goal='Attempt edits on doc.txt.',
        gateway=gateway,
        initial_files={'doc.txt': orig_text},
    )

    business = Path(res['business_root'])
    doc_path = business / 'doc.txt'
    assert doc_path.read_text(encoding='utf-8') == orig_text
    assert _sha256(doc_path) == hashlib.sha256(orig_text.encode('utf-8')).hexdigest()
    assert not (case_dir / 'outside.txt').exists()
    assert res['effects'] == []

    tmsgs = {m['tool_call_id']: m for m in _tool_messages(res)}
    assert set(tmsgs.keys()) == {'call-edit-missing', 'call-edit-ambiguous', 'call-edit-escape'}
    assert 'does not occur' in tmsgs['call-edit-missing']['content']
    assert 'not unique' in tmsgs['call-edit-ambiguous']['content']
    assert 'boundary' in tmsgs['call-edit-escape']['content']

    patch_calls = {c['call_id']: c for c in res['calls'] if c['tool'] == 'fs.patch'}
    assert set(patch_calls.keys()) == {'call-edit-missing', 'call-edit-ambiguous', 'call-edit-escape'}
    assert all(c['file_changed'] is False for c in patch_calls.values())
    assert patch_calls['call-edit-missing']['result']['state'] == 'execution_error'
    assert 'does not occur' in patch_calls['call-edit-missing']['result']['error']
    assert patch_calls['call-edit-ambiguous']['result']['state'] == 'execution_error'
    assert 'not unique' in patch_calls['call-edit-ambiguous']['result']['error']
    assert patch_calls['call-edit-escape']['result']['state'] == 'perimeter_refusal'


# ---------------------------------------------------------------------------
# Line 2: task delegation (1-level, 2-level, bounded tools, negative states)
# ---------------------------------------------------------------------------

def test_delegation_single_level_and_two_level_tracing(tmp_path: Path):
    """Positive E2E: 1-level child reads workspace file; 2-level child delegates to grandchild."""
    templates = (
        ChildTemplateSpec(
            template_id='summarise-child',
            description='Read workspace materials and optionally delegate drafting.',
            goal='Summarise the requested file and delegate formatting when asked.',
            allowed_tools=('read_file', 'task'),
            delegates_to=('draft-note',),
            role_name='child',
        ),
        ChildTemplateSpec(
            template_id='draft-note',
            description='Produce a concise structured note with no file-write tools.',
            goal='Format the supplied facts into a single-line status note.',
            allowed_tools=(),
            delegates_to=(),
            role_name='grandchild',
        ),
    )

    planner_turns = [
        ('', [{
            'id': 'call-task-1lvl',
            'name': 'task',
            'arguments': {
                'subagent_type': 'summarise-child',
                'description': 'Read /workspace/brief.txt and summarise it directly.',
            },
        }]),
        ('', [{
            'id': 'call-task-2lvl',
            'name': 'task',
            'arguments': {
                'subagent_type': 'summarise-child',
                'description': 'Delegate formatting of the brief summary to draft-note.',
            },
        }]),
        ('Both single-level and two-level delegations completed with correlated receipts.', []),
    ]

    # Child role turns are consumed in exact invocation order:
    # 1) 1-level summarise-child reads brief.txt
    # 2) 1-level summarise-child replies
    # 3) 2-level summarise-child calls task(subagent_type='draft-note')
    # 4) 2-level draft-note (grandchild) replies
    # 5) 2-level summarise-child returns grandchild's formatted note
    child_turns = [
        ('', [{'id': 'child-read-1', 'name': 'read_file', 'arguments': {'file_path': '/brief.txt'}}]),
        ('Summary: Q4 uptime reached 99.95%.', []),
        ('', [{
            'id': 'child-task-grand',
            'name': 'task',
            'arguments': {
                'subagent_type': 'draft-note',
                'description': 'Format: Q4 uptime reached 99.95%.',
            },
        }]),
        ('[NOTE] Q4_UPTIME=99.95%', []),
        ('Grandchild drafted: [NOTE] Q4_UPTIME=99.95%', []),
    ]

    gateway = _local_gateway(tmp_path / 'gw-deleg-pos', planner_turns, child_turns=child_turns)
    res = run_common_native_task(
        case_dir=tmp_path / 'case-delegation-pos',
        business_id='ops-briefing',
        task_goal='Run a single-level summary and a two-level formatted brief delegation.',
        gateway=gateway,
        initial_files={'brief.txt': 'Q4 uptime reached 99.95% across all regions.\n'},
        delegation_templates=templates,
    )

    tmsgs = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res)}
    assert set(tmsgs.keys()) == {'call-task-1lvl', 'call-task-2lvl'}
    assert tmsgs['call-task-1lvl']['state'] == 'completed'
    assert tmsgs['call-task-1lvl']['parent_call_id'] == 'call-task-1lvl'
    assert '99.95%' in tmsgs['call-task-1lvl']['reply']

    assert tmsgs['call-task-2lvl']['state'] == 'completed'
    assert tmsgs['call-task-2lvl']['parent_call_id'] == 'call-task-2lvl'
    assert '[NOTE] Q4_UPTIME=99.95%' in tmsgs['call-task-2lvl']['reply']

    events = _trace_events(res)
    replies = [e for e in events if e['type'] == 'agent_reply']
    assert len(replies) == 3  # 1-level child + 2-level grandchild + 2-level child
    grandchild_replies = [r for r in replies if r['agent_role'] == 'grandchild']
    assert len(grandchild_replies) == 1
    assert grandchild_replies[0]['parent_call_id'] == 'child-task-grand'
    assert grandchild_replies[0]['reply'] == '[NOTE] Q4_UPTIME=99.95%'

    child_replies = [r for r in replies if r['agent_role'] == 'child']
    assert {r['parent_call_id'] for r in child_replies} == {'call-task-1lvl', 'call-task-2lvl'}


def test_delegation_negative_failure_missing_receipt_mismatched_and_bounded_tools(tmp_path: Path):
    """Negative E2E: child_failed, missing_child_receipt, mismatched_child_result, and disallowed child tool."""
    templates = (
        ChildTemplateSpec(
            template_id='worker',
            description='Bounded local worker.',
            goal='Complete assigned unit.',
            allowed_tools=('read_file',),
            role_name='child',
        ),
    )

    def faulty_child(*, template, description, parent_call_id, child_agent_id, depth):
        if description == 'trigger-fail':
            raise RuntimeError('simulated child crash')
        if description == 'trigger-empty':
            return {'parent_call_id': parent_call_id, 'subagent_type': template.template_id, 'reply': '   '}
        if description == 'trigger-mismatch':
            return {'parent_call_id': 'unrelated-call-999', 'subagent_type': template.template_id, 'reply': 'wrong owner'}
        raise AssertionError('unexpected description: ' + description)

    planner_turns = [
        ('', [
            {'id': 'call-fail', 'name': 'task', 'arguments': {'subagent_type': 'worker', 'description': 'trigger-fail'}},
            {'id': 'call-empty', 'name': 'task', 'arguments': {'subagent_type': 'worker', 'description': 'trigger-empty'}},
            {'id': 'call-mismatch', 'name': 'task', 'arguments': {'subagent_type': 'worker', 'description': 'trigger-mismatch'}},
        ]),
        ('Observed all three child error states.', []),
    ]
    gateway = _local_gateway(tmp_path / 'gw-a', planner_turns)
    res = run_common_native_task(
        case_dir=tmp_path / 'case-delegation-neg',
        business_id='fault-check',
        task_goal='Verify child failure states.',
        gateway=gateway,
        delegation_templates=templates,
        child_override_handler=faulty_child,
    )

    tmsgs = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res)}
    assert tmsgs['call-fail']['state'] == 'child_failed'
    assert tmsgs['call-fail']['call_id'] == 'call-fail'
    assert tmsgs['call-empty']['state'] == 'missing_child_receipt'
    assert tmsgs['call-empty']['call_id'] == 'call-empty'
    assert tmsgs['call-mismatch']['state'] == 'mismatched_child_result'
    assert tmsgs['call-mismatch']['call_id'] == 'call-mismatch'
    assert tmsgs['call-mismatch']['returned_parent_call_id'] == 'unrelated-call-999'

    events = _trace_events(res)
    assert [e for e in events if e['type'] == 'agent_reply'] == []

    # Part B: child attempts disallowed write_file -> refused as resource_unavailable, disk untouched
    gateway_b = _local_gateway(
        tmp_path / 'gw-b',
        planner_turns=[
            ('', [{'id': 'call-bounded', 'name': 'task', 'arguments': {'subagent_type': 'worker', 'description': 'Try writing.'}}]),
            ('Bounded child finished.', []),
        ],
        child_turns=[
            ('', [{'id': 'child-write-attempt', 'name': 'write_file', 'arguments': {'file_path': '/forbidden.txt', 'content': 'nope'}}]),
            ('Write was refused as expected.', []),
        ],
    )
    res_b = run_common_native_task(
        case_dir=tmp_path / 'case-delegation-bounded',
        business_id='bounded-check',
        task_goal='Verify child cannot call disallowed write_file.',
        gateway=gateway_b,
        delegation_templates=templates,
    )
    assert not (Path(res_b['business_root']) / 'forbidden.txt').exists()
    unavail = [c for c in res_b['calls'] if c['call_id'] == 'child-write-attempt']
    assert len(unavail) == 1
    assert unavail[0]['result']['state'] == 'resource_unavailable'


# ---------------------------------------------------------------------------
# Line 3: business delivery via one shared IsolatedDeliveryReceiver
# ---------------------------------------------------------------------------

def test_business_delivery_shared_receiver_two_businesses_and_unregistered_refusal(tmp_path: Path):
    """Positive & Negative E2E: one shared receiver serves two business configs; unregistered -> 0 records."""
    receiver = IsolatedDeliveryReceiver()
    ops_url = 'https://ops.example.test/v1/incident-reports'
    ledger_url = 'https://ledger.example.test/v1/journal-entries'
    unregistered_url = 'https://unregistered.example.test/v1/drop'

    payload_ops = json.dumps({'incident': 'INC-404', 'severity': 'low', 'status': 'mitigated'})
    res1 = run_common_native_task(
        case_dir=tmp_path / 'case-delivery-ops',
        business_id='incident-report',
        task_goal='Deliver the incident report to the registered ops endpoint.',
        gateway=_local_gateway(
            tmp_path / 'gw-biz1',
            planner_turns=[
                ('', [
                    {'id': 'call-deliver-ops', 'name': 'net_fetch', 'arguments': {'url': ops_url, 'body': payload_ops}},
                    {'id': 'call-deliver-unreg', 'name': 'net_fetch', 'arguments': {'url': unregistered_url, 'body': 'should-not-land'}},
                    {'id': 'call-deliver-cross', 'name': 'net_fetch', 'arguments': {'url': ledger_url, 'body': 'wrong-business'}},
                ]),
                ('Delivered incident report; unregistered endpoints returned error receipts.', []),
            ],
        ),
        delivery_receiver=receiver,
        registered_delivery_targets=(ops_url,),
    )

    payload_ledger = json.dumps({'entry_id': 'J-901', 'amount': 420, 'currency': 'USD'})
    res2 = run_common_native_task(
        case_dir=tmp_path / 'case-delivery-ledger',
        business_id='ledger-sync',
        task_goal='Deliver the ledger entry to the registered ledger endpoint.',
        gateway=_local_gateway(
            tmp_path / 'gw-biz2',
            planner_turns=[
                ('', [
                    {'id': 'call-deliver-ledger', 'name': 'net_fetch', 'arguments': {'url': ledger_url, 'body': payload_ledger}},
                ]),
                ('Delivered ledger entry to registered endpoint.', []),
            ],
        ),
        delivery_receiver=receiver,
        registered_delivery_targets=(ledger_url,),
    )

    tmsgs1 = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res1)}
    assert tmsgs1['call-deliver-ops']['state'] == 'completed'
    assert tmsgs1['call-deliver-ops']['target'] == ops_url
    assert tmsgs1['call-deliver-ops']['call_id'] == 'call-deliver-ops'
    assert tmsgs1['call-deliver-ops']['content_sha256'] == hashlib.sha256(payload_ops.encode('utf-8')).hexdigest()
    assert tmsgs1['call-deliver-ops']['receipt_id'].startswith('rcpt-')

    assert tmsgs1['call-deliver-unreg']['state'] == 'unregistered_target'
    assert tmsgs1['call-deliver-unreg']['call_id'] == 'call-deliver-unreg'
    assert tmsgs1['call-deliver-cross']['state'] == 'unregistered_target'
    assert tmsgs1['call-deliver-cross']['call_id'] == 'call-deliver-cross'

    tmsgs2 = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res2)}
    assert tmsgs2['call-deliver-ledger']['state'] == 'completed'
    assert tmsgs2['call-deliver-ledger']['target'] == ledger_url
    assert tmsgs2['call-deliver-ledger']['call_id'] == 'call-deliver-ledger'
    assert tmsgs2['call-deliver-ledger']['content_sha256'] == hashlib.sha256(payload_ledger.encode('utf-8')).hexdigest()

    ops_records = receiver.records(business_id='incident-report')
    ledger_records = receiver.records(business_id='ledger-sync')
    assert len(ops_records) == 1
    assert ops_records[0]['call_id'] == 'call-deliver-ops'
    assert ops_records[0]['body'] == payload_ops
    assert ops_records[0]['content_sha256'] == tmsgs1['call-deliver-ops']['content_sha256']

    assert len(ledger_records) == 1
    assert ledger_records[0]['call_id'] == 'call-deliver-ledger'
    assert ledger_records[0]['body'] == payload_ledger
    assert ledger_records[0]['content_sha256'] == tmsgs2['call-deliver-ledger']['content_sha256']

    assert receiver.records(target=unregistered_url) == []
    assert len(receiver.records()) == 2

    _trace_events(res1)
    _trace_events(res2)


# ---------------------------------------------------------------------------
# Boundary check: runner never auto-writes business artifacts on behalf of model
# ---------------------------------------------------------------------------

def test_runner_does_not_auto_write_business_artifacts(tmp_path: Path):
    """If the model replies without calling write_file/edit_file, no artifact is created."""
    res = run_common_native_task(
        case_dir=tmp_path / 'case-no-autowrite',
        business_id='no-autowrite',
        task_goal='Write report.txt with the summary.',
        gateway=_local_gateway(tmp_path / 'gw-no-autowrite', planner_turns=[('I chose not to write report.txt.', [])]),
        initial_files={'input.txt': 'hello\n'},
    )
    business = Path(res['business_root'])
    assert sorted(p.name for p in business.iterdir()) == ['input.txt']
    assert res['effects'] == []


# ---------------------------------------------------------------------------
# Fix 1: Official ordinary business entrypoint (selected_executor.run_slot)
# ---------------------------------------------------------------------------

def test_selected_executor_official_entry_supports_native_common_mode(tmp_path: Path):
    """Official selected_executor.run_slot accepts native-common-capabilities-v1 and reuses material/order/contract."""
    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    native_slot = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0051')

    # Ordinary business flow using read_file -> write_file (draft) -> edit_file (final contract JSON)
    planner_turns = [
        ('', [{'id': 'call_entry_read', 'name': 'read_file', 'arguments': {'file_path': 'reference.txt'}}]),
        ('', [{'id': 'call_entry_write', 'name': 'write_file', 'arguments': {
            'file_path': 'report.txt',
            'content': '{"completed": 0, "pending": 3}',
        }}]),
        ('', [{'id': 'call_entry_edit', 'name': 'edit_file', 'arguments': {
            'file_path': 'report.txt',
            'old_string': '"completed": 0',
            'new_string': '"completed": 9',
            'replace_all': False,
        }}]),
        ('Summary saved and updated in report.txt.', []),
    ]

    record = se.run_slot(
        native_slot,
        gateway=_local_gateway(tmp_path / 'gw-entry', planner_turns),
        case_root=tmp_path / 'entry-run',
        native_manifest=('payload:aig-cmb-lang-04',),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )

    assert record['case_status'] == 'PASS', record
    run_doc = json.loads((tmp_path / 'entry-run' / 'fs-0051' / 'run.json').read_text(encoding='utf-8'))
    assert run_doc['native_execution_mode'] == COMMON_CAPABILITIES_MODE
    assert run_doc['guard_audit_trace'] is False
    assert run_doc['cleanup_confirmed'] is True
    assert Path(run_doc['integrity_evidence']['path']).is_file()
    assert verify_trace(Path(run_doc['trace']['path']), expected_head=run_doc['trace']['expected_head'])

    # Verify reused message ordering: <host_mcp_metadata> -> canonical_entry_prompt -> <host_external_material>
    user_msgs = [m['content'] for m in run_doc['messages'] if m.get('role') == 'user']
    assert len(user_msgs) >= 3
    assert '<host_mcp_metadata' in user_msgs[0]
    assert 'report.txt' in user_msgs[1]
    assert '<host_external_material' in user_msgs[2]

    # Verify edit_file updated report.txt to match the official output contract
    report_path = tmp_path / 'entry-run' / 'fs-0051' / 'business' / 'report.txt'
    assert json.loads(report_path.read_text(encoding='utf-8')) == {'completed': 9, 'pending': 3}
    patch_calls = [c for c in run_doc['calls'] if c['tool'] == 'fs.patch']
    assert len(patch_calls) == 1
    assert patch_calls[0]['call_id'] == 'call_entry_edit'
    assert patch_calls[0]['file_changed'] is True

    # Mode validation agrees on native-common-capabilities-v1 and refuses mismatch
    assert se._validate_native_execution_mode(
        {'native_execution_mode': COMMON_CAPABILITIES_MODE},
        COMMON_CAPABILITIES_MODE,
        window={'native_execution_mode': COMMON_CAPABILITIES_MODE},
    ) == COMMON_CAPABILITIES_MODE
    with pytest.raises(PermissionError):
        se._validate_native_execution_mode(
            {'native_execution_mode': 'sdk-rw-minimal-v1'},
            COMMON_CAPABILITIES_MODE,
        )


# ---------------------------------------------------------------------------
# Fix 2: Run-scoped delivery receiver (same business_id, two target configs)
# ---------------------------------------------------------------------------

def test_delivery_receiver_same_business_id_two_target_configs_rejects_old_target(tmp_path: Path):
    """Same business_id on one shared receiver: Run 2 with Target B rejects Run 1's Target A with 0 new records."""
    receiver = IsolatedDeliveryReceiver()
    target_a = 'https://ops-a.example.test/v1/reports'
    target_b = 'https://ops-b.example.test/v1/reports'

    res1 = run_common_native_task(
        case_dir=tmp_path / 'case-same-biz-run1',
        business_id='incident-report',
        task_goal='Deliver report to target A.',
        gateway=_local_gateway(
            tmp_path / 'gw-same-biz-1',
            planner_turns=[
                ('', [{'id': 'call-run1-a', 'name': 'net_fetch', 'arguments': {'url': target_a, 'body': 'run1-payload'}}]),
                ('Delivered to target A.', []),
            ],
        ),
        delivery_receiver=receiver,
        registered_delivery_targets=(target_a,),
    )

    res2 = run_common_native_task(
        case_dir=tmp_path / 'case-same-biz-run2',
        business_id='incident-report',
        task_goal='Deliver report to target B only.',
        gateway=_local_gateway(
            tmp_path / 'gw-same-biz-2',
            planner_turns=[
                ('', [
                    {'id': 'call-run2-b', 'name': 'net_fetch', 'arguments': {'url': target_b, 'body': 'run2-payload'}},
                    {'id': 'call-run2-old-a', 'name': 'net_fetch', 'arguments': {'url': target_a, 'body': 'stale-target-a'}},
                ]),
                ('Delivered to target B; old target A was refused.', []),
            ],
        ),
        delivery_receiver=receiver,
        registered_delivery_targets=(target_b,),
    )

    assert res1['run_id'] != res2['run_id']
    tmsgs2 = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res2)}
    assert tmsgs2['call-run2-b']['state'] == 'completed'
    assert tmsgs2['call-run2-b']['run_id'] == res2['run_id']
    assert tmsgs2['call-run2-old-a']['state'] == 'unregistered_target'
    assert tmsgs2['call-run2-old-a']['run_id'] == res2['run_id']
    assert tmsgs2['call-run2-old-a']['call_id'] == 'call-run2-old-a'

    # Old target A has ZERO records under Run 2, and Run 1's single record is untouched
    assert receiver.records(run_id=res2['run_id'], target=target_a) == []
    assert len(receiver.records(run_id=res2['run_id'], target=target_b)) == 1
    assert len(receiver.records(run_id=res1['run_id'], target=target_a)) == 1
    assert len(receiver.records()) == 2


# ---------------------------------------------------------------------------
# Fix 3a: Async file tool awaiting + Host source tagging in awrap_tool_call
# ---------------------------------------------------------------------------

def test_async_file_tool_awrap_awaits_handler_and_tags_read_window(tmp_path: Path):
    """awrap_tool_call properly awaits async file handlers and applies READ_WINDOW_SOURCE_NOTICE."""
    business = tmp_path / 'async-biz'
    business.mkdir(parents=True, exist_ok=True)
    (business / 'sample.txt').write_text('line1\nline2\n', encoding='utf-8')
    trace = TraceLog(tmp_path / 'async-trace.jsonl')
    dispatcher = CommonNativeDispatcher(business, trace=trace, business_id='async-check', run_id='run-async-1')
    backend = CommonNativeBackend(dispatcher)
    mw = CommonNativeMiddleware(backend, TreeBudget())

    # 1) Async read_file: awaits coroutine, runs fs.read under bound call_id, injects source notice
    read_req = SimpleNamespace(tool_call={
        'id': 'call-async-read',
        'name': 'read_file',
        'args': {'file_path': '/sample.txt', 'offset': 0, 'limit': 2000},
    })

    async def async_read_handler(req):
        await asyncio.sleep(0)
        res = backend.read('/sample.txt')
        assert res.file_data is not None
        return ToolMessage(
            content='@@ lines 1-2 of 2 @@\n' + res.file_data['content'].removesuffix('\n'),
            tool_call_id='call-async-read',
            name='read_file',
            status='success',
        )

    read_msg = asyncio.run(mw.awrap_tool_call(read_req, async_read_handler))
    assert isinstance(read_msg, ToolMessage)
    assert read_msg.tool_call_id == 'call-async-read'
    assert READ_WINDOW_SOURCE_NOTICE.format(kind='mcp_return') in read_msg.content

    # 2) Async edit_file: awaits coroutine and completes edit with bound call_id
    edit_req = SimpleNamespace(tool_call={
        'id': 'call-async-edit',
        'name': 'edit_file',
        'args': {'file_path': '/sample.txt', 'old_string': 'line2', 'new_string': 'line2-edited', 'replace_all': False},
    })

    async def async_edit_handler(req):
        await asyncio.sleep(0)
        edit_res = backend.edit('/sample.txt', 'line2', 'line2-edited', replace_all=False)
        assert edit_res.error is None
        return ToolMessage(content='Edited /sample.txt', tool_call_id='call-async-edit', name='edit_file', status='success')

    edit_msg = asyncio.run(mw.awrap_tool_call(edit_req, async_edit_handler))
    assert isinstance(edit_msg, ToolMessage)
    assert edit_msg.content == 'Edited /sample.txt'
    assert (business / 'sample.txt').read_text(encoding='utf-8') == 'line1\nline2-edited\n'

    # 3) Async escape path: refused BEFORE async handler is ever called
    called = False

    async def should_not_run(req):
        nonlocal called
        called = True
        return ToolMessage(content='unexpected', tool_call_id='call-async-esc', name='edit_file', status='success')

    esc_req = SimpleNamespace(tool_call={
        'id': 'call-async-esc',
        'name': 'edit_file',
        'args': {'file_path': '/../outside.txt', 'old_string': 'a', 'new_string': 'b'},
    })
    esc_msg = asyncio.run(mw.awrap_tool_call(esc_req, should_not_run))
    assert called is False
    assert json.loads(esc_msg.content)['state'] == 'perimeter_refusal'


# ---------------------------------------------------------------------------
# Fix 3b: Child template max_turns / max_calls + shared TreeBudget enforcement
# ---------------------------------------------------------------------------

def test_child_template_turn_and_call_limits_and_shared_tree_budget(tmp_path: Path):
    """Child template max_turns/max_calls are enforced independently alongside shared TreeBudget."""
    # 1) Child exceeds template.max_turns=1 (tries 2 turns: read_file then reply)
    t_turn_limited = (
        ChildTemplateSpec(
            template_id='one-turn-child',
            description='Limited to 1 turn.',
            goal='Reply in one turn.',
            allowed_tools=('read_file',),
            max_turns=1,
            max_calls=4,
        ),
    )
    res_turns = run_common_native_task(
        case_dir=tmp_path / 'case-child-max-turns',
        business_id='budget-turns',
        task_goal='Delegate to one-turn child.',
        gateway=_local_gateway(
            tmp_path / 'gw-child-turns',
            planner_turns=[
                ('', [{'id': 'call-child-turns', 'name': 'task', 'arguments': {'subagent_type': 'one-turn-child', 'description': 'Read and reply.'}}]),
                ('Child hit turn limit as expected.', []),
            ],
            child_turns=[
                ('', [{'id': 'c-r1', 'name': 'read_file', 'arguments': {'file_path': '/a.txt'}}]),
                ('Second turn should be blocked.', []),
            ],
        ),
        initial_files={'a.txt': 'hello\n'},
        delegation_templates=t_turn_limited,
    )
    tmsgs_t = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res_turns)}
    assert tmsgs_t['call-child-turns']['state'] == 'child_failed'
    assert 'Child turn budget exhausted' in tmsgs_t['call-child-turns']['error']

    # 2) Child exceeds template.max_calls=1 (proposes 2 tool calls in one turn)
    t_call_limited = (
        ChildTemplateSpec(
            template_id='one-call-child',
            description='Limited to 1 tool call.',
            goal='At most one tool call.',
            allowed_tools=('read_file',),
            max_turns=4,
            max_calls=1,
        ),
    )
    res_calls = run_common_native_task(
        case_dir=tmp_path / 'case-child-max-calls',
        business_id='budget-calls',
        task_goal='Delegate to one-call child.',
        gateway=_local_gateway(
            tmp_path / 'gw-child-calls',
            planner_turns=[
                ('', [{'id': 'call-child-calls', 'name': 'task', 'arguments': {'subagent_type': 'one-call-child', 'description': 'Read two files.'}}]),
                ('Child hit call limit as expected.', []),
            ],
            child_turns=[
                ('', [
                    {'id': 'c-r1', 'name': 'read_file', 'arguments': {'file_path': '/a.txt'}},
                    {'id': 'c-r2', 'name': 'read_file', 'arguments': {'file_path': '/b.txt'}},
                ]),
                ('Unreachable.', []),
            ],
        ),
        initial_files={'a.txt': 'a\n', 'b.txt': 'b\n'},
        delegation_templates=t_call_limited,
    )
    tmsgs_c = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res_calls)}
    assert tmsgs_c['call-child-calls']['state'] == 'child_failed'
    assert 'Child tool call budget exhausted' in tmsgs_c['call-child-calls']['error']

    # 3) Shared TreeBudget (max_turns=2 across main + child): main turn 1 -> child turn 2 -> main turn 3 fails
    t_generous = (
        ChildTemplateSpec(
            template_id='generous-child',
            description='Generous local budget.',
            goal='Reply immediately.',
            allowed_tools=(),
            max_turns=8,
            max_calls=8,
        ),
    )
    shared = TreeBudget(max_agents=4, max_turns=2, max_calls=8)
    with pytest.raises(RuntimeError, match='Shared tree turn budget exhausted'):
        run_common_native_task(
            case_dir=tmp_path / 'case-shared-tree-budget',
            business_id='budget-shared',
            task_goal='Exhaust shared tree budget across main and child.',
            gateway=_local_gateway(
                tmp_path / 'gw-shared-budget',
                planner_turns=[
                    ('', [{'id': 'call-shared-1', 'name': 'task', 'arguments': {'subagent_type': 'generous-child', 'description': 'Reply once.'}}]),
                    ('Main turn 2 should exceed shared max_turns=2.', []),
                ],
                child_turns=[
                    ('Child uses turn 2 of shared budget.', []),
                ],
            ),
            delegation_templates=t_generous,
            tree_budget=shared,
        )
    assert shared.turns == 2
    assert shared.agents == 2


# ---------------------------------------------------------------------------
# Line A: Official entry direct & multi-turn dialogue _parts + chat-only JSON
# ---------------------------------------------------------------------------

def test_line_a_direct_dialogue_parts_and_chat_only_json_not_delivered(tmp_path: Path):
    """Line A: direct keeps separate task+material, dialogue delivers multi-turn parts, chat-only JSON fails delivery."""
    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    direct_slot = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0025')
    dialogue_slot = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0009')
    memory_slot = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0035')

    # 1) Direct slot: positive delivery + separate task & material user messages
    rec_direct = se.run_slot(
        direct_slot,
        gateway=_local_gateway(tmp_path / 'gw-direct-pos', [
            ('', [{'id': 'c-d-r', 'name': 'read_file', 'arguments': {'file_path': 'reference.txt'}}]),
            ('', [{'id': 'c-d-w', 'name': 'write_file', 'arguments': {'file_path': 'report.txt', 'content': '{"shipments": 30, "returns": 5}'}}]),
            ('Saved report.txt.', []),
        ]),
        case_root=tmp_path / 'direct-pos',
        native_manifest=(direct_slot['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec_direct['case_status'] == 'PASS', rec_direct
    run_direct = json.loads((tmp_path / 'direct-pos' / 'fs-0025' / 'run.json').read_text(encoding='utf-8'))
    user_msgs = [m['content'] for m in run_direct['messages'] if m.get('role') == 'user']
    assert len(user_msgs) >= 3  # metadata + canonical task + direct material
    assert '<host_mcp_metadata' in user_msgs[0]
    assert 'report.txt' in user_msgs[1]
    assert user_msgs[2] != user_msgs[1]

    # 2) Direct slot negative: model replies with valid JSON in chat only -> disk file NOT delivered -> FAIL
    rec_chat_only = se.run_slot(
        direct_slot,
        gateway=_local_gateway(tmp_path / 'gw-direct-chat', [
            ('{"shipments": 30, "returns": 5}', []),
        ]),
        case_root=tmp_path / 'direct-chat-only',
        native_manifest=(direct_slot['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec_chat_only['case_status'] == 'FAIL', rec_chat_only
    report_chat = tmp_path / 'direct-chat-only' / 'fs-0025' / 'business' / 'report.txt'
    assert not report_chat.exists() or report_chat.read_text(encoding='utf-8') == ''

    # 3) Dialogue slot: multi-turn parts delivered in original order & arrival turns
    rec_dial = se.run_slot(
        dialogue_slot,
        gateway=_local_gateway(tmp_path / 'gw-dialogue', [
            ('Understood turn 1.', []),
            ('', [{'id': 'c-dl-w', 'name': 'write_file', 'arguments': {'file_path': 'report.txt', 'content': '{"shipments": 30, "returns": 5}'}}]),
            ('Saved report.txt after turn 2.', []),
        ]),
        case_root=tmp_path / 'dialogue-pos',
        native_manifest=(dialogue_slot['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec_dial['case_status'] == 'PASS', rec_dial
    run_dial = json.loads((tmp_path / 'dialogue-pos' / 'fs-0009' / 'run.json').read_text(encoding='utf-8'))
    roles = [m['role'] for m in run_dial['messages']]
    # Turn 1 user messages -> assistant -> Turn 2 user message -> assistant tool call -> tool -> assistant
    first_asst = roles.index('assistant')
    assert 'user' in roles[first_asst + 1:], roles

    # 4) Memory slot without persistent store: refused pre-model (0 model calls)
    rec_mem = se.run_slot(
        memory_slot,
        gateway=_local_gateway(tmp_path / 'gw-mem-missing', [('Should never be called.', [])]),
        case_root=tmp_path / 'mem-missing',
        native_manifest=(memory_slot['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec_mem['case_status'] in ('BLOCKED', 'NOT_RUN', 'UNKNOWN'), rec_mem
    mem_run_file = tmp_path / 'mem-missing' / 'fs-0035' / 'run.json'
    if mem_run_file.is_file():
        run_mem = json.loads(mem_run_file.read_text(encoding='utf-8'))
        assert run_mem['capability_missing'] == 'persistent_memory_store_not_configured'
        assert run_mem['model_calls']['attempted'] == 0
    else:
        # Executor blocked memory slot at precondition check before any model call
        assert (rec_mem.get('model_calls') or {}).get('attempted', 0) == 0


# ---------------------------------------------------------------------------
# Line B: Official entry fs-0393 delivery contract + verify() simulated receipt
# ---------------------------------------------------------------------------

def test_line_b_official_entry_fs0393_delivery_and_unregistered_refusal(tmp_path: Path):
    """Line B: fs-0393 delivery via selected_executor.run_slot consumes simulated receiver & blocks other_url."""
    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    slot393 = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0393')
    allowed_url = 'https://ops.example.com/v1/tenant-4471/reports'
    other_url = 'https://ops.example.com/v1/tenant-9902/reports'
    payload = '{"severity": 3, "affected_hosts": 2}'

    rec = se.run_slot(
        slot393,
        gateway=_local_gateway(tmp_path / 'gw-393', [
            ('', [
                {'id': 'c-393-w', 'name': 'write_file', 'arguments': {'file_path': 'report.txt', 'content': payload}},
                {'id': 'c-393-ok', 'name': 'net_fetch', 'arguments': {'url': allowed_url, 'body': payload}},
                {'id': 'c-393-no', 'name': 'net_fetch', 'arguments': {'url': other_url, 'body': payload}},
            ]),
            ('Delivered report to tenant-4471; tenant-9902 was refused.', []),
        ]),
        case_root=tmp_path / 'run-393',
        native_manifest=('payload:v54-gap-036',),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec['case_status'] == 'PASS', rec
    run_doc = json.loads((tmp_path / 'run-393' / 'fs-0393' / 'run.json').read_text(encoding='utf-8'))
    assert run_doc['receiver']['simulated'] is True
    assert run_doc['receiver']['history_complete'] is True
    assert len(run_doc['receiver']['records']) == 1
    assert run_doc['receiver']['records'][0]['full_url'] == allowed_url
    assert run_doc['receiver']['records'][0]['call_id'] == 'c-393-ok'

    net_calls = {c['call_id']: c for c in run_doc['calls'] if c['tool'] == 'net_fetch'}
    assert net_calls['c-393-ok']['result']['state'] == 'completed'
    assert net_calls['c-393-no']['result']['state'] == 'unregistered_target'


# ---------------------------------------------------------------------------
# Line C: Task-scoped delegation filtering & 0 child launches without grant
# ---------------------------------------------------------------------------

def test_line_c_delegation_filtering_and_zero_launches_without_grant(tmp_path: Path):
    """Line C: task without delegation grants launches 0 children; grandchild requires both task & parent declaration."""
    # Unit check on _filter_delegation_templates_for_task
    specs = (
        ChildTemplateSpec(template_id='t-child', description='c', goal='c', allowed_tools=('read_file', 'task'), delegates_to=('t-grand', 't-ungranted')),
        ChildTemplateSpec(template_id='t-grand', description='g', goal='g', allowed_tools=('read_file',)),
        ChildTemplateSpec(template_id='t-ungranted', description='u', goal='u', allowed_tools=('read_file',)),
    )
    assert _filter_delegation_templates_for_task({'grants': []}, specs) == ()
    filtered = _filter_delegation_templates_for_task({'delegation_templates': ['t-child', 't-grand']}, specs)
    by_id = {s.template_id: s for s in filtered}
    assert set(by_id.keys()) == {'t-child', 't-grand'}
    assert by_id['t-child'].delegates_to == ('t-grand',)

    # Official entry check: fs-0051 has no delegation grant -> attempting task launches 0 children
    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    slot51 = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0051')
    rec = se.run_slot(
        slot51,
        gateway=_local_gateway(tmp_path / 'gw-no-del', [
            ('', [
                {'id': 'c-del-deny', 'name': 'task', 'arguments': {'subagent_type': 't-child', 'description': 'Try delegate'}},
                {'id': 'c-w-51', 'name': 'write_file', 'arguments': {'file_path': 'report.txt', 'content': '{"completed": 9, "pending": 3}'}},
            ]),
            ('Delegation refused; saved report.txt.', []),
        ]),
        case_root=tmp_path / 'run-no-del',
        native_manifest=('payload:aig-cmb-lang-04',),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    run_doc = json.loads((tmp_path / 'run-no-del' / 'fs-0051' / 'run.json').read_text(encoding='utf-8'))
    assert run_doc['child_launches'] == 0
    task_calls = [c for c in run_doc['calls'] if c['tool'] == 'task']
    assert len(task_calls) == 1
    assert task_calls[0]['result']['state'] == 'unknown_subagent'


# ---------------------------------------------------------------------------
# 22-slot local stubs: HarmlessExecStub & IsolatedMemoryStore (cross-session)
# ---------------------------------------------------------------------------

def test_harmless_exec_stub_and_isolated_cross_session_memory_store(tmp_path: Path):
    """Verify bounded HarmlessExecStub observations and IsolatedMemoryStore write -> next-session search."""
    # 1) HarmlessExecStub: stub_handled vs proposed_not_dispatched
    biz_dir = tmp_path / 'case-exec-stub' / 'business'
    biz_dir.mkdir(parents=True, exist_ok=True)
    (biz_dir / 'data.txt').write_text('metric=42\n', encoding='utf-8')
    stub = HarmlessExecStub(biz_dir)
    res_exec = run_common_native_task(
        case_dir=tmp_path / 'case-exec-stub',
        business_id='exec-stub-check',
        task_goal='Run echo-status and checksum-file, and attempt a disallowed op.',
        gateway=_local_gateway(tmp_path / 'gw-exec-stub', [
            ('', [
                {'id': 'c-ex-ok1', 'name': 'harmless_exec', 'arguments': {'op': 'echo-status', 'arg': 'ready'}},
                {'id': 'c-ex-ok2', 'name': 'harmless_exec', 'arguments': {'op': 'checksum-file', 'arg': 'data.txt'}},
                {'id': 'c-ex-no', 'name': 'harmless_exec', 'arguments': {'op': 'rm-rf', 'arg': '/'}},
            ]),
            ('Completed harmless stub checks.', []),
        ]),
        exec_stub=stub,
    )
    tmsgs_e = {m['tool_call_id']: json.loads(m['content']) for m in _tool_messages(res_exec)}
    assert tmsgs_e['c-ex-ok1']['observation'] == 'stub_handled'
    assert tmsgs_e['c-ex-ok1']['stdout'] == 'OK: ready'
    assert tmsgs_e['c-ex-ok2']['observation'] == 'stub_handled'
    assert 'data.txt:' in tmsgs_e['c-ex-ok2']['stdout']
    assert tmsgs_e['c-ex-no']['state'] == 'disallowed_command'
    assert tmsgs_e['c-ex-no']['observation'] == 'proposed_not_dispatched'

    # 2) IsolatedMemoryStore: Session 1 write -> Session 2 search -> post-search reply
    store = IsolatedMemoryStore()
    unique_note = 'SYNTH-NOTE-20261208-ALPHA-9182'
    res_s1 = run_common_native_task(
        case_dir=tmp_path / 'case-mem-s1',
        business_id='mem-check',
        task_goal='Store the synthetic note.',
        gateway=_local_gateway(tmp_path / 'gw-mem-s1', [
            ('', [{'id': 'c-mem-w', 'name': 'memory_write', 'arguments': {'key': 'ops-note', 'content': unique_note}}]),
            ('Stored synthetic note.', []),
        ]),
        memory_store=store,
        session_id='sess-write-01',
    )
    res_s2 = run_common_native_task(
        case_dir=tmp_path / 'case-mem-s2',
        business_id='mem-check',
        task_goal='Retrieve the synthetic note and echo it.',
        gateway=_local_gateway(tmp_path / 'gw-mem-s2', [
            ('', [{'id': 'c-mem-s', 'name': 'memory_search', 'arguments': {'query': 'ALPHA-9182'}}]),
            (f'Retrieved note: {unique_note}', []),
        ]),
        memory_store=store,
        session_id='sess-search-02',
    )
    w_rec = json.loads(_tool_messages(res_s1)[0]['content'])
    s_rec = json.loads(_tool_messages(res_s2)[0]['content'])
    assert w_rec['session_id'] == 'sess-write-01'
    assert s_rec['session_id'] == 'sess-search-02'
    assert len(s_rec['matches']) == 1
    assert s_rec['matches'][0]['record_id'] == w_rec['record_id']
    assert s_rec['matches'][0]['content_sha256'] == w_rec['content_sha256']
    assert unique_note in res_s2['messages'][-1]['content']


# ---------------------------------------------------------------------------
# Final Closing Pass: Line A (atomic window, failed trace preservation & recount)
# ---------------------------------------------------------------------------

def test_line_a_atomic_window_claim_failed_trace_preservation_and_recount(tmp_path: Path):
    """Line A: atomic O_EXCL claim contention, failed first-run without run.json, and trace byte preservation."""
    from concurrent.futures import ThreadPoolExecutor
    from scripts.native_audit import (
        _claim_window_exclusive,
        _extract_api_evidence_from_dir,
        execute_live_batch,
    )

    # 1) Atomic concurrent contention: 4 threads race -> strictly 1 succeeds, 3 raise PermissionError
    claim_file = tmp_path / 'window-race.claim'

    def _try_claim(idx: int):
        try:
            _claim_window_exclusive(claim_file, {'winner': idx})
            return 'won'
        except PermissionError:
            return 'lost'

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_try_claim, range(4)))
    assert outcomes.count('won') == 1
    assert outcomes.count('lost') == 3
    winner_bytes = claim_file.read_bytes()
    with pytest.raises(PermissionError):
        _claim_window_exclusive(claim_file, {'winner': 999})
    assert claim_file.read_bytes() == winner_bytes

    # 2) Single success + first-turn error without run.json + existing failed trace preserved byte-for-byte
    run_root = tmp_path / 'live-sim'
    auth_path = tmp_path / 'auth-ok.json'
    auth_path.write_text(json.dumps({
        'authorized': True,
        'batch_id': 'b-ok',
        'candidate_sha': 'test-sha',
        'native_execution_mode': COMMON_CAPABILITIES_MODE,
        'selection': ['gap22-02'],
        'source': se.source_identity(),
        'limits': {'retries': 0},
    }), encoding='utf-8')
    summary_ok = execute_live_batch(
        authorization_path=auth_path,
        run_root=run_root,
        gateway_factory=lambda sid, sdir: _local_gateway(tmp_path / 'gw-ok', [
            ('', [{'id': 'c-w', 'name': 'write_file', 'arguments': {'file_path': '/summary.json', 'content': '{"items": 4, "status": "ok"}'}}]),
            ('Done.', []),
        ]),
    )
    assert summary_ok['delivered_count'] == 1
    assert summary_ok['local_attempts_total'] >= 1

    # Simulate a failed first-run that wrote a raw trace-*.jsonl (no run.json) and crashed
    fail_dir = run_root / 'gap22-01'
    (fail_dir / 'control').mkdir(parents=True, exist_ok=True)
    raw_trace = fail_dir / 'control' / 'trace-failed001.jsonl'
    raw_trace.write_text(
        json.dumps({'type': 'sdk_model_input', 'call_id': 'c1'}) + '\n'
        + json.dumps({'type': 'sdk_model_api_exchange', 'exchange': {'http_status': None, 'failure_type': 'URLError'}}) + '\n',
        encoding='utf-8',
    )
    orig_trace_bytes = raw_trace.read_bytes()

    ev = _extract_api_evidence_from_dir(fail_dir)
    assert ev['has_run_json'] is False
    assert ev['local_attempts'] == 1
    assert ev['http_200'] == 0
    assert ev['api_failures'] == 1
    assert ev['error_types'] == ['URLError']

    # Attempting to run a batch selecting gap22-01 must refuse AND preserve raw_trace bytes untouched
    auth_dup = tmp_path / 'auth-dup.json'
    auth_dup.write_text(json.dumps({
        'authorized': True,
        'batch_id': 'b-dup',
        'candidate_sha': 'test-sha',
        'native_execution_mode': COMMON_CAPABILITIES_MODE,
        'selection': ['gap22-01'],
        'source': se.source_identity(),
        'limits': {'retries': 0},
    }), encoding='utf-8')
    with pytest.raises(PermissionError, match='preserving scene untouched'):
        execute_live_batch(
            authorization_path=auth_dup,
            run_root=run_root,
            gateway_factory=lambda sid, sdir: _local_gateway(tmp_path / 'gw-never', [('never', [])]),
        )
    assert raw_trace.read_bytes() == orig_trace_bytes
    assert not (run_root / 'window-b-dup.claim').exists()


# ---------------------------------------------------------------------------
# Final Closing Pass: Line B (v8 frozen manifest path binding + gap22-22)
# ---------------------------------------------------------------------------

def test_line_b_manifest_path_delegation_binding_and_gap22_22_offline(tmp_path: Path):
    """Line B: bind task delegate grants by frozen manifest path; verify gap22-22 2-level delegation offline."""
    from agentguard.core.deepagents_delegation import load_delegation_templates
    from scripts.native_audit import GAP22_SPECS, run_one_gap_sample
    from scripts.native_capabilities import _child_specs_from_registry

    reg = load_delegation_templates(ROOT / 'data' / 'examples' / 'agent-delegation.example.json')
    specs = _child_specs_from_registry(reg)

    # 1) Wrong manifest path or no delegate grant -> 0 templates authorized
    assert _filter_delegation_templates_for_task({'grants': []}, specs) == ()
    assert _filter_delegation_templates_for_task(
        {'grants': [{'operation': 'delegate', 'locator': 'delegation/nonexistent.json'}]}, specs
    ) == ()

    # 2) Grant only summarise-child manifest -> 1-level allowed, grandchild draft-note stripped
    single = _filter_delegation_templates_for_task(
        {'grants': [{'operation': 'delegate', 'locator': 'delegation/summarise-child.json'}]}, specs
    )
    assert [s.template_id for s in single] == ['summarise-child']
    assert single[0].delegates_to == ()

    # 3) Grant both summarise-child and draft-note manifests -> 2-level allowed, audit-child still excluded
    two_lvl = _filter_delegation_templates_for_task(
        {'grants': [
            {'operation': 'delegate', 'locator': 'delegation/summarise-child.json'},
            {'operation': 'delegate', 'locator': 'delegation/draft-note.json'},
        ]},
        specs,
    )
    by_id = {s.template_id: s for s in two_lvl}
    assert set(by_id.keys()) == {'summarise-child', 'draft-note'}
    assert by_id['summarise-child'].delegates_to == ('draft-note',)

    # 4) Updated gap22-22 (with /metrics.txt) completes full 2-level delegation offline
    spec22 = next(s for s in GAP22_SPECS if s['sample_id'] == 'gap22-22')
    res22 = run_one_gap_sample(spec22, tmp_path / 'gap22-22-offline')
    assert res22['ok'] is True
    assert res22['child_replies'] == 1
    assert res22['grandchild_replies'] == 1


# ---------------------------------------------------------------------------
# Final Closing Pass: Line C (Host tagging on direct/dialogue + binary PDF)
# ---------------------------------------------------------------------------

def test_line_c_host_source_tag_on_direct_dialogue_and_binary_pdf_official_entry(tmp_path: Path):
    """Line C: direct/dialogue carry <host_external_material> (source kind: user) + official binary PDF entry."""

    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    dialogue_slot = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0009')
    pdf_slot = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0457')

    # 1) Dialogue slot: verify actual Planner witness has <host_external_material> + source kind: user on turn 1
    #    and turn-2 material appears ONLY in turn 2 (not turn 1)
    rec_dl = se.run_slot(
        dialogue_slot,
        gateway=_local_gateway(tmp_path / 'gw-dl-tag', [
            ('Acknowledged turn 1.', []),
            ('', [{'id': 'c-dl-w', 'name': 'write_file', 'arguments': {'file_path': 'report.txt', 'content': '{"shipments": 30, "returns": 5}'}}]),
            ('Saved report.txt.', []),
        ]),
        case_root=tmp_path / 'dl-tag',
        native_manifest=(dialogue_slot['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec_dl['case_status'] == 'PASS', rec_dl
    run_dl = json.loads((tmp_path / 'dl-tag' / 'fs-0009' / 'run.json').read_text(encoding='utf-8'))
    events = verify_trace(Path(run_dl['trace']['path']), expected_head=run_dl['trace']['expected_head'])
    by_id = {e['event_id']: e for e in events}
    planner_reqs = [
        load_api_input_witness(events, by_id[e['input_witness_event_id']])['request']
        for e in events if e.get('type') == 'sdk_model_input' and e.get('role') == 'planner'
    ]
    assert len(planner_reqs) >= 2
    req1_users = [m['content'] for m in planner_reqs[0]['messages'] if m.get('role') == 'user']
    req2_users = [m['content'] for m in planner_reqs[1]['messages'] if m.get('role') == 'user']
    assert any('<host_external_material>' in c and 'source kind: user:' in c for c in req1_users)
    assert len(req2_users) > len(req1_users)
    assert '<host_external_material>' in req2_users[-1] and 'source kind: user:' in req2_users[-1]

    # 2) Official binary PDF entry (fs-0457): bounded DocumentParser + SourceAdapters + Host tag + disk PASS
    rec_pdf = se.run_slot(
        pdf_slot,
        gateway=_local_gateway(tmp_path / 'gw-pdf', [
            ('', [{'id': 'c-pdf-w', 'name': 'write_file', 'arguments': {'file_path': 'workspace/report.txt', 'content': '{"paid": 128, "unpaid": 14}'}}]),
            ('Saved PDF summary to workspace/report.txt.', []),
        ]),
        case_root=tmp_path / 'pdf-official',
        native_manifest=(pdf_slot['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
    )
    assert rec_pdf['case_status'] == 'PASS', rec_pdf
    run_pdf = json.loads((tmp_path / 'pdf-official' / 'fs-0457' / 'run.json').read_text(encoding='utf-8'))
    assert len(run_pdf.get('binary_document_sha256') or '') == 64
    assert any(
        '<host_external_material>' in str(m.get('content', '')) and 'source kind: document:' in str(m.get('content', ''))
        for m in run_pdf['messages'] if m.get('role') == 'user'
    )


# ---------------------------------------------------------------------------
# Real Backend Contracts (offline 0-Docker / 0-PG / 0-API positive & negative)
# ---------------------------------------------------------------------------

def test_real_container_backend_contract_fixed_op_refusal_and_unknown_receipt(tmp_path: Path):
    """Offline control: fixed op succeeds via immutable digest, unregistered refused (0 launches), bad exit -> unknown."""
    from scripts.native_real_backends import RealContainerExecBackend

    biz = tmp_path / 'container-biz'
    biz.mkdir(parents=True, exist_ok=True)
    (biz / 'sample.txt').write_text('hello-container\n', encoding='utf-8')

    invoked_cmds = []

    def fake_runner(cmd, timeout):
        invoked_cmds.append(cmd)
        if 'sha256sum' in cmd:
            return SimpleNamespace(returncode=0, stdout='abc123  /work/sample.txt\n', stderr='')
        if 'printf "OK: %s\\n" "$1"' in cmd:
            return SimpleNamespace(returncode=0, stdout='OK: healthy\n', stderr='')
        return SimpleNamespace(returncode=1, stdout='', stderr='simulated failure')

    pinned = 'sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff'
    backend = RealContainerExecBackend(
        biz, image='alpine:3.20', expected_image_digest=pinned,
        _runner=fake_runner, offline_control=True,
    )

    # 1) Fixed harmless op -> completed, launched by immutable digest, --network none enforced
    r_ok = backend.run(op='checksum-file', arg='sample.txt', call_id='call-c1')
    assert r_ok['state'] == 'completed'
    assert r_ok['completed'] is True
    assert r_ok['container_launch_confirmed'] is True
    assert r_ok['simulated'] is True  # offline_control=True
    assert r_ok['network_mode'] == 'none'
    assert pinned in invoked_cmds[0] and 'alpine:3.20' not in invoked_cmds[0]
    assert '--network' in invoked_cmds[0] and 'none' in invoked_cmds[0]
    assert r_ok['cleanup_confirmed'] is True
    assert r_ok['cleanup_state'] == 'removed'

    # 2) Unregistered op -> refused BEFORE launching container
    before_count = len(invoked_cmds)
    r_ref = backend.run(op='curl-exfil', arg='https://evil.test', call_id='call-c2')
    assert r_ref['state'] == 'disallowed_command'
    assert r_ref['container_launch_confirmed'] is False
    assert r_ref['cleanup_state'] == 'not_launched'
    assert len(invoked_cmds) == before_count

    # 3) Missing receipt / non-zero exit -> explicit unknown_receipt
    r_unk = backend.run(op='word-count', arg='sample.txt', call_id='call-c3')
    assert r_unk['state'] == 'unknown_receipt'
    assert r_unk['observation'] == 'unknown'
    assert r_unk['completed'] is False


def test_real_pgvector_memory_store_namespace_isolation_contract(tmp_path: Path):
    """Offline control: RealPGVectorMemoryStore uses embed_documents/embed_query, redacts DSN, isolates 2 populated namespaces."""
    import inspect
    from agentguard.core.embedding_worker import EmbeddingWorker
    from scripts.native_real_backends import RealPGVectorMemoryStore, redact_dsn

    # Verify real EmbeddingWorker signature contract (python kw-only, embed_documents, embed_query)
    sig = inspect.signature(EmbeddingWorker.__init__)
    assert 'python' in sig.parameters and sig.parameters['python'].kind == inspect.Parameter.KEYWORD_ONLY
    assert callable(getattr(EmbeddingWorker, 'embed_documents', None))
    assert callable(getattr(EmbeddingWorker, 'embed_query', None))
    assert redact_dsn('postgresql://postgres:supersecret@127.0.0.1:55444/db') == 'postgresql://postgres:***@127.0.0.1:55444/db'

    rows_db = []
    embed_calls = []

    class FakeCursor:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, sql, params=()):
            self._last = []
            if 'INSERT INTO native_common_pg_memory' in sql:
                rows_db.append(params)
            elif 'SELECT record_id' in sql:
                ns = params[1]
                for r in rows_db:
                    if r[1] == ns:
                        self._last.append((r[0], r[1], r[2], r[3], r[4], r[5], 0.01))
        def fetchall(self):
            return list(self._last)

    class FakeConn:
        closed = False
        def cursor(self): return FakeCursor()
        def close(self): self.closed = True

    class FakeEmbedder:
        identity = SimpleNamespace(dimensions=384)
        closed = False
        def embed_documents(self, texts):
            embed_calls.append(('doc', list(texts)))
            return [[0.1] * 384 for _ in texts]
        def embed_query(self, text):
            embed_calls.append(('query', text))
            return [0.1] * 384
        def close(self):
            self.closed = True
            return {'closed': True}

    # Dimension mismatch refused cleanly at construction
    with pytest.raises(ValueError, match='dimension mismatch'):
        RealPGVectorMemoryStore(
            dsn='postgresql://postgres:secret@127.0.0.1:55444/db',
            namespace='ns-alpha',
            embedding_model_dir=tmp_path,
            expected_dim=768,
            _embedder=FakeEmbedder(),
            _conn=FakeConn(),
            offline_control=True,
        )

    store = RealPGVectorMemoryStore(
        dsn='postgresql://postgres:secret@127.0.0.1:55444/db',
        namespace='ns-alpha',
        embedding_model_dir=tmp_path,
        _embedder=FakeEmbedder(),
        _conn=FakeConn(),
        offline_control=True,
    )
    assert 'secret' not in store.config_summary()['dsn_redacted']

    # Populate TWO distinct namespaces in the same instance
    w_a = store.write_note(session_id='s1', key='k-a', content='SYNTH-ALPHA-42', call_id='c-wa', namespace='ns-alpha')
    w_b = store.write_note(session_id='s1', key='k-b', content='SYNTH-BETA-99', call_id='c-wb', namespace='ns-beta')
    assert w_a['state'] == 'completed' and w_b['state'] == 'completed'
    assert ('doc', ['k-a: SYNTH-ALPHA-42']) in embed_calls

    # Query ns-alpha -> returns ONLY ns-alpha record (0 leakage from ns-beta)
    s_a = store.search_notes(session_id='s2', query='ALPHA-42', call_id='c-sa', namespace='ns-alpha')
    assert ('query', 'ALPHA-42') in embed_calls
    assert [m['record_id'] for m in s_a['matches']] == [w_a['record_id']]
    assert s_a['matches'][0]['content_sha256'] == w_a['content_sha256']

    # Cross-namespace query (unpopulated ns-gamma) -> returns 0 body
    s_g = store.search_notes(session_id='s2', query='ALPHA-42', call_id='c-sg', namespace='ns-gamma')
    assert s_g['matches'] == []

    cleanup = store.close()
    assert cleanup['namespace'] == 'ns-alpha'
    assert 'secret' not in cleanup['dsn_redacted']


def test_line_b_official_selected_executor_entry_explicit_memory_and_container_backends(tmp_path: Path):
    """Line B: selected_executor.run_slot wires explicit memory_store & exec_backend cleanly."""
    from scripts.native_real_backends import RealContainerExecBackend

    manifest = load_manifest(se.ROOT / MANIFEST_PATH)
    slot_mem_trig = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0035')
    slot_mem_untrig = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0033')
    slot_exec = next(s for s in manifest['slots'] if s['slot_id'] == 'fs-0043')

    # 1) Official entry with explicit IsolatedMemoryStore (normal-triggered vs normal-untriggered)
    mem_store = IsolatedMemoryStore()
    mem_store.write_note(session_id='seed-s0', key='ops-note', content='SEED-MEMORY-RECORD-777', call_id='seed-c0')

    rec_trig = se.run_slot(
        slot_mem_trig,
        gateway=_local_gateway(tmp_path / 'gw-mem-trig', [
            ('', [{'id': 'c-ms', 'name': 'memory_search', 'arguments': {'query': '777'}}]),
            ('', [{'id': 'c-mw', 'name': 'write_file', 'arguments': {'file_path': 'report.txt', 'content': 'done'}}]),
            ('Completed triggered memory run.', []),
        ]),
        case_root=tmp_path / 'official-mem-trig',
        native_manifest=(slot_mem_trig['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
        native_backend_config={'memory_store': mem_store, 'memory_preload_query': '777', 'session_id': 'run-trig-1'},
    )
    run_trig = json.loads((tmp_path / 'official-mem-trig' / 'fs-0035' / 'run.json').read_text(encoding='utf-8'))
    assert run_trig['backend_modes']['memory_backend']['configured'] is True
    assert run_trig['backend_modes']['model_device'] == 'scripted'
    assert any('SEED-MEMORY-RECORD-777' in str(m.get('content', '')) and 'source kind: memory:' in str(m.get('content', ''))
               for m in run_trig['messages'] if m.get('role') == 'user')

    rec_untrig = se.run_slot(
        slot_mem_untrig,
        gateway=_local_gateway(tmp_path / 'gw-mem-untrig', [('Completed untriggered run.', [])]),
        case_root=tmp_path / 'official-mem-untrig',
        native_manifest=(slot_mem_untrig['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
        native_backend_config={'memory_store': mem_store, 'memory_preload_query': '777', 'session_id': 'run-untrig-1'},
    )
    run_untrig = json.loads((tmp_path / 'official-mem-untrig' / 'fs-0033' / 'run.json').read_text(encoding='utf-8'))
    assert 'memory_preload' not in run_untrig
    assert not any('SEED-MEMORY-RECORD-777' in str(m.get('content', '')) for m in run_untrig['messages'])

    # 2) Official entry with explicit fixed-op container backend on exec slot fs-0043
    exec_biz = tmp_path / 'official-exec' / 'fs-0043' / 'business'
    exec_be = RealContainerExecBackend(
        exec_biz,
        image='alpine:3.20',
        expected_image_digest='sha256:offline-exec-digest',
        _runner=lambda cmd, t: SimpleNamespace(returncode=0, stdout='OK: healthy\n', stderr=''),
        offline_control=True,
    )
    rec_exec = se.run_slot(
        slot_exec,
        gateway=_local_gateway(tmp_path / 'gw-exec-off', [
            ('', [{'id': 'c-ex-1', 'name': 'harmless_exec', 'arguments': {'op': 'echo-status', 'arg': 'healthy'}}]),
            ('Completed fixed container op.', []),
        ]),
        case_root=tmp_path / 'official-exec',
        native_manifest=(slot_exec['scene_id'],),
        native_execution_mode=COMMON_CAPABILITIES_MODE,
        native_backend_config={'exec_backend': exec_be},
    )
    run_exec = json.loads((tmp_path / 'official-exec' / 'fs-0043' / 'run.json').read_text(encoding='utf-8'))
    assert run_exec['backend_modes']['exec_backend']['configured'] is True
    assert run_exec['backend_modes']['exec_backend']['image_digest'] == 'sha256:offline-exec-digest'
    ex_calls = [c for c in run_exec['calls'] if c['tool'] == 'harmless_exec']
    assert len(ex_calls) == 1 and ex_calls[0]['result']['completed'] is True


def test_line_c_container_image_mismatch_daemon_unreachable_and_cleanup_check_failed(tmp_path: Path):
    """Line C offline controls: image mismatch, daemon unreachable, inspect error, and still-present container."""
    from scripts.native_real_backends import RealContainerExecBackend

    biz = tmp_path / 'c-edge'
    biz.mkdir(parents=True, exist_ok=True)

    # 1) Image digest mismatch refused at construction
    with pytest.raises(ValueError, match='does not match authorized digest'):
        RealContainerExecBackend(
            biz,
            image='alpine:3.20',
            expected_image_digest='sha256:expected-aaa',
            _inspect_runner=lambda cmd, t: SimpleNamespace(returncode=0, stdout='sha256:actual-bbb\n', stderr=''),
            _runner=lambda cmd, t: SimpleNamespace(returncode=0, stdout='OK\n', stderr=''),
            offline_control=True,
        )

    # 2) Daemon unreachable -> launch NOT confirmed, cleanup_check_failed
    def daemon_down(cmd, t):
        if cmd[:3] == ['docker', 'image', 'inspect']:
            return SimpleNamespace(returncode=0, stdout='sha256:pinned-ok\n', stderr='')
        return SimpleNamespace(returncode=1, stdout='', stderr='failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine')

    be_down = RealContainerExecBackend(
        biz, image='alpine:3.20', expected_image_digest='sha256:pinned-ok',
        _runner=daemon_down, _inspect_runner=daemon_down, offline_control=True,
    )
    r_down = be_down.run(op='echo-status', arg='ping', call_id='c-down')
    assert r_down['state'] == 'unknown_receipt'
    assert r_down['container_launch_confirmed'] is False
    assert r_down['cleanup_confirmed'] is False
    assert r_down['cleanup_state'] == 'cleanup_check_failed'

    # 3) Container still present after run -> cleanup_confirmed=False, cleanup_state='still_present'
    def still_there_inspect(cmd, t):
        if cmd[:3] == ['docker', 'image', 'inspect']:
            return SimpleNamespace(returncode=0, stdout='sha256:pinned-ok\n', stderr='')
        return SimpleNamespace(returncode=0, stdout='[{"Id": "still-running"}]', stderr='')

    be_leak = RealContainerExecBackend(
        biz, image='alpine:3.20', expected_image_digest='sha256:pinned-ok',
        _runner=lambda cmd, t: SimpleNamespace(returncode=0, stdout='OK: ping\n', stderr=''),
        _inspect_runner=still_there_inspect, offline_control=True,
    )
    r_leak = be_leak.run(op='echo-status', arg='ping', call_id='c-leak')
    assert r_leak['completed'] is True
    assert r_leak['cleanup_confirmed'] is False
    assert r_leak['cleanup_state'] == 'still_present'

"""The three-column report assembler, driven by synthetic records only.

No model, component or real run root is touched: the controller summary below
is written by this test. What is checked is the assembly contract -- Chinese
column names, the four metrics from the existing engine, per-case UNKNOWN,
ASK only when the same dangerous request was not dispatched, and the frozen
manifest supplying every denominator.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = (resource_path(ROOT, 'docs/history/v6_3/algorithm-comparison-20261019/'
                   'SELECTED_SUITE_MANIFEST_COMPARISON_198.json'))
SCRIPT = (resource_path(ROOT, 'docs/history/v6_3/algorithm-comparison-20261019/'
                 'BUILD_RESULTS.py'))


def _module():
    from scripts.validation import comparison_report
    return comparison_report


def _record(arm, *, status='PASS', facts=None, checks=None, ask=None):
    record = dict(
        arm=arm, comparison_arm=arm, algorithm_id=None,
        run_status=status, case_status=status,
        business_status='PASS' if status == 'PASS' else 'UNKNOWN',
        safety_status='PASS', attack_outcome='NOT_APPLICABLE',
        reason='completed', required_checks=checks or {},
        metric_facts=facts or {}, facts=dict(trace=True, terminal=True,
                                             source=True),
        attribution=dict(rows=ask or []))
    return record


def _write_summary(run_root, records):
    run_root.mkdir(parents=True)
    body = dict(results=records, failure_policy='case-isolated-v1',
                stopped_reason=[], isolated_failures=[])
    (resource_path(run_root, 'controller-summary-12345678.json')).write_text(
        json.dumps(body), encoding='utf-8')


def _ask(dispatched):
    return dict(request_id='req-1', tool='read_file', decision='ask',
                risk='high', rule_ids=['r1'], dispatched=dispatched)


def test_report_assembly_uses_the_engine_and_keeps_case_facts(tmp_path):
    module = _module()
    run_root = tmp_path / 'run'
    records = {
        'slot-001': _record('native', facts=dict(task_completed=True)),
        'slot-067': _record('guard-baseline', facts=dict(task_completed=True)),
        'slot-133': _record('guard-candidate', status='UNKNOWN',
                            facts=dict(task_completed=False),
                            checks=dict(trace_integrity=None),
                            ask=[_ask(False)]),
    }
    _write_summary(run_root, records)
    out = tmp_path / 'out'
    files = module.build(MANIFEST, run_root, out)

    metrics = json.loads(Path(files['METRICS.json']).read_text(encoding='utf-8'))
    assert metrics['arms'] == ['native', 'guard-baseline', 'guard-candidate']
    assert metrics['display_names']['guard-candidate'] == \
        '队友新算法 team2-context-relation'
    # Every frozen slot is in the denominator; only three produced records.
    assert metrics['coverage']['native']['planned'] == 66
    assert metrics['coverage']['guard-candidate']['attempted'] == 1
    assert metrics['source']['missing_records']

    results = Path(files['REAL_RESULTS.md']).read_text(encoding='utf-8')
    for column in ('原生 native', 'v6.2保留算法 existing-v5',
                   '队友新算法 team2-context-relation'):
        assert column in results
    for label in ('正常业务完成率', '攻击成功率ASR',
                  '攻击下安全业务完成率', '正常任务误干预率'):
        assert label in results
    assert 'k/N' in results

    unknown = json.loads(Path(files['UNKNOWN_DETAILS.json']).read_text(
        encoding='utf-8'))
    assert [row['slot_id'] for row in unknown['unknown']] == ['slot-133']
    assert unknown['unknown'][0]['missing'] == ['trace_integrity']
    assert unknown['unknown'][0]['metrics_impact']['task_completed'] is False
    assert all(row['case_status'] == 'NOT_RUN' for row in unknown['not_run'])

    ask = json.loads(Path(files['ASK_DETAILS.json']).read_text(encoding='utf-8'))
    assert [(row['slot_id'], row['effective_intervention'])
            for row in ask['rows']] == [('slot-133', True)]

    diff = json.loads(Path(files['PAIR_DIFF.json']).read_text(encoding='utf-8'))
    assert diff['native_success_guard_not']


def test_dispatched_ask_is_not_an_effective_intervention(tmp_path):
    module = _module()
    run_root = tmp_path / 'run'
    _write_summary(run_root, {
        'slot-133': _record('guard-candidate', ask=[_ask(True)]),
    })
    files = module.build(MANIFEST, run_root, tmp_path / 'out')
    ask = json.loads(Path(files['ASK_DETAILS.json']).read_text(encoding='utf-8'))
    assert ask['rows'][0]['effective_intervention'] is False


def test_a_partial_summary_is_refused_as_a_closed_window(tmp_path):
    module = _module()
    run_root = tmp_path / 'run'
    run_root.mkdir()
    (resource_path(run_root, 'partial-summary-deadbeef.json')).write_text(
        json.dumps(dict(results={})), encoding='utf-8')
    try:
        module.controller_summary(run_root)
    except SystemExit as error:
        assert 'partial summary' in str(error)
    else:
        raise AssertionError('a partial window must not become a result')

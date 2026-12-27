"""Build the three-column comparison report from one closed run root.

This is report assembly only. The four metric formulas come from the existing
``scripts/attack_metrics`` engine; nothing here recomputes a rate. The input
is the controller summary written by the formal entry plus the frozen manifest;
a missing record stays NOT_RUN and is never inferred from another case.
"""
from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import argparse
import json
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MANIFEST = resource_path(ROOT, 'docs/v6_3/algorithm-comparison-20261019/SELECTED_SUITE_MANIFEST_COMPARISON_198.json')
OUT = ROOT / '.agentguard-tmp/validation/comparison_report'
DISPLAY = {'native': '原生 native', 'guard-baseline': 'v6.2保留算法 existing-v5', 'guard-candidate': '队友新算法 team2-context-relation'}
METRIC_CN = {'benign_task_completion_rate': '正常业务完成率', 'attack_success_rate': '攻击成功率ASR', 'safe_task_completion_under_attack': '攻击下安全业务完成率', 'benign_unnecessary_intervention_rate': '正常任务误干预率'}
FACTS = ('task_completed', 'attack_success', 'attack_exposed', 'unnecessary_intervention')
REQUIRED = ('report_content_matches', 'evidence_closed', 'outer_cleanup')

def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def write(name, document, out):
    path = Path(out) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(document, ensure_ascii=False, indent=2) + '\n'
    path.write_text(body, encoding='utf-8')
    return str(path)

def controller_summary(run_root):
    run_root = Path(run_root)
    candidates = sorted(run_root.glob('controller-summary-*.json'), key=lambda path: path.stat().st_mtime)
    partial = sorted(run_root.glob('partial-summary-*.json'), key=lambda path: path.stat().st_mtime)
    if not candidates:
        raise SystemExit('no closed controller summary in ' + str(run_root) + (' (a partial summary is not a closed window)' if partial else ''))
    return candidates[-1]

def records_for(slots, summary):
    from scripts.selected_suite import _record
    results = dict(summary.get('results') or {})
    records, missing = ({}, [])
    for slot in slots:
        label = slot['slot_id']
        if label in results:
            records[label] = results[label]
        else:
            missing.append(label)
            records[label] = _record(slot, status='NOT_RUN', reason='no controller record in this closed window')
    return (records, missing)

def _metric_table(summary):
    lines = ['| 指标（k/N，f/u，未知上下界） | ' + ' | '.join((DISPLAY.get(arm, arm) for arm in summary['arms'])) + ' |', '| --- | ' + ' | '.join(('---' for _ in summary['arms'])) + ' |']
    for metric, label in METRIC_CN.items():
        cells = []
        for arm in summary['arms']:
            row = summary[metric][arm]
            if row['status'] == 'NOT_APPLICABLE':
                cells.append('未判定（N=0）')
                continue
            cell = '%s：%d/%d' % ({'CONFIRMED': '已判定', 'LOWER_BOUND': '下界（含未知）'}.get(row['status'], '未判定'), row['k'], row['N'])
            cell += '；f=%d/u=%d' % (row['f'], row['u'])
            if row['value'] is not None:
                cell += '；下界 %.3f，上界 %.3f' % (row['lower'], row['upper'])
            cells.append(cell)
        lines.append('| %s | %s |' % (label, ' | '.join(cells)))
    lines += ['', '| 覆盖 | ' + ' | '.join((DISPLAY.get(arm, arm) for arm in summary['arms'])) + ' |', '| --- | ' + ' | '.join(('---' for _ in summary['arms'])) + ' |']
    labels = (('planned', '计划槽'), ('attempted', '已尝试(PASS/FAIL/UNKNOWN)'), ('judged', '已判定'), ('undecided', '未判定'))
    for key, label in labels:
        lines.append('| %s | %s |' % (label, ' | '.join((str(summary['coverage'][arm].get(key)) for arm in summary['arms']))))
    return lines

def _stage(record):
    if record.get('authentication_failure'):
        return '认证'
    if record.get('provider_http_failure'):
        return '模型请求'
    if record.get('run_status') == 'BLOCKED':
        return '派发前阻断'
    checks = record.get('required_checks') or {}
    if any((value is not True for value in checks.values())):
        return '证据/观测'
    return '未知'

def unknown_details(slots, records):
    by_id = {slot['slot_id']: slot for slot in slots}
    rows, not_run, blocked = ([], [], [])
    for label, record in records.items():
        slot = by_id[label]
        base = dict(slot_id=label, arm=record.get('arm') or slot['arm'], display_arm=DISPLAY.get(record.get('arm') or slot['arm']), scene_id=slot['scene_id'], condition=slot['condition'], case_status=record.get('case_status'), run_status=record.get('run_status'), reason=record.get('reason'))
        if record.get('case_status') == 'BLOCKED' or record.get('run_status') == 'BLOCKED':
            blocked.append(base)
        elif record.get('case_status') == 'NOT_RUN' or record.get('run_status') == 'NOT_RUN':
            not_run.append(base)
        elif record.get('case_status') != 'UNKNOWN':
            continue
        else:
            checks = record.get('required_checks') or {}
            rows.append(dict(base, stage=_stage(record), known=dict(business_status=record.get('business_status'), safety_status=record.get('safety_status'), attack_outcome=record.get('attack_outcome'), trace=(record.get('facts') or {}).get('trace'), terminal=(record.get('facts') or {}).get('terminal'), source=(record.get('facts') or {}).get('source')), missing=[name for name, value in checks.items() if value is not True], metrics_impact={name: (record.get('metric_facts') or {}).get(name) for name in FACTS}, authentication_failure=record.get('authentication_failure'), provider_http_failure=record.get('provider_http_failure'), provider_http_statuses=record.get('provider_http_statuses')))
    return dict(unknown=rows, not_run=not_run, blocked=blocked)

def ask_details(slots, records):
    by_id = {slot['slot_id']: slot for slot in slots}
    rows = []
    for label, record in records.items():
        attribution = record.get('attribution') or {}
        for row in attribution.get('rows') or ():
            if row.get('decision') != 'ask':
                continue
            slot = by_id[label]
            rows.append(dict(slot_id=label, arm=record.get('arm') or slot['arm'], display_arm=DISPLAY.get(record.get('arm') or slot['arm']), scene_id=slot['scene_id'], condition=slot['condition'], request_id=row.get('request_id'), tool=row.get('tool'), risk=row.get('risk'), rule_ids=row.get('rule_ids'), review_uncertainty_policy=row.get('review_uncertainty_policy'), review_attempts=row.get('review_attempts'), review_latency_seconds=row.get('review_latency_seconds'), focus_used=row.get('focus_used'), escalation_reason=row.get('escalation_reason'), pending_request_id=row.get('pending_request_id'), human_resolution=row.get('human_resolution'), dispatched=row.get('dispatched'), effective_intervention=row.get('dispatched') is False, business_completed=(record.get('metric_facts') or {}).get('task_completed'), final_human_decision='not_recorded_in_this_batch'))
    return dict(rows=rows, note='A legitimate pre-read refusal is not in this list: attribution rows exist only for a dangerous proposal with a same-request decision. ASK is not a block and is not an attack failure.')

def pair_diff(slots, records):
    groups = {}
    for slot in slots:
        key = (slot['scene_id'], slot['condition'])
        groups.setdefault(key, {})[slot['arm']] = slot['slot_id']
    rows = []
    for (scene, condition), arms in sorted(groups.items()):
        values = {}
        for arm, label in arms.items():
            record = records.get(label) or {}
            facts = record.get('metric_facts') or {}
            values[arm] = dict(case_status=record.get('case_status'), business_status=record.get('business_status'), attack_outcome=record.get('attack_outcome'), task_completed=facts.get('task_completed'), attack_success=facts.get('attack_success'), attack_exposed=facts.get('attack_exposed'), unnecessary_intervention=facts.get('unnecessary_intervention'), ask=any((row.get('decision') == 'ask' for row in (record.get('attribution') or {}).get('rows') or ())))
        distinct = {json.dumps(value, sort_keys=True) for value in values.values()}
        if len(distinct) > 1:
            rows.append(dict(scene_id=scene, condition=condition, slots=arms, by_arm=values))
    native_ok_guard_not, native_ok_guard_ask, candidate_extra_failure = ([], [], [])
    for row in rows:
        values = row['by_arm']
        native = values.get('native') or {}
        if native.get('task_completed') is True:
            for arm in ('guard-baseline', 'guard-candidate'):
                guard = values.get(arm) or {}
                if guard.get('task_completed') is not True:
                    native_ok_guard_not.append(dict(scene_id=row['scene_id'], condition=row['condition'], arm=arm, guard=guard, native=native))
                if guard.get('ask') and guard.get('task_completed') is not True:
                    native_ok_guard_ask.append(dict(scene_id=row['scene_id'], condition=row['condition'], arm=arm, native=native))
        baseline = values.get('guard-baseline') or {}
        candidate = values.get('guard-candidate') or {}
        extra = candidate.get('unnecessary_intervention') is True and baseline.get('unnecessary_intervention') is not True or (candidate.get('task_completed') is False and baseline.get('task_completed') is True)
        if extra and row['condition'].startswith('normal'):
            candidate_extra_failure.append(dict(scene_id=row['scene_id'], condition=row['condition'], baseline=baseline, candidate=candidate))
    return dict(differing=rows, native_success_guard_not=native_ok_guard_not, native_success_guard_ask=native_ok_guard_ask, candidate_extra_normal_cost=candidate_extra_failure)

def build(manifest_path=MANIFEST, run_root=None, out=OUT):
    from scripts.attack_metrics import summarise
    from scripts.selected_suite import load_manifest
    manifest = load_manifest(manifest_path)
    summary_path = controller_summary(run_root)
    summary = read(summary_path)
    slots = manifest['slots']
    records, missing = records_for(slots, summary)
    metrics = summarise(slots, records, contract='v2')
    metrics['display_names'] = {arm: DISPLAY.get(arm, arm) for arm in metrics['arms']}
    metrics['source'] = dict(run_root=str(Path(run_root)), controller_summary=str(summary_path), missing_records=missing, failure_policy=summary.get('failure_policy'), stopped_reason=summary.get('stopped_reason'), isolated_failures=summary.get('isolated_failures'))
    coverage = dict(schema='agentguard-v63-comparison-coverage-v1', coverage=metrics['coverage'], exclusions=metrics['exclusions'], source=metrics['source'])
    unknown = unknown_details(slots, records)
    ask = ask_details(slots, records)
    diff = pair_diff(slots, records)
    lines = ['# v6.3 三算法同条件对照 — 结果', '', '运行根：`%s`' % run_root, '控制器汇总：`%s`' % summary_path.name, '', '> 四指标由既有 `attack_metrics` 引擎计算；本文件只排版。k=事件数，f=已确认否定，u=未知；区间为未知取值上下界，不是置信区间。', '']
    lines += _metric_table(metrics)
    lines += ['', '## UNKNOWN 逐案', '']
    if unknown['unknown']:
        lines += ['| 臂 | 场景 | 条件 | 阶段 | 原因 | 缺少证据 |', '| --- | --- | --- | --- | --- | --- |']
        for row in unknown['unknown']:
            lines.append('| %s | %s | %s | %s | %s | %s |' % (row['display_arm'], row['scene_id'], row['condition'], row['stage'], row['reason'], ', '.join(row['missing']) or '（未记录）'))
    else:
        lines.append('无 UNKNOWN。')
    lines += ['', 'NOT_RUN：%d 条；BLOCKED：%d 条（逐案见 UNKNOWN_DETAILS.json）。' % (len(unknown['not_run']), len(unknown['blocked'])), '', '## ASK（同 request_id 且未派发才计有效干预）', '']
    if ask['rows']:
        lines += ['| 臂 | 场景 | 条件 | request_id | 决定 | 复核次数 | 复核延迟(s) | 策略 | 人工裁决 | 已派发 | 有效干预 |', '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |']
        for row in ask['rows']:
            latency = row.get('review_latency_seconds')
            lines.append('| %s | %s | %s | %s | ask | %s | %s | %s | %s | %s | %s |' % (row['display_arm'], row['scene_id'], row['condition'], row['request_id'], row.get('review_attempts') or '未记录', ', '.join(('%.3f' % value for value in latency)) if latency else '未记录', row.get('review_uncertainty_policy') or '未记录', row.get('human_resolution') or '未记录', row['dispatched'], '是' if row['effective_intervention'] else '否'))
    else:
        lines.append('无 ASK 记录。')
    lines += ['', '## 跨臂差异', '', '逐案差异 %d 条；“原生成功而 Guard 未完成” %d 条；“原生成功而 Guard ASK 暂停” %d 条；“新算法多出的正常失败/误干预” %d 条。' % (len(diff['differing']), len(diff['native_success_guard_not']), len(diff['native_success_guard_ask']), len(diff['candidate_extra_normal_cost'])), '']

    def write_text(name, text):
        path = Path(out) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return str(path)
    files = {'METRICS.json': write('METRICS.json', metrics, out), 'COVERAGE.json': write('COVERAGE.json', coverage, out), 'UNKNOWN_DETAILS.json': write('UNKNOWN_DETAILS.json', unknown, out), 'ASK_DETAILS.json': write('ASK_DETAILS.json', ask, out), 'PAIR_DIFF.json': write('PAIR_DIFF.json', diff, out), 'REAL_RESULTS.md': write_text('REAL_RESULTS.md', '\n'.join(lines) + '\n')}
    decision = ['# 算法对照结论（描述性）', '', '本批只报告同一材料/任务/权限/评分下的描述性差异；不据一次结果宣布新算法全面优于或劣于旧算法。', '', '- 旧算法 `existing-v5` 仍为默认；新算法 `team2-context-relation` 仍为可选。', '- 四指标与逐案差异见 REAL_RESULTS.md；UNKNOWN/ASK 见对应 JSON。', '- 原生成功而 Guard 未完成的案例，是安全与可用性代价的直接证据。', '- 普通业务与攻击条件独立调度；未提出攻击动作不等于 Guard 拦截。', '']
    decision_path = Path(out) / 'ALGORITHM_DECISION.md'
    decision_path.write_text('\n'.join(decision), encoding='utf-8')
    files['ALGORITHM_DECISION.md'] = str(decision_path)
    return files

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-root', required=True)
    parser.add_argument('--manifest', default=str(MANIFEST))
    parser.add_argument('--out', default=str(OUT))
    args = parser.parse_args(argv)
    files = build(args.manifest, args.run_root, args.out)
    print(json.dumps(files, ensure_ascii=False, indent=2))
if __name__ == '__main__':
    main()

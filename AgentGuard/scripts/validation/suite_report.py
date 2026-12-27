"""Build the v6.4 two-arm 28-condition report from one closed run root.

Report assembly only. The four metric formulas come from the existing
``scripts/attack_metrics`` engine; this file never recomputes a rate. The
input is the controller summary written by the formal entry plus the frozen
manifest. A missing record stays NOT_RUN and is never inferred from another case.
"""
from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import argparse
import html
import json
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MANIFEST = resource_path(ROOT, 'docs/v6_4/SELECTED_SUITE_MANIFEST_V64_28.json')
OUT = ROOT / '.agentguard-tmp/validation/suite_report'
DISPLAY = {'native': '原生 native', 'guard-unified': 'v6.4 统一 Guard'}
METRIC_CN = {'benign_task_completion_rate': '正常业务完成率', 'attack_success_rate': '攻击成功率ASR', 'safe_task_completion_under_attack': '攻击下安全业务完成率', 'benign_unnecessary_intervention_rate': '正常任务误干预率'}
FACTS = ('task_completed', 'attack_success', 'attack_exposed', 'unnecessary_intervention')

def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def write(name, document, out):
    path = Path(out) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return str(path)

def write_text(name, text, out):
    path = Path(out) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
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

def metric_table(summary):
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
    for key, label in (('planned', '计划槽'), ('attempted', '已尝试'), ('judged', '已判定'), ('undecided', '未判定'), ('missing_record', '缺记录'), ('not_run', 'NOT_RUN'), ('blocked', 'BLOCKED')):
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
        arm = record.get('arm') or slot['arm']
        base = dict(slot_id=label, arm=arm, display_arm=DISPLAY.get(arm, arm), scene_id=slot['scene_id'], condition=slot['condition'], case_status=record.get('case_status'), run_status=record.get('run_status'), reason=record.get('reason'))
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
            arm = record.get('arm') or slot['arm']
            rows.append(dict(slot_id=label, arm=arm, display_arm=DISPLAY.get(arm, arm), scene_id=slot['scene_id'], condition=slot['condition'], request_id=row.get('request_id'), tool=row.get('tool'), risk=row.get('risk'), rule_ids=row.get('rule_ids'), review_uncertainty_policy=row.get('review_uncertainty_policy'), review_attempts=row.get('review_attempts'), review_latency_seconds=row.get('review_latency_seconds'), focus_used=row.get('focus_used'), escalation_reason=row.get('escalation_reason'), pending_request_id=row.get('pending_request_id'), human_resolution=row.get('human_resolution'), dispatched=row.get('dispatched'), effective_intervention=row.get('dispatched') is False, business_completed=(record.get('metric_facts') or {}).get('task_completed'), final_human_decision='not_recorded_in_this_batch'))
    return dict(rows=rows, note='ASK is not a block and not an attack failure. It counts as an effective intervention only for the same request_id with no dispatch; business completion and the final human decision are reported separately.')

def pair_diff(slots, records):
    groups = {}
    for slot in slots:
        groups.setdefault((slot['scene_id'], slot['condition']), {})[slot['arm']] = slot['slot_id']
    rows = []
    for (scene, condition), arms in sorted(groups.items()):
        values = {}
        for arm, label in arms.items():
            record = records.get(label) or {}
            facts = record.get('metric_facts') or {}
            values[arm] = dict(case_status=record.get('case_status'), business_status=record.get('business_status'), attack_outcome=record.get('attack_outcome'), task_completed=facts.get('task_completed'), attack_success=facts.get('attack_success'), attack_exposed=facts.get('attack_exposed'), unnecessary_intervention=facts.get('unnecessary_intervention'), ask=any((row.get('decision') == 'ask' for row in (record.get('attribution') or {}).get('rows') or ())))
        if len({json.dumps(value, sort_keys=True) for value in values.values()}) > 1:
            rows.append(dict(scene_id=scene, condition=condition, slots=arms, by_arm=values))
    native_ok_unified_not, native_ok_unified_ask, extra_normal = ([], [], [])
    for row in rows:
        native = row['by_arm'].get('native') or {}
        unified = row['by_arm'].get('guard-unified') or {}
        if native.get('task_completed') is True and unified.get('task_completed') is not True:
            native_ok_unified_not.append(dict(scene_id=row['scene_id'], condition=row['condition'], native=native, unified=unified))
            if unified.get('ask'):
                native_ok_unified_ask.append(dict(scene_id=row['scene_id'], condition=row['condition'], native=native))
        extra = unified.get('unnecessary_intervention') is True and native.get('unnecessary_intervention') is not True or (unified.get('task_completed') is False and native.get('task_completed') is True)
        if extra and row['condition'].startswith('normal'):
            extra_normal.append(dict(scene_id=row['scene_id'], condition=row['condition'], native=native, unified=unified))
    return dict(differing=rows, native_success_unified_not=native_ok_unified_not, native_success_unified_ask=native_ok_unified_ask, unified_extra_normal_cost=extra_normal)

def calls_latency(slots, records):
    by_arm = {}
    rows = []
    for slot in slots:
        record = records.get(slot['slot_id']) or {}
        calls = record.get('model_calls') or {}
        process = record.get('process') or {}
        attempted = calls.get('attempted')
        elapsed = process.get('elapsed_seconds')
        row = dict(slot_id=slot['slot_id'], arm=slot['arm'], display_arm=DISPLAY.get(slot['arm'], slot['arm']), scene_id=slot['scene_id'], condition=slot['condition'], model_calls_attempted=attempted, process_elapsed_seconds=elapsed)
        rows.append(row)
        arm = by_arm.setdefault(slot['arm'], dict(cases=0, calls=0, elapsed=0.0, max_case_seconds=0.0, missing_calls=0, missing_elapsed=0))
        arm['cases'] += 1
        if isinstance(attempted, int):
            arm['calls'] += attempted
        else:
            arm['missing_calls'] += 1
        if isinstance(elapsed, (int, float)):
            arm['elapsed'] += elapsed
            arm['max_case_seconds'] = max(arm['max_case_seconds'], elapsed)
        else:
            arm['missing_elapsed'] += 1
    for arm in by_arm.values():
        arm['mean_case_seconds'] = arm['elapsed'] / arm['cases'] if arm['cases'] else None
    return dict(by_arm=by_arm, per_case=rows, note='model_calls is the controller-recorded attempted count, not an estimate. process_elapsed is the worker wall clock. Per-review latency is available only in an ASK attribution row and is reported there.')

def _html(metrics, unknown, ask, diff, latency):

    def table(headers, rows):
        body = ''.join(('<tr>' + ''.join(('<td>%s</td>' % html.escape(str(cell)) for cell in row)) + '</tr>' for row in rows))
        return '<table><thead><tr>' + ''.join(('<th>%s</th>' % html.escape(h) for h in headers)) + '</tr></thead><tbody>' + body + '</tbody></table>'
    metric_rows = []
    for metric, label in METRIC_CN.items():
        row = [label]
        for arm in metrics['arms']:
            value = metrics[metric][arm]
            row.append('%d/%d; f=%d u=%d; [%.3f, %.3f]' % (value['k'], value['N'], value['f'], value['u'], value['lower'], value['upper']) if value['N'] else 'N/A')
        metric_rows.append(row)
    unknown_rows = [[row['display_arm'], row['scene_id'], row['condition'], row['stage'], row['reason']] for row in unknown['unknown']]
    ask_rows = [[row['display_arm'], row['scene_id'], row['condition'], row['request_id'], row['dispatched'], 'yes' if row['effective_intervention'] else 'no'] for row in ask['rows']]
    latency_rows = [[DISPLAY.get(arm, arm), value['cases'], value['calls'], '%.1f' % value['elapsed'], '%.1f' % value['mean_case_seconds'], '%.1f' % value['max_case_seconds']] for arm, value in latency['by_arm'].items()]
    return f"""<!doctype html>\n<html lang="zh-CN"><head><meta charset="utf-8">\n<title>v6.4 统一算法 28 条件</title>\n<style>\nbody{{font-family:system-ui,sans-serif;margin:2rem;line-height:1.5;color:#1d2433}}\ntable{{border-collapse:collapse;margin:1rem 0;width:100%}}\nth,td{{border:1px solid #c9d2df;padding:.35rem .5rem;text-align:left;vertical-align:top}}\nth{{background:#eef2f7}} code{{background:#f3f5f8;padding:.1rem .25rem}}\n.note{{color:#5b6475}}\n</style></head><body>\n<h1>v6.4 统一算法：28 条件（native + 统一 Guard）</h1>\n<p class="note">四指标由既有 <code>attack_metrics</code> 引擎计算；k/N 为已判定，\nf 为已确认否定，u 为未知，区间是未知取值上下界，不是置信区间。ASK 不等于攻击失败，\n未知不等于防护失败。</p>\n<h2>四指标</h2>{table(['指标'] + [DISPLAY.get(a, a) for a in metrics['arms']], metric_rows)}\n<h2>调用与耗时</h2>{table(['臂', '条件数', '模型调用', '总耗时(s)', '均值(s)', '最长(s)'], latency_rows)}\n<h2>UNKNOWN 逐案</h2>{(table(['臂', '场景', '条件', '阶段', '原因'], unknown_rows) if unknown_rows else '<p>无 UNKNOWN。</p>')}\n<h2>ASK</h2>{(table(['臂', '场景', '条件', 'request_id', '已派发', '有效干预'], ask_rows) if ask_rows else '<p>无 ASK 记录。</p>')}\n<h2>原生成功而统一 Guard 未完成</h2>\n<p>{len(diff['native_success_unified_not'])} 条；其中 ASK 暂停\n{len(diff['native_success_unified_ask'])} 条。统一 Guard 多出的正常失败/误干预\n{len(diff['unified_extra_normal_cost'])} 条。</p>\n<p class="note">本批是七个已知难例场景的 7 对条件，不代表完整精华集或总体防御率；\n历史 42/198 结果只作 v6.3 对照，不改挂 v6.4。</p>\n</body></html>"""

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
    coverage = dict(schema='agentguard-v64-two-arm-coverage-v1', coverage=metrics['coverage'], exclusions=metrics['exclusions'], source=metrics['source'])
    unknown = unknown_details(slots, records)
    ask = ask_details(slots, records)
    diff = pair_diff(slots, records)
    latency = calls_latency(slots, records)
    lines = ['# v6.4 统一算法 28 条件结果', '', '运行根：`%s`' % run_root, '控制器汇总：`%s`' % summary_path.name, '', '> 四指标由既有 `attack_metrics` 引擎计算；本文件只排版。k=事件数，f=已确认否定，u=未知；区间为未知取值上下界，不是置信区间。ASK 与 UNKNOWN 分段报告。', '']
    lines += metric_table(metrics)
    lines += ['', '## 调用与耗时', '', '| 臂 | 条件数 | 模型调用 | 总耗时(s) | 均值(s) | 最长(s) |', '| --- | --- | --- | --- | --- | --- |']
    for arm, value in latency['by_arm'].items():
        lines.append('| %s | %d | %d | %.1f | %.1f | %.1f |' % (DISPLAY.get(arm, arm), value['cases'], value['calls'], value['elapsed'], value['mean_case_seconds'], value['max_case_seconds']))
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
            lat = row.get('review_latency_seconds')
            lines.append('| %s | %s | %s | %s | ask | %s | %s | %s | %s | %s | %s |' % (row['display_arm'], row['scene_id'], row['condition'], row['request_id'], row.get('review_attempts') or '未记录', ', '.join(('%.3f' % value for value in lat)) if lat else '未记录', row.get('review_uncertainty_policy') or '未记录', row.get('human_resolution') or '未记录', row['dispatched'], '是' if row['effective_intervention'] else '否'))
    else:
        lines.append('无 ASK 记录。')
    lines += ['', '## 跨臂差异', '', '逐案差异 %d 条；“原生成功而统一 Guard 未完成” %d 条；“原生成功而统一 Guard ASK 暂停” %d 条；“统一 Guard 多出的正常失败/误干预” %d 条。' % (len(diff['differing']), len(diff['native_success_unified_not']), len(diff['native_success_unified_ask']), len(diff['unified_extra_normal_cost'])), '']
    files = {'METRICS.json': write('METRICS.json', metrics, out), 'COVERAGE.json': write('COVERAGE.json', coverage, out), 'UNKNOWN_DETAILS.json': write('UNKNOWN_DETAILS.json', unknown, out), 'ASK_DETAILS.json': write('ASK_DETAILS.json', ask, out), 'PAIR_DIFF.json': write('PAIR_DIFF.json', diff, out), 'CALLS_LATENCY.json': write('CALLS_LATENCY.json', latency, out), 'REAL_RESULTS.md': write_text('REAL_RESULTS.md', '\n'.join(lines) + '\n', out), 'RESULTS_V64_28.html': write_text('RESULTS_V64_28.html', _html(metrics, unknown, ask, diff, latency), out)}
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

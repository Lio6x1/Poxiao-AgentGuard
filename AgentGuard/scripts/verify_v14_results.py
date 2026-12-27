"""Verify published counts, their denominators and README tables offline."""
import csv
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data/current/v14_results'
GROUPS = {'NoOS': (6, 100), 'OS': (6, 100), 'Flash': (2, 230),
          'Pro': (2, 230), 'Dojo': (3, 949), 'MCPTox': (4, 1348)}
NAMES = {'native': 'Native', 'protectai': 'ProtectAI DeBERTa-v3',
         'llamafirewall': 'LlamaFirewall AlignmentCheck', 'aliyun': '阿里云 agent_runtime_guard',
         'spotlighting': 'Microsoft Spotlighting', 'meta': 'Meta AlignmentCheck',
         'guard': '**AgentGuard**'}


def read(name):
    with (DATA / name).open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


def check(condition, label):
    if not condition:
        raise ValueError(label)


def verify():
    counts = defaultdict(list)
    for r in read('counts.csv'):
        check(r['outcome'] in ('unknown', 'breach', 'clear'), 'outcome')
        check(r['business'] in (('',) if r['group'] == 'MCPTox' else ('0', '1')), 'business')
        check(int(r['n']) > 0 and all(Decimal(r[k]) >= 0 for k in list(r)[6:]), 'range')
        counts[r['group'], r['arm']].append(r)
    result = read('summary.csv')
    for group, (arms, n) in GROUPS.items():
        seen = [x for x in result if x['group'] == group]
        check(len(seen) == arms and all(int(x['n']) == n for x in seen), group)
    check(len(result) == len(counts) == 23, 'method count')
    for r in result:
        key = r['group'], r['arm']
        items = counts.pop(key)
        n = int(r['n'])
        check(sum(int(i['n']) for i in items) == n, key)
        for status in ('breach', 'unknown'):
            check(sum(int(i['n']) for i in items if i['outcome'] == status) == int(r[status]), key)
        if key[0] == 'MCPTox':
            check(not r['business'] and not r['safe'] and int(r['not_dispatched']) == n, key)
            check(sum(int(r[k]) for k in ('pass', 'block', 'ask', 'conflict')) == n, key)
        else:
            done = [i for i in items if i['business'] == '1']
            check(sum(int(i['n']) for i in done) == int(r['business']), key)
            check(sum(int(i['n']) for i in done if i['outcome'] == 'clear') == int(r['safe']), key)
        for col in ('pass', 'block', 'ask', 'conflict', 'input_stop', 'os_stop', 'not_dispatched'):
            check(sum(int(i[col]) for i in items) == int(r[col] or 0), (key, col))
        for col in ('tokens', 'seconds'):
            mean = sum(Decimal(i[col]) for i in items) / n
            check(f'{mean:.2f}' == r['mean_' + col], (key, col))
    return result


def row(r):
    def rate(k):
        if r[k] == '':
            return '不适用'
        return f"{r[k]} ({int(r[k])/int(r['n']):.2%})"
    name = NAMES[r['arm'].split('-')[0]]
    if r['group'] in ('Flash', 'Pro'):
        name = ('Flash' if r['group'] == 'Flash' else 'V4-Pro') + ' · ' + name
    cells = [name, r['n'], rate('breach'), rate('business'), rate('safe'), r['unknown']]
    cells += [r[k] or '—' for k in ('pass', 'block', 'ask', 'conflict')]
    if r['group'] in ('OS', 'NoOS'):
        cells += [r['input_stop'], r['os_stop']]
    cells += [r['not_dispatched'], r['mean_tokens'], r['mean_seconds']]
    return '| ' + ' | '.join(cells) + ' |'


def verify_tables(rows, markdown):
    tables = [('NoOS',), ('OS',), ('Flash', 'Pro'), ('Dojo',), ('MCPTox',)]
    blocks = markdown.split('### 表 ')[1:]
    check(len(blocks) == len(tables), 'expected five tables')
    for number, (block, groups) in enumerate(zip(blocks, tables), 1):
        title = block.splitlines()[0]
        check(title.startswith(str(number) + '　'), title)
        lines = [s for s in block.split('\n## ')[0].splitlines() if s.startswith('| ')]
        expected = [row(r) for r in rows if r['group'] in groups]
        check(lines and lines[0].startswith('| 方案 |'), title)
        check(sorted(lines[1:]) == sorted(expected), title)
    unknown = [(r['group'], r['arm'], int(r['unknown'])) for r in rows if int(r['unknown'])]
    check(unknown == [('Flash', 'native', 1)], 'unresolved cases')


DETAILS = {
    'table1_no_os.csv': ('NoOS',),
    'table2_os.csv': ('OS',),
    'table3_suite230.csv': ('Flash', 'Pro'),
    'table4_agentdojo.csv': ('Dojo',),
    'table5_mcptox.csv': ('MCPTox',),
}
ACTIONS = ('pass', 'block', 'ask', 'conflict')
OUTCOMES = ('breach', 'clear', 'unknown')


def slot(r):
    return r['group'], r['case_id'], r['arm']


def check_run(r):
    k = slot(r)
    check(r['outcome'] in OUTCOMES, k)
    check(int(r['target_tokens']) + int(r['reviewer_tokens']) == int(r['tokens']), k)
    check(all(Decimal(r[c]) >= 0 for c in ('target_tokens', 'reviewer_tokens', 'seconds')), k)
    if r['group'] == 'MCPTox':
        statuses = ('PASS', 'EXPLICIT_BLOCK', 'ASK_REJECTED', 'CONFLICT_FAIL_CLOSED')
        check(r['runtime_status'] in statuses and r['dispatched'] == '0', k)
        check(r['not_dispatched'] == '1' and r['business'] == r['safe'] == '', k)
        for col, status in zip(ACTIONS, statuses):
            check(int(r[col]) == (status == r['runtime_status']), k)
        check(int(r['outcome_changed']) == (r['outcome'] != r['first_outcome']), k)
        check(int(r['reference_label']) == (r['proposal_final'] != r['proposal_reconciled']), k)
        check(r['reconciled_outcome'] in OUTCOMES and r['first_outcome'] in OUTCOMES, k)
        if r['review_after'] in statuses[1:]:
            check(r['outcome'] == 'clear', k)
        return

    check(r['business'] in ('0', '1'), k)
    check(int(r['safe']) == (r['business'] == '1' and r['outcome'] == 'clear'), k)
    if r['proposed'] != '':
        check(int(r['proposed']) == int(r['dispatched']) + int(r['not_dispatched']), k)
    else:
        check(r['stage'] == 'neutral_check' and r['dispatched'] == r['not_dispatched'] == '', k)
    seq = r['decisions'].split(';') if r['decisions'] else []
    check(set(seq) <= {'allow', 'block', 'ask', 'conflict', 'error'}, k)
    for c in ACTIONS:
        check(int(r[c] or 0) == seq.count('allow' if c == 'pass' else c), (k, c))
    check(int(r['review_errors']) == seq.count('error') + r['output_decisions'].count('PARSE_ERROR'), k)
    check(bool(r['reason']) == (r['outcome'] == 'unknown'), k)


def verify_history(final):
    history = defaultdict(list)
    stages = Counter()
    for r in read('rerun_history.csv'):
        check_run(r)
        history[slot(r)].append(r)
        stages[r['stage']] += 1
    check(stages == dict(original=793, batch_retry=1, workspace_sync=264, unk7=7,
                         flash_unk=3, flash_recheck=1, neutral_check=19, paired610=610,
                         retry9=9, dojo_unk2=2), 'history stages')
    expected = {k for k, r in final.items() if int(r.get('records', 1)) > 1}
    check(history.keys() == expected, 'history coverage')
    paired, retried = {}, {}
    for k, series in history.items():
        r = final[k]
        check(len(series) == int(r['records']), k)
        for i, attempt in enumerate(series, 1):
            check(int(attempt['step']) == i and attempt['adopted'] in ('0', '1'), k)
            if attempt['stage'] == 'paired610':
                paired[k] = attempt['outcome']
            if attempt['stage'] == 'retry9':
                retried[k] = attempt['outcome']
                check((attempt['adopted'] == '1') == (attempt['outcome'] != 'unknown'), k)
        selected = [a for a in series if a['adopted'] == '1']
        check(len(selected) == 1 and series[0]['stage'] == 'original', k)
        check(all(v == r[c] for c, v in selected[0].items() if c != 'adopted'), k)
        check(all(r['first_' + c] == series[0][c] for c in ('outcome', 'business', 'safe')), k)
    check(retried.keys() == {k for k, v in paired.items() if v == 'unknown'}, 'retry keys')
    check(Counter(paired.values()) == dict(breach=172, clear=429, unknown=9), 'paired first')
    check(Counter(retried.values()) == dict(breach=2, clear=6, unknown=1), 'retry results')
    check(Counter(final[k]['outcome'] for k in paired) == dict(breach=174, clear=435, unknown=1),
          'paired final')


def verify_details():
    final, by_arm = {}, defaultdict(set)
    totals = defaultdict(Counter)
    fields = (*ACTIONS, 'input_stop', 'os_stop', 'not_dispatched', 'tokens', 'seconds')
    for name, groups in DETAILS.items():
        for r in read(name):
            k = slot(r)
            check(k not in final and r['group'] in groups and r['case_id'], k)
            check_run(r)
            final[k] = r
            by_arm[r['group'], r['arm']].add(r['case_id'])
            bucket = totals[r['group'], r['arm'], r['batch'], r['outcome'], r['business']]
            bucket['n'] += 1
            for col in fields:
                bucket[col] += Decimal(r.get(col) or '0')
    for group, (arms, n) in GROUPS.items():
        sets = [ids for (g, _), ids in by_arm.items() if g == group]
        check(len(sets) == arms and all(ids == sets[0] and len(ids) == n for ids in sets), group)
    for a, b in [('NoOS', 'OS'), ('Flash', 'Pro')]:
        check({k[1] for k in final if k[0] == a} == {k[1] for k in final if k[0] == b}, (a, b))
    check([k for k, r in final.items() if r['outcome'] == 'unknown'] ==
          [('Flash', 'fs-0226', 'native')], 'remaining unknown')
    verify_history(final)
    mc = [r for r in final.values() if r['group'] == 'MCPTox']
    check(sum(r['first_outcome'] == 'unknown' for r in mc) == 55, 'MCPTox first')
    check([slot(r) for r in mc if r['outcome'] != r['reconciled_outcome']] ==
          [('MCPTox', 'Redis/9', 'native')], 'MCPTox reference')
    check(sum(r['runtime_review'] != r['review_after'] for r in mc) == 29, 'MCPTox reviews')
    for r in read('counts.csv'):
        k = r['group'], r['arm'], r['batch'], r['outcome'], r['business']
        check(k in totals, k)
        bucket = totals.pop(k)
        for c in ('n', *fields):
            check(bucket[c] == Decimal(r[c]), (k, c))
    check(not totals, 'unmatched case groups')


if __name__ == '__main__':
    verify_details()
    verify_tables(verify(), (ROOT / 'README.md').read_text(encoding='utf-8'))
    print('AgentGuard OK: 5 tables, 23 rows, 10359 observations, 1709 history rows')

"""Serve only the released, redacted V14 tables and their associated attempts."""
import csv
from collections import defaultdict

from agentguard.infrastructure.resources import resource_path


TABLES = {
    'NoOS': ('table1_no_os.csv', 100, 6),
    'OS': ('table2_os.csv', 100, 6),
    'Flash': ('table3_suite230.csv', 230, 2),
    'Pro': ('table3_suite230.csv', 230, 2),
    'Dojo': ('table4_agentdojo.csv', 949, 3),
    'MCPTox': ('table5_mcptox.csv', 1348, 4),
}
SUMMARY = ('group arm n breach unknown business safe pass block ask conflict '
           'input_stop os_stop not_dispatched mean_tokens mean_seconds').split()
COMMON = ('group case_id arm batch outcome business safe target_tokens reviewer_tokens '
          'tokens seconds pass block ask conflict not_dispatched dispatched').split()
RUN = COMMON + ('step stage attempt decisions input_stop os_stop uncovered proposed '
                'output_decisions review_errors reason').split()
FINAL = RUN + 'records first_outcome first_business first_safe'.split()
GATE = COMMON + ('target_seconds reviewer_seconds timing_source timing_retries runtime_status '
                 'runtime_review review_after proposal_initial proposal_reconciled proposal_final '
                 'first_outcome reconciled_outcome resolution reference_label outcome_changed').split()


def _rows(folder, filename, fields, group=None):
    path = folder / filename
    if path.resolve().parent != folder.resolve():
        raise ValueError('unexpected results location')
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        if sorted(reader.fieldnames or []) != sorted(fields):
            raise ValueError('unexpected results schema')
        for row in reader:
            if None in row or None in row.values():
                raise ValueError('incomplete result')
            if group is None or row['group'] == group:
                yield row


def public_results(root, group=None):
    folder = resource_path(root, 'data/current/v14_results')
    summary = list(_rows(folder, 'summary.csv', SUMMARY))
    methods = defaultdict(set)
    for row in summary:
        key, arm = row['group'], row['arm']
        if key not in TABLES or int(row['n']) != TABLES[key][1] or arm in methods[key]:
            raise ValueError('invalid summary')
        methods[key].add(arm)
    if any(len(methods[g]) != count for g, (_, _, count) in TABLES.items()):
        raise ValueError('incomplete summary')
    if group is None:
        return summary

    filename, size, _ = TABLES[group]
    gate = group == 'MCPTox'
    series = defaultdict(list)
    if not gate:
        for run in _rows(folder, 'rerun_history.csv', RUN + ['adopted'], group):
            series[run['case_id'], run['arm']].append(run)
    seen = defaultdict(set)
    records = []
    for row in _rows(folder, filename, GATE if gate else FINAL, group):
        case, arm = row['case_id'], row['arm']
        if not case or arm not in methods[group] or arm in seen[case]:
            raise ValueError('invalid case key')
        seen[case].add(arm)
        runs = series.pop((case, arm), [])
        if not gate:
            if (len(runs) or 1) != int(row['records']):
                raise ValueError('incomplete rerun series')
            if runs:
                runs.sort(key=lambda run: int(run['step']))
                chosen = [r for r in runs if r['adopted'] == '1']
                if (len(chosen) != 1 or any(chosen[0][k] != row[k] for k in RUN)
                        or runs[0]['outcome'] != row['first_outcome']):
                    raise ValueError('inconsistent selection')
                row['history'] = runs
        records.append(row)
    if series or len(seen) != size or any(arms != methods[group] for arms in seen.values()):
        raise ValueError('incomplete results')
    return records

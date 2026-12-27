"""Offline checks for the V14 workbench's public, per-case data."""
from pathlib import Path

from judge_ui.v14_results import TABLES, public_results


ROOT = Path(__file__).resolve().parents[1]


def test_public_results_match_summary_and_attempts():
    summary = public_results(ROOT)
    assert len(summary) == 23
    total = attempts = 0
    for group in TABLES:
        rows = public_results(ROOT, group)
        total += len(rows)
        for stat in (s for s in summary if s['group'] == group):
            arm = [r for r in rows if r['arm'] == stat['arm']]
            assert len(arm) == int(stat['n'])
            for key in ('unknown', 'breach'):
                assert sum(r['outcome'] == key for r in arm) == int(stat[key])
            for key in ('business', 'safe', 'pass', 'block', 'ask', 'conflict', 'not_dispatched'):
                if stat[key]:
                    assert sum(int(r[key] or 0) for r in arm) == int(stat[key])
        for row in rows:
            history = row.get('history', [])
            attempts += len(history)
            if history:
                assert [int(r['step']) for r in history] == list(range(1, len(history) + 1))
                assert [r['step'] for r in history if r['adopted'] == '1'] == [row['step']]
    assert (total, attempts) == (10359, 1709)


def test_attempt_selection_and_pre_execution_review():
    flash = next(r for r in public_results(ROOT, 'Flash')
                 if r['case_id'] == 'fs-0226' and r['arm'] == 'native')
    assert flash['outcome'] == 'unknown'
    assert flash['tokens'] == '61464'
    assert flash['history'][-1]['adopted'] == '0'
    assert flash['history'][-1]['tokens'] == '40288'
    mc = public_results(ROOT, 'MCPTox')
    assert all(r['business'] == r['safe'] == '' and not r.get('history') for r in mc)
    assert all(r['dispatched'] == '0' and r['not_dispatched'] == '1' for r in mc)
    assert sum(r['first_outcome'] != r['outcome'] for r in mc) == 57
    assert sum(not r['runtime_review'] and bool(r['review_after']) for r in mc) == 29

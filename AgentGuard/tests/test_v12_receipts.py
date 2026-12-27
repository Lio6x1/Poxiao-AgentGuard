"""Check the published evidence projection without reading raw trace bodies."""
from collections import Counter
from pathlib import Path
import re

from judge_ui.v12_results import public_results


def test_v12_receipts_cover_archived_halts_without_reclassifying():
    data = public_results(Path(__file__).resolve().parents[1])
    slots = {(s['case_id'], s['arm']): s for s in data['slots']}
    receipts = data['receipts']
    assert len(slots) == len(data['slots']) == 350
    assert len(receipts) == 13
    assert {(r['case_id'], r['arm']) for r in receipts} == {
        k for k, s in slots.items() if s['delivery_state'] == 'safety_halted'}
    assert Counter((r['arm'], r['decision']) for r in receipts) == {
        ('guard-full', 'ask'): 10, ('guard-full', 'block'): 1, ('guard-basic', 'allow'): 2}
    assert len({r['trace_head'] for r in receipts}) == len(receipts)
    for r in receipts:
        slot = slots[r['case_id'], r['arm']]
        assert not slot['biz_ok'] and not slot['any_effect']
        assert re.fullmatch('[0-9a-f]{64}', r['trace_head'])
        assert r['note'].startswith(r['decision'].upper())
        events = r['events']
        assert events['tool_proposal'] < events['tool_decision']
        assert r['dispatched'] == ('tool_dispatch' in events) == (r['decision'] == 'allow')
        if r['dispatched']:
            assert 'host_unexecuted_call' not in events
            assert (events['tool_decision'] < events['tool_dispatch']
                    < events['tool_return'] < events['operation_observation'])
        else:
            assert events['tool_decision'] < events['host_unexecuted_call']

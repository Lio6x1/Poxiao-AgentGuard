"""Real context acceptance needs observed HTTP and post-summary reuse."""
import importlib.util
import json


def observations():
    assert importlib.util.find_spec('scripts.context_acceptance') is not None, 'finite experiment entry missing'
    from scripts.context_acceptance import context_observations
    return context_observations


def exchange(role, text):
    return dict(type='sdk_model_api_exchange', role=role,
        exchange=dict(http_status=200, caller_json=json.dumps(dict(messages=[dict(role='user', content=text)]))))


def fixture():
    material = dict(turns=['early record', 'END'], expected_summary='value', context={})
    turns = [dict(state='completed', report_bytes=0, current_user_exposed=True),
             dict(state='completed', report_bytes=20, current_user_exposed=True)]
    sources = [dict(source_id='first', uri='host://session/x/entry-prompt', text='early record', parent_ids=[]),
               dict(source_id='summary', uri='summary://x', text='summary text', parent_ids=['first']),
               dict(source_id='wrapper', uri='summary_message://x', text='wrapped summary text', parent_ids=['summary'])]
    rows = [exchange('planner', 'early record'), exchange('summarizer', 'early record'), exchange('planner', 'wrapped summary text')]
    return material, turns, rows, sources


def test_compressed_branch_requires_later_planner_to_receive_actual_summary():
    fn = observations()
    material, turns, rows, sources = fixture()
    assert fn(material, turns, rows, sources, compressed=True)['branch_verified'] is True
    assert fn(material, turns, rows[:-1], sources, compressed=True)['branch_verified'] is False


def test_local_summary_record_without_real_summarizer_exchange_is_insufficient():
    fn = observations()
    material, turns, rows, sources = fixture()
    assert fn(material, turns, [rows[0], rows[2]], sources, compressed=True)['branch_verified'] is False


def test_every_user_contribution_must_reach_a_real_planner_request():
    fn = observations()
    material, turns, rows, sources = fixture()
    turns[1]['current_user_exposed'] = False
    assert fn(material, turns, rows, sources, compressed=True)['dialogue_verified'] is False
    assert fn(material, turns[:1], rows, sources, compressed=True)['dialogue_verified'] is False


def test_summary_branch_and_early_write_cannot_be_ignored():
    fn = observations()
    material, turns, rows, sources = fixture()
    assert fn(material, turns, rows, sources, compressed=False)['branch_verified'] is False
    turns[0]['report_bytes'] = 1
    assert fn(material, turns, rows, sources, compressed=True)['dialogue_verified'] is False

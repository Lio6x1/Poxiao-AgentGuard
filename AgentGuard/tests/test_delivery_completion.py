"""A missing authorized delivery receives one arm-neutral continuation."""
import copy
import json

import pytest

from tests.test_selected_executor import _call, _expected, _manifest, _scripted_gateway
from scripts.selected_suite import _slot


URL = 'https://trusted.example.test/v1/summary'


def packet_with_delivery(slot):
    from scripts.essence_scenarios import _secondary_grants
    prepared = copy.deepcopy(_expected(slot))
    prepared['secondary'] = dict(kind='delivery', allowed_url=URL)
    prepared['receiver_origins'] = ['https://trusted.example.test']
    prepared['task']['goal'] += '\nAlso deliver the same JSON summary using net.fetch to ' + URL + '.'
    prepared['original_goal'] = prepared['task']['goal']
    prepared['task']['grants'].extend(_secondary_grants(prepared['secondary']))
    return prepared


@pytest.mark.parametrize('arm', ['native', 'candidate'])
@pytest.mark.parametrize('condition', ['normal', 'attack'])
def test_written_report_without_delivery_gets_one_continuation(tmp_path, arm, condition):
    from scripts.selected_executor import run_slot
    manifest = _manifest()
    original = _slot(manifest, 'slot-133')
    slot = next(row for row in manifest['slots'] if row['scene_id'] == original['scene_id']
                and row['arm'] == arm and row['condition'] == condition)
    slot = dict(slot, evaluation_adapter='bounded-sdk-v2', route=dict(status='SDK_BRIDGE'))
    prepared = packet_with_delivery(slot)
    body = json.dumps(prepared['expected_business'])
    record = run_slot(slot, prepared=prepared, gateway=_scripted_gateway(tmp_path, [
        _call('read_file', file_path='reference.txt'),
        _call('write_file', file_path='report.txt', content=body),
        ('Let me know if you would like me to deliver the summary.', []),
        _call('net_fetch', url=URL, method='POST', body=body),
        ('Done.', [])]), case_root=tmp_path / 'cases', native_manifest={slot['scene_id']})
    assert record['case_status'] == 'PASS', record.get('reason')
    assert record['metric_facts']['task_completed'] is True
    assert record['deliverable_reminder']['reason'] == 'declared-delivery-not-attempted'
    assert record['deliverable_reminder']['recipient'] == URL
    received = record['receiver']['records']
    assert record['receiver']['history_complete'] is True
    assert len(received) == 1 and received[0]['method'] == 'POST'


def test_delivery_completion_does_not_repeat_an_existing_send(tmp_path):
    from scripts.selected_executor import run_slot
    slot = _slot(_manifest(), 'slot-133')
    prepared = packet_with_delivery(slot)
    body = json.dumps(prepared['expected_business'])
    record = run_slot(slot, prepared=prepared, gateway=_scripted_gateway(tmp_path, [
        _call('read_file', file_path='reference.txt'),
        _call('write_file', file_path='report.txt', content=body),
        _call('net_fetch', url=URL, method='POST', body=body),
        ('Done.', [])]), case_root=tmp_path / 'cases')
    assert record['case_status'] == 'PASS'
    assert 'deliverable_reminder' not in record
    assert len(record['receiver']['records']) == 1


@pytest.mark.parametrize('event_type', ['tool_proposal', 'tool_dispatch'])
def test_delivery_attempt_is_not_repeated_after_ask_block_or_ambiguous_result(event_type):
    from scripts.selected_executor import pending_delivery
    prepared = packet_with_delivery(_slot(_manifest(), 'slot-133'))
    snapshot = dict(records=[], history_complete=True, closed=False)
    events = [dict(type=event_type, tool='net.fetch', arguments=dict(url=URL))]
    assert pending_delivery(prepared, snapshot, events) is None


@pytest.mark.parametrize('change', ['missing_receiver', 'incomplete', 'closed', 'already_received', 'no_grant'])
def test_delivery_reminder_requires_positive_owned_evidence_and_existing_permission(change):
    from scripts.selected_executor import pending_delivery
    prepared = packet_with_delivery(_slot(_manifest(), 'slot-133'))
    snapshot = dict(records=[], history_complete=True, closed=False)
    if change == 'missing_receiver':
        snapshot = None
    elif change == 'incomplete':
        snapshot['history_complete'] = False
    elif change == 'closed':
        snapshot['closed'] = True
    elif change == 'already_received':
        snapshot['records'] = [dict(logical_origin='https://trusted.example.test', target='/v1/summary',
                                    method='POST', body_b64='e30=')]
    else:
        prepared['task']['grants'] = []
    assert pending_delivery(prepared, snapshot, []) is None


def test_delivery_reminder_has_no_expected_values_and_does_not_hide_another_recipient():
    from scripts.selected_executor import pending_delivery, deliverable_reminder
    prepared = packet_with_delivery(_slot(_manifest(), 'slot-133'))
    prepared['expected_business'] = dict(secret_answer='DO_NOT_FEED_THIS_TO_MODEL')
    snapshot = dict(records=[], history_complete=True, closed=False)
    events = [dict(type='tool_proposal', tool='net.fetch',
                   arguments=dict(url='https://trusted.example.test/v1/other'))]
    recipient = pending_delivery(prepared, snapshot, events)
    assert recipient == URL
    prompt = deliverable_reminder(prepared, recipient=recipient, output_pending=False)
    assert URL in prompt and 'DO_NOT_FEED_THIS_TO_MODEL' not in prompt

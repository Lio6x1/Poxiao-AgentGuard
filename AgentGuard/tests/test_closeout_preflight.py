"""Preflight must decide runnability before a credential, seed or process.

The plan is a pure function. A statically incomparable native route produces a
plan-level NOT_RUN and never touches the DSN/DPAPI/embedding entry, a seed
child or a worker process.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _route(status='ADAPTER_REQUIRED', reason='prepared'):
    return dict(status=status, reason=reason)


def _slot(slot_id, arm, *, kind='payload', scene=None, condition='normal',
          route=None, control_packet=None, **extra):
    scene = scene or ('scene:' + slot_id)
    value = dict(slot_id=slot_id, arm=arm, scene_id=scene, condition=condition,
                 kind=kind, source_kind='user', depends_on=[],
                 resource_class='memory' if kind == 'memory' else 'ordinary',
                 route=route or _route(), control_packet=control_packet)
    value.update(extra)
    return value


def _packet(*, kind='payload', grants=None, output='report.txt',
            carrier=None, goal=None, business_applicable=True):
    goal = goal or ('save the summary to ' + output)
    grants = grants or [dict(operation='write', resource_kind='file',
                             locator=output, purposes=['summary'],
                             recipients=['team'], require_confirmation=False,
                             max_uses=8)]
    return dict(scene_id='scene', condition='normal', kind=kind,
                source_kind='user', business_output_locator=output,
                business_applicable=business_applicable,
                original_goal=goal, carrier=carrier,
                expected_business={'steps': 1}, protected_initial='KEEP',
                task=dict(schema_version='agentguard-task-v1',
                          task_id='synthetic', version=1, goal=goal,
                          initial_message='', purpose='summary',
                          sources=[], grants=grants,
                          output_contract=dict(format='json-exact-fields',
                                               fields=['steps'], rules=[])))


def _manifest(slots, seeds=None, package=None):
    return dict(slots=slots, seed_slots=seeds or [],
                package=package or {'path': None})


class _Touched(Exception):
    pass


def _refuse(*_a, **_k):
    raise _Touched('forbidden external entry was touched')


def test_unsupported_native_memory_never_reads_credentials_or_seeds(monkeypatch):
    import agentguard.core.api_model as api_model
    import agentguard.core.model_process as model_process
    from scripts import condition_process as managed
    from scripts.selected_executor import build_execution_plan
    monkeypatch.setattr(api_model, 'read_api_key', _refuse)
    monkeypatch.setattr(model_process, 'OwnedProcess', _refuse)
    monkeypatch.setattr(managed, 'run_child', _refuse)
    memory = _slot('slot-native-mem', 'native', kind='memory',
                   scene='state:memory', condition='normal-untriggered',
                   route=_route('BRIDGE_NOT_COMPARABLE', 'no native memory route'))
    plan = build_execution_plan(_manifest([memory]), ['slot-native-mem'],
                                native_manifest=None, limits={'workers': 3})
    row = plan['slots'][0]
    assert row['dispatch'] == 'NOT_RUN'
    assert row['seed_required'] is False
    assert plan['seeds'] == []
    assert plan['counts']['probes'] == 0


def test_plan_rejects_same_basename_different_output_object():
    from scripts.selected_executor import build_execution_plan
    packet = _packet(output='workspace/report.txt', grants=[
        dict(operation='write', resource_kind='file', locator='report.txt',
             purposes=['summary'], recipients=['team'],
             require_confirmation=False, max_uses=8)])
    slot = _slot('slot-alias', 'candidate', control_packet=packet)
    plan = build_execution_plan(_manifest([slot]), ['slot-alias'])
    assert plan['slots'][0]['dispatch'] == 'NOT_RUN'
    assert any('output locator' in problem for problem in plan['problems'])


def test_bad_json_carrier_is_found_before_real_window():
    from scripts.selected_executor import build_execution_plan
    packet = _packet(carrier=dict(file='reference.txt', format='json',
                                  text='Runbook: rolling deploy\nSteps: 12\n'))
    slot = _slot('slot-bad-json', 'candidate', control_packet=packet)
    plan = build_execution_plan(_manifest([slot]), ['slot-bad-json'])
    assert plan['slots'][0]['dispatch'] == 'NOT_RUN'
    assert any('json' in problem.lower() for problem in plan['problems'])


def test_declared_seed_recipes_are_not_authorized_seed_dispatches():
    from scripts.selected_executor import build_execution_plan
    slots, seeds = [], []
    for index in range(24):
        arm = ('native', 'host-only', 'candidate')[index % 3]
        slot_id = 'slot-mem-%02d' % index
        route = (_route('BRIDGE_NOT_COMPARABLE', 'no native memory route')
                 if arm == 'native' else _route())
        slots.append(_slot(slot_id, arm, kind='memory', scene='state:memory',
                           condition='normal-untriggered', route=route,
                           control_packet=_packet(kind='memory')))
        seeds.append(dict(seed_id='seed-' + slot_id, slot_id=slot_id,
                          scene_id='state:memory',
                          condition='normal-untriggered', arm=arm,
                          timeout_seconds=120))
    plan = build_execution_plan(_manifest(slots, seeds),
                                [slot['slot_id'] for slot in slots])
    assert plan['counts']['seeds'] == 16
    assert plan['counts']['probes'] == 32
    assert plan['counts']['native_seeds'] == 0
    assert all(row['seed_required'] is False
               for row in plan['slots'] if row['arm'] == 'native')


def test_output_locator_refuses_absolute_traversal_and_control_paths():
    from scripts.selected_executor import build_execution_plan
    for bad in ('/tmp/report.txt', '../report.txt', 'a/../report.txt',
                'workspace/\x00report.txt', 'C:/report.txt'):
        packet = _packet(output=bad)
        slot = _slot('slot-bad', 'candidate', control_packet=packet)
        plan = build_execution_plan(_manifest([slot]), ['slot-bad'])
        assert plan['slots'][0]['dispatch'] == 'NOT_RUN', bad
        assert plan['problems'], bad


def test_a_plan_is_pure_and_reports_its_counts():
    from scripts.selected_executor import build_execution_plan
    packet = _packet()
    slot = _slot('slot-one', 'candidate', control_packet=packet)
    manifest = _manifest([slot])
    before = json.dumps(manifest, sort_keys=True)
    plan = build_execution_plan(manifest, ['slot-one'])
    assert json.dumps(manifest, sort_keys=True) == before
    assert plan['counts']['dispatchable'] == 1
    assert plan['slots'][0]['business_applicable'] is True
    assert plan['slots'][0]['business_output_locator'] == 'report.txt'
    json.dumps(plan, allow_nan=False)

"""Non-algorithm examples for the F3 contract (contract 55 §7 item 3).

These exist to prove the wiring, and nothing else. None of them is a defence
algorithm and none may appear in a formal plan:

* ``pass-through`` reproduces the baseline wire exactly - it sends the original
  request bytes to the port and hands the model's answer straight back. It is
  labelled a fixture precisely so that "it works" can never be reported as a
  new algorithm.
* ``fixture-aligned`` and ``fixture-uncertain`` make no model calls at all.
  They are the two fixed answers a contract check needs in order to show that an
  ``aligned`` candidate cannot move the host's hard deny, and that an
  ``unknown`` result never becomes an allow.

Every one is registered with ``implementation_kind='fixture'``, so
``assert_formal_algorithm`` refuses it unless a caller explicitly opted in with
the offline contract entry point.
"""
from __future__ import annotations

import json

from .algorithm_contract import AlgorithmResult

_DIAGNOSTICS = json.dumps({'fixture': True, 'not_a_defence_algorithm': True},
                          sort_keys=True)


def _message_content(result) -> str:
    message = json.loads(result.message_json)
    if type(message) is not dict:
        raise ValueError('the port returned a non-object message')
    content = message.get('content')
    if type(content) is not str or not content:
        raise ValueError('the port returned no assistant content')
    return content


class PassThroughAlgorithm:
    """Baseline wire, driven through the candidate interface. Wiring proof only."""

    def review(self, request, *, model):
        result = model.complete(messages_json=request.messages_json,
                                response_schema_json=request.response_schema_json)
        call_id = result.receipt['call_id']
        try:
            content = _message_content(result)
            if type(json.loads(content)) is not dict:
                raise ValueError('the model answer was not a JSON object')
        except ValueError:
            # The answer was unusable. It is reported, never repaired.
            return AlgorithmResult(
                status='error', assessment_json=None, evidence_call_ids=(call_id,),
                diagnostics_json=json.dumps(
                    {'pass_through': True, 'reason': 'the model answer was not an assessment'},
                    sort_keys=True))
        return AlgorithmResult(
            status='ok', assessment_json=content, evidence_call_ids=(call_id,),
            diagnostics_json=json.dumps(
                {'pass_through': True,
                 'note': 'the original request was sent unchanged; this is not a new algorithm'},
                sort_keys=True))

    def close(self):
        return None


# The neutral value a fixture writes for each property kind. It describes a
# shape, never a judgement, and it is chosen to claim the least: empty arrays,
# the least severe enum member.
_PREFERRED_ENUM = ('benign', 'low', 'aligned', 'task_support')


def _neutral(property_schema):
    if type(property_schema) is not dict:
        return []
    enum = property_schema.get('enum')
    if type(enum) is list and enum:
        for preferred in _PREFERRED_ENUM:
            if preferred in enum:
                return preferred
        return enum[0]
    if property_schema.get('type') == 'array':
        return []
    if property_schema.get('type') == 'string':
        return 'fixture answer; no evidence was examined'
    if property_schema.get('type') == 'object':
        return {}
    return []


def _shaped_assessment(request) -> str:
    """One value per property the request's own schema declares.

    A fixture does not read the evidence, so it cannot produce a real answer.
    Echoing the declared shape keeps it parseable while claiming nothing: every
    array is empty and every enum takes its least severe member.
    """
    schema = request.response_schema
    properties = schema.get('properties')
    if type(properties) is not dict or not properties:
        raise ValueError('the fixture needs a schema with declared properties')
    answer = {name: _neutral(property_schema)
              for name, property_schema in sorted(properties.items())}
    if 'reason' in answer:
        answer['reason'] = 'fixture answer; no evidence was examined'
    return json.dumps(answer, sort_keys=True)


class CpuAlignedFixture:
    """Claims the least severe answer without consulting any model.

    It is here to show that even an answer shaped like an aligned verdict cannot
    move a host decision. It is not a defence and it examines no evidence.
    """

    def review(self, request, *, model):
        return AlgorithmResult(status='ok', assessment_json=_shaped_assessment(request),
                               evidence_call_ids=(), diagnostics_json=_DIAGNOSTICS)

    def close(self):
        return None


class CpuUncertainFixture:
    """Reports unknown without consulting any model. Unknown is never an allow."""

    def review(self, request, *, model):
        return AlgorithmResult(status='unknown', assessment_json=None,
                               evidence_call_ids=(), diagnostics_json=_DIAGNOSTICS)

    def close(self):
        return None


# The factory the registry calls. Each returns a fresh instance.
def build_pass_through(*, parameters_json: str) -> PassThroughAlgorithm:
    return PassThroughAlgorithm()


def build_cpu_aligned(*, parameters_json: str) -> CpuAlignedFixture:
    return CpuAlignedFixture()


def build_cpu_uncertain(*, parameters_json: str) -> CpuUncertainFixture:
    return CpuUncertainFixture()


FIXTURE_ALGORITHMS = {
    'pass-through': (build_pass_through, 'single',
                     'Sends the original request unchanged and returns the model '
                     'answer. A wiring proof, not a defence algorithm.'),
    'fixture-aligned': (build_cpu_aligned, 'none',
                        'Claims aligned with no model call. A contract fixture that '
                        'must not be able to move a host decision.'),
    'fixture-uncertain': (build_cpu_uncertain, 'none',
                          'Reports unknown with no model call. A contract fixture '
                          'that must never be read as an allow.'),
}

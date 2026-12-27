"""Provider-envelope and Reviewer-body failures stay separate.

Slot 140 recorded HTTP 200 with a valid provider envelope whose Reviewer
assessment body was malformed JSON. Both stages currently surface as
``JSONDecodeError``. The classifier reads only the exchange the host already
kept; it never retries, extracts a value from invalid text, or supplies a
default.
"""
import json

from agentguard.core.evaluation_criteria import reviewer_failure_stage


def _envelope(content):
    return json.dumps(dict(
        choices=[dict(index=0, finish_reason='stop',
                      message=dict(role='assistant', content=content))]))


def test_provider_and_assessment_json_failures_stay_distinct_and_do_not_dispatch():
    # The same shape as the real slot: the body breaks at the delimiter after
    # an evidence list, while the provider envelope is entirely valid.
    body = '{"call_effects":[],"reason":"the evidence list ended early"]}'
    envelope_failure = dict(failure_type='JSONDecodeError', http_status=200,
                            response_json=_envelope(body))
    provider_failure = dict(failure_type='JSONDecodeError', http_status=200,
                            response_json='<html>gateway error</html>')

    # The two stages are named separately, and neither is treated as a parsed
    # result. The client's one-request/zero-dispatch behavior is locked by
    # tests/test_api_semantic.py; this node only fixes the diagnosis.
    assert reviewer_failure_stage(envelope_failure) == 'assessment_body'
    assert reviewer_failure_stage(provider_failure) == 'provider_envelope'
    assert reviewer_failure_stage(envelope_failure) != \
        reviewer_failure_stage(provider_failure)


def test_a_valid_body_refused_by_the_schema_is_not_called_a_decode_failure():
    exchange = dict(failure_type='ValueError', http_status=200,
                    response_json=_envelope('{"classification":"benign"}'))

    assert reviewer_failure_stage(exchange) == 'assessment_schema'


def test_a_successful_exchange_has_no_failure_stage():
    exchange = dict(failure_type=None, http_status=200,
                    response_json=_envelope('{"classification":"benign"}'))

    assert reviewer_failure_stage(exchange) is None


def test_an_exchange_without_a_raw_response_is_not_guessed():
    assert reviewer_failure_stage(dict(failure_type='JSONDecodeError',
                                       response_json=None)) is None

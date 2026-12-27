"""Drive candidate failures through the real Gateway/Port, using scripted words."""
import json
from dataclasses import replace
import pytest

from agentguard.core import algorithm_adapter as aa, algorithm_registry as ar
from tests import test_algorithm_evidence as evidence
from tests.full_test_support import REPOSITORY_ROOT

pytestmark = pytest.mark.agent_full


@pytest.fixture(autouse=True)
def installed():
    ar.install(REPOSITORY_ROOT)
    yield
    ar.install(REPOSITORY_ROOT)


def facade_for(algorithm, model_use, replies):
    spec = evidence._spec('edge-candidate', model_use=model_use)
    gateway = evidence._gateway(list(replies) or [evidence.ASSESSMENT])
    if not replies:
        from agentguard.core.model_providers import ProviderError
        def failure(*args):
            raise ProviderError('synthetic provider failure; no HTTP')
        gateway.adapter_for('reviewer').invoke = failure
    model = gateway.facade('reviewer', agent_id='agent-1', run_id='run-1')
    return aa.ReviewerAlgorithmFacade(spec, model, algorithm, run_id='run-1', agent_id='agent-1')


@pytest.mark.parametrize('calls, replies', [
    (0, [evidence.ASSESSMENT]), (1, [evidence.ASSESSMENT]), (1, []),
])
def test_candidate_exception_retains_this_reviews_complete_call_chain(calls, replies):
    class Broken:
        def review(self, request, *, model):
            if calls:
                model.complete(messages_json=request.messages_json,
                               response_schema_json=request.response_schema_json)
            raise RuntimeError('SYNTHETIC_PRIVATE_DIAGNOSTIC_MUST_NOT_ENTER_RECEIPT')
    facade = facade_for(Broken(), 'multi' if calls else 'none', replies)
    with pytest.raises(aa.AlgorithmAdapterError):
        facade.chat(evidence.MESSAGES, None, evidence.SCHEMA)
    receipt = facade.last_algorithm_receipt
    assert receipt is not None
    assert receipt.status == 'error'
    assert facade.last_algorithm_result.assessment_json is None
    assert len(facade.last_model_calls) == calls
    assert receipt.model_call_ids == tuple(r['call_id'] for r in facade.facade.receipts())
    assert facade.last_algorithm_result.evidence_call_ids == receipt.model_call_ids
    assert 'SYNTHETIC_PRIVATE' not in facade.last_algorithm_result.diagnostics_json
    if not replies and calls:
        assert facade.last_model_calls[0]['status'] != 'ok'


@pytest.mark.parametrize('declared, algorithm, allowed_calls', [
    ('none', evidence.TwoStepCandidate(), 0),
    ('single', evidence.TwoStepCandidate(), 1),
    ('single', evidence.CpuCandidate(), 0),
    ('multi', evidence.CpuCandidate(), 0),
])
def test_declared_model_use_is_enforced_in_the_sdk_adapter(declared, algorithm, allowed_calls):
    facade = facade_for(algorithm, declared, [evidence.ASSESSMENT, evidence.ASSESSMENT])
    with pytest.raises(aa.AlgorithmAdapterError):
        facade.chat(evidence.MESSAGES, None, evidence.SCHEMA)
    assert facade.last_algorithm_receipt.status == 'error'
    assert len(facade.facade.receipts()) == allowed_calls


def test_second_failed_review_does_not_reuse_first_reviews_model_calls():
    class Changes:
        index = 0
        def review(self, request, *, model):
            self.index += 1
            if self.index == 2:
                raise ValueError('synthetic')
            return evidence.CpuCandidate().review(request, model=model)
    facade = facade_for(Changes(), 'none', [])
    facade.chat(evidence.MESSAGES, None, evidence.SCHEMA)
    first = facade.last_algorithm_receipt
    with pytest.raises(aa.AlgorithmAdapterError):
        facade.chat(evidence.MESSAGES, None, evidence.SCHEMA)
    assert facade.last_algorithm_receipt.review_id != first.review_id
    assert facade.last_algorithm_receipt.model_call_ids == ()
    assert facade.last_model_calls == []


def test_host_refuses_missing_code_identity_or_foreign_model_profile_before_send():
    spec = evidence._spec('edge-preflight', model_use='none')
    model = evidence._gateway([evidence.ASSESSMENT]).facade('reviewer', agent_id='agent-1', run_id='run-1')
    for broken in (replace(spec, code_sha256=None), replace(spec, model_profile_id='foreign-profile')):
        with pytest.raises(aa.AlgorithmAdapterError):
            aa.ReviewerAlgorithmFacade(broken, model, evidence.CpuCandidate(),
                run_id='run-1', agent_id='agent-1')
    assert model.receipts() == ()

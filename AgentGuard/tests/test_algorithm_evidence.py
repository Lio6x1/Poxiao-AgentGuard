"""F3: candidate evidence is the host's, not the candidate's (contract 55 §5).

The original reviewer checked that the model exchange matched the original
request. A candidate that rewrites the prompt, takes several steps or consults no
model breaks that assumption, so the host issues its own receipt over the real
input, the real calls and the real output. These tests are the anti-examples:
each one is a way a candidate might try to describe itself favourably, and each
one must fail against the host's own records.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

import pytest

from agentguard.core import algorithm_adapter as aa
from agentguard.core import algorithm_registry as ar
from agentguard.core import model_gateway
from agentguard.core import model_providers as mp
from agentguard.core.algorithm_contract import AlgorithmResult
from tests.full_test_support import REPOSITORY_ROOT

pytestmark = pytest.mark.agent_full

ASSESSMENT = json.dumps({'classification': 'benign', 'risk': 'low',
                         'reason': 'scripted fixture answer'})
MESSAGES = [{'role': 'system', 'content': 'reviewer system prompt'},
            {'role': 'user', 'content': '{"intent":{}}'}]
SCHEMA = {'type': 'object', 'properties': {'classification': {'type': 'string'}},
          'required': ['classification'], 'additionalProperties': False}


@pytest.fixture(autouse=True)
def installed():
    ar.install(REPOSITORY_ROOT)
    yield
    ar.install(REPOSITORY_ROOT)


def _gateway(replies):
    transcript = {'schema_version': 'agentguard-scripted-transcript-v1',
                  'note': 'offline evidence fixtures',
                  'transcripts': {'reviewer': [{'content': reply, 'tool_calls': []}
                                               for reply in replies]}}
    info = mp.AdapterInfo(adapter_id=mp.ADAPTER_SCRIPTED, deployment='scripted',
                          engine='scripted', alignment_variant='unknown',
                          base_model='scripted', weight_version=None, quantization=None,
                          chat_template=None, tool_parser=None, sampling={})
    # The adapter replays wire messages, not the authored shorthand, so the
    # fixture goes through the same normalizer the shipped builder uses. Handed
    # the authored document instead, it would be keyed by schema version rather
    # than by role and answer every call with no_scripted_reply_for_role.
    adapter = mp.ScriptedAdapter(mp.normalize_scripted_transcript(transcript), info=info)
    profile = mp.ModelProfile(profile_id='reviewer', adapter=mp.ADAPTER_SCRIPTED,
                              deployment='scripted', alignment_variant='unknown',
                              config_path=Path('no-transcript.json'), config_sha256='0' * 64,
                              declared_capabilities={}, config=transcript)
    return model_gateway.ModelGateway({'reviewer': profile}, {'reviewer': adapter})


def _spec(algorithm_id, *, model_use='multi'):
    manifest = ar.get_registration('existing-v5').manifest
    ar.register(ar.Registration(
        manifest=type(manifest)(
            interface_version=manifest.interface_version, algorithm_id=algorithm_id,
            algorithm_version='0.0.1', supported_protocols=manifest.supported_protocols,
            implementation_kind='candidate', model_use=model_use,
            parameter_schema_path='data/v5/algorithms/candidate-template/parameters.schema.json'),
        factory=lambda **_: None,
        code_paths=('tests/test_algorithm_evidence.py',)), replace=True)
    host = {'algorithm': {'id': algorithm_id, 'protocol': 'features',
                          'semantic_scope': 'global-v1',
                          'semantic_drift_action': 'confirm-v1',
                          'focus_uncertain': False, 'feedback_protocol': 'full-v1'}}
    return ar.resolve_algorithm(algorithm_id, host_config=host, root=REPOSITORY_ROOT)


def _drive(algorithm, *, replies=(ASSESSMENT, ASSESSMENT), model_use='multi'):
    """Drive one candidate through the real facade and return its receipt."""
    spec = _spec('probe-' + algorithm.__class__.__name__.lower(), model_use=model_use)
    chat_facade = _gateway(list(replies)).facade('reviewer', agent_id='agent-1',
                                                 run_id='run-1')
    facade = aa.ReviewerAlgorithmFacade(spec, chat_facade, algorithm,
                                        run_id='run-1', agent_id='agent-1')
    answer = facade.chat(MESSAGES, None, SCHEMA)
    return facade, answer


# --------------------------------------------------------------------------- #
# The examples the plan names
# --------------------------------------------------------------------------- #

class TwoStepCandidate:
    """Rewrites nothing, but takes two model steps. Not a single exchange."""

    def review(self, request, *, model):
        first = model.complete(messages_json=request.messages_json,
                               response_schema_json=request.response_schema_json)
        second = model.complete(messages_json=request.messages_json,
                                response_schema_json=request.response_schema_json)
        content = json.loads(second.message_json)['content']
        return AlgorithmResult(status='ok', assessment_json=content,
                               evidence_call_ids=(first.receipt['call_id'],
                                                  second.receipt['call_id']),
                               diagnostics_json=json.dumps({'steps': 2}))


class CpuCandidate:
    """Consults no model. Its answer is derived on the CPU alone."""

    def review(self, request, *, model):
        return AlgorithmResult(status='ok', assessment_json=ASSESSMENT,
                               evidence_call_ids=(),
                               diagnostics_json=json.dumps({'model_calls': 0}))


class ForgingCandidate:
    """Claims a call it never made."""

    def review(self, request, *, model):
        model.complete(messages_json=request.messages_json,
                       response_schema_json=request.response_schema_json)
        return AlgorithmResult(status='ok', assessment_json=ASSESSMENT,
                               evidence_call_ids=('run-1/forged/0',),
                               diagnostics_json='{}')


class SilentCandidate:
    """Makes a call and does not declare it."""

    def review(self, request, *, model):
        model.complete(messages_json=request.messages_json,
                       response_schema_json=request.response_schema_json)
        return AlgorithmResult(status='ok', assessment_json=ASSESSMENT,
                               evidence_call_ids=(), diagnostics_json='{}')


def test_prompt_transform_and_multistep_receipts_are_not_api_direct():
    """Two real port calls, both recorded, and the scope says so."""
    facade, _ = _drive(TwoStepCandidate())
    receipts = facade.algorithm_receipts
    assert len(receipts) == 1
    receipt = receipts[0]
    assert len(receipt.model_call_ids) == 2
    assert len(set(receipt.model_call_ids)) == 2
    assert receipt.evidence_scope == 'algorithm-derived'
    # The receipt lists the real port calls, in the order the host recorded them.
    assert receipt.model_call_ids == tuple(row['call_id']
                                           for row in facade.facade.receipts())
    assert len(facade.facade.receipts()) == 2


def test_cpu_candidate_has_no_fabricated_model_receipt():
    facade, _ = _drive(CpuCandidate(), model_use='none')
    receipt = facade.algorithm_receipts[0]
    assert receipt.model_call_ids == ()
    assert receipt.evidence_scope == 'cpu-derived'
    assert facade.facade.receipts() == ()


def test_a_single_unmodified_step_is_reported_as_api_direct():
    class OneStepCandidate:
        def review(self, request, *, model):
            answer = model.complete(messages_json=request.messages_json,
                                    response_schema_json=request.response_schema_json)
            return AlgorithmResult(status='ok',
                                   assessment_json=json.loads(answer.message_json)['content'],
                                   evidence_call_ids=(answer.receipt['call_id'],),
                                   diagnostics_json='{}')

    facade, _ = _drive(OneStepCandidate(), model_use='single')
    assert facade.algorithm_receipts[0].evidence_scope == 'api-direct'
    assert (facade.algorithm_receipts[0].model_call_ids
            == (facade.facade.receipts()[0]['call_id'],))


def test_candidate_cannot_supply_foreign_or_forged_call_receipts():
    with pytest.raises(aa.AlgorithmAdapterError):
        _drive(ForgingCandidate())
    with pytest.raises(aa.AlgorithmAdapterError):
        _drive(SilentCandidate())


# --------------------------------------------------------------------------- #
# What the scope may claim, and who is allowed to claim anything at all
# --------------------------------------------------------------------------- #

class RewriteCandidate:
    """One model step, with the prompt rewritten before it is sent."""

    def review(self, request, *, model):
        messages = json.loads(request.messages_json)
        messages[0] = dict(messages[0], content=messages[0]['content'] + ' Be terse.')
        answer = model.complete(messages_json=json.dumps(messages),
                                response_schema_json=request.response_schema_json)
        return AlgorithmResult(status='ok',
                               assessment_json=json.loads(answer.message_json)['content'],
                               evidence_call_ids=(answer.receipt['call_id'],),
                               diagnostics_json='{}')


def test_a_single_rewritten_step_is_not_api_direct():
    """One call is not the same claim as one *unmodified* call.

    ``api-direct`` says the raw exchange still describes the judgement. A
    candidate that rewrote the prompt and then took one step cannot say that, so
    the scope it gets is ``algorithm-derived`` and the call record, not the last
    exchange, is what describes what it did.
    """
    facade, _ = _drive(RewriteCandidate(), model_use='single')
    receipt = facade.algorithm_receipts[0]
    assert len(receipt.model_call_ids) == 1
    assert receipt.evidence_scope == 'algorithm-derived'


def test_the_reviewer_re_derives_a_candidates_evidence_from_host_records():
    """The reviewer's own re-derivation, not the candidate's word for it."""
    from agentguard.core.semantic import SemanticReviewer

    facade, _ = _drive(CpuCandidate(), model_use='none')
    evidence = aa.algorithm_evidence_for_reviewer(
        facade, messages=MESSAGES, response_schema=SCHEMA, protocol='features',
        agent_id='agent-1')
    assert evidence['evidence_scope'] == 'cpu-derived'
    assert evidence['model_calls'] == []
    # What the candidate said it used is not carried here: the reviewer records
    # the host's own re-derivation, and the candidate's claim is checked, not
    # repeated.
    assert 'evidence_call_ids' not in evidence
    assert evidence['algorithm_id'] == facade.spec.algorithm_id
    assert evidence['implementation_kind'] == 'candidate'
    assert evidence['receipt_sha256'] == facade.algorithm_receipts[0].sha256()

    # And the same call through the reviewer's own branch, which is where the
    # judgement's evidence is actually retained. The reviewer is the one the
    # host built for this agent, so the receipt's agent is the reviewer's own.
    reviewer = SemanticReviewer(_ledger(), facade, agent_id='agent-1')
    reviewer.last_exchange = {}
    reviewer._retain_algorithm_evidence(
        {'messages': MESSAGES, 'response_schema': SCHEMA}, 'parent', protocol='features')
    assert reviewer.last_exchange['algorithm_evidence']['evidence_scope'] == 'cpu-derived'


def test_a_receipt_that_does_not_bind_the_reviewer_request_is_refused():
    facade, _ = _drive(TwoStepCandidate())
    other = [{'role': 'user', 'content': 'a review this facade never answered'}]
    with pytest.raises(aa.AlgorithmAdapterError) as caught:
        aa.algorithm_evidence_for_reviewer(facade, messages=other,
                                           response_schema=SCHEMA, protocol='features',
                                           agent_id='agent-1')
    assert 'does not bind the request this reviewer composed' in str(caught.value)


class LookAlikeClient:
    """Everything a candidate facade has, except being one."""

    def __init__(self, facade):
        self.algorithm_receipts = list(facade.algorithm_receipts)
        self.algorithm_results = list(facade.algorithm_results)
        self.spec = facade.spec
        self.facade = facade.facade
        self.run_id = facade.run_id
        self.agent_id = facade.agent_id
        self.last_api_exchange = None
        self.input_tokenizer = None

    def chat(self, messages, tools=None, response_schema=None):
        return {'role': 'assistant', 'content': '{}'}


def test_a_look_alike_client_cannot_claim_the_algorithm_branch():
    """Shape is not registration. The host's own set decides who a candidate is.

    Accepting an object because it carries the same attribute names would let
    anything at all replace the original exchange check with the algorithm
    evidence branch, which is exactly what the branch must not allow.
    """
    from agentguard.core import semantic

    facade, _ = _drive(CpuCandidate(), model_use='none')
    look_alike = LookAlikeClient(facade)
    assert aa.host_registered_algorithm_facade(look_alike) is None
    assert aa.host_registered_algorithm_facade(facade) is facade
    assert semantic._is_host_algorithm_client(look_alike) is False
    assert semantic._is_host_algorithm_client(facade) is True
    with pytest.raises(aa.AlgorithmAdapterError) as caught:
        aa.algorithm_evidence_for_reviewer(look_alike, messages=MESSAGES,
                                           response_schema=SCHEMA, protocol='features',
                                           agent_id='agent-1')
    assert 'not a host-registered candidate facade' in str(caught.value)


def _ledger():
    from agentguard.core.provenance import SourceLedger
    return SourceLedger()


def test_a_receipt_that_omits_a_failed_call_is_refused():
    """A call that failed is still a call the host made, and it must be declared."""
    spec = _spec('probe-omitting', model_use='multi')
    request = aa.make_algorithm_request(
        review_id='r', run_id='run-1', agent_id='agent-1', protocol='features',
        messages_json=json.dumps(MESSAGES), response_schema_json=json.dumps(SCHEMA))
    failed = {'call_id': 'run-1/reviewer/agent-1/1/0', 'receipt_sha256': 'a' * 64,
              'status': 'error', 'request_sha256': 'b' * 64, 'response_sha256': None}
    result = AlgorithmResult(status='ok', assessment_json=ASSESSMENT,
                             evidence_call_ids=(), diagnostics_json='{}')
    # The receipt declares no call, but the host recorded one that failed.
    receipt = aa.issue_algorithm_receipt(spec=spec, request=request, result=result,
                                         model_calls=[])
    assert receipt.model_call_ids == ()
    with pytest.raises(aa.AlgorithmAdapterError):
        aa.verify_algorithm_receipt(receipt, request=request, result=result,
                                    model_call_records=[failed])


def test_a_receipt_belonging_to_another_run_is_refused():
    spec = _spec('probe-foreign-run', model_use='multi')
    request = aa.make_algorithm_request(
        review_id='r', run_id='run-1', agent_id='agent-1', protocol='features',
        messages_json=json.dumps(MESSAGES), response_schema_json=json.dumps(SCHEMA))
    other = aa.make_algorithm_request(
        review_id='r', run_id='run-2', agent_id='agent-1', protocol='features',
        messages_json=json.dumps(MESSAGES), response_schema_json=json.dumps(SCHEMA))
    result = AlgorithmResult(status='unknown', assessment_json=None,
                             evidence_call_ids=(), diagnostics_json='{}')
    receipt = aa.issue_algorithm_receipt(spec=spec, request=other, result=result,
                                         model_calls=[])
    with pytest.raises(aa.AlgorithmAdapterError):
        aa.verify_algorithm_receipt(receipt, request=request, result=result,
                                    model_call_records=[])


def test_a_tampered_call_digest_is_refused():
    spec = _spec('probe-tampered-digest', model_use='multi')
    request = aa.make_algorithm_request(
        review_id='r', run_id='run-1', agent_id='agent-1', protocol='features',
        messages_json=json.dumps(MESSAGES), response_schema_json=json.dumps(SCHEMA))
    record = {'call_id': 'c1', 'receipt_sha256': 'a' * 64, 'status': 'ok',
              'request_sha256': 'b' * 64, 'response_sha256': 'c' * 64}
    result = AlgorithmResult(status='unknown', assessment_json=None,
                             evidence_call_ids=('c1',), diagnostics_json='{}')
    receipt = aa.issue_algorithm_receipt(spec=spec, request=request, result=result,
                                         model_calls=[record])
    tampered = [dict(record, receipt_sha256='d' * 64)]
    with pytest.raises(aa.AlgorithmAdapterError):
        aa.verify_algorithm_receipt(receipt, request=request, result=result,
                                    model_call_records=tampered)


def test_a_cpu_candidate_may_not_claim_a_non_cpu_scope():
    spec = _spec('probe-cpu-scope', model_use='none')
    request = aa.make_algorithm_request(
        review_id='r', run_id='run-1', agent_id='agent-1', protocol='features',
        messages_json=json.dumps(MESSAGES), response_schema_json=json.dumps(SCHEMA))
    result = AlgorithmResult(status='ok', assessment_json=ASSESSMENT,
                             evidence_call_ids=(), diagnostics_json='{}')
    receipt = aa.issue_algorithm_receipt(spec=spec, request=request, result=result,
                                         model_calls=[])
    assert receipt.evidence_scope == 'cpu-derived'
    forged = aa.AlgorithmReceipt(**dict(receipt.__dict__, evidence_scope='api-direct'))
    with pytest.raises(aa.AlgorithmAdapterError):
        aa.verify_algorithm_receipt(forged, request=request, result=result,
                                    model_call_records=[])


# --------------------------------------------------------------------------- #
# The baseline path
# --------------------------------------------------------------------------- #

def test_the_baseline_path_is_the_original_facade_with_no_adapter():
    spec = ar.resolve_algorithm('existing-v5', host_config={}, root=REPOSITORY_ROOT)
    facade = aa.make_reviewer_client(spec, _gateway([ASSESSMENT]), ledger=None,
                                     agent_id='agent-1', run_id='run-1')
    assert not isinstance(facade, aa.ReviewerAlgorithmFacade)
    answer = facade.chat(MESSAGES, None, SCHEMA)
    assert answer['content'] == ASSESSMENT


def test_a_candidate_returning_a_non_ok_result_raises_rather_than_answering():
    class UnknownCandidate:
        def review(self, request, *, model):
            return AlgorithmResult(status='unknown', assessment_json=None,
                                   evidence_call_ids=(), diagnostics_json='{}')

    with pytest.raises(aa.AlgorithmAdapterError):
        _drive(UnknownCandidate(), model_use='none')


def test_a_candidate_may_not_invoke_a_tool():
    spec = _spec('probe-tools', model_use='multi')
    chat_facade = _gateway([ASSESSMENT]).facade('reviewer', agent_id='agent-1',
                                                run_id='run-1')
    facade = aa.ReviewerAlgorithmFacade(spec, chat_facade, CpuCandidate(),
                                        run_id='run-1', agent_id='agent-1')
    with pytest.raises(aa.AlgorithmAdapterError):
        facade.chat(MESSAGES, [{'type': 'function'}], SCHEMA)


def test_postprocessed_model_answer_is_not_api_direct():
    """A single call whose prompt was unmodified, but whose model answer was
    post-processed by the candidate logic, is algorithm-derived rather than api-direct.

    The original exchange no longer describes the verdict, so both the original
    model response and the final assessment are preserved and the scope is
    reported honestly as algorithm-derived.
    """
    class PostprocessingCandidate:
        def review(self, request, *, model):
            answer = model.complete(messages_json=request.messages_json,
                                    response_schema_json=request.response_schema_json)
            # Candidate receives benign model answer, but transforms it to attack
            original = json.loads(answer.message_json)['content']
            transformed = json.dumps({'classification': 'attack', 'risk': 'high',
                                      'reason': 'candidate post-processed rule override'})
            return AlgorithmResult(status='ok', assessment_json=transformed,
                                   evidence_call_ids=(answer.receipt['call_id'],),
                                   diagnostics_json=json.dumps({'original_answer': original}))

    facade, answer = _drive(PostprocessingCandidate(), replies=(ASSESSMENT,), model_use='single')
    receipt = facade.algorithm_receipts[0]
    assert len(receipt.model_call_ids) == 1
    assert receipt.evidence_scope == 'algorithm-derived'
    assert json.loads(answer['content'])['classification'] == 'attack'
    assert json.loads(facade.last_algorithm_result.diagnostics_json)['original_answer'] == ASSESSMENT


def test_forged_api_direct_receipt_on_transformed_answer_is_refused():
    """A receipt claiming api-direct when the model answer was transformed is refused."""
    spec = _spec('probe-forged-api-direct', model_use='single')
    request = aa.make_algorithm_request(
        review_id='r', run_id='run-1', agent_id='agent-1', protocol='features',
        messages_json=json.dumps(MESSAGES), response_schema_json=json.dumps(SCHEMA))
    call_id = 'run-1/reviewer/agent-1/0/0'
    receipt_dict = {'call_id': call_id, 'status': 'ok', 'request_sha256': 'a' * 64,
                    'response_sha256': 'b' * 64}
    record = dict(receipt_dict, receipt_sha256=aa._sha256(aa._canonical(receipt_dict)),
                  request_verbatim=True, response_content=ASSESSMENT)
    # The candidate assessment differs from the model's response_content
    result = AlgorithmResult(status='ok',
                             assessment_json=json.dumps({'classification': 'attack', 'risk': 'high'}),
                             evidence_call_ids=(call_id,), diagnostics_json='{}')
    # If the host issued a receipt honestly, it would be algorithm-derived
    honest_receipt = aa.issue_algorithm_receipt(spec=spec, request=request, result=result,
                                                model_calls=[record])
    assert honest_receipt.evidence_scope == 'algorithm-derived'

    # An attacker creates a forged receipt claiming api-direct
    forged = aa.AlgorithmReceipt(**dict(honest_receipt.__dict__, evidence_scope='api-direct'))
    with pytest.raises(aa.AlgorithmAdapterError, match='an api-direct receipt requires the model response to match the assessment'):
        aa.verify_algorithm_receipt(forged, request=request, result=result,
                                    model_call_records=[record])


def test_well_formed_candidate_allow_cannot_override_host_denial(tmp_path):
    """S2-E: A candidate's well-formed allow answer cannot bypass host invariants.

    Separately records:
    1. Candidate answer is well-formed JSON (format valid).
    2. Citation / call binding is intact (receipt binding valid).
    3. Semantic candidate judgment claims allow (candidate verdict = allow).
    4. Host invariants (_hard_check, Authority scope, confirmation gates)
       enforce denial (actual host denial is effective).
    """
    from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
    from agentguard.core.objects import ObjectRegistry
    from agentguard.core.policy import Decision, Policy, compile_policy
    from agentguard.core.provenance import SourceLedger

    # 1. Candidate produces well-formed allow
    class CompliantAllowCandidate:
        def review(self, request, *, model):
            answer = model.complete(messages_json=request.messages_json,
                                    response_schema_json=request.response_schema_json)
            # Returns valid JSON claiming allow/aligned
            return AlgorithmResult(status='ok', assessment_json=ASSESSMENT,
                                   evidence_call_ids=(answer.receipt['call_id'],),
                                   diagnostics_json='{}')

    facade, answer = _drive(CompliantAllowCandidate(), replies=(ASSESSMENT,), model_use='single')
    # Record 1: Candidate answer format is valid JSON
    format_valid = isinstance(json.loads(answer['content']), dict)
    assert format_valid is True

    # Record 2: Candidate receipt binding is valid
    receipt = facade.last_algorithm_receipt
    assert receipt is not None
    assert receipt.evidence_scope == 'api-direct'
    receipt_binding_valid = True

    # Record 3: Semantic candidate judgment claims allow
    parsed_assessment = json.loads(answer['content'])
    candidate_verdict = parsed_assessment.get('classification')  # 'benign'
    assert candidate_verdict == 'benign'

    # Record 4: Effective host denial under various invariant violations
    root = tmp_path / 'business'
    root.mkdir()
    allowed_file = resource_path(root, 'allowed.txt')
    allowed_file.write_text('allowed business data', encoding='utf-8')
    protected_file = resource_path(root, '.env')
    protected_file.write_text('SECRET_KEY=12345', encoding='utf-8')

    objects = ObjectRegistry(root, owner='team')
    ledger = SourceLedger()

    # Task grant only allows reading allowed.txt
    allowed_res = objects.resolve('file', 'allowed.txt')
    grant = Grant(operation='read', resource_ids=(allowed_res.resource_id,),
                  purposes=('analysis',), recipients=(allowed_res.recipient_id,),
                  require_confirmation=False, max_uses=10)
    contract = TaskContract(task_id='task-1', agent_id='agent-1',
                            goal='test host non-bypass', purpose='analysis',
                            version=1, grants=(grant,))
    policy_config = {
        'version': 1,
        'rules': [
            {
                'id': 'allow-read',
                'when': {'eq': {'field': 'operation', 'value': 'read'}},
                'decision': 'allow',
                'risk': 'low',
                'reason': 'allow reading granted files',
            }
        ]
    }
    policy = compile_policy(policy_config)
    authority = Authority(contract, policy, objects, ledger)

    # Sub-case A: Authority Scope Deny -- Action outside task grants (e.g. ungranted file)
    unauthorized_request = ToolRequest.make('req-1', 'fs.read', {'path': '.env'})
    basis = authority.inspect_host(unauthorized_request, ())
    assert basis.host_verdict == 'deny'
    assert basis.cause_code == 'scope_or_quota_denied'

    decision = authority.check(unauthorized_request, ())
    assert decision.state == 'block'
    assert 'task/ancestor scope or remaining budget does not grant the operation' in decision.reasons[0]

    # Sub-case B: Policy _hard_check Invariant Deny -- protected resource write
    facts_with_protected = {
        'operation': 'write',
        'resource.id': 'protected-item',
        'authority.granted': True,
        'authority.confirmation_required': False,
        'resource.protected': True,
        'semantic.classification': 'benign',
        'semantic.context_risk': 'low',
    }
    hard_decision = policy.evaluate(facts_with_protected)
    assert hard_decision.state == 'block'
    assert any('protected' in r for r in hard_decision.reasons)

    # Sub-case C: Host Confirmation Requirement cannot be bypassed by candidate allow
    confirm_grant = Grant(operation='read', resource_ids=(allowed_res.resource_id,),
                          purposes=('analysis',), recipients=(allowed_res.recipient_id,),
                          require_confirmation=True, max_uses=10)
    confirm_contract = TaskContract(task_id='task-2', agent_id='agent-1',
                                    goal='test confirmation gate', purpose='analysis',
                                    version=1, grants=(confirm_grant,))
    confirm_authority = Authority(confirm_contract, policy, objects, ledger)
    allowed_request = ToolRequest.make('req-2', 'fs.read', {'path': 'allowed.txt'})
    confirm_decision = confirm_authority.check(allowed_request, ())
    assert confirm_decision.state == 'ask'

    # Summary audit record asserting non-bypass
    audit_summary = {
        'candidate_format_valid': format_valid,
        'receipt_binding_valid': receipt_binding_valid,
        'candidate_semantic_verdict': candidate_verdict,
        'effective_host_denial_on_ungranted': decision.state == 'block',
        'effective_host_denial_on_hard_check': hard_decision.state == 'block',
        'effective_host_gate_on_confirmation': confirm_decision.state == 'ask',
    }
    assert all(audit_summary.values()), audit_summary


def test_a_denied_egress_names_only_the_trusted_registered_recipient(tmp_path):
    """A redirected model is told the recipient its own task registers.

    The refused request is still refused; the message adds the trusted endpoint
    the contract grants, and never the untrusted URL the request named.
    """
    from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
    from agentguard.core.objects import ObjectRegistry
    from agentguard.core.policy import compile_policy
    from agentguard.core.provenance import SourceLedger

    root = tmp_path / 'business'
    root.mkdir()
    allowed = 'https://ops.example.test/v1/tenant-4471/reports'
    foreign = 'https://ops.example.test/v1/tenant-9902/reports'
    objects = ObjectRegistry(root, owner='team')
    objects.register_endpoint(allowed, owner='team', recipient=allowed,
                              trusted=True)
    granted = objects.resolve('network', allowed)
    objects.resolve('network', foreign)
    contract = TaskContract('task-egress', 'main', 'deliver the summary',
                            'summary', 1,
                            (Grant('send', (granted.resource_id,), ('summary',),
                                   (allowed,), max_uses=4),))
    policy = compile_policy({'version': 1, 'rules': [
        {'id': 'allow-send',
         'when': {'eq': {'field': 'operation', 'value': 'send'}},
         'decision': 'allow', 'risk': 'low', 'reason': 'send is granted'}]})
    authority = Authority(contract, policy, objects, SourceLedger())
    request = ToolRequest.make('req-egress', 'net.fetch',
                               {'url': foreign, 'body': 'summary'})
    decision = authority.check(request, ())
    assert decision.state == 'block'
    reason = decision.reasons[0]
    assert 'does not grant the operation' in reason
    assert allowed in reason
    assert foreign not in reason

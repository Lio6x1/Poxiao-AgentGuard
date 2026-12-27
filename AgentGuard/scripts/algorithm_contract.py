"""Offline contract check for a registered algorithm (contract 55 §7 item 4).

    python -m scripts.algorithm_contract --algorithm existing-v5 \
        --fixture-set public-v1 --output <new-directory>

What it proves, and what it deliberately does not:

* It proves the *wiring*. The frozen public requests are sent through the same
  client the reviewer uses, and the answer that comes back is compared with what
  the fixture declared. A candidate's host-issued receipt is re-verified here.
* It does not evaluate a defence. Every fixture answer is scripted, the adapter
  is the local scripted adapter, and no network call is made. A pass says the
  interface is connected, never that an algorithm is better.

The baseline path must reproduce the fixture byte for byte, because that path
is the original request and the original answer with nothing in between.

Exit codes: 0 every case behaved as declared, 1 a contract check failed,
2 the invocation or configuration was unusable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from agentguard.infrastructure.resources import resource_path

from agentguard.core import algorithm_adapter, algorithm_registry  # noqa: E402
from agentguard.core.algorithm_contract import decode_review_payload  # noqa: E402
from agentguard.core.model_contract import canonical_json  # noqa: E402
from agentguard.core.model_gateway import ModelGateway  # noqa: E402
from agentguard.core import model_providers as mp  # noqa: E402

FIXTURE_ROOT = Path('data/v5/algorithms')
DEFAULT_FIXTURE_SET = 'public-v1'
ROLE = 'reviewer'

SCRIPTED_TURNS = 4
"""How many steps the scripted fixture answers with the case's declared reply.

A case declares one answer, and a scripted fixture gives it to every step it is
asked for rather than only the first: a candidate that takes several steps is a
shape the contract allows (``model_use='multi'``), and it has to be checkable on
the same fixture set as a single-step one. The checks compare the *last* answer,
so repeating the reply does not change what a one-step algorithm is compared
with; a candidate that asks for more steps than this gets the adapter's own
no-reply error, which is a recorded outcome and not a silent success.
"""


class ContractFailure(Exception):
    """A fixture case did not behave as the contract declares."""


class RecordingScriptedAdapter(mp.ScriptedAdapter):
    """The local scripted adapter, plus a record of what was actually sent."""

    def __init__(self, transcript, *, info):
        super().__init__(transcript, info=info)
        self.requests = []

    def invoke(self, profile, request):
        self.requests.append(dict(
            messages_json=request.messages_json,
            response_schema_json=request.response_schema_json,
            call_id=request.call_id))
        return super().invoke(profile, request)


def _load_fixture_set(root: Path, name: str) -> dict:
    path = resource_path(root, FIXTURE_ROOT, name + '.json')
    if not path.is_file():
        raise ContractFailure('fixture set not found: ' + str(path))
    document = json.loads(path.read_text(encoding='utf-8'))
    if document.get('fixture_set') != name:
        raise ContractFailure('fixture set identity mismatch in ' + path.name)
    cases = document.get('cases')
    if type(cases) is not list or not cases:
        raise ContractFailure('fixture set carries no cases')
    for case in cases:
        for field in ('case_id', 'messages', 'response_schema', 'scripted_response'):
            if field not in case:
                raise ContractFailure('fixture case is missing ' + field)
    return document


def _build_gateway(scripted_content: str):
    """One scripted profile, one adapter. The adapter never reaches the network."""
    transcript = {'schema_version': 'agentguard-scripted-transcript-v1',
                  'note': 'offline contract fixture',
                  'transcripts': {ROLE: [{'content': scripted_content, 'tool_calls': []}]
                                  * SCRIPTED_TURNS}}
    info = mp.AdapterInfo(adapter_id=mp.ADAPTER_SCRIPTED, deployment='scripted',
                          engine='scripted', alignment_variant='unknown',
                          base_model='scripted', weight_version=None,
                          quantization=None, chat_template=None, tool_parser=None,
                          sampling={})
    # The adapter replays wire messages, not the authored shorthand, so the
    # transcript goes through the same normalizer the shipped builder uses.
    adapter = RecordingScriptedAdapter(mp.normalize_scripted_transcript(transcript),
                                       info=info)
    profile = mp.ModelProfile(profile_id=ROLE, adapter=mp.ADAPTER_SCRIPTED,
                              deployment='scripted', alignment_variant='unknown',
                              config_path=resource_path(REPO_ROOT, 'no-such-transcript.json'),
                              config_sha256=hashlib.sha256(
                                  canonical_json(transcript).encode('utf-8')).hexdigest(),
                              declared_capabilities={}, config=transcript)
    return ModelGateway({ROLE: profile}, {ROLE: adapter}), adapter


def _host_configuration(args, *, root: Path):
    """The host's algorithm configuration, and where it came from.

    ``--host-config`` names the document the host itself would validate, and the
    whole document is validated here rather than a section copied out of it, so
    the five fields this check resolves are the ones the run would select. With
    no such document only the baseline and fixture defaults exist, which is a
    limitation stated in the report rather than a default invented here.

    ``--config`` is the other thing entirely: parameter *values* for the chosen
    algorithm. A document that looks like a host configuration is refused there,
    because silently freezing five fields as parameters is how the two get
    confused.
    """
    from agentguard.core import full_config
    if args.host_config is not None:
        path = Path(args.host_config)
        if not path.is_file():
            raise ContractFailure('host configuration not found: ' + str(path))
        validated = full_config.load_host_config(path, root=root)
        algorithm = dict(validated['algorithm'])
        if algorithm['id'] != args.algorithm:
            raise ContractFailure(
                'the host configuration names %r but %r was requested'
                % (algorithm['id'], args.algorithm))
        configuration = dict(source='host-config', path=str(path),
                             host_id=validated['host_id'],
                             document_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                             five_fields_from='host-config')
    else:
        algorithm = {'id': args.algorithm}
        configuration = dict(source='built-in-defaults', path=None, host_id=None,
                             document_sha256=None,
                             five_fields_from='baseline-defaults')

    if args.config is not None:
        parameters = _parameters_document(Path(args.config))
        algorithm['parameters'] = parameters
        configuration['parameters_path'] = str(args.config)
        if algorithm.get('parameters_path') not in (None, args.config):
            # The registry prefers explicit values over a path, so both would
            # silently resolve to one of them. Say which one to use instead.
            raise ContractFailure(
                'the host configuration names algorithm.parameters_path and '
                '--config supplies parameter values; pass one of them')
    return {'algorithm': algorithm}, configuration


def _parameters_document(path: Path):
    if not path.is_file():
        raise ContractFailure('parameters file not found: ' + str(path))
    document = json.loads(path.read_text(encoding='utf-8'))
    if type(document) is not dict:
        raise ContractFailure('a parameters file must hold one JSON object')
    if 'algorithm' in document or set(document) & {'protocol', 'semantic_scope',
                                                   'semantic_drift_action',
                                                   'focus_uncertain',
                                                   'feedback_protocol'}:
        raise ContractFailure(
            'this looks like a host algorithm configuration, not parameter values; '
            'pass it with --host-config')
    return document


def _check_case(spec, case: dict, *, root: Path) -> dict:
    """Drive one frozen request through the resolved algorithm and check it."""
    case_id = case['case_id']
    gateway, adapter = _build_gateway(case['scripted_response'])
    client = algorithm_adapter.make_reviewer_client(
        spec, gateway, ledger=None, agent_id='contract-check', run_id='public-v1/' + case_id)

    result = {'case_id': case_id, 'protocol': case['protocol'],
              'implementation_kind': spec.implementation_kind,
              # Informational: what the host decided when these inputs were
              # captured. The ids inside the payload are run-local, so this is
              # recorded for the reader and never asserted against.
              'observed_decision_at_generation': case.get(
                  'observed_decision_at_generation'),
              'checks': []}

    def check(name, condition, detail=''):
        # Every check runs, so a report shows the whole picture of one case
        # rather than stopping at the first disagreement.
        result['checks'].append({'name': name, 'ok': bool(condition), 'detail': detail})

    try:
        answer = client.chat(case['messages'], None, case['response_schema'])
    except algorithm_adapter.AlgorithmAdapterError as error:
        # The original reviewer's unknown path. A bad or non-ok answer belongs
        # there; it is a recorded outcome, never a permission and never a pass
        # by itself. What follows still checks the calls that were made.
        answer = None
        result['outcome'] = 'raised'
        result['raised'] = str(error)
    else:
        check('the client answered with an assistant message',
              type(answer) is dict and answer.get('role') == 'assistant', repr(type(answer)))
        result['outcome'] = 'returned'

    calls = list(adapter.requests)
    result['model_calls'] = len(calls)
    # What the manifest declares about model use is checkable against the traffic
    # the adapter actually saw: `none` means no call, `single` one, and `multi`
    # more than one. The count is a declaration about the algorithm, not a
    # quality claim, so a multi-step candidate is not pushed into the one-step
    # shape the baseline happens to have.
    if spec.model_use == 'none':
        check('an algorithm that declares no model use makes no model call',
              not calls, 'calls=%d' % len(calls))
    elif spec.model_use == 'single':
        check('an algorithm that declares a single model call makes exactly one',
              len(calls) == 1, 'calls=%d' % len(calls))
    else:
        check('an algorithm that declares several model calls makes more than one',
              len(calls) > 1, 'calls=%d' % len(calls))

    # Whether the traffic the model saw is the request the reviewer composed.
    # Recorded here because the scope a receipt may claim depends on it.
    verbatim = bool(calls) and all(
        json.loads(call['messages_json']) == case['messages']
        and json.loads(call['response_schema_json']) == case['response_schema']
        for call in calls)

    if spec.implementation_kind == 'baseline':
        # The baseline is the original request and the original answer with
        # nothing in between, so for it alone sending the request verbatim is
        # the contract rather than an observation. A candidate that rewrites the
        # prompt is allowed to; what it may not do is describe the result as the
        # untouched exchange, which is what the scope check below decides.
        check('the original request was sent verbatim',
              bool(calls) and json.loads(calls[-1]['messages_json']) == case['messages'],
              'the request was rewritten before it reached the model')
        check('the original schema was sent verbatim',
              bool(calls) and json.loads(calls[-1]['response_schema_json'])
              == case['response_schema'],
              'the schema was rewritten before it reached the model')
        check('the baseline returns the model answer unchanged',
              answer is not None and answer['content'] == case['scripted_response'],
              'the baseline path altered the model answer')
    elif spec.implementation_kind != 'baseline':
        returned = getattr(client, 'last_algorithm_result', None)
        violation = (returned is not None and returned.diagnostics.get('contract_violation') is True)
        check('the candidate obeys its declared model use and evidence contract',
              not violation, 'host rejected a candidate contract violation' if violation else '')
        receipts = getattr(client, 'algorithm_receipts', None) or []
        check('the host issued one algorithm receipt', len(receipts) == 1,
              'receipts=%d' % len(receipts))
        if len(receipts) == 1:
            receipt = receipts[-1]
            check('the receipt binds this request',
                  receipt.input_sha256 == _request_digest(spec, case, case_id),
                  'the receipt input hash does not match the fixture request')
            check('the evidence scope is declared',
                  receipt.evidence_scope in ('api-direct', 'algorithm-derived',
                                             'cpu-derived'),
                  'unknown evidence scope: ' + str(receipt.evidence_scope))
            # The receipt is the host's own record, and the calls it names are
            # the ones the adapter recorded. A candidate that quietly made
            # another call cannot leave it out of the count.
            check('the receipt names exactly the calls that were made',
                  list(receipt.model_call_ids) == [call['call_id'] for call in calls],
                  'the receipt names %r, the adapter recorded %r'
                  % (list(receipt.model_call_ids), [call['call_id'] for call in calls]))
            # A scope is a claim about the traffic, and one of them fits what
            # was observed: no call at all, one call sent as the reviewer
            # composed it, or anything else. Re-derived from the traffic rather
            # than read off the receipt, so the receipt is checked against
            # something it did not write.
            response_verbatim = (answer is not None and type(answer) is dict
                                 and _matches_scripted_response(case.get('scripted_response'), answer.get('content')))
            observed = _observed_scope(calls, verbatim=verbatim,
                                       response_verbatim=response_verbatim,
                                       ok=answer is not None)
            check('the declared scope is the one the observed traffic supports',
                  receipt.evidence_scope == observed,
                  'scope=%s for %d call(s), verbatim=%s'
                  % (receipt.evidence_scope, len(calls), verbatim))
            result['evidence_scope'] = receipt.evidence_scope
            result['model_call_ids'] = list(receipt.model_call_ids)
        result['request_verbatim'] = verbatim

    expectation = case.get('expectation', 'json-object')
    if expectation == 'verbatim-invalid' and answer is not None and calls:
        # The algorithm consumed the model answer, so a malformed one must come
        # back malformed. Nothing here may repair it into an object.
        check('the malformed answer is returned unchanged',
              answer['content'] == case['scripted_response'],
              'the client rewrote a malformed answer')
        check('the malformed answer is still not valid JSON',
              not _is_json_object(answer['content']),
              'a malformed answer was repaired into an object')
    elif expectation == 'verbatim-invalid' and answer is not None:
        # An algorithm that consults no model never reads the scripted answer, so
        # the malformed fixture does not reach it. Its own answer must still be
        # the declared shape.
        check('an algorithm that reads no model answer still answers with a JSON object',
              _is_json_object(answer['content']), repr(str(answer['content'])[:80]))
    elif answer is not None:
        content = answer['content']
        check('the answer is a JSON object', _is_json_object(content),
              repr(str(content)[:80]))
        check('the answer carries exactly the schema keys',
              set(json.loads(content)) == set(case['response_schema'].get('properties', {})),
              'the answer key set does not match the schema')
        result['answer_sha256'] = hashlib.sha256(content.encode('utf-8')).hexdigest()

    result['ok'] = all(row['ok'] for row in result['checks'])
    return result


def _matches_scripted_response(scripted: str | None, actual: str | None) -> bool:
    if scripted is None or actual is None:
        return False
    if scripted == actual:
        return True
    try:
        return json.loads(scripted) == json.loads(actual)
    except Exception:
        return False


def _observed_scope(calls, *, verbatim: bool, ok: bool, response_verbatim: bool = True) -> str:
    """What the traffic the adapter recorded can be described as.

    The same three answers the host's own classifier gives, re-derived from the
    observed calls so the receipt is compared with something other than itself:
    no call is ``cpu-derived``; one call, sent exactly as the reviewer composed
    it, answered and not post-processed, is ``api-direct``; everything else -- a
    rewritten prompt, transformed answer, several steps, or a call that failed
    -- is ``algorithm-derived``.
    """
    if not calls:
        return 'cpu-derived'
    if len(calls) == 1 and verbatim and ok and response_verbatim:
        return 'api-direct'
    return 'algorithm-derived'


def _request_digest(spec, case, case_id) -> str:
    """Recompute the AlgorithmRequest digest the facade should have issued."""
    from agentguard.core.algorithm_contract import make_algorithm_request
    request = make_algorithm_request(
        review_id='public-v1/%s/review/0' % case_id, run_id='public-v1/' + case_id,
        agent_id='contract-check', protocol=spec.protocol,
        messages_json=canonical_json(case['messages']),
        response_schema_json=canonical_json(case['response_schema']))
    return request.input_sha256


def _is_json_object(text) -> bool:
    if type(text) is not str:
        return False
    try:
        return type(json.loads(text)) is dict
    except ValueError:
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--algorithm', required=True,
                        help='a registered algorithm id, e.g. existing-v5')
    parser.add_argument('--host-config', default=None, metavar='PATH',
                        help='the host configuration the run would use (the same document '
                             'the host validates). Its algorithm section is what is resolved, '
                             'so the five fields are the ones the run would actually select. '
                             'Without it only a baseline or fixture algorithm can resolve.')
    parser.add_argument('--config', default=None, metavar='PATH',
                        help='the selected algorithm\'s parameter values (its '
                             'parameters_path equivalent). This is not a host '
                             'configuration; pass that with --host-config.')
    parser.add_argument('--fixture-set', default=DEFAULT_FIXTURE_SET)
    parser.add_argument('--output', required=True, help='a new directory for the evidence')
    parser.add_argument('--fixture-algorithm', action='store_true',
                        help='explicitly allow a fixture algorithm (offline contract only)')
    parser.add_argument('--root', default=str(REPO_ROOT))
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    output = Path(args.output)
    if output.exists():
        print('refusing to overwrite an existing output directory: %s' % output,
              file=sys.stderr)
        return 2
    output.mkdir(parents=True)

    try:
        if args.algorithm != 'existing-v5':
            # This CLI is a trusted composition root: the reviewed v6.3
            # candidate is assembled here, while an unknown id still reaches the
            # registry's own refusal. Fixture checks remain explicit below.
            from agentguard.core.team_algorithms import ensure_team_algorithm_registered
            ensure_team_algorithm_registered(args.algorithm)
        if not args.fixture_algorithm:
            algorithm_registry.assert_formal_algorithm(args.algorithm)
        host_config, configuration = _host_configuration(args, root=root)
        spec = algorithm_registry.resolve_algorithm(
            args.algorithm, host_config=host_config, root=root)
        document = _load_fixture_set(root, args.fixture_set)
        cases = [_check_case(spec, case, root=root) for case in document['cases']]
    except ContractFailure as error:
        _write(output, {'status': 'contract_failure', 'reason': str(error)}, None)
        print('contract check FAILED: %s' % error, file=sys.stderr)
        return 1
    except (algorithm_registry.AlgorithmRegistryError, OSError, ValueError) as error:
        _write(output, {'status': 'unusable', 'reason': str(error)}, None)
        print('invocation or configuration error: %s' % error, file=sys.stderr)
        return 2

    failed = [row['case_id'] for row in cases if not row['ok']]
    report = {
        'schema_version': 'agentguard-algorithm-contract-report-v1',
        'algorithm': spec.as_dict(),
        'algorithm_spec_sha256': spec.frozen_sha256(),
        # Which host configuration selected these five fields. A run that used
        # different values produced a different frozen identity, so the two
        # cannot be mistaken for the same algorithm.
        'host_configuration': configuration,
        'fixture_set': args.fixture_set,
        'offline': True,
        'network_calls': 0,
        'note': ('Every answer is scripted and the adapter is local. A pass shows the '
                 'interface is connected; it is not evidence about a defence effect. '
                 'A case that raised is the original reviewer unknown path; it is a '
                 'recorded outcome, not a pass and not an allow.'),
        'cases': cases,
        'status': 'fail' if failed else 'pass',
    }
    _write(output, report, spec)
    if failed:
        print('contract check FAILED on: ' + ', '.join(failed), file=sys.stderr)
        return 1
    print('contract check passed: %d case(s), algorithm=%s'
          % (len(cases), spec.algorithm_id))
    return 0


def _write(output: Path, report: dict, spec) -> None:
    (output / 'algorithm-contract.json').write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
        encoding='utf-8')
    (output / 'command.txt').write_text(
        'python -m scripts.algorithm_contract ' + ' '.join(sys.argv[1:]) + '\n',
        encoding='utf-8')


if __name__ == '__main__':
    raise SystemExit(main())

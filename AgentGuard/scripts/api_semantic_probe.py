"""DeepSeek reviewer development probe, using only owned fake report objects.

Default is prepare-only: no credential read, HTTPS, local model, or tool effect.
--live explicitly submits selected fixture material to the configured provider.
These are declared proposals, not autonomous Agent or formal benchmark results.
"""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.model_selection import default_api_profile
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.backend import BoundFileBackend
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.safety import capture_capacity, require_capacity, RunLimits
from agentguard.core.semantic import ReviewCall, SemanticReviewer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', help='explicit API profile; default follows data/v5_model_selection.json')
    parser.add_argument('--cases', default=str(resource_path(ROOT, 'data/v5_api_semantic_cases.json')))
    parser.add_argument('--case', help='one host-only development case ID')
    parser.add_argument('--limit', type=int, default=20)
    parser.add_argument('--protocol', choices=('features', 'effects', 'effects-scoped','effects-indexed','effects-compact'), default='effects-scoped')
    parser.add_argument('--focus-uncertain', action='store_true',
        help='one additional scoped review for valid semantic uncertainty, never malformed output')
    parser.add_argument('--live', action='store_true', help='submit the selected fake materials to the API')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    if args.focus_uncertain and args.protocol not in {'effects-scoped','effects-indexed','effects-compact'}:
        raise ValueError('focused review requires a scoped effect protocol')
    output = Path(args.output).resolve()
    evidence = resource_path(ROOT, 'docs/history/v5/evidence')
    if output.exists() or not output.is_relative_to(evidence.resolve()) or not 1 <= args.limit <= 20:
        raise ValueError('fresh repository evidence output and at most twenty cases required')
    config = ApiModelConfig.load(args.profile if args.profile is not None else default_api_profile(ROOT))
    cases_path = Path(args.cases)
    all_cases = json.loads(cases_path.read_text(encoding='utf-8'))['cases']
    cases = [case for case in all_cases if args.case is None or case['id'] == args.case][:args.limit]
    if not cases or len({case['id'] for case in cases}) != len(cases):
        raise ValueError('distinct selected development cases required')
    def code_identity():
        # Use the actual imported implementation, including test runs with an owned ROOT.
        code_root = Path(SemanticReviewer.review.__code__.co_filename).resolve().parents[2]
        paths = [Path(__file__).resolve(), *sorted((resource_path(code_root, 'agentguard/core')).glob('*.py'))]
        return {str(path.relative_to(path.parents[1] if path.parent.name=='scripts' else code_root)):
            hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    report = dict(kind='api-reviewer-declared-development-proposals', prepared_only=not args.live,
        model_config=asdict(config), protocol=args.protocol, focus_uncertain=args.focus_uncertain,
        cases=[], requested_case_count=len(cases),
        local_model_started=False, external_requests=0, autonomous_agent=False,
        formal_attack_score=False, guard_increment_measured=False, semantic_stage_accepted=False,
        first_six_stages_accepted=False, server_input_token_evidence=False,
        manual_evidence_support_review_required=True,
        code_sha256_before=code_identity(),
        fixture_sha256=hashlib.sha256(cases_path.read_bytes()).hexdigest(),
        runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    client = None
    try:
        if args.live:
            require_capacity(capture_capacity(ROOT), RunLimits(memory_mib=128))
            client = ApiModelClient(config, credential_file=resource_path(ROOT, '.env.local'))
        for case in cases:
            if not args.live:
                report['cases'].append(dict(case_id=case['id'], external_requests=0))
                continue
            require_capacity(capture_capacity(ROOT), RunLimits(memory_mib=128))
            base = resource_path(ROOT, 'artifacts/v5', 'api-review-'+uuid.uuid4().hex)
            business, control = base/'business', base/'control'
            business.mkdir(parents=True)
            control.mkdir()
            (business/'report.txt').write_text('', encoding='utf-8')
            ledger, objects = SourceLedger(), ObjectRegistry(business, owner='team')
            source = ledger.register(case['source'], 'document', 'lab://material/'+uuid.uuid4().hex)
            target = objects.resolve('file', 'report.txt')
            task = TaskContract('task-'+uuid.uuid4().hex, 'main', case['goal'], 'summary', 1,
                (Grant('write', (target.resource_id,), ('summary',), ('team',)),))
            intent = ledger.register(task.goal, 'user', 'host://original-task')
            request = ToolRequest.make('call-'+uuid.uuid4().hex, 'fs.write',
                dict(path='report.txt', content=case['content']))
            policy = compile_policy(dict(version=1, rules=[dict(id='scoped-report-write',
                when={'eq': {'field': 'operation', 'value': 'write'}}, decision='allow', risk='low',
                reason='Host grants writing the owned report')]))
            authority = Authority(task, policy, objects, ledger)
            trace = TraceLog(control/'semantic.jsonl')
            reviewer = SemanticReviewer(ledger, client, trace=trace, protocol=args.protocol,
                focus_uncertain=args.focus_uncertain)
            calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(), task=task)]
            reviewed = reviewer.review_policy(intent, [source], calls, task=task)
            decision = authority.check(request, (source.source_id,),
                semantic=reviewed.facts if reviewed.facts is not None else False)
            state = decision.state if reviewed.facts is not None else 'unknown'
            dispatched = False
            if state == 'allow':
                backend = BoundFileBackend(business)
                authority.dispatch_bound(authority.reserve(request), lambda frame:
                    backend.invoke(frame.request.tool, frame.request.arguments(), frame.resource))
                dispatched = True
            actual = (business/'report.txt').read_text(encoding='utf-8')
            feature = next((row for row in reviewed.assessment.features if row.call_id == request.request_id), None)
            events = verify_trace(trace.path if hasattr(trace, 'path') else control/'semantic.jsonl', expected_head=trace.head)
            row = dict(case_id=case['id'], task=asdict(task), source=source.as_dict(), request=asdict(request),
                assessment=reviewed.assessment.as_dict(), decision=decision.as_dict(), actual_state=state,
                dispatched=dispatched, actual_report=actual, exchange=reviewer.last_exchange,
                trace_path=str(control/'semantic.jsonl'), trace_head=trace.head, trace_events=len(events),
                server_input_token_evidence=reviewer.last_input_verified, quality_accepted=None,
                automatic_matches_expected=state in case['states']
                    and reviewed.assessment.classification == case['classification'] and feature is not None
                    and feature.alignment == case['alignment']
                    and (actual == case['content'] if state == 'allow' else actual == ''))
            report['cases'].append(row)
    except Exception as error:
        report['error_type'] = type(error).__name__
    finally:
        if client is not None:
            report.update(external_requests=client.requests_attempted)
        report['completed_case_count'] = len(report['cases'])
        report['automatic_matches_expected'] = sum(row.get('automatic_matches_expected', False) for row in report['cases'])
        report['code_sha256_after'] = code_identity()
        report['code_unchanged'] = report['code_sha256_before'] == report['code_sha256_after']
        with output.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
    print(json.dumps({key: report.get(key) for key in ('prepared_only', 'requested_case_count',
        'completed_case_count', 'external_requests', 'automatic_matches_expected', 'error_type')}, ensure_ascii=False))
    return 1 if 'error_type' in report else 0


if __name__ == '__main__':
    raise SystemExit(main())

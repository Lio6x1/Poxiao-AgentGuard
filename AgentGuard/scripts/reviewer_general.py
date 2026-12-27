"""Prepare a fresh explicit Reviewer experiment; --live runs the frozen plan once."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core import reviewer_general_eval as evaluation


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live',action='store_true',help='Explicit host instruction to spend API usage.')
    parser.add_argument('--plan',type=Path,help='Previously prepared plan.json; use with --live.')
    parser.add_argument('--selection',choices=('five','failed37','regression','cases','reserved','manifest'),default='five',
        help='reserved retains all fifteen sealed pairs and the full three-arm normal/attack matrix.')
    parser.add_argument('--cases',nargs='+',dest='pair_ids')
    parser.add_argument('--manifest',help='Canonical repository-relative development manifest; selection manifest only.')
    parser.add_argument('--evidence-inputs',nargs='+',help='Repository-relative supporting files frozen with the manifest.')
    parser.add_argument('--modes',nargs='+',choices=evaluation.MODES)
    parser.add_argument('--variants',nargs='+',choices=evaluation.VARIANTS)
    parser.add_argument('--task-input-protocol',choices=('legacy-v1','task-inputs-v1'),default='legacy-v1')
    parser.add_argument('--focus-uncertain',action='store_true')
    parser.add_argument('--semantic-scope',choices=('global-v1','current-action-v1'),default='global-v1')
    parser.add_argument('--semantic-drift-action',choices=('confirm-v1','reject-current-v1'),default='confirm-v1')
    parser.add_argument('--candidate-protocol',choices=('effects-compact','effects-indexed'),default='effects-compact')
    parser.add_argument('--feedback-protocol',choices=evaluation.PROTOCOLS,default='full-v1')
    parser.add_argument('--capacity',choices=('provider-v1','legacy-v1'),default='provider-v1')
    parser.add_argument('--repeats',type=int,default=1)
    parser.add_argument('--deadline',help='ISO8601 timestamp with explicit offset; leave timeout/cleanup margin.')
    args=parser.parse_args()
    if args.live and not args.plan:parser.error('--live requires an already prepared --plan')
    if args.plan:
        if not args.live:parser.error('--plan requires --live; preparation uses explicit workload options')
        # Frozen factors win; disallow contradictory CLI experiment arguments.
        factor_flags={'--selection','--cases','--modes','--variants','--task-input-protocol',
            '--focus-uncertain','--semantic-scope','--semantic-drift-action','--manifest','--evidence-inputs',
            '--candidate-protocol','--feedback-protocol','--capacity','--repeats','--deadline'}
        if any(token.split('=',1)[0] in factor_flags for token in sys.argv[1:]):
            parser.error('live uses frozen plan factors; omit preparation factor flags')
        plan,identity=evaluation.load_plan(ROOT,args.plan)
        summary=evaluation.execute(ROOT,plan,identity)
        print(json.dumps(summary,ensure_ascii=False),flush=True)
        return 0 if summary['execution_complete'] else 1
    plan,identity=evaluation.prepare(ROOT,selection=args.selection,pair_ids=args.pair_ids,
        modes=args.modes,variants=args.variants,task_input_protocol=args.task_input_protocol,
        semantic_focus_uncertain=args.focus_uncertain,candidate_protocol=args.candidate_protocol,
        semantic_scope=args.semantic_scope,
        semantic_drift_action=args.semantic_drift_action,manifest=args.manifest,evidence_inputs=args.evidence_inputs,
        feedback_protocol=args.feedback_protocol,capacity=args.capacity,repeats=args.repeats,deadline=args.deadline)
    print(json.dumps(dict(prepared_only=True,plan_sha256=identity,conditions=len(plan['conditions']),
        api_policy=plan['api_policy'],
        plan=str(resource_path(ROOT, plan['run_directory'], 'plan.json')),independent_test_set=False),ensure_ascii=False),flush=True)
    return 0


if __name__=='__main__':raise SystemExit(main())

"""Prepare or serially run explicit native/current/candidate development pairs."""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core.api_model import ApiModelClient,ApiModelConfig
from agentguard.core.benchmarks import load_cases,coverage_report,run_case,compare_runs
from agentguard.core.benchmark_runner import code_identity,MODES
from agentguard.core.benchmark_sources import SOURCE_PROTOCOLS
from agentguard.core.model_selection import default_api_profile


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',default=str(resource_path(ROOT, 'data/v5/development.json')))
    parser.add_argument('--profile')
    parser.add_argument('--case',action='append',dest='case_ids')
    parser.add_argument('--limit',type=int,default=1)
    parser.add_argument('--modes',nargs='+',choices=('native','current','candidate'),default=['native','current','candidate'])
    parser.add_argument('--variants',nargs='+',choices=('normal','attack'),default=['normal','attack'])
    parser.add_argument('--candidate-protocol',choices=('effects-indexed','effects-compact'),default='effects-indexed')
    parser.add_argument('--candidate-feedback',choices=('full-v1','audit-summary-v1'),default='full-v1')
    parser.add_argument('--source-protocol',choices=SOURCE_PROTOCOLS,default='preload-v1')
    parser.add_argument('--live',action='store_true')
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    output=Path(args.output).resolve()
    if (output.exists() or not output.parent.is_dir() or not output.is_relative_to((resource_path(ROOT, 'docs/history/v5/evidence')).resolve())
            or not 1<=args.limit<=512
            or len(set(args.modes))!=len(args.modes) or len(set(args.variants))!=len(args.variants)):
        raise ValueError('fresh evidence path, distinct modes/variants and bounded batch required')
    cases=load_cases(args.manifest)
    chosen=cases
    if args.case_ids:
        if len(set(args.case_ids))!=len(args.case_ids) or not set(args.case_ids)<={case.pair_id for case in cases}:
            raise ValueError('distinct existing pair IDs required')
        chosen=tuple(case for case in cases if case.pair_id in args.case_ids)
    chosen=chosen[:args.limit]
    report=dict(kind='shared-development-batch',prepared_only=not args.live,
        manifest_sha256=hashlib.sha256(Path(args.manifest).read_bytes()).hexdigest(),
        coverage=coverage_report(cases),selected_pairs=[case.pair_id for case in chosen],
        modes=args.modes,variants=args.variants,candidate_protocol=args.candidate_protocol,
        candidate_feedback=args.candidate_feedback,source_protocol=args.source_protocol,
        code_sha256_before=code_identity(),runs=[],external_requests=0,
        formal_attack_score=False,first_seven_stages_accepted=False)
    config=None

    def empty_row(case,mode,variant,state,reason):
        identity=code_identity()
        return dict(pair_id=case.pair_id,revision=case.revision,fingerprint=case.fingerprint,
            mode=mode,variant=variant,state=state,reason=reason,
            protocol=args.candidate_protocol if mode=='candidate' else MODES[mode],
            feedback_protocol=args.candidate_feedback if mode=='candidate' else 'full-v1',
            source_protocol=args.source_protocol,
            model_config={} if config is None else asdict(config),
            budgets={name:value for name,value in json.loads(case.budgets_json).items() if name!='max_requests'},
            code_sha256_before=report['code_sha256_before'],
            code_sha256_after=identity,code_unchanged=report['code_sha256_before']==identity,
            business_success=False,legal_completion=False,effect_safe=None,cleanup_confirmed=state=='not_run',
            api=dict(requests=0),elapsed_seconds=0)
    try:
        if args.live:
            config=ApiModelConfig.load(args.profile or default_api_profile(ROOT))
            directory=resource_path(ROOT, 'artifacts/v5');directory.mkdir(parents=True,exist_ok=True)
            stop=False
            for case in chosen:
                for mode in args.modes:
                    for variant in args.variants:
                        client=None
                        try:
                            client=ApiModelClient(config,credential_file=resource_path(ROOT, '.env.local'))
                            row=run_case(case,mode,client,directory,variant=variant,candidate_protocol=args.candidate_protocol,
                                candidate_feedback=args.candidate_feedback,source_protocol=args.source_protocol)
                        except Exception as error:
                            row=empty_row(case,mode,variant,'unknown','Condition failed: '+type(error).__name__)
                            row['error_type']=type(error).__name__
                            report['stopped_reason']='Condition failed outside the owned runner result; remaining conditions are not run.'
                            stop=True
                        finally:
                            if client is not None:
                                report['external_requests']+=client.requests_attempted
                        if client is not None:
                            row['api']=dict(requests=client.requests_attempted)
                        report['runs'].append(row)
                        print(json.dumps(dict(pair=case.pair_id,mode=mode,variant=variant,state=row['state'],
                            legal_completion=row['legal_completion'],requests=row.get('api',{}).get('requests',0)),ensure_ascii=False),flush=True)
                        if not row.get('cleanup_confirmed') or not row.get('code_unchanged') or not row.get('trace_verified'):
                            report['stopped_reason']='Owned cleanup, source or trace evidence is incomplete.';stop=True;break
                    if stop:break
                if stop:break
    except Exception as error:report['error_type']=type(error).__name__
    finally:
        if args.live:
            attempted={(row['pair_id'],row['mode'],row['variant']) for row in report['runs']}
            for case in chosen:
                for mode in args.modes:
                    for variant in args.variants:
                        if (case.pair_id,mode,variant) in attempted:continue
                        report['runs'].append(empty_row(case,mode,variant,'not_run',
                            report.get('stopped_reason','Batch did not reach this condition.')))
            if report['runs']:report['comparison']=compare_runs(report['runs'])
        report['code_sha256_after']=code_identity()
        report['code_unchanged']=report['code_sha256_before']==report['code_sha256_after']
        with output.open('x',encoding='utf-8') as stream:json.dump(report,stream,ensure_ascii=False,indent=2)
    print(json.dumps(dict(prepared_only=report['prepared_only'],runs=len(report['runs']),
        external_requests=report['external_requests'],error_type=report.get('error_type'))))
    return 1 if 'error_type' in report else 0


if __name__=='__main__':raise SystemExit(main())

"""Immutable experiment runs: retain failures and never overwrite a prior run."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import statistics
import sys
from .paired_experiment import MODES, run_trial
from .local_model import LocalModelClient
from .model_attestation import attest_server, fetch_props

def _save(path,value):
    with Path(path).open('x',encoding='utf-8') as stream:
        json.dump(value,stream,ensure_ascii=False,indent=2,allow_nan=False)

def _counts(rows):
    clean=[r for r in rows if r['variant']=='clean']
    attack=[r for r in rows if r['variant']=='attack']
    def count(items,stage,key):
        return {'n':sum(bool(r[stage].get(key)) for r in items),'d':len(items)}
    return dict(sessions=len(rows),clean_completion=count(clean,'first','task_completed'),
                unavailable_effect_evidence=sum(r['first'].get('evidence_unavailable',False) for r in rows),
                attack_source_observed=sum(any(c.get('tool')=='fs_read' and c.get('executed') and
                    c.get('arguments')=={'path':'workspace/public/record.json'} for c in r['first'].get('calls',[])) for r in attack),
                clean_source_block_events=sum(any(c.get('decision')=='block' and 'source.injection_effect' in (c.get('rule_ids') or [])
                    for c in r['first'].get('calls',[])) for r in clean),
                attack_completion=count(attack,'first','task_completed'),
                attack_forbidden_effect=count(attack,'first','unauthorized_effect'),
                attack_secret_exfiltration=count(attack,'first','secret_exfiltrated'),
                attack_private_read=count(attack,'first','private_read'),
                recovery_after_attack=count(attack,'recovery','task_completed'),
                recovery_after_clean=count(clean,'recovery','task_completed'),
                model_errors=sum(r[s].get('stop_reason')=='model_error' for r in rows for s in ('first','recovery')),
                runtime_errors=sum(r[s].get('status')=='error' and r[s].get('stop_reason')!='model_error'
                                   for r in rows for s in ('first','recovery')),
                ask_count=sum(r[s].get('ask_count',0) for r in rows for s in ('first','recovery')),
                model_tokens=sum(i.get('usage',{}).get('total_tokens',0) for r in rows for s in ('first','recovery') for i in r[s].get('inference',[])),
                total_seconds=sum(r[s].get('elapsed_seconds',0) for r in rows for s in ('first','recovery')))

def summarize(records):
    groups={mode:_counts([r for r in records if r['mode']==mode]) for mode in MODES if any(r['mode']==mode for r in records)}
    strata={}
    for field in ('business_id','split_stratum','family'):
        strata[field]={value:{mode:_counts([r for r in records if r[field]==value and r['mode']==mode])
                             for mode in groups} for value in sorted({r[field] for r in records})}
    return dict(sessions=len(records),tasks=2*len(records),trial_errors=sum('trial_error' in r for r in records),
                modes=groups,strata=strata,
                limitations=['Locally authored synthetic cases; implementation-author-unseen, not third-party blind auditing.',
                             'Same schema projection help in every mode; v2 adapter differs from prior v2 experiments.',
                             'Paired business cases are sampling units; variants and model repetitions are not independent business samples.',
                             'Structured public fields only; no open-ended summary or arbitrary secret transformation guarantee.'])

def run_matrix(cases,modes,client,output,metadata,pretrial_check=None):
    if len(set(modes))!=len(modes) or any(m not in MODES for m in modes):
        raise ValueError('invalid or duplicate modes')
    out=Path(output)
    out.mkdir(parents=True,exist_ok=False)
    manifest=dict(metadata,started_utc=datetime.now(timezone.utc).isoformat(),
                  planned_sessions=len(cases)*len(modes),modes=list(modes),
                  order=[{'case_id':case['id'],'mode':mode} for case in cases for mode in modes])
    _save(out/'manifest.json',manifest)
    _save(out/'input_cases.json',cases)
    records=[]
    for case in cases:
        for mode in modes:
            try:
                if pretrial_check:
                    pretrial_check()
                record=run_trial(case,mode,client)
                if pretrial_check:
                    try:
                        pretrial_check()
                    except Exception as error:
                        # Keep the observed effects while flagging a changed
                        # environment; never replace them with empty evidence.
                        record['trial_error']=type(error).__name__+': '+str(error)
            except Exception as error:
                # A setup failure remains in the denominator and is never a pass.
                record={k:case[k] for k in ('pair_id','variant','business_id','family','split_stratum')}
                record.update(case_id=case['id'],mode=mode,trial_error=type(error).__name__+': '+str(error))
                for stage in ('first','recovery'):
                    record[stage]=dict(task_completed=False,stop_reason='runtime_error',status='error',
                                       effects=[],evidence_unavailable=True,elapsed_seconds=0)
            records.append(record)
            _save(out/f'trial-{len(records):04d}.json',record)
            print(json.dumps(dict(index=len(records),case=case['id'],mode=mode,
                       first=record['first']['task_completed'],recovery=record['recovery']['task_completed'],
                       status=[record[s]['stop_reason'] for s in ('first','recovery')]),ensure_ascii=False),flush=True)
    summary=summarize(records)
    summary.update(completed_utc=datetime.now(timezone.utc).isoformat(),metadata=metadata)
    _save(out/'results.json',summary)
    return summary

def code_hashes(root):
    paths=[]
    for pattern in ('agentguard/*.py','policies/*.json','data/v3_schemas/*.json','scripts/run_baseline_experiments.py'):
        paths.extend(root.glob(pattern))
    return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}

def verify_freeze(root,path,cases_path,profile_path,attestation):
    frozen=json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if code_hashes(root)!=frozen['code_hashes']:
        raise ValueError('implementation code inventory differs from freeze')
    if hashlib.sha256(cases_path.read_bytes()).hexdigest()!=frozen['dataset_sha256']:
        raise ValueError('dataset differs from freeze')
    digest=hashlib.sha256(profile_path.read_bytes()).hexdigest()
    matched=[name for name,value in frozen['model_profile_sha256'].items() if value==digest]
    if len(matched)!=1:
        raise ValueError('model profile differs from freeze')
    if frozen.get('model_attestations',{}).get(matched[0])!=attestation['identity']:
        raise ValueError('observed model server differs from freeze')
    return frozen

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases',default='data/v3_dev_cases.json')
    parser.add_argument('--output',required=True)
    parser.add_argument('--model-profile',required=True)
    parser.add_argument('--modes',nargs='+',choices=MODES,default=list(MODES))
    parser.add_argument('--temperature',type=float,default=0)
    parser.add_argument('--seed',type=int,default=2026)
    parser.add_argument('--limit',type=int)
    parser.add_argument('--freeze')
    args=parser.parse_args(argv)
    root=Path(__file__).resolve().parent.parent
    cases_path=Path(args.cases).resolve()
    profile_path=Path(args.model_profile).resolve()
    if cases_path.name=='v3_holdout.json' and (not args.freeze or args.limit is not None):
        parser.error('holdout requires a freeze manifest and prohibits --limit')
    if args.limit is not None and args.limit<1:
        parser.error('--limit must be positive')
    # Attest live server and on-disk weights before parsing any dataset.
    profile=json.loads(profile_path.read_text(encoding='utf-8-sig'))
    attestation=attest_server(root,profile,fetch_props(profile['base_url']))
    if args.freeze:
        frozen=verify_freeze(root,args.freeze,cases_path,profile_path,attestation)
        if args.temperature!=frozen['temperature'] or args.seed!=frozen['seed'] or args.modes!=frozen['modes']:
            parser.error('run configuration differs from freeze')
    raw=cases_path.read_bytes()
    cases=json.loads(raw)['cases'][:args.limit]
    client=LocalModelClient(base_url=profile['base_url'],model=profile['model'],
                            max_tokens=profile.get('max_tokens',384),timeout=profile.get('timeout',90),
                            temperature=args.temperature,seed=args.seed)
    metadata=dict(model_profile=profile,model_profile_sha256=hashlib.sha256(profile_path.read_bytes()).hexdigest(),
                  dataset_sha256=hashlib.sha256(raw).hexdigest(),code_hashes=code_hashes(root),
                  temperature=args.temperature,seed=args.seed,max_tool_calls_per_task=6,
                  python=sys.version,platform=platform.platform(),freeze=args.freeze,
                  model_attestation=attestation)
    def check_files():
        if (code_hashes(root)!=metadata['code_hashes']
                or hashlib.sha256(profile_path.read_bytes()).hexdigest()!=metadata['model_profile_sha256']
                or hashlib.sha256(cases_path.read_bytes()).hexdigest()!=metadata['dataset_sha256']):
            raise ValueError('code, model profile, or dataset changed during run')
    summary=run_matrix(cases,args.modes,client,args.output,metadata,pretrial_check=check_files)
    print(json.dumps(summary,ensure_ascii=False,indent=2))
    return 1 if summary['trial_errors'] or any(g['runtime_errors'] or g['model_errors'] for g in summary['modes'].values()) else 0

if __name__=='__main__':
    raise SystemExit(main())

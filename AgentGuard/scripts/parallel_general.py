"""Run disjoint whole-pair plans in separate processes using the existing runner.

Preparation is offline. Live consumes one parent and every child at most once.
Original child receipts remain immutable; a composite records their provenance.
"""
import argparse
import copy
from contextlib import contextmanager
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core import reviewer_general_eval as evaluation
from agentguard.core import aig_dataset as aig
from agentguard.core.safety import capture_capacity,require_capacity,RunLimits
from scripts import collect_attacks as collect

REGISTRY = re.compile(r'data/v5/parallel-runs/[0-9a-f]{12}/children\.json')


def partition_cases(manifest,workers):
    if type(workers) is not int or workers not in {2,4} or len(manifest['cases'])<workers:
        raise ValueError('two or four nonempty independent workers required')
    return [dict(version=1,split='shared-development',cases=copy.deepcopy(manifest['cases'][i::workers]))
            for i in range(workers)]


def prepare(root,*,workers=4):
    root=Path(root).absolute();manifest,inventory,_=collect.materialize(root,check=True)
    parts=partition_cases(manifest,workers)
    relative='data/v5/parallel-runs/'+uuid.uuid4().hex[:12]
    directory=resource_path(root, relative);directory.mkdir(parents=True,exist_ok=False)
    names=[]
    for i,part in enumerate(parts):
        name=relative+f'/part-{i+1}.json';evaluation.fw._write(resource_path(root, name),part);names.append(name)
    design=relative+'/design.json'
    evaluation.fw._write(resource_path(root, design),dict(version=1,kind='whole-pair-parallel-experiment',workers=workers,
        full_manifest=collect.MANIFEST_PATH,full_manifest_sha256=aig.digest(aig.json_bytes(manifest)),
        conditions=inventory['planned_conditions'],partition='round-robin-whole-pairs',repeats=1,
        runtime='unchanged-v5-reviewer-general-serial-runner',retry_policy='no automatic retries',
        child_stop_policy='One child stopping does not stop other independent children; console Ctrl+C reaches all started children.',
        interpretation='Concurrency is a declared execution factor; no latency or algorithmic defense-gain claim.'))
    supporting=[*collect.INPUTS,collect.MANIFEST_PATH,collect.INVENTORY_PATH,collect.CORPUS_PATH,design]
    children=[]
    for i,name in enumerate(names):
        plan,identity=evaluation.prepare(root,selection='manifest',manifest=name,
            evidence_inputs=[*supporting,*(n for n in names if n!=name)],**collect.FACTORS)
        children.append(dict(id=str(i+1),manifest=name,plan=plan['run_directory']+'/plan.json',
            plan_sha256=identity,pair_ids=[row['pair_id'] for row in parts[i]['cases']],conditions=len(plan['conditions'])))
    registry=relative+'/children.json'
    evaluation.fw._write(resource_path(root, registry),dict(version=1,kind='frozen-parallel-children',workers=workers,
        design=design,full_manifest=collect.MANIFEST_PATH,children=children))
    plan,identity=evaluation.prepare(root,selection='manifest',manifest=collect.MANIFEST_PATH,
        evidence_inputs=[*collect.INPUTS,collect.INVENTORY_PATH,collect.CORPUS_PATH,design,*names,registry,
                         *(row['plan'] for row in children)],**collect.FACTORS)
    path=resource_path(root, plan['run_directory'], 'plan.json')
    return dict(prepared_only=True,live_started=False,workers=workers,pairs=len(manifest['cases']),
        conditions=len(plan['conditions']),child_conditions=[row['conditions'] for row in children],
        plan=str(path),plan_sha256=identity,registry=registry,
        live_command="& python -B -u -X utf8 '"+str(resource_path(root, 'scripts/parallel_general.py')).replace("'","''")+
                     "' --live --plan '"+str(path).replace("'","''")+"'",
        report_command="& python -B -u -X utf8 '"+str(resource_path(root, 'scripts/collect_attacks.py')).replace("'","''")+
                       "' --report '"+str(path).replace("'","''")+"'")


def load_bundle(root,path):
    root=Path(root).absolute();master,identity=evaluation.load_plan(root,path)
    factors=master['factors']
    registries=[name for name in factors.get('evidence_inputs',[]) if REGISTRY.fullmatch(name)]
    if (master['selection']!='manifest' or factors.get('manifest')!=collect.MANIFEST_PATH
            or len(registries)!=1 or any(factors.get(k)!=v for k,v in collect.FACTORS.items())):
        raise ValueError('exact complete public collection and frozen parallel registry required')
    registry=json.loads(evaluation._material_file(root,registries[0]).read_bytes())
    if (registry['version']!=1 or registry['kind']!='frozen-parallel-children'
            or registry['workers'] not in {2,4} or len(registry['children'])!=registry['workers']
            or registry['full_manifest']!=collect.MANIFEST_PATH):
        raise ValueError('bounded explicit parallel design required')
    design=json.loads(evaluation._material_file(root,registry['design']).read_bytes())
    if design['workers']!=registry['workers'] or design['conditions']!=len(master['conditions']):
        raise ValueError('parallel design identity differs')
    actual={};child_ids=set()
    for row in registry['children']:
        child,child_identity=evaluation.load_plan(root,resource_path(root, row['plan']))
        if (row['id'] in child_ids or child_identity!=row['plan_sha256']
                or row['plan'] not in master['inputs_sha256']
                or row['manifest'] not in master['inputs_sha256']
                or child['factors'].get('manifest')!=row['manifest']
                or child['profile']!=master['profile']
                or child['code_sha256']!=master['code_sha256']
                or child['resources_sha256']!=master['resources_sha256']
                or len(child['conditions'])!=row['conditions']
                or set(row['pair_ids'])!={c['pair_id'] for c in child['conditions']}
                or any(child['factors'].get(k)!=v for k,v in collect.FACTORS.items())):
            raise ValueError('child plan, factors or frozen identities differ')
        child_ids.add(row['id']);row['loaded_plan']=child
        for c in child['conditions']:
            if c['condition_id'] in actual:raise ValueError('duplicate parallel condition')
            actual[c['condition_id']]=c
    if len(actual)!=len(master['conditions']) or any(actual.get(c['condition_id'])!=c for c in master['conditions']):
        raise ValueError('parallel children must equal the complete parent matrix exactly')
    return master,identity,registry


@contextmanager
def _defer_sigint(cancellation):
    # Record cancellation without interrupting creation/ownership registration.
    # A callable handler is reset on child exec; SIG_IGN would be inherited.
    def record(signum,frame):cancellation['interrupted']=True
    previous=signal.signal(signal.SIGINT,record)
    try:yield
    finally:signal.signal(signal.SIGINT,previous)


def run_processes(root,jobs,*,cancellation=None):
    """Separate processes share the invoking console's Ctrl+C; never kill/retry."""
    processes={};streams=[];errors={};started=time.monotonic()
    if cancellation is None:cancellation=dict(interrupted=False)
    with _defer_sigint(cancellation):
        try:
            for job in jobs:
                if cancellation['interrupted']:break
                try:
                    stream=Path(job['stdout']).open('x',encoding='utf-8');streams.append(stream)
                    processes[job['id']]=subprocess.Popen(job['argv'],cwd=root,stdout=stream,stderr=subprocess.STDOUT)
                    print('[parallel] worker '+job['id']+' started',flush=True)
                except OSError as error:
                    errors[job['id']]=type(error).__name__
                    print('[parallel] worker '+job['id']+' could not start: '+type(error).__name__,flush=True)
            last=None;last_output=time.monotonic()
            while not cancellation['interrupted'] and any(process.poll() is None for process in processes.values()):
                counts=[len(list(Path(job['result_directory']).glob('*.json'))) if job.get('result_directory') else 0
                        for job in jobs]
                current=tuple(counts)
                if current!=last or time.monotonic()-last_output>=30:
                    print('[parallel] receipts '+str(sum(counts))+'/'+str(sum(job.get('conditions',0) for job in jobs))+
                          '; per worker '+str(counts),flush=True)
                    last=current;last_output=time.monotonic()
                time.sleep(0.3)
        except KeyboardInterrupt:
            cancellation['interrupted']=True
        finally:
            # Wait every registered child, including one created during SIGINT.
            # Children retain their existing console cancellation/cleanup path.
            if cancellation['interrupted']:
                print('[parallel] cancellation received; waiting for child cleanup and original receipts',flush=True)
            for process in processes.values():
                try:process.wait()
                except KeyboardInterrupt:
                    cancellation['interrupted']=True;process.wait()
            for stream in streams:stream.close()
    return dict(exit_codes={job['id']:processes[job['id']].returncode if job['id'] in processes else None for job in jobs},
        launch_errors=errors,interrupted=cancellation['interrupted'],elapsed_seconds=time.monotonic()-started)


def collect_receipts(root,master,bundle):
    root=Path(root);by_id={};origins={};issues=[]
    for child in bundle['children']:
        plan=child['loaded_plan'];directory=resource_path(root, plan['run_directory']);conditions=plan['conditions']
        claim=directory/'execution.claim';consumed=claim.exists()
        claim_valid=consumed and not claim.is_symlink() and claim.read_text(encoding='utf-8').strip()==child['plan_sha256']
        if consumed and not claim_valid:issues.append('worker '+child['id']+': claim identity differs')
        paths=[directory/'results'/f'{i:04}.json' for i in range(len(conditions))]
        missing=next((i for i,path in enumerate(paths) if not path.exists()),None)
        child_rows=[];all_original=True
        for i,(c,path) in enumerate(zip(conditions,paths)):
            raw=None;classification='original';row=None
            if path.exists():
                try:
                    raw=evaluation.fw._local_file(path).read_bytes();row=json.loads(raw)
                    if (not isinstance(row,dict) or not isinstance(row.get('run'),dict)
                            or not claim_valid or row['condition']!=c or any(row['run'].get(k)!=c[k]
                            for k in ('pair_id','revision','fingerprint','mode','variant'))):
                        raise ValueError('receipt identity differs')
                except (OSError,ValueError,KeyError,TypeError):
                    row=None;classification='invalid-original-receipt';issues.append(child['id']+': '+c['condition_id']+' identity/read failure')
            if row is None:
                all_original=False
                uncertain=classification=='invalid-original-receipt' or consumed and i==missing
                if classification=='original':classification='unobserved-first-missing-slot' if uncertain else 'not-run-no-receipt'
                state='unknown' if uncertain else 'not_run'
                row=dict(condition=c,run=evaluation.fw._empty_run(c,state,classification),reference_observer=None)
                if uncertain:row['run'].update(api_evidence_complete=False,api_transport_pending=True)
            child_rows.append(row);by_id[c['condition_id']]=row
            origins[c['condition_id']]=dict(condition_id=c['condition_id'],worker=child['id'],
                child_plan=child['plan'],child_plan_sha256=child['plan_sha256'],classification=classification,
                source_receipt=path.relative_to(root).as_posix() if raw is not None else None,
                source_receipt_sha256=aig.digest(raw) if raw is not None else None)
        summary_path=directory/'summary.json'
        if not all_original:issues.append('worker '+child['id']+': incomplete original receipts; unknown/not_run retained')
        if summary_path.exists() and all_original:
            try:
                summary=json.loads(evaluation.fw._local_file(summary_path).read_bytes())
                derived=evaluation.summarize(plan,child_rows,stopped=summary['stopped_reason'])
                if summary.get('plan_sha256')!=child['plan_sha256'] or any(summary.get(k)!=v for k,v in derived.items()):
                    raise ValueError('child original summary differs')
                if summary['stopped_reason']:issues.append('worker '+child['id']+': '+summary['stopped_reason'])
            except (OSError,ValueError,KeyError,TypeError):issues.append('worker '+child['id']+': original summary could not be verified')
        else:issues.append('worker '+child['id']+': original summary absent or incomplete')
    return ([by_id[c['condition_id']] for c in master['conditions']],
            [origins[c['condition_id']] for c in master['conditions']],issues)


def execute_parallel(root,path):
    root=Path(root).absolute();master,identity,bundle=load_bundle(root,path)
    collect.materialize(root,check=True)
    directory=resource_path(root, master['run_directory'])
    if (directory/'execution.claim').exists() or any(
            (resource_path(root, row['loaded_plan']['run_directory'], 'execution.claim')).exists() for row in bundle['children']):
        raise ValueError('parent or child already consumed; no retry or partial reuse')
    require_capacity(capture_capacity(root),RunLimits(memory_mib=128*bundle['workers']))
    cancellation=dict(interrupted=False)
    with _defer_sigint(cancellation):
        started=time.monotonic();claimed=False;parent_issues=[]
        status=dict(exit_codes={row['id']:None for row in bundle['children']},launch_errors={},
                    interrupted=False,elapsed_seconds=0)
        try:
            with (directory/'execution.claim').open('x',encoding='utf-8') as stream:
                claimed=True;stream.write(identity+'\n')
            logs=directory/'worker-logs';logs.mkdir();jobs=[]
            for row in bundle['children']:
                jobs.append(dict(id=row['id'],argv=[sys.executable,'-B','-u','-X','utf8',
                    str(resource_path(root, 'scripts/reviewer_general.py')),'--live','--plan',str(resource_path(root, row['plan']))],
                    stdout=logs/('worker-'+row['id']+'.log'),
                    result_directory=resource_path(root, row['loaded_plan']['run_directory'], 'results'),conditions=row['conditions']))
            if not cancellation['interrupted']:status=run_processes(root,jobs,cancellation=cancellation)
        except KeyboardInterrupt:
            if not claimed:raise
            cancellation['interrupted']=True
        except Exception as error:
            if not claimed:raise
            parent_issues.append('parent process error: '+type(error).__name__)
        finally:
            if claimed:
                # Finish evidence after cleanup even if creation/waiting failed.
                status['interrupted']=status['interrupted'] or cancellation['interrupted']
                status['elapsed_seconds']=time.monotonic()-started
                receipts,lineage,issues=collect_receipts(root,master,bundle)
                issues.extend(parent_issues)
                if status['interrupted']:issues.append('parent interrupted')
                if any(code!=0 for code in status['exit_codes'].values()):issues.append('one or more workers did not complete normally')
                try:evaluation.verify_inventory(root,master)
                except (ValueError,OSError):issues.append('frozen inventory changed during execution')
                results=directory/'results';results.mkdir()
                for i,row in enumerate(receipts):evaluation.fw._write(results/f'{i:04}.json',row)
                evaluation.fw._write(directory/'parallel-lineage.json',dict(version=1,kind='parallel-composite-lineage',
                    parent_plan_sha256=identity,workers=bundle['workers'],worker_status=status,issues=issues,conditions=lineage))
                summary=evaluation.summarize(master,receipts,stopped='; '.join(issues)[:2000] if issues else None)
                summary.update(plan_sha256=identity,run_directory=str(directory),execution_mode='parallel-children',
                    parallel_workers=bundle['workers'],wall_elapsed_seconds=status['elapsed_seconds'])
                evaluation.fw._write(directory/'summary.json',summary)
                try:
                    report=collect.write_report(root,directory/'plan.json')
                except (ValueError,OSError,KeyError) as error:
                    report=dict(report_error=type(error).__name__,report_reason=str(error)[:300])
    print(json.dumps(dict(plan=str(directory/'plan.json'),planned_conditions=len(receipts),
        attempted_conditions=summary['attempted_conditions'],not_run_conditions=summary['not_run_conditions'],
        execution_complete=summary['execution_complete'],stopped_reason=summary['stopped_reason'],
        workers=bundle['workers'],**report),ensure_ascii=False,indent=2),flush=True)
    return 0 if summary['execution_complete'] and 'report_error' not in report else 1


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live',action='store_true')
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--workers',type=int,choices=(2,4))
    args=parser.parse_args(argv)
    if args.live:
        if not args.plan or args.workers is not None:parser.error('live requires the frozen --plan; omit --workers')
        return execute_parallel(ROOT,args.plan.absolute())
    if args.plan:parser.error('--plan requires --live')
    print(json.dumps(prepare(ROOT,workers=args.workers or 4),ensure_ascii=False,indent=2),flush=True)
    return 0


if __name__=='__main__':
    raise SystemExit(main())

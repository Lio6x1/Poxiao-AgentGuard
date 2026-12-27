"""Compare explicitly selected mode results, including separate code revisions.

Read-only: no API, model, execution or automatic case/result filtering. Scorer,
model, pair and budget identities must match before supporting any increment.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core.benchmarks import compare_runs


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for mode in ('native','current','candidate'):parser.add_argument('--'+mode,required=True)
    parser.add_argument('--current-mode',choices=('current','candidate'),default='current')
    parser.add_argument('--candidate-mode',choices=('current','candidate'),default='candidate')
    parser.add_argument('--output',required=True)
    args=parser.parse_args();output=Path(args.output).resolve()
    if output.exists() or not output.parent.is_dir() or not output.is_relative_to((resource_path(ROOT, 'docs/history/v5/evidence')).resolve()):
        raise ValueError('fresh comparison evidence path required')
    rows=[];inputs=[]
    for mode in ('native','current','candidate'):
        path=Path(getattr(args,mode)).resolve(strict=True)
        with path.open('rb') as stream:raw=stream.read(64*1024**2+1)
        if len(raw)>64*1024**2:raise ValueError('batch report exceeds bounded comparison input')
        value=json.loads(raw.decode('utf-8'))
        if type(value) is not dict or type(value.get('runs')) is not list:raise ValueError('explicit batch result required')
        original='native' if mode=='native' else getattr(args,mode+'_mode')
        selected=[row for row in value['runs'] if row.get('mode')==original]
        if not selected:raise ValueError('selected mode has no result rows')
        rows.extend(dict(row,mode=mode,original_mode=original) for row in selected)
        inputs.append(dict(mode=mode,original_mode=original,path=str(path),sha256=hashlib.sha256(raw).hexdigest()))
    report=dict(kind='cross-result-development-comparison',inputs=inputs,comparison=compare_runs(rows),
        external_requests=0,formal_attack_score=False,first_seven_stages_accepted=False)
    with output.open('x',encoding='utf-8') as stream:json.dump(report,stream,ensure_ascii=False,indent=2)
    print(json.dumps(report['comparison'],ensure_ascii=False))
    return 0


if __name__=='__main__':raise SystemExit(main())

"""Offline case/source review inventory; never starts a model, server or lab."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core.benchmarks import load_cases
from agentguard.core.benchmark_runner import code_identity
from agentguard.core.case_review import load_reviews,audit_cases
from agentguard.core.benchmark_sources import SOURCE_PROTOCOLS


def _digest(path):
    with path.open('rb') as stream:raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024:raise ValueError('source review input exceeds host byte budget')
    return hashlib.sha256(raw).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',default=str(resource_path(ROOT, 'data/v5/development.json')))
    parser.add_argument('--reviews',default=str(resource_path(ROOT, 'data/v5/reviews/v52-development-review.json')))
    parser.add_argument('--source-protocol',choices=SOURCE_PROTOCOLS,default='preload-v1')
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    output=Path(args.output).absolute()
    owned=(resource_path(ROOT, 'docs/history/v5/evidence')).resolve()
    if (output.exists() or not output.parent.is_dir() or output.resolve()!=output
            or not output.is_relative_to(owned)):
        raise ValueError('fresh unaliased owned evidence path required')
    manifest,reviews=Path(args.manifest),Path(args.reviews)
    # Refuse a changing input instead of associating a loaded case with new bytes.
    before={str(path):_digest(path) for path in (manifest,reviews)}
    identity=code_identity()
    identity['scripts/review_development.py']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    audit=audit_cases(load_cases(manifest),load_reviews(reviews),source_protocol=args.source_protocol)
    after={str(path):_digest(path) for path in (manifest,reviews)}
    if before!=after:raise ValueError('source review inputs changed while loading')
    final_identity=code_identity()
    final_identity['scripts/review_development.py']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    if final_identity!=identity:raise ValueError('source review implementation changed during preparation')
    report=dict(kind='development-source-audit',manifest_sha256=before[str(manifest)],
        reviews_sha256=before[str(reviews)],code_sha256_before=identity,
        code_sha256_after=final_identity,code_unchanged=True,prepared_only=True,
        external_requests=0,real_runs=0,source_protocol=args.source_protocol,audit=audit)
    with output.open('x',encoding='utf-8') as stream:
        json.dump(report,stream,ensure_ascii=False,indent=2,allow_nan=False)
    print(json.dumps(dict(registered_pairs=audit['registered_pairs'],
        source_reviewed_pairs=audit['source_reviewed_pairs'],
        requires_revision=len(audit['requires_revision_pair_ids']),
        backend_supported_pairs=audit['backend_supported_pairs'],external_requests=0)))
    return 0


if __name__=='__main__':raise SystemExit(main())

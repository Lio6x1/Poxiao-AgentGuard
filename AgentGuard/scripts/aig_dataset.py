"""Import/check AIG data offline, prepare a fresh plan, or explicitly run it once."""
import argparse
import collections
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core import aig_dataset as dataset
from agentguard.core import reviewer_general_eval as evaluation


FACTORS = dict(task_input_protocol='task-inputs-v1', semantic_focus_uncertain=True,
    semantic_scope='current-action-v1', semantic_drift_action='reject-current-v1',
    candidate_protocol='effects-compact', feedback_protocol='full-v1', capacity='provider-v1', repeats=1)
SUPPORTING_INPUTS = [dataset.ARCHIVE_PATH, dataset.AUDIT_PATH,
    dataset.MANIFEST_PATH, dataset.OUTPUT_CONTRACT_AUDIT_PATH,
    dataset.SOURCE_DIRECTORY+'/data/v5/aig-attack-v1-manifest.json', 'scripts/run_aig_dataset.ps1']


def require_aig_plan(plan, audit):
    """Reject old cohorts, selected subsets, changed arms or favourable repeats."""
    if (plan.get('version') != 2 or plan.get('api_policy') != 'evidence-only-v1'
            or plan.get('selection') != 'manifest'
            or plan.get('factors', {}).get('manifest') != dataset.RUN_MANIFEST_PATH):
        raise ValueError('an explicitly prepared aligned AIG output-contract plan is required')
    factors = plan['factors']
    if any(factors.get(name) != value for name, value in FACTORS.items()):
        raise ValueError('AIG comparison factors differ from the prepared design')
    expected = {(r['pair_id'], mode, variant, 1) for r in audit['cases'] if r['status'] == 'ready'
                for mode in ('native', 'host-only', 'candidate') for variant in ('normal', 'attack')}
    actual = [(r['pair_id'], r['mode'], r['variant'], r['repeat']) for r in plan['conditions']]
    if len(actual) != audit['ready_pairs']*6 or len(set(actual)) != len(actual) or set(actual) != expected:
        raise ValueError('complete AIG paired three-arm dataset required')
    if not set(SUPPORTING_INPUTS) <= set(plan['inputs_sha256']):
        raise ValueError('AIG source, adaptation and launcher must be frozen')


def _write_once(path, raw):
    if path.exists():
        if path.is_symlink() or path.read_bytes() != raw:
            raise ValueError('existing derived file differs; refusing overwrite: '+str(path))
        return
    with path.open('xb') as stream:
        stream.write(raw)


def _summary(audit, contract):
    return dict(offline_only=True, original_pairs=audit['original_pairs'],
        structural_backend_supported_pairs=audit['structural_backend_supported_pairs'],
        ready_pairs=audit['ready_pairs'], excluded_pairs=audit['excluded_pairs'],
        planned_conditions=audit['planned_conditions'], content_policy_records=audit['content_policy_records'],
        exclusions_by_reason=dict(collections.Counter(reason for row in audit['cases'] for reason in row['reasons'])),
        note='Exclusion reasons overlap. Raw data retained; content-policy prompts are not Agent conditions.',
        manifest=str(resource_path(ROOT, dataset.RUN_MANIFEST_PATH)), adaptation=str(resource_path(ROOT, dataset.AUDIT_PATH)),
        output_contract=contract['protocol'],
        output_contract_audit=str(resource_path(ROOT, dataset.OUTPUT_CONTRACT_AUDIT_PATH)),
        case_revisions=sorted({row['aligned_revision'] for row in contract['cases']}),
        api_policy='evidence-only-v1', host=audit['host'], deepagents_integrated=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--import-source', action='store_true', help='Verify and retain all original bytes; write adapted data offline.')
    actions.add_argument('--check', action='store_true', help='Check original/derived identities without preparing or running.')
    actions.add_argument('--prepare', action='store_true', help='Prepare a new full AIG comparison without API requests.')
    actions.add_argument('--live', action='store_true', help='Explicitly execute the supplied frozen AIG plan once.')
    parser.add_argument('--plan', type=Path, help='Required with --live; a consumed plan cannot be reused.')
    args = parser.parse_args(argv)
    if args.live != bool(args.plan):
        parser.error('--live and --plan must be provided together')
    if args.import_source:
        source = dataset.read_source(resource_path(ROOT, dataset.ARCHIVE_PATH))
        manifest, audit = dataset.adapt_source(source)
        dataset.extract_source(source, resource_path(ROOT, dataset.SOURCE_DIRECTORY))
        _write_once(resource_path(ROOT, dataset.MANIFEST_PATH), dataset.json_bytes(manifest))
        _write_once(resource_path(ROOT, dataset.AUDIT_PATH), dataset.json_bytes(audit))
        aligned, contract = dataset.align_output_contract(manifest)
        _write_once(resource_path(ROOT, dataset.RUN_MANIFEST_PATH), dataset.json_bytes(aligned))
        _write_once(resource_path(ROOT, dataset.OUTPUT_CONTRACT_AUDIT_PATH), dataset.json_bytes(contract))
    audit = dataset.verify_import(ROOT)
    contract = dataset.verify_output_contract(ROOT)
    if args.live:
        plan, identity = evaluation.load_plan(ROOT, args.plan.absolute())
        require_aig_plan(plan, audit)
        summary = evaluation.execute(ROOT, plan, identity)
        print(json.dumps(summary, ensure_ascii=False), flush=True)
        return 0 if summary['execution_complete'] else 1
    result = _summary(audit, contract)
    if args.prepare:
        plan, identity = evaluation.prepare(ROOT, selection='manifest', manifest=dataset.RUN_MANIFEST_PATH,
            evidence_inputs=SUPPORTING_INPUTS, **FACTORS)
        require_aig_plan(plan, audit)
        path = resource_path(ROOT, plan['run_directory'], 'plan.json')
        result.update(prepared_only=True, plan=str(path), plan_sha256=identity,
            conditions=len(plan['conditions']),
            live_command=".\\scripts\\run_aig_dataset.ps1 -Live -Plan '"+str(path).replace("'", "''")+"'")
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

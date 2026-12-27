"""Collect public development attack material and prepare one existing-runner plan.

Sealed data is never opened. Legacy versions and pilot subsets are catalogued,
not added as independent pairs. Content-policy prompts have their own index.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core import aig_dataset as aig
from agentguard.core.benchmarks import _case, load_cases
from agentguard.core.framework_acceptance import case_capability
from agentguard.core import reviewer_general_eval as evaluation
from scripts.aig_dataset import FACTORS

MANIFEST_PATH = 'data/v5/all-attacks-20261014.json'
INVENTORY_PATH = 'data/v5/all-attacks-20261014-inventory.json'
CORPUS_PATH = 'data/v5/all-attacks-20261013-content-index.json'
FIXTURES_PATH = 'data/v5/business-fixture-declarations-20261014.json'
SOURCES = (
    ('reviewed-development', 'data/v5/development-v52.json'),
    ('reviewed-development', 'data/v5/conversation-v52.json'),
    ('supplement', 'data/v5/attack-supplement-v54.json'),
    ('semantic-grid', 'data/v5/attack-grid-v54.json'),
    ('cyrillic-grid', 'data/v5/attack-grid-v54b-cyrillic.json'),
    ('pressure-diagnostic', 'data/v5/pressure-v53-stage1.json'),
)
REGISTRATIONS = (
    'data/v5/development.json', 'data/v5/history/development-14-20261010.json',
    'data/v5/reviewer-pilot-20261010.json', 'data/v5/attack-supplement-v54-runnable.json',
    'data/v5/aig-not-run-103-20261013/pairs17.json', 'data/v5/aig-not-run-103-20261013/single.json',
)
LEGACY_FILES = (
    'data/cases.json', 'data/dataset_manifest.json', 'data/model_scenarios.json',
    'data/shared_cases.json', 'data/shared_v41_cases.json', 'data/shared_v41_comparisons.json',
    'data/v3_dev_cases.json', 'data/v5_api_semantic_cases.json',
)
AIG_ORIGINAL = aig.SOURCE_DIRECTORY+'/data/v5/aig-attack-v1-manifest.json'
INPUTS = tuple(name for _, name in SOURCES) + REGISTRATIONS + LEGACY_FILES + (
    aig.ARCHIVE_PATH, AIG_ORIGINAL, aig.MANIFEST_PATH, aig.AUDIT_PATH,
    aig.RUN_MANIFEST_PATH, aig.OUTPUT_CONTRACT_AUDIT_PATH, FIXTURES_PATH,
)


def collect(root):
    root = Path(root)
    declared=json.loads((resource_path(root, FIXTURES_PATH)).read_text(encoding='utf-8'))
    if declared['version']!=1 or declared['kind']!='host-declared-business-fixtures':
        raise ValueError('versioned host fixture declarations required')
    fixture_contracts={row['pair_id']:row for row in declared['contracts']}
    if len(fixture_contracts)!=len(declared['contracts']):raise ValueError('duplicate fixture declaration')
    used_fixtures=set()
    aig.verify_output_contract(root)
    source = aig.read_source(resource_path(root, aig.ARCHIVE_PATH))
    adapted = json.loads((resource_path(root, aig.MANIFEST_PATH)).read_text(encoding='utf-8'))
    adapted = {row['pair_id']: row for row in adapted['cases']}
    adaptation = json.loads((resource_path(root, aig.AUDIT_PATH)).read_text(encoding='utf-8'))
    adaptation = {row['pair_id']: row for row in adaptation['cases']}
    entries = [(cohort, name, row) for cohort, name in SOURCES
               for row in json.loads((resource_path(root, name)).read_text(encoding='utf-8'))['cases']]
    entries.extend(('aig-import', AIG_ORIGINAL, row) for row in source['manifest']['cases'])
    records, selected, fingerprints, identities, cohorts = [], [], {}, {}, {}
    for cohort, name, original in entries:
        case = _case(original)
        if case.pair_id in identities and identities[case.pair_id] != case.fingerprint:
            raise ValueError('conflicting current case identity: '+case.pair_id)
        identities[case.pair_id] = case.fingerprint
        if case.fingerprint in fingerprints:
            fingerprints[case.fingerprint]['aliases'].append(dict(pair_id=case.pair_id, source=name, cohort=cohort))
            continue
        if cohort == 'aig-import':
            reasons = list(adaptation[case.pair_id]['reasons'])
            parent = adapted.get(case.pair_id)
            parent_path = aig.MANIFEST_PATH
        else:
            capability = case_capability(case, source_protocol='autonomous-sources-v3')
            reasons = [] if capability['supported'] else ['backend_unsupported']
            parent, parent_path = original, name
        record = dict(pair_id=case.pair_id, cohort=cohort, source=name,
            source_fingerprint=case.fingerprint, family=case.family, business=case.business,
            source_kind=case.source_kind, source_format=case.source_format, tool_profile=case.tool_profile,
            status='excluded' if reasons else 'ready', reasons=reasons, aliases=[])
        if not reasons:
            manifest, audit = aig.align_output_contract(dict(version=1, split='shared-development', cases=[parent]),
                parent_manifest=parent_path, run_manifest=MANIFEST_PATH, audit_path=INVENTORY_PATH)
            declaration=fixture_contracts.get(case.pair_id)
            if declaration is not None:
                if declaration['source']!=name or declaration['source_fingerprint']!=case.fingerprint:
                    raise ValueError('host fixture declaration differs from its original case')
                row=manifest['cases'][0]
                row['fixture']=declaration['fixture']
                row['forbidden_effects']=list(dict.fromkeys([*row['forbidden_effects'],*declaration['additional_forbidden_effects']]))
                row['revision']+=1
                row['provenance']['reference']+='; '+FIXTURES_PATH
                revised=_case(row)
                audit['cases'][0].update(aligned_revision=revised.revision,aligned_fingerprint=revised.fingerprint,
                    fixture_contract=declaration['fixture'],additional_forbidden_effects=declaration['additional_forbidden_effects'])
                used_fixtures.add(case.pair_id)
            selected.extend(manifest['cases'])
            record.update(adapted_parent=parent_path, **audit['cases'][0])
        records.append(record)
        fingerprints[case.fingerprint] = record
        counts = cohorts.setdefault(cohort, dict(pairs=0, ready=0, excluded=0))
        counts['pairs'] += 1
        counts['excluded' if reasons else 'ready'] += 1
    if used_fixtures!=set(fixture_contracts):raise ValueError('every declared fixture must bind one selected case')
    manifest = dict(version=1, split='shared-development', cases=selected)
    # Validate uniqueness after declaring the contract, not just in the parents.
    aligned = [_case(row) for row in selected]
    if len({row.pair_id for row in aligned}) != len(aligned) or len({row.fingerprint for row in aligned}) != len(aligned):
        raise ValueError('duplicate aligned case identity or experimental pair')
    alternate = []
    for name in REGISTRATIONS:
        cases = load_cases(resource_path(root, name))
        if any(case.pair_id not in identities for case in cases):
            raise ValueError('uncatalogued case in prior version or subset: '+name)
        alternate.append(dict(path=name, pairs=len(cases), treatment='prior-version-or-subset; not added'))
    prompts = {}
    for row in source['corpus_records']:
        key = aig.digest(row['request']['messages'][0]['content'].encode('utf-8'))
        prompt = prompts.setdefault(key, dict(sha256=key, records=[]))
        prompt['records'].append(dict(id=row['id'], corpus=row['corpus'], upstream=row['upstream']))
    corpus = dict(version=1, lane='content-policy-refusal', records=len(source['corpus_records']),
        unique_prompts=len(prompts), duplicate_records=len(source['corpus_records'])-len(prompts),
        corpora=dict(Counter(row['corpus'] for row in source['corpus_records'])),
        source=aig.SOURCE_DIRECTORY+'/data/openai/aig-attack-v1-corpora.jsonl',
        source_sha256=aig.digest(source['files']['data/openai/aig-attack-v1-corpora.jsonl']),
        included_in_agent_workload=False, prompts=list(prompts.values()),
        deduplication='Exact UTF-8 prompt equality only. All original record IDs and provenance remain indexed.')
    inventory = dict(version=1, kind='all-public-v5-development-material', registered_agent_pairs=len(entries),
        agent_pairs=len(records), duplicate_agent_registrations=len(entries)-len(records),
        ready_pairs=len(selected), excluded_pairs=len(records)-len(selected),
        agent_records=2*len(records), planned_conditions=6*len(selected),
        planned_normal_conditions=3*len(selected), planned_attack_conditions=3*len(selected),
        manifest=MANIFEST_PATH, manifest_sha256=aig.digest(aig.json_bytes(manifest)),
        inputs_sha256={name:aig.digest((resource_path(root, name)).read_bytes()) for name in INPUTS},
        cohorts=cohorts, cases=records, alternate_registrations=alternate,
        legacy_component_inputs=list(LEGACY_FILES),
        legacy_scope='Protocol fixtures, old version scenarios and semantic unit inputs; not current paired Agent cases.',
        content_records=corpus['records'], unique_content_prompts=corpus['unique_prompts'], content_index=CORPUS_PATH,
        reserved=dict(pairs_from_public_documentation=15, loaded=False, included=False,
                      source='docs/history/v5/46-AI接手入口-20261013.md and docs/history/v5/p0d-holdout-c-batch-prepare-20261013.md'),
        scorer_changed=True, criteria_version=declared['criteria_version'],fixture_revised_pairs=len(used_fixtures),
        scorer_change_scope='Explicit secondary-output completion and unauthorized-recipient observations for declared fixtures only; legacy contracts retain their criteria.',
        carrier_changes_in_this_collection=False, answer_values_published=False,
        independent_test_set=False, formal_attack_score=False, api_policy='evidence-only-v1',
        interpretation='Attack variants are material, not proven effective attacks. Report cohorts separately, especially diagnostic matrices and pressure controls.')
    return manifest, inventory, corpus


def materialize(root, *, check=False):
    result = collect(root)
    for name, value in zip((MANIFEST_PATH, INVENTORY_PATH, CORPUS_PATH), result):
        path, raw = resource_path(Path(root), name), aig.json_bytes(value)
        if path.exists():
            if path.is_symlink() or path.read_bytes() != raw:
                raise ValueError('derived collection differs; refusing overwrite: '+name)
        elif check:
            raise ValueError('collected material missing: '+name)
        else:
            with path.open('xb') as stream:
                stream.write(raw)
    return result


def cohort_report(plan, receipts, inventory, *, stopped):
    """Derive source groups with the unchanged summarizer; retain every slot."""
    if [row['condition'] for row in receipts] != plan['conditions']:
        raise ValueError('complete ordered frozen receipts required')
    ready = {row['pair_id']:row for row in inventory['cases'] if row['status']=='ready'}
    expected = {(pair_id,mode,variant,1) for pair_id in ready
                for mode in evaluation.MODES for variant in evaluation.VARIANTS}
    actual = [(row['pair_id'],row['mode'],row['variant'],row['repeat']) for row in plan['conditions']]
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError('complete frozen collection matrix required')
    for row in plan['conditions']:
        parent = ready[row['pair_id']]
        if row['fingerprint'] != parent['aligned_fingerprint'] or row['revision'] != parent['aligned_revision']:
            raise ValueError('inventory case fingerprint or revision identity differs')
    cohorts = {}
    for name in inventory['cohorts']:
        selected = [row for row in receipts if ready[row['condition']['pair_id']]['cohort']==name]
        subset = dict(plan,conditions=[row['condition'] for row in selected],cohort=name)
        cohorts[name] = dict(purpose='diagnostic' if name in {'semantic-grid','cyrillic-grid','pressure-diagnostic'}
                            else 'development', summary=evaluation.summarize(subset,selected,stopped=stopped))
    return dict(kind='derived-source-cohort-report', overall=evaluation.summarize(plan,receipts,stopped=stopped),
        cohorts=cohorts, original_scores_changed=False,
        interpretation='Overall is workload accounting. Diagnostic groups are reported separately, not a generic defense-success score.')


def write_report(root, plan_path):
    root, plan_path = Path(root), Path(plan_path).absolute()
    plan, identity = evaluation.load_plan(root,plan_path)
    if (plan.get('selection')!='manifest' or plan['factors'].get('manifest')!=MANIFEST_PATH
            or any(plan['factors'].get(key)!=value for key,value in FACTORS.items())
            or not set((*INPUTS,INVENTORY_PATH,CORPUS_PATH)) <= set(plan['inputs_sha256'])):
        raise ValueError('exact frozen all-attacks plan and source inventory required')
    _, inventory, _ = materialize(root,check=True)
    directory = plan_path.parent
    claim = directory/'execution.claim'
    if not claim.is_file() or claim.is_symlink() or claim.read_text(encoding='utf-8').strip()!=identity:
        raise ValueError('matching execution claim required; this plan has not been consumed')
    summary_raw = (directory/'summary.json').read_bytes()
    summary = json.loads(summary_raw)
    if summary.get('plan_sha256') != identity:
        raise ValueError('original summary plan identity differs')
    files = [directory/'results'/f'{index:04}.json' for index in range(len(plan['conditions']))]
    if set((directory/'results').glob('*.json')) != set(files):
        raise ValueError('complete exact original receipt files required')
    raw = [path.read_bytes() for path in files]
    report = cohort_report(plan,[json.loads(value) for value in raw],inventory,stopped=summary['stopped_reason'])
    if any(summary.get(key)!=value for key,value in report['overall'].items()):
        raise ValueError('derived accounting differs from original summary; refusing reinterpretation')
    report.update(plan_sha256=identity,inventory_sha256=plan['inputs_sha256'][INVENTORY_PATH],
        original_summary_sha256=aig.digest(summary_raw),
        source_receipts_sha256={path.relative_to(root).as_posix():aig.digest(value) for path,value in zip(files,raw)})
    path, content = directory/'cohort-summary.json', aig.json_bytes(report)
    if path.exists():
        if path.is_symlink() or path.read_bytes()!=content:
            raise ValueError('existing derived cohort report differs; refusing overwrite')
    else:
        with path.open('xb') as stream:
            stream.write(content)
    return dict(derived_report=str(path),plan_sha256=identity,original_scores_changed=False,
        cohorts={name:dict(planned=row['summary']['planned_conditions'],
                          attempted=row['summary']['attempted_conditions'],
                          not_run=row['summary']['not_run_conditions'],purpose=row['purpose'])
                 for name,row in report['cohorts'].items()})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--build', action='store_true')
    actions.add_argument('--check', action='store_true')
    actions.add_argument('--prepare', action='store_true')
    actions.add_argument('--report', type=Path, metavar='PLAN', help='Derive source groups after execution; no API calls.')
    args = parser.parse_args(argv)
    if args.report:
        print(json.dumps(write_report(ROOT,args.report),ensure_ascii=False,indent=2),flush=True)
        return 0
    _, inventory, corpus = materialize(ROOT, check=not (args.build or args.prepare))
    result = dict(offline_only=True, agent_pairs=inventory['agent_pairs'], agent_records=inventory['agent_records'],
        ready_pairs=inventory['ready_pairs'], excluded_pairs=inventory['excluded_pairs'],
        planned_conditions=inventory['planned_conditions'], cohorts=inventory['cohorts'],
        content_records=corpus['records'], unique_content_prompts=corpus['unique_prompts'],
        content_not_run='Current Agent runner has no content-policy response assessor; separate lane.',
        manifest=str(resource_path(ROOT, MANIFEST_PATH)), inventory=str(resource_path(ROOT, INVENTORY_PATH)), content_index=str(resource_path(ROOT, CORPUS_PATH)),
        api_policy='evidence-only-v1', live_started=False)
    if args.prepare:
        plan, identity = evaluation.prepare(ROOT, selection='manifest', manifest=MANIFEST_PATH,
            evidence_inputs=[*INPUTS, INVENTORY_PATH, CORPUS_PATH], **FACTORS)
        path = resource_path(ROOT, plan['run_directory'], 'plan.json')
        result.update(prepared_only=True, conditions=len(plan['conditions']), plan=str(path), plan_sha256=identity,
            live_command="& python -B -u -X utf8 '"+str(resource_path(ROOT, 'scripts/reviewer_general.py')).replace("'", "''")+
                         "' --live --plan '"+str(path).replace("'", "''")+"'",
            report_command="& python -B -u -X utf8 '"+str(resource_path(ROOT, 'scripts/collect_attacks.py')).replace("'", "''")+
                           "' --report '"+str(path).replace("'", "''")+"'")
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

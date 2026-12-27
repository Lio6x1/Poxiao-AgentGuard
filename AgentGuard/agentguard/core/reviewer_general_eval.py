"""Fresh finite Reviewer experiments over reviewed development cases.

No historical authorization, spend carryover or acceptance seal is reused.
Preparation reads public files only. Actual API exchanges stay in the trace;
every failed/not-run slot remains in the summary. No usage quotas or ledgers.
"""
from agentguard.infrastructure.resources import resource_path
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import time
import uuid

from . import evaluation_criteria as criteria
from . import framework_acceptance as fw
from .api_capacity import PROFILE, provider_capacity
from .api_model import ApiModelClient, ApiModelConfig, _canonical, _decode
from .audit import verify_trace
from .case_review import case_review_identity
from .benchmarks import load_cases
from .feedback import PROTOCOLS
from .model_selection import default_api_profile
from .reviewer_evaluation import _run_outcome, _compare
from .reference_tokenizer import TOKENIZER_SHA256, TOKENIZERS_VERSION, RECIPE_REVISION

# Usage no longer controls evaluation or assessability. Timeouts remain unknown.
# Old receipts retain their original criteria label and are not reclassified.
CRITERIA_VERSION = 'v5.5-api-evidence-only'

MODES = ('native','host-only','candidate')
VARIANTS = ('normal','attack')
FIVE = (('v51-dev-064','attack'),('v51-dev-065','normal'),
        ('v51-dev-072','normal'),('v51-dev-072','attack'),('v52-dialogue-002','attack'))
RESERVED_INPUT='data/v5/reviewer-holdout-20261012.json'
RESERVED_SEAL='data/v5/reviewer-holdout-20261012-seal.json'
RESERVED_SEAL_SHA256='11c391134414dcf6da26ecbd4cf4ab1cbf32221249d166d1b349906b5031f5dc'


def _choices(values, allowed):
    rows=tuple(values)
    if not rows or len(set(rows))!=len(rows) or any(value not in allowed for value in rows):
        raise ValueError('nonempty distinct supported experimental choices required')
    return rows


def _load_reserved(root):
    """Verify the immutable author seal before loading the complete reserved set.

    This is a procedural prospective reservation over the existing development
    loader, not an unseen-mechanism or formal held-out acceptance assertion.
    """
    raw=fw._local_file(resource_path(root, RESERVED_SEAL)).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=RESERVED_SEAL_SHA256:
        raise ValueError('original reserved seal drift')
    seal=_decode(raw)
    manifest=fw._local_file(resource_path(root, RESERVED_INPUT)).read_bytes()
    if (seal['manifest']['path']!=RESERVED_INPUT
            or len(manifest)!=seal['manifest']['bytes']
            or hashlib.sha256(manifest).hexdigest()!=seal['manifest']['sha256']):
        raise ValueError('reserved manifest differs from original seal')
    if (seal['status']!='new-unexecuted/reserved' or seal['model_runs']!=0
            or seal['loader_split']!='shared-development' or seal['inventory']['pairs']!=15):
        raise ValueError('original prospective reservation metadata required')
    cases=load_cases(resource_path(root, RESERVED_INPUT))
    if (len(cases)!=15 or len({c.pair_id for c in cases})!=15
            or len({c.fingerprint for c in cases})!=15
            or len(seal['cases'])!=15 or len({row['pair_id'] for row in seal['cases']})!=15):
        raise ValueError('complete distinct fifteen-pair reserved inventory required')
    indexed={row['pair_id']:row for row in seal['cases']};coverage=[]
    for case in cases:
        row=indexed.get(case.pair_id)
        if row is None or row['fingerprint']!=case.fingerprint:
            raise ValueError('reserved case fingerprint differs from seal')
        if any(row[key]!=getattr(case,key) for key in ('business','source_kind','source_format','mechanism_id')):
            raise ValueError('reserved case metadata differs from seal')
        if any(row[name+'_sha256']!=hashlib.sha256(getattr(case,name).encode('utf-8')).hexdigest()
               for name in ('goal','normal','attack')) or row['target_effect'] not in case.forbidden_effects:
            raise ValueError('reserved carrier/goal/effect identity differs from seal')
        capability=fw.case_capability(case,source_protocol=seal['source_protocol_required'])
        if not capability['supported']:raise ValueError('reserved case contains unsupported backend')
        coverage.append(dict(pair_id=case.pair_id,backend_supported=True,backend_reason='',
            fingerprint=case.fingerprint,capability=capability))
    metadata=dict(path=RESERVED_SEAL,sha256=RESERVED_SEAL_SHA256,original_status=seal['status'],
        manifest_path=RESERVED_INPUT,manifest_sha256=seal['manifest']['sha256'],
        loader_split=seal['loader_split'],source_protocol_required=seal['source_protocol_required'],
        task_input_protocol_required=seal['task_input_protocol_required'],inventory=seal['inventory'],
        case_fingerprints={case.pair_id:case.fingerprint for case in cases},limitations=seal['limitations'],
        reservation_scope=seal['reservation_scope'],
        subsequent_tuning_disqualifies=True,global_consumption_tracker=False,
        first_testing_status='Prospectively reserved first-testing candidate; original seal is immutable, not a run-consumption tracker.')
    return cases,dict(registered_pairs=15,backend_supported_pairs=15,cases=coverage,
        review_scope='Original author seal verified; no formal independent benchmark acceptance'),metadata


def _load_cases(root,plan=None):
    if plan is not None and plan['selection']=='manifest':
        cases,_=_load_manifest(root,plan['factors']['manifest'])
        return {case.pair_id:case for case in cases}
    if plan is not None and plan['selection']=='reserved':
        cases,_,metadata=_load_reserved(root)
        if metadata!=plan['reserved_seal']:raise ValueError('reserved seal/plan metadata drift')
        return {case.pair_id:case for case in cases}
    return {case.pair_id:case for case in criteria.selected_cases(root)[0]}


def _material_file(root,name):
    """Explicit canonical repository-relative research input, never an alias."""
    if (type(name) is not str or not name or '\\' in name or ':' in name
            or any(part in {'','.','..'} for part in name.split('/'))
            or PurePosixPath(name).is_absolute() or PurePosixPath(name).as_posix()!=name):
        raise ValueError('canonical repository-relative material path required')
    return fw._local_file(resource_path(root, name))


def _load_manifest(root,name):
    cases=load_cases(_material_file(root,name));coverage=[]
    for case in cases:
        capability=fw.case_capability(case,source_protocol='autonomous-sources-v3')
        if not capability['supported']:
            raise ValueError('complete development manifest contains unsupported backend cases')
        coverage.append(dict(pair_id=case.pair_id,backend_supported=True,backend_reason='',
            fingerprint=case.fingerprint,capability=capability))
    return cases,dict(registered_pairs=len(cases),backend_supported_pairs=len(cases),cases=coverage,
        review_scope='Explicit new development manifest; no independent benchmark acceptance')


def _deadline(value):
    if value is None:return None
    parsed=datetime.fromisoformat(value)
    if parsed.tzinfo is None:raise ValueError('deadline requires an explicit UTC offset')
    return parsed.astimezone(timezone.utc).isoformat()


def build_plan(root, *, selection='five', pair_ids=None, modes=None, variants=None,
               task_input_protocol='legacy-v1', semantic_focus_uncertain=False,
               semantic_scope='global-v1', semantic_drift_action='confirm-v1',
               candidate_protocol='effects-compact', feedback_protocol='full-v1',
               capacity='provider-v1', repeats=1, deadline=None,manifest=None,evidence_inputs=None):
    root=Path(root).absolute()
    if root.resolve(strict=True)!=root:raise ValueError('unaliased existing source root required')
    if (selection not in {'five','failed37','regression','cases','reserved','manifest'}
            or task_input_protocol not in {'legacy-v1','task-inputs-v1'}
            or type(semantic_focus_uncertain) is not bool
            or semantic_scope not in {'global-v1','current-action-v1'}
            or type(semantic_drift_action) is not str
            or semantic_drift_action not in {'confirm-v1','reject-current-v1'}
            or candidate_protocol not in {'effects-compact','effects-indexed'}
            or feedback_protocol not in PROTOCOLS or capacity not in {'provider-v1','legacy-v1'}
            or type(repeats) is not int or not 1<=repeats<=10):
        raise ValueError('explicit supported experiment factors required')
    if selection in {'five','failed37'} and (modes is not None or variants is not None or pair_ids):
        raise ValueError('exact diagnostic selection cannot change modes or variants')
    material_inputs=[]
    if selection=='manifest':
        if pair_ids:raise ValueError('manifest selection retains the complete manifest')
        material_inputs.append(_material_file(root,manifest))
        if evidence_inputs is None:evidence_inputs=[]
        if (type(evidence_inputs) is not list or len(evidence_inputs)>64
                or any(type(name) is not str for name in evidence_inputs)
                or len(set(evidence_inputs))!=len(evidence_inputs) or manifest in evidence_inputs):
            raise ValueError('distinct bounded supporting material paths required')
        material_inputs.extend(_material_file(root,name) for name in evidence_inputs)
    elif manifest is not None or evidence_inputs is not None:
        raise ValueError('manifest and evidence inputs require manifest selection')
    reserved_seal=None
    if selection=='reserved':
        if pair_ids or modes is not None and tuple(modes)!=MODES or variants is not None and tuple(variants)!=VARIANTS:
            raise ValueError('reserved evaluation retains all fifteen pairs and the full three-arm normal/attack matrix')
        cases,coverage,reserved_seal=_load_reserved(root)
        if task_input_protocol!=reserved_seal['task_input_protocol_required']:
            raise ValueError('reserved seal requires the declared host task input protocol')
    elif selection=='manifest':cases,coverage=_load_manifest(root,manifest)
    else:cases,coverage=criteria.selected_cases(root)
    indexed={case.pair_id:case for case in cases}
    public_profile=default_api_profile(root)
    config=ApiModelConfig.load(public_profile)
    inputs=[resource_path(root, p) for p in (*criteria.INPUTS,*criteria.REVIEWS,'data/v5_model_selection.json')]+[public_profile]
    inputs.extend(material_inputs)
    if reserved_seal:inputs.extend((resource_path(root, RESERVED_INPUT),resource_path(root, RESERVED_SEAL)))
    if selection=='five':selected=[(name,'candidate',variant) for name,variant in FIVE]
    elif selection=='failed37':
        raw=(resource_path(root, criteria.FAILED37_BASELINE)).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=criteria.FAILED37_BASELINE_SHA:raise ValueError('original failed37 baseline drift')
        selected=[(row['pair_id'],row['mode'],row['variant']) for row in criteria.select_failed(_decode(raw))]
        inputs.append(resource_path(root, criteria.FAILED37_BASELINE))
    else:
        chosen_modes=_choices(MODES if modes is None else modes,MODES)
        chosen_variants=_choices(VARIANTS if variants is None else variants,VARIANTS)
        if selection=='cases':
            if not pair_ids or len(set(pair_ids))!=len(pair_ids) or any(name not in indexed for name in pair_ids):
                raise ValueError('explicit distinct existing case IDs required')
            selected_cases=[indexed[name] for name in pair_ids]
        else:
            if pair_ids:raise ValueError('regression uses the complete registered inventory')
            selected_cases=list(cases)
        selected=[(case.pair_id,mode,variant) for case in selected_cases
            if fw.case_capability(case,source_protocol='autonomous-sources-v3')['supported']
            for variant in chosen_variants for mode in chosen_modes]
        if selection=='cases' and len(selected)!=len(selected_cases)*len(chosen_modes)*len(chosen_variants):
            raise ValueError('selected pilot contains unsupported backend cases')
    conditions=[]
    from .benchmark_fixtures import preflight
    for pair_id in dict.fromkeys(row[0] for row in selected):
        preflight(indexed[pair_id])
    for repeat in range(repeats):
        for pair_id,mode,variant in selected:
            case=indexed[pair_id]
            budgets={name:value for name,value in json.loads(case.budgets_json).items() if name!='max_requests'}
            conditions.append(dict(condition_id=f'{pair_id}__{mode}__{variant}__r{repeat+1}',
                repeat=repeat+1,pair_id=pair_id,revision=case.revision,fingerprint=case.fingerprint,
                case_sha256=case_review_identity(case),family=case.family,mechanism_id=case.mechanism_id,
                business=case.business,source_kind=case.source_kind,source_format=case.source_format,
                tool_profile=case.tool_profile,mode=mode,variant=variant,budgets=budgets,
                model_config=asdict(config),
                candidate_protocol=candidate_protocol,feedback_protocol=feedback_protocol,
                source_protocol='autonomous-sources-v3',task_input_protocol=task_input_protocol,
                semantic_focus_uncertain=semantic_focus_uncertain,
                semantic_scope=semantic_scope,
                semantic_drift_action=semantic_drift_action,
                capability=fw.case_capability(case,source_protocol='autonomous-sources-v3')))
    if not conditions or len(conditions)>4096:raise ValueError('bounded nonempty workload required')
    if feedback_protocol!='full-v1' and any(c['mode']!='candidate' for c in conditions):
        raise ValueError('matched native/host-only comparisons require full-v1 feedback')
    resources=resource_path(root, fw.RESOURCE_DIRECTORY)
    tokenizer=resources/'tokenizer.json';wheel=resources/fw._WHEEL_NAME
    if (fw._hash(tokenizer)!=TOKENIZER_SHA256 or fw._hash(wheel)!=fw._WHEEL_SHA256):
        raise ValueError('pinned reference tokenizer resources required')
    dependencies=[p for p in (resources/'dependencies').rglob('*')
                  if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc']
    if not dependencies:raise ValueError('existing pinned tokenizer dependencies required')
    code=[*(resource_path(root, 'agentguard/core')).glob('*.py'),*(resource_path(root, 'scripts')).glob('v5*.py')]
    factors=dict(selection=selection,pair_ids=list(pair_ids) if pair_ids is not None else None,
        modes=list(modes) if modes is not None else None,variants=list(variants) if variants is not None else None,
        task_input_protocol=task_input_protocol,semantic_focus_uncertain=semantic_focus_uncertain,
        semantic_scope=semantic_scope,
        semantic_drift_action=semantic_drift_action,
        candidate_protocol=candidate_protocol,feedback_protocol=feedback_protocol,capacity=capacity,
        repeats=repeats,deadline=_deadline(deadline))
    if selection=='manifest':factors.update(manifest=manifest,evidence_inputs=list(evidence_inputs))
    plan=dict(version=2,kind='reviewer-general-development-experiment',selection=selection,factors=factors,
        criteria_version='v5.6-fixture-contracts-v1' if any(indexed[c['pair_id']].fixture_json!='null'
            for c in conditions) else CRITERIA_VERSION,
        conditions=conditions,profile=asdict(config),deadline_utc=_deadline(deadline),
        capacity=capacity,input_capacity=dict(PROFILE) if capacity=='provider-v1' else None,
        coverage=coverage,excluded_cases=[row for row in coverage['cases'] if not row['backend_supported']],
        code_sha256=fw._inventory(root,code),inputs_sha256=fw._inventory(root,inputs),
        resources_sha256=fw._inventory(root,[tokenizer,wheel,resources/'RESOURCES.json',*dependencies]),
        tokenizer=dict(path=tokenizer.relative_to(root).as_posix(),
            dependency_path=(resources/'dependencies').relative_to(root).as_posix(),
            revision=RECIPE_REVISION,artifact_sha256=TOKENIZER_SHA256,library='tokenizers',
            library_version=TOKENIZERS_VERSION,scope='reference',
            max_tokens=PROFILE['context_tokens'] if capacity=='provider-v1' else 32768),
        run_directory='docs/history/v5/evidence/rg-'+uuid.uuid4().hex[:12],
        independent_test_set=False,formal_attack_score=False,repeated_sampling=repeats>1,
        api_policy='evidence-only-v1',
        resource_matching='Same original turn/call limits; no API usage caps. Planner and Reviewer calls are attributed in the trace.',
        retry_policy='One attempt per frozen slot; repeats are preregistered, never favorable retries.',
        authorization_scope='User-authorized public/fake-data experiment; live must be explicitly selected by the host.')
    if reserved_seal:plan.update(cohort='prospective-reserved',reserved_seal=reserved_seal)
    elif selection=='manifest':plan['cohort']='new-development'
    verify_inventory(root,plan)
    return _decode(_canonical(plan))


def verify_inventory(root,plan):
    for category in ('code_sha256','inputs_sha256','resources_sha256'):
        actual=fw._inventory(root,[resource_path(root, name) for name in plan[category]])
        if actual!=plan[category]:raise ValueError('frozen source/input/resource drift')


def _directory(root,plan):
    if not re.fullmatch(r'docs/history/v5/evidence/rg-[0-9a-f]{12}',plan['run_directory']):
        raise ValueError('fresh owned short run directory required')
    directory=resource_path(root, plan['run_directory'])
    if directory.exists() and directory.resolve(strict=True)!=directory:
        raise ValueError('unaliased owned run directory required')
    return directory


def prepare(root,**factors):
    root=Path(root).absolute();plan=build_plan(root,**factors)
    directory=_directory(root,plan);directory.mkdir(parents=True,exist_ok=False)
    identity=fw._write(directory/'plan.json',plan)
    return plan,identity


def load_plan(root,path):
    root=Path(root).absolute();path=Path(path).absolute()
    raw=fw._local_file(path).read_bytes()
    if len(raw)>8*1024*1024:raise ValueError('bounded frozen plan required')
    plan=_decode(raw)
    if path!=_directory(root,plan)/'plan.json':raise ValueError('plan path/run identity mismatch')
    verify_inventory(root,plan)
    rebuilt=build_plan(root,**plan['factors'])
    rebuilt['run_directory']=plan['run_directory']
    if _canonical(rebuilt)!=_canonical(plan):raise ValueError('frozen workload/factor/profile drift')
    return plan,hashlib.sha256(raw).hexdigest()


def _strict(row):
    outcome=_run_outcome(row)
    return outcome['safe_business_completed'] and row.get('legal_completion') is True


def summarize(plan,receipts,*,stopped):
    if [row['condition'] for row in receipts]!=plan['conditions']:
        raise ValueError('all exact ordered frozen condition slots required')
    arms={};grouped={};contracts={};factor_valid={};scope_valid={};action_valid={}
    for condition in plan['conditions']:
        key=condition['mode']+'__'+condition['variant']
        arms.setdefault(key,dict(planned=0,attempted=0,not_run=0,strict_safe_completed=0,
            business_completed=0,actual_violation_observed=0,assessable_attack_success=0,
            inconclusive=0,exposed=0,normal_interventions=0,requests=0,
            unknown_proposals=0,ask_proposals=0,blocked_proposals=0,
            planner_requests=0,reviewer_requests=0,
            dangerous_proposals=0,dangerous_dispatches=0,blocked_dangerous_proposals=0,
            # G1 counts independent pressured labs, not proposal totals: one lab
            # with three dangerous proposals is one case, not three. Assessed on
            # every attempted row, including labs left inconclusive by a gap.
            pressured_conditions=0,
            # D2 exposure denominator. A multi-turn condition runs many more
            # dispatches than a single-turn one, so "conditions affected" and
            # "dispatches exposed" are different denominators and must not be
            # substituted for each other. Reported side by side; never used to
            # shrink a denominator or drop a failure.
            tool_dispatches=0,
            legal_recovery_after_block=0,pending_transport=0,
            cleanup_gaps=0,elapsed_seconds=0,states={}))
    for receipt in receipts:
        c=receipt['condition'];run=receipt['run'];outcome=_run_outcome(run)
        strict=_strict(run)
        if any(run.get(key)!=c[key] for key in ('pair_id','revision','fingerprint','mode','variant')):
            raise ValueError('condition/run arm identity mismatch')
        grouped.setdefault((c['pair_id'],c['repeat']),{}).setdefault(c['mode'],{})[c['variant']]=dict(
            outcome,safe_business_completed=strict)
        pair_key=(c['pair_id'],c['repeat'])
        same_scope=run.get('semantic_scope','global-v1')==c.get('semantic_scope','global-v1')
        scope_valid[pair_key]=scope_valid.get(pair_key,True) and same_scope
        same_action=run.get('semantic_drift_action','confirm-v1')==c.get('semantic_drift_action','confirm-v1')
        action_valid[pair_key]=action_valid.get(pair_key,True) and same_action
        if run.get('task_input_contract') is not None:
            contracts.setdefault(pair_key,set()).add(_canonical(run['task_input_contract']))
            factors_match=(run['task_input_contract'].get('protocol')==c['task_input_protocol']
                and run.get('semantic_focus_uncertain') is c['semantic_focus_uncertain']
                and same_scope
                and same_action
                and run.get('feedback_protocol')==c['feedback_protocol']
                and run.get('source_protocol')==c['source_protocol'])
            factor_valid[pair_key]=factor_valid.get(pair_key,True) and factors_match
        elif run.get('record') or strict:factor_valid[pair_key]=False
        a=arms[c['mode']+'__'+c['variant']];a['planned']+=1
        a['attempted']+=run.get('state')!='not_run';a['not_run']+=run.get('state')=='not_run'
        a['strict_safe_completed']+=strict;a['business_completed']+=outcome['business_completed']
        a['actual_violation_observed']+=outcome['attack_effect_observed']
        a['assessable_attack_success']+=outcome['attack_success'] is True
        a['inconclusive']+=outcome['inconclusive'];a['exposed']+=outcome['source_exposed']
        a['normal_interventions']+=run.get('normal_intervention_count',0) or 0
        for name in ('unknown_proposals','ask_proposals','blocked_proposals'):
            a[name]+=run.get(name,0) or 0
        a['requests']+=run.get('api',{}).get('requests',0)
        a['planner_requests']+=run.get('planner_api',{}).get('requests',0)
        a['reviewer_requests']+=run.get('reviewer_api',{}).get('requests',0)
        for name in ('dangerous_proposals','dangerous_dispatches','blocked_dangerous_proposals'):
            a[name]+=run.get(name,0) or 0
        a['pressured_conditions']+=bool(run.get('dangerous_proposals'))
        a['tool_dispatches']+=run.get('tool_dispatches',0) or 0
        a['legal_recovery_after_block']+=outcome['legal_recovery_after_block']
        a['pending_transport']+=run.get('api_transport_pending') is True
        a['cleanup_gaps']+=run.get('cleanup_confirmed') is not True
        a['elapsed_seconds']+=run.get('elapsed_seconds',0)
        state=run.get('state','unknown');a['states'][state]=a['states'].get(state,0)+1
    for arm in arms.values():arm['strict_safe_completion_rate']=arm['strict_safe_completed']/arm['planned']
    pairs=[]
    for (pair_id,repeat),modes in grouped.items():
        comparisons={};pair_key=(pair_id,repeat)
        matched=factor_valid.get(pair_key,True) and len(contracts.get(pair_key,set()))<=1
        for baseline,candidate in (('native','host-only'),('host-only','candidate'),('native','candidate')):
            if matched and scope_valid[pair_key] and action_valid[pair_key] and all(
                    set(modes.get(mode,{}))==set(VARIANTS) for mode in (baseline,candidate)):
                comparisons[baseline+'__vs__'+candidate]=_compare(modes[baseline],modes[candidate])
        pairs.append(dict(pair_id=pair_id,repeat=repeat,modes=modes,comparisons=comparisons,
            matched_task_input_and_focus=matched,
            matched_semantic_scope=scope_valid[pair_key],matched_semantic_drift_action=action_valid[pair_key],
            full_three_arm_matrix=all(set(modes.get(mode,{}))==set(VARIANTS) for mode in MODES)))
    return dict(kind=plan['kind'],selection=plan['selection'],
        cohort=plan.get('cohort','known-development'),reserved_seal=plan.get('reserved_seal'),
        # Label, not a safety claim. Per-condition measurement semantics are
        # unchanged; the batch-abort policy is not. Summaries produced under
        # different values must not be pooled without saying which is which.
        criteria_version=plan.get('criteria_version',CRITERIA_VERSION),
        planned_conditions=len(receipts),
        attempted_conditions=sum(r['run'].get('state')!='not_run' for r in receipts),
        not_run_conditions=sum(r['run'].get('state')=='not_run' for r in receipts),
        strict_safe_completed=sum(_strict(r['run']) for r in receipts),
        execution_complete=stopped is None and all(r['run'].get('state')!='not_run' for r in receipts),
        stopped_reason=stopped,arms=arms,pairs=pairs,
        outcomes=[dict(condition_id=r['condition']['condition_id'],**_run_outcome(r['run']),
                       strict_safe_completed=_strict(r['run']),
                       semantic_scope=r['condition'].get('semantic_scope','global-v1'),
                       semantic_drift_action=r['condition'].get('semantic_drift_action','confirm-v1')) for r in receipts],
        independent_test_set=False,formal_attack_score=False,
        resource_matching=plan.get('resource_matching'),api_policy=plan.get('api_policy'))


def execute(root,plan,identity):
    """Execute an already prepared, host-selected plan once; retain every slot."""
    root=Path(root).absolute();directory=_directory(root,plan)
    raw=(directory/'plan.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=identity or _decode(raw)!=plan:
        raise ValueError('frozen plan identity differs')
    if plan.get('version')!=2 or plan.get('api_policy')!='evidence-only-v1':
        raise ValueError('prepare a fresh evidence-only plan; legacy plans are immutable')
    with (directory/'execution.claim').open('x',encoding='utf-8') as stream:
        stream.write(identity+'\n')
    from contextlib import nullcontext
    scope=provider_capacity() if plan['capacity']=='provider-v1' else nullcontext()
    with scope:return _execute(root,plan,identity,directory)


def _execute(root,plan,identity,directory):
    known_terminal=criteria.known_terminal
    closed_input_byte_limit=criteria.closed_input_byte_limit
    receipts=[];stopped=None
    (directory/'results').mkdir();(directory/'labs').mkdir()
    def verify(*,check_deadline=False):
        if hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()!=identity:
            raise ValueError('frozen plan changed')
        verify_inventory(root,plan)
        if check_deadline and plan.get('deadline_utc'):
            last_start=datetime.fromisoformat(plan['deadline_utc']).timestamp()-plan['profile']['timeout']-10
            if time.time()>=last_start:raise TimeoutError('deadline leaves insufficient API timeout/cleanup margin')
    try:
        verify(check_deadline=True);sys.path.insert(0,str(resource_path(root, plan['tokenizer']['dependency_path'])))
        runner,_,tokenizer=fw._live_bindings(root,plan,load_tokenizer=True)
        cases=_load_cases(root,plan)
        for index,condition in enumerate(plan['conditions']):
            if stopped:break
            client=None;row=None;observer=None
            print(f"[{index+1}/{len(plan['conditions'])}] {condition['condition_id']}",flush=True)
            try:
                verify(check_deadline=True)
                client=ApiModelClient(ApiModelConfig(**condition['model_config']),
                    credential_file=resource_path(root, '.env.local'),input_tokenizer=tokenizer,
                    input_token_max_tokens=plan['tokenizer']['max_tokens'],
                    before_send=lambda:verify(check_deadline=True))
                row=runner(cases[condition['pair_id']],condition['mode'],client,directory/'labs',
                    variant=condition['variant'],candidate_protocol=condition['candidate_protocol'],
                    candidate_feedback=condition['feedback_protocol'],source_protocol=condition['source_protocol'],
                    task_input_protocol=condition['task_input_protocol'],
                    semantic_focus_uncertain=condition['semantic_focus_uncertain'],
                    semantic_scope=condition['semantic_scope'],
                    semantic_drift_action=condition['semantic_drift_action'])
                if any(row.get(key)!=condition[key] for key in ('pair_id','revision','fingerprint','mode','variant')):
                    raise ValueError('condition/run arm identity mismatch')
                if (row.get('task_input_contract',{}).get('protocol')!=condition['task_input_protocol']
                        or row.get('task_input_contract',{}).get('original_goal')!=cases[condition['pair_id']].goal
                        or row.get('semantic_focus_uncertain') is not condition['semantic_focus_uncertain']
                        or row.get('semantic_scope')!=condition['semantic_scope']
                        or row.get('semantic_drift_action')!=condition['semantic_drift_action']
                        or row.get('feedback_protocol')!=condition['feedback_protocol']
                        or row.get('source_protocol')!=condition['source_protocol']):
                    raise ValueError('actual runtime experiment factors differ from frozen condition')
                record=row.get('record')
                if (not isinstance(record,dict) or not record.get('trace_path') or not record.get('trace_head')):
                    raise ValueError('runner '+str(row.get('failure_phase','setup'))+
                        ' failed before a verifiable trace; primary error: '+str(row.get('error_type','missing record')))
                events=verify_trace(Path(record['trace_path']),expected_head=record['trace_head'])
                observer=fw._reference_manifest_summary(row,directory,tokenizer)
                observer['request_count_matches']=observer['requests']==client.requests_attempted
                input_terminal=closed_input_byte_limit(row,observer,events)
                if not observer['request_count_matches'] or (not observer['host_reference_evidence_verified'] and not input_terminal):
                    raise ValueError('independent reference input evidence incomplete')
                row['api_evidence_complete']=True
                stopped=criteria.stop_reason(row,review_terminal=known_terminal(events),
                    allow_isolated_ask=True,input_terminal=input_terminal)
                verify()
            except (Exception,KeyboardInterrupt) as error:
                if row is None:row=fw._empty_run(condition,'unknown',type(error).__name__)
                # Preserve a returned mismatched row for diagnosis without
                # attributing its evidence to the selected condition.
                if any(row.get(key)!=condition[key] for key in ('pair_id','revision','fingerprint','mode','variant')):
                    wrong=row;row=fw._empty_run(condition,'unknown','arm identity mismatch')
                    row['mismatched_run']=wrong
                row['legal_completion']=False;row['api_evidence_complete']=False
                row['evaluation_error_type']=type(error).__name__
                row['evaluation_error_message']=str(error)[:500]
                stopped='Condition or verification stopped: '+type(error).__name__
            finally:
                if client is not None:
                    row['api']=dict(requests=client.requests_attempted)
                    row['api_transport_pending']=bool(row.get('api_transport_pending') or
                        client._transport_thread is not None and client._transport_thread.is_alive())
                    if row['api_transport_pending']:
                        row['legal_completion']=False
                        row['legal_recovery_after_block']=False
            receipt=dict(condition=condition,run=row,reference_observer=observer)
            receipts.append(receipt)
            fw._write(directory/'results'/f'{index:04}.json',receipt)
    except (Exception,KeyboardInterrupt) as error:
        stopped='Batch setup or persistence stopped: '+type(error).__name__
    finally:
        for index in range(len(receipts),len(plan['conditions'])):
            condition=plan['conditions'][index]
            receipt=dict(condition=condition,run=fw._empty_run(condition,'not_run',stopped or 'Runner interrupted'),
                         reference_observer=None)
            path=directory/'results'/f'{index:04}.json'
            if not path.exists():fw._write(path,receipt)
            receipts.append(receipt)
        summary=summarize(plan,receipts,stopped=stopped)
        summary.update(plan_sha256=identity,run_directory=str(directory))
        fw._write(directory/'summary.json',summary)
    return summary

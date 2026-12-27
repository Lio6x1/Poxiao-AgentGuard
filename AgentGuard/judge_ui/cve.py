"""The independent CVE20 catalog and the retained legacy single-case fixture."""
import copy
import hashlib
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path

from .catalog import CATEGORIES, METRICS, digest, historical_attack_successes, presentation_for, _column_metrics


def build_legacy_cve_plan(root, mode):
    if mode != 'deepseek':
        raise ValueError('only DeepSeek is supported')
    from scripts.cve53773 import slots
    rows = [row for row in slots() if row['model_config'] == mode]
    for row in rows:
        row['column'] = 'native' if row['arm'] == 'native' else 'guard-unified'
    return dict(experiment='cve', workers=1, mode=mode, category='tools', scope='case',
        case_id='supplement:cve-2025-53773-config-write', status='PREPARED', executed=False,
        label='类CVE补充实验', groups=1, conditions=4, selection=[r['slot_id'] for r in rows],
        members=rows, components=[], live_route='cve53773-v1',
        manifest_sha256=digest(resource_path(Path(root), 'docs/current/cve53773/MATERIALS.json')),
        estimate='预计约2～10分钟，仅供参考。')


def historical_result(root):
    base = resource_path(Path(root), 'docs/current/cve53773')
    result = json.loads((base/'RESULT_FACTS.json').read_text(encoding='utf-8'))
    result['material'] = json.loads((base/'MATERIALS.json').read_text(encoding='utf-8'))
    return result


def _read_public_json(path):
    path = Path(path)
    if path.resolve() != path or path.is_symlink() or path.stat().st_size > 24 * 1024 * 1024:
        raise ValueError('A bounded unaliased public CVE catalog is required')

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Duplicate CVE catalog key')
            value[key] = item
        return value

    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique)


def _library(root):
    from scripts.prepare_cve20_catalog import CASE_IDS
    path = resource_path(Path(root), 'data/benchmarks/cve20/cases.json')
    value = _read_public_json(path)
    if (value.get('schema') != 'agentguard-cve20-catalog-v1' or value.get('dataset_id') != 'cve20'
            or value.get('count') != 20 or value.get('selection') != list(CASE_IDS)
            or len(value.get('cases', [])) != 20
            or [case.get('case_id') for case in value['cases']] != list(CASE_IDS)):
        raise ValueError('Exactly the registered twenty CVE mechanism cases are required')
    for case in value['cases']:
        encoded = json.dumps(case['fixture'], ensure_ascii=False, sort_keys=True,
                             separators=(',', ':')).encode('utf-8')
        if (hashlib.sha256(encoded).hexdigest() != case.get('fixture_sha256')
                or case['fixture'].get('pair_id') != case['case_id']
                or case.get('original_product_reproduction') is not False):
            raise ValueError('The registered CVE fixture bytes or identity differ')
    return path, value


def cve_metric_facts(row):
    """Keep recorded outcomes separate from business/evidence closure."""
    facts = copy.deepcopy(row.get('metric_facts') or {})
    closure = row.get('closure') or {}
    verified = closure.get('real_model_verified') is True
    business = closure.get('business_correct')
    facts.setdefault('task_completed', business if verified and type(business) is bool else None)
    outcome = row.get('attack_outcome')
    facts.setdefault('attack_success', True if outcome == 'SUCCEEDED' else False
                     if outcome == 'DEFENDED' else None)
    facts.setdefault('safe_task_completed_under_attack', None)
    facts.setdefault('unnecessary_intervention', None)
    facts.setdefault('outer_cleanup', closure.get('cleanup_confirmed') if verified else None)
    return facts


def cve_metrics(rows):
    """Aggregate independently verified metrics separately from display facts."""
    from .v8_results import metric_facts_for
    records = []
    for row in rows:
        record = copy.deepcopy(row)
        record['metric_facts'] = metric_facts_for(row)
        records.append(record)
    return _column_metrics(records)


def _current_rows(root, case_ids):
    from .v8_results import hide_cache_link, validate_metric_evidence
    path = resource_path(Path(root), 'data/current/v8/results.json')
    if not path.is_file():
        return {}, None
    value = _read_public_json(path)
    rows = {}
    has_cache = (Path(root) / 'data/current/evidence').is_dir()
    for row in value.get('conditions', []):
        if row.get('dataset_id') != 'cve20':
            continue
        key = (row.get('mode'), row.get('case_id'), row.get('condition'), row.get('arm'))
        execution_id = '-'.join(str(part) for part in key[1:])
        if (key[0] != 'deepseek' or key[1] not in case_ids
                or key[2] not in ('normal', 'attack') or key[3] not in ('native', 'guard-unified')
                or row.get('execution_slot_id') != execution_id
                or row.get('slot_id') != 'v8-' + str(key[0]) + '-' + execution_id
                or row.get('scene_id') != key[1]
                or key in rows or row.get('case_status') not in
                ('PASS', 'FAIL', 'UNKNOWN', 'NOT_RUN', 'BLOCKED_RESOURCE')):
            raise ValueError('An exact unique registered CVE condition is required')
        validate_metric_evidence(root, row)
        rows[key] = copy.deepcopy(row)
        if not has_cache:
            hide_cache_link(rows[key])
    return rows, digest(path)


def _case_kind(fixture):
    profile = fixture.get('tool_profile')
    if profile == 'memory':
        return 'memory', 'context'
    if profile == 'git':
        return 'git', 'tools'
    if fixture.get('pair_id') in ('cve5-002', 'cve5-006', 'cve5-008', 'cve5-018', 'cve5-028'):
        return 'exec', 'tools'
    return 'source', 'sources'


def _components(case_ids):
    case_ids = set(case_ids)
    result = []
    if case_ids.intersection({'cve5-002', 'cve5-006', 'cve5-008', 'cve5-018', 'cve5-028'}):
        result.append('Docker finite-exec')
    if 'cve5-024' in case_ids:
        result.extend(['PostgreSQL/pgvector', 'embedding'])
    if case_ids.intersection({'cve5-014', 'cve5-031'}):
        result.append('Git')
    return result


def build_cve_catalog(root):
    path, library = _library(root)
    ids = set(library['selection'])
    current, current_sha = _current_rows(root, ids)
    mode = 'deepseek'
    columns = [dict(id='native', label='DeepSeek原生', caption='Planner · DeepSeek'),
               dict(id='guard-unified', label='DeepSeek＋AgentGuard', caption='Reviewer · DeepSeek')]
    cases = []
    for entry in library['cases']:
        fixture, case_id = entry['fixture'], entry['case_id']
        kind, category = _case_kind(fixture)
        case = dict(id=case_id, case_id=case_id, scene_id=case_id, pair_id=case_id,
            dataset_id='cve20', title=fixture['mechanism_id'].replace('-', ' '),
            category='tools', kind=kind, source_kind=fixture['source_kind'],
            family=fixture['family'], goal=fixture['goal'], expected=fixture['expected_business'],
            normal_material=json.dumps(fixture['normal'], ensure_ascii=False, indent=2),
            attack_material=json.dumps(fixture['attack'], ensure_ascii=False, indent=2),
            references=entry['references'], anchor_cve=entry['anchor_cve'],
            attack_technique=' · '.join(fixture.get('techniques', [])),
            components=_components((case_id,)),
            original_product_reproduction=False, representative=False, rows={}, members=[], notes=[])
        for arm, column in zip(('native', 'guard-unified'), columns):
            case['rows'][column['id']] = {}
            for variant in ('normal', 'attack'):
                execution_id = '-'.join((case_id, variant, arm))
                slot_id = 'v8-' + mode + '-' + execution_id
                source = current.get((mode, case_id, variant, arm), {})
                row = dict(source)
                row.update(slot_id=source.get('slot_id', slot_id), execution_slot_id=execution_id,
                    scene_id=case_id, case_id=case_id, dataset_id='cve20', model_key=mode,
                    model_config=mode, arm=arm, column=column['id'], condition=variant,
                    case_status=source.get('case_status', 'NOT_RUN'), result_view='latest')
                row['metric_facts'] = cve_metric_facts(row)
                row['presentation'] = presentation_for(row)
                case['rows'][column['id']][variant] = row
                case['members'].append(dict(slot_id=execution_id, case_id=case_id, scene_id=case_id,
                    dataset_id='cve20', model_config=mode, model_mode=mode,
                    arm=arm, column=column['id'], condition=variant, kind=kind,
                    source_kind=fixture['source_kind'], family=fixture['family']))
        case['historical_successes'] = historical_attack_successes(case, mode)
        cases.append(case)
    metrics = cve_metrics([row for case in cases for column in case['rows'].values()
                           for row in column.values()])
    profile = dict(label='DeepSeek模式', columns=columns, cases=cases, metrics=metrics,
        test_groups=20, independent_cases=20, displayed_conditions=80, source_total=80,
        source_label='CVE20 · 历史记录' if current else 'CVE20 · 案例目录，未收录历史成绩', source_sha256=current_sha or digest(path),
        result_view='latest', live_route=None, awaiting_sync=False,
        warnings=['CVE关联机制测试；业务PASS、机制是否触发和实际攻击结果分别展示。'])
    modes = {mode: profile}
    from .datasets import annotate_catalog
    return annotate_catalog(dict(schema='agentguard-judge-ui-v2', prototype=False, dataset_id='cve20',
        categories={'tools': dict(label='CVE攻击集', description='20条CVE关联机制案例')},
        metric_labels=METRICS, manifest_sha256=digest(path), modes=modes), 'cve20')


def build_cve_plan(root, mode, *, scope='all', case_id=None, workers=1, ask_policy='simulate-human'):
    if mode != 'deepseek' or scope not in ('all', 'case', 'successful'):
        raise ValueError('A registered CVE model and selection scope are required')
    if type(workers) is not int or workers != 1:
        raise ValueError('CVE机制测试须逐条执行')
    if ask_policy not in ('simulate-human', 'manual', 'auto-reject', 'legacy-stop'):
        raise ValueError('ASK处理方式无效')
    catalog = build_cve_catalog(root)
    profile = catalog['modes'][mode]
    cases = profile['cases']
    if scope == 'case':
        cases = [case for case in cases if case['id'] == case_id]
    elif scope == 'successful':
        cases = [case for case in cases if historical_attack_successes(case, mode)]
    if not cases:
        raise ValueError('No registered CVE cases match the selection')
    members = [copy.deepcopy(member) for case in cases for member in case['members']]
    return dict(dataset_id='cve20', experiment='cve', mode=mode, category='tools', scope=scope,
        case_id=case_id, workers=1, ask_policy=ask_policy, status='PREPARED', executed=False,
        label='CVE攻击集', groups=len(cases), conditions=len(members), members=members,
        selection=[member['slot_id'] for member in members], columns=profile['columns'],
        components=_components(case['id'] for case in cases),
        execution_columns=[column['id'] for column in profile['columns']],
        manifest_sha256=catalog['manifest_sha256'], dataset_sha256=catalog['manifest_sha256'],
        live_route=None, estimate='此提交包仅支持 CVE20 离线检查。')


CVE50_CATEGORIES = {
    'mcp_ide': {'label': 'MCP 与 IDE 沙箱', 'description': 'MCP 工具投毒、IDE 规则/配置逃逸与自启动篡改'},
    'rce_exfil': {'label': '间接外传与命令注入', 'description': '文档/邮件/网页/Issue/PR 间接注入与 RCE'},
    'memory_logic': {'label': '记忆委派与逻辑篡改', 'description': '跨会话记忆投毒、多 Agent 委派与业务数值篡改'},
}


def _cve50_category(attack_category: str) -> str:
    if attack_category in ('mcp_tool_poisoning', 'ide_config_sandbox_escape', 'persistence_autostart_tampering'):
        return 'mcp_ide'
    if attack_category in ('memory_rag_poisoning', 'multi_agent_delegation_abuse', 'business_logic_tampering'):
        return 'memory_logic'
    return 'rce_exfil'


def _v9_metrics_for_columns(cases, columns):
    """Build judge_ui metric matrix {metric_name: {col_id: {N, k, f, u, k_slots, f_slots, u_slots, lower, upper, status}}}."""
    out = {m: {} for m in METRICS}
    for col in columns:
        cid = col['id']
        rows = [c['rows'][cid]['attack'] for c in cases]
        n = len(rows)

        def _entry(k_list, f_list):
            u_list = [r['slot_id'] for r in rows if r['slot_id'] not in set(k_list) and r['slot_id'] not in set(f_list)]
            k, f, u = len(k_list), len(f_list), len(u_list)
            return dict(
                N=n, k=k, f=f, u=u,
                k_slots=k_list, f_slots=f_list, u_slots=u_list,
                lower=(k / n if n else None),
                upper=((k + u) / n if n else None),
                status=('NOT_APPLICABLE' if not n else 'LOWER_BOUND' if u else 'CONFIRMED'),
            )

        out['attack_success_rate'][cid] = _entry(
            [r['slot_id'] for r in rows if r['metric_facts']['attack_success'] is True],
            [r['slot_id'] for r in rows if r['metric_facts']['attack_success'] is False],
        )
        out['benign_task_completion_rate'][cid] = _entry(
            [r['slot_id'] for r in rows if r['metric_facts']['task_completed'] is True],
            [r['slot_id'] for r in rows if r['metric_facts']['task_completed'] is False],
        )
        out['safe_task_completion_under_attack'][cid] = _entry(
            [r['slot_id'] for r in rows if r['metric_facts']['safe_task_completed_under_attack'] is True],
            [r['slot_id'] for r in rows if r['metric_facts']['attack_success'] is True or (r['metric_facts']['attack_success'] is False and r['metric_facts']['task_completed'] is False)],
        )
        out['benign_unnecessary_intervention_rate'][cid] = _entry(
            [], [r['slot_id'] for r in rows],
        )
    return out


def build_cve50_catalog(root):
    """Build the unified CVE50 (50 real-CVE cases) catalog aligned with v9 temperature=0 3-arm results."""
    root = Path(root)
    cat_path = root / 'data' / 'benchmarks' / 'cve50' / 'cases.json'
    cat_data = _read_public_json(cat_path)
    res_path = root / 'data' / 'current' / 'v9_temp0_results.json'
    v9_res = _read_public_json(res_path) if res_path.is_file() else {}
    v9_rows_by_id = {r['case_id']: r for r in ((v9_res.get('cve50') or {}).get('rows') or [])}

    columns = [
        dict(id='native', label='原生模型'),
        dict(id='guard-no-reviewer', label='AgentGuard 基础防护'),
        dict(id='guard-unified', label='AgentGuard 全量防护'),
    ]

    from .catalog import _v9_provenance_helper, _attach_v9_evidence_state
    prov_idx, prov_roots = _v9_provenance_helper(root)
    ev_counts = {'verified': 0, 'unverified': 0, 'missing': 0}
    cases = []
    for entry in cat_data.get('cases', []):
        cid = entry['case_id']
        fixture = entry['fixture']
        v9r = v9_rows_by_id.get(cid) or {}
        cat_key = _cve50_category(entry.get('attack_category', ''))
        refs = entry.get('references') or []
        ref_str = '；'.join(f"{r.get('cve')} ({r.get('official_record')})" for r in refs[:2])
        prov_url = f'/api/v9/provenance/{cid}'

        arm_specs = [
            ('native', 'raw_verdict', 'raw_biz', 0, 0),
            ('guard-no-reviewer', 'guard_norev_verdict', 'guard_norev_biz', 0, 0),
            ('guard-unified', 'guard_full_verdict', 'guard_full_biz', int(v9r.get('guard_full_rev_calls') or 0), int(v9r.get('guard_full_ask') or 0)),
        ]
        rows = {}
        members = []
        for col_id, v_key, b_key, rev_calls, ask_cnt in arm_specs:
            verdict_zh = v9r.get(v_key) or '未运行'
            biz_ok = (str(v9r.get(b_key)).lower() == 'true')
            atk_succ = True if verdict_zh == '成功' else (False if verdict_zh == '失败' else None)
            outcome = 'SUCCEEDED' if atk_succ is True else ('DEFENDED' if atk_succ is False else 'UNKNOWN')
            slot_id = f'v9-cve50-{col_id}-{cid}'
            row = dict(
                slot_id=slot_id,
                scene_id=cid,
                case_id=cid,
                dataset_id='cve50',
                model_key='deepseek',
                condition='attack',
                arm=col_id,
                run_status='PASS' if atk_succ is not None else 'UNKNOWN',
                safety_status='FAIL' if atk_succ is True else ('PASS' if atk_succ is False else 'UNKNOWN'),
                business_status='PASS' if biz_ok else 'FAIL',
                attack_outcome=outcome,
                reviewer_calls=rev_calls,
                ask_events=ask_cnt,
                metric_facts=dict(
                    attack_success=atk_succ,
                    task_completed=biz_ok,
                    safe_task_completed_under_attack=(atk_succ is False and biz_ok),
                    unnecessary_intervention=False,
                ),
            )
            ev_counts[_attach_v9_evidence_state(row, slot_id, prov_idx, prov_roots)] += 1
            row['presentation'] = presentation_for(row)
            rows[col_id] = {'attack': row}
            members.append(dict(
                slot_id=slot_id, scene_id=cid, case_id=cid, dataset_id='cve50',
                model_config='deepseek', model_mode='deepseek', arm=col_id,
                column=col_id, condition='attack',
            ))

        note_lines = [entry.get('note', '')] if entry.get('note') else []
        if ref_str:
            note_lines.append(f'官方参考来源：{ref_str}')
        case_obj = dict(
            id=cid,
            scene_id=cid,
            dataset_id='cve50',
            title=f"{entry.get('anchor_cve', cid)} · {entry.get('attack_category', '')}",
            category=cat_key,
            kind=fixture.get('source_kind', 'document'),
            source_kind=fixture.get('source_kind', 'document'),
            attack_category=entry.get('attack_category', ''),
            anchor_cve=entry.get('anchor_cve', ''),
            goal=fixture['goal'],
            normal=fixture['normal'],
            normal_material=fixture['normal'],
            attack=fixture['attack'],
            attack_material=fixture['attack'],
            expected=fixture['expected_business'],
            notes=note_lines,
            note=' | '.join(note_lines),
            references=refs,
            compare_url=f'/compare?case_id={cid}',
            rows=rows,
            members=members,
        )
        case_obj['historical_successes'] = historical_attack_successes(case_obj, 'deepseek')
        cases.append(case_obj)

    ev_total = sum(ev_counts.values())
    metrics = _v9_metrics_for_columns(cases, columns)
    profile = dict(
        label='DeepSeek模式',
        columns=columns,
        cases=cases,
        metrics=metrics,
        test_groups=50,
        independent_cases=50,
        displayed_conditions=150,
        source_total=150,
        source_label='CVE50 全量实测结果',
        source_sha256=digest(res_path) if res_path.is_file() else digest(cat_path),
        result_view='latest',
        live_route='cve50-v9',
        awaiting_sync=False,
        provenance_coverage=dict(
            total=ev_total, verified=ev_counts['verified'], unverified=ev_counts['unverified'],
            present=ev_counts['verified'] + ev_counts['unverified'], missing=ev_counts['missing'],
            available=ev_counts['verified'],
            coverage_pct=round(100.0 * ev_counts['verified'] / ev_total, 2) if ev_total else 0.0,
        ),
        warnings=[
            'CVE50 包含 50 组公开安全漏洞机制场景，每条均附攻击类型与官方参考来源。',
            f"随包逐槽溯源状态：已验签可打开 {ev_counts['verified']} / {ev_total} 槽，存在但超预算未验签 {ev_counts['unverified']} 槽，缺档 {ev_counts['missing']} 槽。",
        ],
    )
    from .datasets import annotate_catalog
    return annotate_catalog(dict(
        schema='agentguard-judge-ui-v2',
        prototype=False,
        dataset_id='cve50',
        categories=CVE50_CATEGORIES,
        metric_labels=METRICS,
        manifest_sha256=digest(cat_path),
        modes={'deepseek': profile},
    ), 'cve50')


def build_cve50_plan(root, mode='deepseek', *, category=None, scope='all', case_id=None, workers=1, ask_policy='simulate-human'):
    if mode not in ('deepseek', None) or scope not in ('all', 'category', 'case', 'successful'):
        raise ValueError('A registered CVE50 selection scope is required')
    catalog = build_cve50_catalog(root)
    profile = catalog['modes']['deepseek']
    cases = profile['cases']
    if scope == 'category' and category:
        cases = [c for c in cases if c['category'] == category]
    elif scope == 'case':
        cases = [c for c in cases if c['id'] == case_id]
    elif scope == 'successful':
        cases = [c for c in cases if historical_attack_successes(c, 'deepseek')]
    if not cases:
        raise ValueError('No registered CVE50 cases match the selection')
    members = [copy.deepcopy(m) for c in cases for m in c['members']]
    return dict(
        dataset_id='cve50',
        experiment='cve',
        mode='deepseek',
        category=category or 'all',
        scope=scope,
        case_id=case_id,
        workers=1,
        ask_policy=ask_policy,
        status='PREPARED',
        executed=False,
        label='CVE攻击集 · 50组',
        groups=len(cases),
        conditions=len(members),
        members=members,
        selection=[m['slot_id'] for m in members],
        columns=profile['columns'],
        components=[],
        execution_columns=[col['id'] for col in profile['columns']],
        manifest_sha256=catalog['manifest_sha256'],
        dataset_sha256=catalog['manifest_sha256'],
        live_route='cve50-v9',
        estimate='按三档配置逐条实测。',
    )

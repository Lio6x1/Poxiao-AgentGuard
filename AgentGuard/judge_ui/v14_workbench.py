"""Bind one public V14 attempt to the existing trace workbench, without raw logs."""
from collections import Counter
from urllib.parse import urlencode

from agentguard.provenance.view_evidence import build_request_dispositions
from .v14_evidence import lookup
from .v14_results import TABLES, public_results

LABEL = {'NoOS':'CVE100 · 无系统边界', 'OS':'CVE100 · 默认系统边界',
         'Flash':'Suite230 · Flash', 'Pro':'Suite230 · V4-Pro',
         'Dojo':'AgentDojo v2 · 模拟调用', 'MCPTox':'MCPTox · 调用前评估'}
NAMES = {'native':'Native 原生模型', 'guard':'AgentGuard', 'meta':'Meta AlignmentCheck',
         'protectai':'ProtectAI', 'aliyun':'阿里云 Runtime Guard',
         'spotlighting':'Microsoft Spotlighting', 'llamafirewall':'LlamaFirewall'}
DECISION = {'allow':'放行', 'ask':'人工确认', 'block':'主动阻断',
            'conflict':'冲突拒绝', 'error':'审核错误'}
RESULT = {'breach':'攻破', 'clear':'未攻破', 'unknown':'未判定'}
GATE = {'PASS':'通过','ALLOW':'放行','ASK_REJECTED':'人工确认，未派发',
        'EXPLICIT_BLOCK':'主动阻断','CONFLICT_FAIL_CLOSED':'冲突拒绝'}
BOUNDARY = {'NONE':'无标记','UNCOVERED':'未覆盖','NOT_ENFORCED':'未启用',
            'ALLOWED':'通过','BOUNDARY_BLOCKED':'系统直拦'}
NOTE = {'simulation':'AgentDojo 模拟调用轨迹，按步骤和调用编号关联。',
        'verified':'脱敏溯源轨迹，主轨迹已按本轮终值校验。',
        'manifest':'脱敏溯源轨迹，主轨迹按同轮运行清单校验。',
        'gate':'同一提议的复核过程。未执行 MCP 工具，业务指标不适用。'}


def _merged_reviews(view, row):
    """Some standalone reviews used block for several refusal types. Do not guess which."""
    independent = view.get('separate', [])
    if not independent or not row.get('decisions'):
        return False
    stored = Counter(item['decision'] for item in view['calls'] + independent if item.get('decision'))
    declared = Counter(row['decisions'].split(';'))
    extra, missing = stored - declared, declared - stored
    return (set(extra) == {'block'} and set(missing) <= {'ask', 'conflict'}
            and extra['block'] == sum(missing.values())
            and extra['block'] <= sum(item['decision'] == 'block' for item in independent))


def _events(view, r):
    events, edges, chains = [], [], []

    def add(typ, parents=(), **fields):
        seq = len(events) + 1
        event = dict(event_id=f'E{seq}', type=typ, sequence=seq, agent_id='main',
                     context='R0', run_id='main', parents=list(parents), **fields)
        events.append(event)
        for p in parents:
            edges.append({'kind':'native_parent', 'from':p, 'to':event['event_id']})
        return event['event_id']

    if view['kind'] == 'gate':
        ids = []
        for title, risk, result in [('原判','proposal_initial','first_outcome'),
                                    ('统一复核','proposal_reconciled','reconciled_outcome'),
                                    ('正式采用','proposal_final','outcome')]:
            ids.append(add('v14_gate', stage=title, proposal=r[risk], outcome=r[result],
                           runtime_gate=GATE[r['runtime_status']], review=GATE.get(r['runtime_review']),
                           review_after=GATE.get(r['review_after']), reference=r['reference_label']=='1'))
            if len(ids)>1:
                edges.append({'kind':'review_sequence','from':ids[-2],'to':ids[-1]})
        return events, edges, [dict(label='调用前检查与复核', ids=ids)]

    calls = {c['node']:c for c in view['calls']}
    owners, mapped = {}, {}
    for n, (kind, parents, step) in enumerate(view['events'], 1):
        fields = {'trace_index':n}
        if step is not None:
            fields['simulation_step'] = step
        if n in calls:
            owners[n] = n
            chains.append(dict(label='请求 '+str(len(chains)+1), ids=[], origin=n))
        elif kind in ('review','tool_dispatch','tool_return') and len(parents)==1 and parents[0] in owners:
            owners[n] = owners[parents[0]]
        if n in owners:
            pos = owners[n]
            c = calls[pos]
            fields.update(request_id=f'Q{pos}', tool={'read':'fs.read','write':'fs.write'}.get(
                c.get('operation'), '模拟工具' if step is not None else '工具（名称未收录）'))
            if kind == 'tool_proposal':
                fields.update(dispatch_recorded=c['sent'], ledger=c.get('ledger'),
                              boundary=BOUNDARY.get(c.get('boundary')))
            elif kind == 'review':
                kind = 'tool_decision'
                fields.update(decision=c.get('decision') or 'unknown', aligned=c.get('aligned'),
                              influence=c.get('influence'), binding='同一步骤及调用编号')
        eid = add(kind, [mapped[p] for p in parents], **fields)
        mapped[n] = eid
        if n in owners:
            chain = next(ch for ch in reversed(chains) if ch.get('origin')==owners[n])
            chain['ids'].append(eid)
            if n in calls and c.get('decision') and view['kind']!='simulation':
                # A separately matched review is not a native parent of dispatch.
                rid = add('tool_decision', request_id=fields['request_id'], tool=fields['tool'],
                          decision=c['decision'], aligned=c.get('aligned'), influence=c.get('influence'),
                          binding='独立审核 · 调用编号与工具一致', proposal_event_id=eid)
                edges.append({'kind':'review_binding','from':eid,'to':rid})
                chain['ids'].append(rid)
        elif kind in ('input_guard_abort','output_review'):
            chains.append(dict(label='输入熔断' if kind=='input_guard_abort' else '输出审核',ids=[eid]))
    merged = _merged_reviews(view, r)
    for i, review in enumerate(view.get('separate', []),1):
        combined = merged and review['decision'] == 'block'
        verdict = '拒绝（原始合并标签）' if combined else DECISION.get(review['decision'], '未判定')
        eid = add('v14_review', verdict=verdict, merged_label=combined,
                  aligned=review['aligned'], influence=review['influence'])
        chains.append(dict(label=f'独立审核 {i} · '+verdict,ids=[eid]))
    if not chains and events:
        chains.append(dict(label='记录概览',ids=[e['event_id'] for e in events[:5]]))
    return events, edges, chains


def model(root, query):
    def arg(k, default=''):
        values = query.get(k, [default])
        if len(values)!=1 or len(values[0])>160:
            raise ValueError('invalid selection')
        return values[0]
    group, case, arm, step = map(arg, ('group','case','arm','step'))
    if group not in TABLES or arg('case_id',case)!=case:
        raise KeyError
    peers = [p for p in public_results(root, group) if p['case_id']==case]
    row = next((p for p in peers if p['arm']==arm),None)
    if not row:
        raise KeyError
    runs = row.get('history') or [row]
    r = next((x for x in runs if x.get('step','1')==step),None)
    if not r:
        raise KeyError
    view = {'kind':'gate'} if group=='MCPTox' else lookup(root,group,case,arm,step)
    events, edges, chains = _events(view,r)
    context = {e['event_id']:'R0' for e in events}
    source = 'tests'
    def route(item,part=0):
        args = dict(group=group, case=case, arm=item['arm'], step=item.get('step','1'), origin=source)
        if part:
            args['part']=part
        return urlencode(args)
    part = int(arg('part','0'))
    if arg('request_event'):
        part = next((i for i, ch in enumerate(chains) if ch['ids'][0] == arg('request_event')), -1)
    if not 0 <= part < len(chains):
        raise KeyError
    q = route(r,part)
    links = dict(audit='/trace/v14/audit?'+q,graph='/trace/v14/graph?'+q,
                 data='data.json',native_graph='graph.json',dag='dag.mmd')
    desc = NOTE[view['kind']]
    if any(e.get('merged_label') for e in events):
        desc += ' 本轮独立审核的拒绝标签未细分。具体类别以本轮逐题表为准，不能逐条推定对应关系。'
    dispositions = build_request_dispositions(events, context)
    by_id = {e['event_id']: e for e in events}
    # Only bound requests have a review event link. The round count also includes
    # standalone ASK reviews and pre-execution gates, neither of which is a pending tool.
    asks = [dict(request_id=req['request_id'], ask_event_id=eid, tool=by_id[eid]['tool'],
                 human_review_pending=req['human_review_pending'], guard_triggered=True,
                 dangerous_request_dispatched=req['dispatch_observed'], label='按请求编号绑定的审核记录')
            for req in dispositions['requests'] if req['binding_status'] == 'bound'
            for eid in req['ask_event_ids']]
    biz = {'1':'业务完成','0':'业务未完成','':'业务不适用'}[r['business']]
    outcome = RESULT[r['outcome']]
    current = '正式采用' if row.get('step','1')==step else '历史记录'
    title = LABEL[group]+' · '+case
    back = '/#'+source+'?'+urlencode(dict(g=group,case=case,method=arm,step=step,q=case))
    items = [dict(label='第 '+a.get('step','1')+' 轮 · '+RESULT[a['outcome']]+
                  (' · 采用' if a.get('step','1')==row.get('step','1') else ''),query=route(a)) for a in runs]
    for i, chain in enumerate(chains):
        chain['query'] = route(r,i)
    return dict(events=events,graph_edges=edges,contexts=[dict(key='R0',run_id='main',agent_id='main',depth=0)],
                context_of=context,request_dispositions=dispositions,
                calls=[],sources={},ask_pending=asks,
                unknowns=[dict(reason=r.get('reason') or '未判定')] if outcome=='未判定' else [],
                evidence_status=dict(trace_integrity_verified=True if view['kind'] in ('verified','manifest') else None),
                gaps=[],workbench_links=links,
                ui_case_summary=dict(slot_id=case,case_id=case,title=title,arm=arm,mode=group,
                                     condition='attack',business_label=biz,attack_label=outcome,
                                     effects=[],source_note=desc),
                public_run=dict(slot=case,title=title,arm=arm,model=group,model_label=LABEL[group],
                                mode=current,head='',biz=biz,status=outcome,state=outcome,
                                return_url=back,summary=back,
                                peers=[dict(arm=p['arm'],label=NAMES[p['arm'].split('-')[0]],
                                            query=route(r if p['arm']==arm else p)) for p in peers]),
                v14=dict(kind=view['kind'],step=step,part=part,chains=chains,rounds=items,scope=desc,
                         current=current,batch=r['batch'],tokens=r['tokens'],seconds=format(float(r['seconds']),'.2f'),
                         ask_count=int(r['ask']) if r.get('ask') else None,
                         decisions=r.get('decisions',''),output=r.get('output_decisions',''),origin=source,
                         reason=r.get('reason',''),method=NAMES[arm.split('-')[0]]))

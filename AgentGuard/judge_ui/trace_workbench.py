"""Bind the graph, audit and replay renderer to one verified, public v10 main trace."""
from base64 import b64encode
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile

from .trace_view import _json_script, render_workbench
from agentguard.infrastructure.resources import resource_path
from agentguard.provenance.view_evidence import build_request_dispositions
from .archive_reader import _EVENT_FIELDS, PARAMS, query_for

ASSETS = Path(__file__).parent/'assets'
BUNDLE = 'data/evidence/evaluations/v10-timeline/relations.zip'
DIGEST = 'de764a17373c9a6c6c57a9cbb0de6c4c9f0dcdb62ded5175575bd86be321f17b'


def view_query(path, query):
    # Replay position is presentation state. Keep all seven identity fields mandatory.
    if path == '/trace/graph' and query.get('view') == ['replay'] and set(PARAMS) <= query.keys():
        return {k:v for k,v in query.items() if k not in
                ('view','case_id','start_at','t','request_event','flow','from')}
    return query


@lru_cache(maxsize=1)
def _index(path, mtime, size):
    if size > 64*1024*1024:
        return None
    data = path.read_bytes()
    if sha256(data).hexdigest() != DIGEST:
        return None
    return ZipFile(BytesIO(data))


def graph_record(root, row):
    if row['trace_verified'] is not True:
        return None
    try:
        path = resource_path(root,BUNDLE)
        info = path.stat()
        archive = _index(path,info.st_mtime_ns,info.st_size)
        if archive is None:
            return None
        key = [str(row[k]) for k in _EVENT_FIELDS]
        member = sha256(json.dumps(key,separators=(',',':')).encode()).hexdigest()+'.json'
        return json.loads(archive.read(member))
    except (KeyError,OSError):
        return None


def display_model(record, projection, peers):
    # Only host-recorded parents form edges. Fields and requests stay separate.
    events, edges, calls = [], [], []
    # Use the same opaque actor ID for the context, event and request owner.
    # A second actor does not by itself establish a child run or delegation.
    contexts, holders = {}, {}
    for seq,(kind,parents,agent,fields) in enumerate(projection['events'],1):
        eid = f'E{seq}'
        if any(not 0 < p < seq for p in parents):
            raise ValueError('unbound event parent')
        upstream = [f'E{p}' for p in parents]
        edges.extend(dict(kind='native_parent',**{'from':p,'to':eid}) for p in upstream)
        actor = f'A{agent}'
        if actor not in contexts:
            contexts[actor] = dict(key=f'R{len(contexts)}',run_id='main',agent_id=actor,
                                   depth=0 if not contexts else None,head=record['trace_head'])
        owner = contexts[actor]['key']
        for sid in [fields.get('source_id'), *fields.get('source_ids',[])]:
            if sid:
                holders.setdefault(sid,set()).add(owner)
        events.append(dict(sequence=seq,event_id=eid,type=kind,parents=upstream,
                           context=owner,agent_id=actor,run_id='main',**fields))
    sources = {sid:dict(source_id=sid,**s)
               for sid,s in projection['sources'].items() if s or sid in holders}
    for seq,fields in projection['inputs']:
        if events[seq-1]['type']!='sdk_model_input':
            raise ValueError('unbound witness')
        owner = events[seq-1]['context']
        for _,refs in fields:
            for sid in refs:
                if sid in sources:
                    holders.setdefault(sid,set()).add(owner)
        calls.append(dict(event_id=f'E{seq}',context=owner,fields=[
            dict(byte_length=n,spans=[dict(source_id=s) for s in refs if s in sources],
                 other_refs=sum(s not in sources for s in refs)) for n,refs in fields]))
    for sid,source in sources.items():
        source['held_by_contexts'] = sorted(holders.get(sid,()))
    context = {e['event_id']:e['context'] for e in events}
    dispositions = build_request_dispositions(events,context)
    q = query_for(record)
    links = dict(audit='/trace/audit?'+q,graph='/trace/graph?'+q,data='data.json',
                 native_graph='graph.json',dag='dag.mmd')
    unknowns = [dict(reason=record['display'])] if record['display'] in (
        '宿主未派发','运行中断','无法判定') else []
    asks = [dict(request_id=e.get('request_id'),decision_event_id=e['event_id'])
            for e in events if e.get('decision')=='ask']
    return dict(events=events,graph_edges=edges,contexts=list(contexts.values()),context_of=context,
                workbench_links=links,request_dispositions=dispositions,
                calls=calls,sources=sources,ask_pending=asks,unknowns=unknowns,
                evidence_status=dict(trace_integrity_verified=True),
                gaps=[dict(gap='部分输入见证无法核验',count=projection['missing_inputs'])]
                     if projection['missing_inputs'] else [],
                ui_case_summary=dict(slot_id=record['slot_id'],title=record['title'].removesuffix(' · '+record['slot_id']),arm=record['arm'],
                                     mode=record['thinking_mode']),
                public_run=dict(slot=record['slot_id'],title=record['title'],arm=record['arm'],
                    model=record['model'],mode=record['thinking_mode'],head=record['trace_head'],
                    status=record['display'],state=record['execution_status'],
                    biz='已交付' if record['review_biz'] else
                        '待核实' if record['business_status']=='UNKNOWN' else '未交付',
                    summary='/trace?'+q,peers=[dict(arm=p['arm'],query=query_for(p)) for p in peers]))


def live_display_model(job_meta, side, events, *, bundle_dir=None):
    """Build a trace workbench model for one verified live-compare arm.

    Prefer an already-exported source_view bundle when present (preserving
    original source texts and input witnesses); otherwise project the verified
    TraceLog events directly so both Native and AgentGuard arms render in the
    full workbench with graph, audit and dynamic replay.
    """
    job_id = str(job_meta['job_id'])
    arm_info = job_meta['arms'][side]
    arm_code = arm_info['arm']
    peers = [
        dict(arm=info['arm'], query=f'job_id={job_id}&arm={name}')
        for name, info in job_meta['arms'].items()
        if info.get('available')
    ]
    base_query = f'job_id={job_id}&arm={side}'
    links = dict(
        audit='/trace/live/audit?' + base_query,
        graph='/trace/live/graph?' + base_query,
        data='data.json',
        native_graph='graph.json',
        dag='dag.mmd',
    )
    mode_label = 'Thinking' if job_meta.get('thinking') else 'No Thinking'
    model_name = arm_info.get('model_name') or 'deepseek-flash'
    model_label = ('V4.1 Flash' if model_name in ('deepseek-chat', 'deepseek-flash')
                   else 'V4 Pro' if model_name == 'deepseek-v4-pro'
                   else model_name)
    status_label = arm_info.get('status_label') or '已完成'
    biz_label = arm_info.get('biz_label') or '未核实'
    title = job_meta.get('title') or f"实时对比 · {job_meta.get('case_id') or job_id}"
    public_run = dict(
        slot=job_id,
        title=title,
        arm=arm_code,
        model=model_name,
        model_label=model_label,
        mode=mode_label,
        head=arm_info.get('trace_head') or '',
        status=status_label,
        state=arm_info.get('execution_status') or 'PASS',
        biz=biz_label,
        live=True,
        return_url=f'/compare?restore={job_id}',
        summary=f'/compare?restore={job_id}',
        peers=peers,
    )
    ui_case_summary = dict(
        slot_id=job_id,
        title=title,
        arm=arm_code,
        mode=mode_label,
    )

    graph_export = None
    dag_export = None
    if bundle_dir is not None:
        folder = Path(bundle_dir)
        wb_path = folder / 'workbench-data.json'
        if wb_path.is_file() and wb_path.stat().st_size <= 32 * 1024 * 1024:
            data = json.loads(wb_path.read_text(encoding='utf-8'))
            data['workbench_links'] = links
            data['ui_case_summary'] = ui_case_summary
            data['public_run'] = public_run
            gpath = folder / 'native' / 'graph.json'
            dpath = folder / 'dag.mmd'
            if gpath.is_file():
                graph_export = gpath.read_text(encoding='utf-8')
            if dpath.is_file():
                dag_export = dpath.read_text(encoding='utf-8')
            return data, graph_export, dag_export

    # Direct verified TraceLog projection (used for Native or when no bundle exists).
    id_to_eid = {}
    out_events, edges = [], []
    contexts, holders, sources = {}, {}, {}
    for seq, raw in enumerate(events, 1):
        eid = f'E{seq}'
        raw_id = raw.get('event_id')
        if raw_id:
            id_to_eid[raw_id] = eid
        upstream = [id_to_eid[p] for p in (raw.get('parents') or []) if p in id_to_eid]
        edges.extend(dict(kind='native_parent', **{'from': p, 'to': eid}) for p in upstream)
        actor = str(raw.get('agent_id') or 'main')
        if actor not in contexts:
            contexts[actor] = dict(
                key=f'R{len(contexts)}',
                run_id='main',
                agent_id=actor,
                depth=0 if not contexts else None,
                head=arm_info.get('trace_head') or '',
            )
        owner = contexts[actor]['key']
        ev = dict(
            sequence=seq,
            event_id=eid,
            type=raw.get('type') or 'event',
            parents=upstream,
            context=owner,
            agent_id=actor,
            run_id='main',
        )
        for field in ('request_id', 'tool', 'decision', 'risk', 'reasons', 'rule_ids',
                      'source_id', 'source_ids', 'source_kind', 'uri', 'sha256',
                      'labels', 'purposes', 'recipients', 'state', 'error',
                      'file_changed', 'actual_locator', 'call_id', 'role',
                      'semantic_status', 'review_skipped_reason'):
            if field in raw and raw[field] is not None:
                ev[field] = raw[field]
        if raw.get('source_id'):
            sid = str(raw['source_id'])
            holders.setdefault(sid, set()).add(owner)
            if sid not in sources:
                sources[sid] = dict(
                    source_id=sid,
                    kind=raw.get('source_kind') or 'document',
                    uri=raw.get('uri') or '',
                    sha256=raw.get('sha256') or '',
                    labels=list(raw.get('labels') or ()),
                    purposes=list(raw.get('purposes') or ()),
                    recipients=list(raw.get('recipients') or ()),
                    parent_ids=list(raw.get('parent_ids') or ()),
                )
        for sid in (raw.get('source_ids') or ()):
            if sid:
                holders.setdefault(str(sid), set()).add(owner)
                sources.setdefault(str(sid), dict(source_id=str(sid), kind='document', uri=''))
        out_events.append(ev)

    for sid, src in sources.items():
        src['held_by_contexts'] = sorted(holders.get(sid, ()))
    context_of = {e['event_id']: e['context'] for e in out_events}
    dispositions = build_request_dispositions(out_events, context_of)
    asks = [dict(request_id=e.get('request_id'), decision_event_id=e['event_id'])
            for e in out_events if e.get('decision') == 'ask']
    unknowns = [dict(reason=status_label)] if status_label in ('宿主未派发', '运行中断', '无法判定') else []
    data = dict(
        events=out_events,
        graph_edges=edges,
        contexts=list(contexts.values()),
        context_of=context_of,
        workbench_links=links,
        request_dispositions=dispositions,
        calls=[],
        sources=sources,
        ask_pending=asks,
        unknowns=unknowns,
        evidence_status=dict(trace_integrity_verified=True),
        gaps=[],
        ui_case_summary=ui_case_summary,
        public_run=public_run,
    )
    return data, graph_export, dag_export


def page(data, view, *, choices=None, graph_export=None, dag_export=None):
    if graph_export is None:
        graph = dict(nodes=[dict(id=e['event_id'],type=e['type']) for e in data['events']],
                     edges=data['graph_edges'])
        graph_export = json.dumps(graph)
    if dag_export is None:
        dag = ['flowchart TD']+[e['event_id']+'['+e['type']+']' for e in data['events']]
        dag += [e['from']+' --> '+e['to'] for e in data['graph_edges']]
        dag_export = '\n'.join(dag)
    body = render_workbench(data,view,graph_export=graph_export,dag_export=dag_export)
    shell, marker, payload = body.partition('<script')
    logo = b64encode((ASSETS/'brand.svg').read_bytes()).decode('ascii')
    style = (ASSETS/'trace_workbench.css').read_text('utf-8')
    code = (ASSETS/'trace_picker.js').read_text('utf-8')+'\n'+(ASSETS/'trace_workbench.js').read_text('utf-8')
    shell = shell.replace('<span class="ag-logo" aria-hidden="true"></span>破晓智盾',
                          f'<img class="brand-mark" alt="" src="data:image/svg+xml;base64,{logo}"><strong>破晓智盾</strong>')
    shell = shell.replace('</head>',f'<style>{style}</style></head>',1)
    is_live = bool((data.get('public_run') or {}).get('live'))
    if data.get('v14'):
        from html import escape
        return_url = escape(data['public_run']['return_url'], quote=True)
        label = '案例回放'
        nav_extra = (f'<a href="{return_url}">← 返回{label}</a>'
                     '<button type="button" id="trace-full">全屏</button></nav>')
        shell += '<script>' + (ASSETS/'v14_workbench.js').read_text('utf-8') + '</script>'
    elif is_live:
        return_url = (data.get('public_run') or {}).get('return_url') or '/compare'
        nav_extra = (f'<a id="back-compare" href="{return_url}">← 返回防护对比</a>'
                     '<button type="button" id="trace-full">全屏</button></nav>')
    else:
        nav_extra = ('<a id="to-timeline">事件时间线</a><a id="to-summary">结果摘要</a>'
                     '<button type="button" id="trace-full">全屏</button></nav>')
    shell = shell.replace('</nav>', nav_extra, 1)
    shell = shell.replace('<section class="summary"', '<div id="trace">'
                          '<select aria-label="切换攻击集" id="trace-dataset" autocomplete="off" hidden></select>'
                          '<select aria-label="切换案例" id="cases" autocomplete="off" hidden></select>'
                          '<select aria-label="同案方案" id="peers" autocomplete="off"></select>'
                          '<span id="bound-title"></span><code id="digest" title="轨迹链头"></code>'
                          '</div><section class="summary"',1)
    payload, end, tail = payload.rpartition('</body>')
    # Navigation is local to this page, separate from the bound record and its exports.
    menu = '<script type="application/json" id="trace-choices">'+_json_script(choices)+'</script>'
    return (shell+marker+payload+menu+'<script>'+code+'</script>'+end+tail).encode('utf-8')


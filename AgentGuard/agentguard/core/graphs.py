"""Offline bounded causal DAG/timeline export from independently pinned traces."""
from collections import defaultdict
import heapq
import html
import json
from pathlib import Path

from .audit import _freeze,verify_trace


def export_traces(specs,directory):
    if type(specs) is not list or not 1<=len(specs)<=8:
        raise ValueError('bounded trusted trace/head list required')
    pending,loaded,verified,events,cross = list(specs),{},{},{},[]
    while pending:
        spec = pending.pop(0)
        prefix = spec.get('_sealed_prefix',False) if type(spec) is dict else False
        if type(spec) is not dict or set(spec)-{'_sealed_prefix'}!={'path','expected_head'}:
            raise ValueError('trace requires its independently trusted head')
        path = Path(spec['path']).resolve(strict=True)
        key = (path,spec['expected_head'],prefix)
        if key in verified:
            continue
        if path not in loaded and len(loaded)>=8:
            raise ValueError('trace tree budget exceeded')
        rows = verify_trace(path,expected_head=spec['expected_head'],prefix=prefix)
        if not rows:
            raise ValueError('empty trace has no causal endpoints')
        if path in loaded:
            previous = loaded[path]
            shorter,longer = sorted((previous['rows'],rows),key=len)
            if (not (prefix or previous['prefix']) or longer[:len(shorter)] != shorter):
                raise ValueError('trace has conflicting trusted heads')
        else:
            previous = None
        verified[key] = dict(first=rows[0]['event_id'],last=rows[-1]['event_id'])
        if previous is None or len(rows)>len(previous['rows']):
            loaded[path] = dict(rows=rows,prefix=prefix)
        for event in rows:
            if event['event_id'] in events and events[event['event_id']] != event:
                raise ValueError('conflicting global event identity')
            events[event['event_id']] = event
        if len(events)>4096 or len(verified)>4096:
            raise ValueError('trace graph budget exceeded')
        for row in rows:
            if row['type']=='subagent_return':
                child = Path(row['trace_path']).resolve(strict=True)
                if child.parent != path.parent:
                    raise ValueError('child trace is outside the private control root')
                pending.append(dict(path=str(child),expected_head=row['trace_head']))
                cross.extend([(row['start_event_id'],row['child_first_event_id']),
                              (row['child_last_event_id'],row['event_id'])])
            elif row['type'] in {'recovery_view','effect_reconciliation'}:
                previous = Path(row['previous_trace_path']).resolve(strict=True)
                if previous.parent != path.parent or previous==path:
                    raise ValueError('previous recovery trace is outside the private control root')
                old_spec = dict(path=str(previous),expected_head=row['previous_trace_head'])
                if row['type']=='effect_reconciliation':
                    old_spec['_sealed_prefix']=True
                pending.append(old_spec)
                cross.extend([(row['previous_last_event_id'],rows[0]['event_id']),
                              (row['previous_last_event_id'],row['event_id'])])
    child_names = {}
    for row in events.values():
        if row['type']=='subagent_return':
            child_path = Path(row['trace_path']).resolve(strict=True)
            child = verified[(child_path,row['trace_head'],False)]
            if (child['first'],child['last']) != (row['child_first_event_id'],row['child_last_event_id']):
                raise ValueError('child trace endpoints differ from the verified trace')
            start = events.get(row['start_event_id'], {})
            label = start.get('template_id') or row.get('child_agent_id') or 'child'
            label = ' '.join(str(label).split())
            child_names.setdefault(child_path, f'{label} #{len(child_names) + 1}')
        elif row['type'] in {'recovery_view','effect_reconciliation'}:
            previous = verified[(Path(row['previous_trace_path']).resolve(strict=True),
                row['previous_trace_head'],row['type']=='effect_reconciliation')]
            if (previous['first'],previous['last']) != (row['previous_first_event_id'],row['previous_last_event_id']):
                raise ValueError('recovery endpoints differ from the verified previous trace')
    # SDK descendants can all have the same agent_id. Use the verified child
    # trace for display identity while retaining each native event unchanged.
    actor_names = {row['event_id']: name for path, name in child_names.items()
                   for row in loaded[path]['rows']}
    return export_graphs(list(events.values()),directory,_cross_edges=cross,_verified=True,
                         _actor_names=actor_names)


def export_graphs(events,directory,*,_cross_edges=(),_verified=False,_actor_names=None):
    if type(events) is not list or not 1<=len(events)<=4096:
        raise ValueError('bounded event graph required')
    nodes,edges = {},set(_cross_edges)
    for raw in events:
        row = _freeze(raw)
        if (type(row) is not dict or type(row.get('event_id')) is not str
                or not row['event_id'] or type(row.get('parents')) is not list
                or type(row.get('agent_id')) is not str or type(row.get('type')) is not str):
            raise ValueError('host event identities and parents required')
        if row['event_id'] in nodes and nodes[row['event_id']] != row:
            raise ValueError('conflicting global event identity')
        nodes[row['event_id']] = row
        edges.update((parent,row['event_id']) for parent in row['parents'])
    if len(edges)>16384 or any(a not in nodes or b not in nodes or a==b for a,b in edges):
        raise ValueError('graph contains missing/invalid causal edges or exceeds budget')
    outgoing,degree = defaultdict(list),dict.fromkeys(nodes,0)
    for a,b in edges:
        outgoing[a].append(b)
        degree[b]+=1
    def rank(key):
        return (nodes[key].get('time_ns',0),nodes[key].get('sequence',0),key)
    ready = [rank(k) for k,v in degree.items() if v==0]
    heapq.heapify(ready)
    order = []
    while ready:
        _,_,key = heapq.heappop(ready)
        order.append(key)
        for child in outgoing[key]:
            degree[child]-=1
            if degree[child]==0:
                heapq.heappush(ready,rank(child))
    if len(order)!=len(nodes):
        raise ValueError('causal event graph contains a cycle')
    ids = {key:'N'+str(i) for i,key in enumerate(order)}
    projected = _actor_names or {}
    agent_names = {key: projected.get(key, nodes[key]['agent_id']) for key in order}
    delegation_names = {}
    for event in nodes.values():
        first_id = event.get('child_first_event_id')
        if event['type'] == 'subagent_return' and first_id in projected:
            delegation_names[event['event_id']] = agent_names[first_id]
            delegation_names[event['start_event_id']] = agent_names[first_id]
    graph = dict(integrity_verified_against_trusted_heads=_verified,
        effect_completeness_certified=False,
        nodes=[dict(id=key,event=nodes[key],actor=agent_names[key]) for key in order],
        edges=[dict(**{'from':a,'to':b}) for a,b in sorted(edges)])
    agents = list(dict.fromkeys(agent_names.values()))
    server_names = list(dict.fromkeys(agent_names[key]+'/'+nodes[key]['server'] for key in order
        if nodes[key]['type'] in {'tool_dispatch','tool_return'} and type(nodes[key].get('server')) is str))
    actors = {name:'A'+str(i) for i,name in enumerate([*agents,*server_names])}
    dag = ['flowchart LR']
    timeline = ['sequenceDiagram']+['participant '+actor+' as '+html.escape(name) for name,actor in actors.items()]
    for key in order:
        event = nodes[key]
        label = agent_names[key]+' | '+event['type']+' | '+str(event.get('tool',''))
        dag.append(ids[key]+'["'+html.escape(label,quote=True).replace('\n',' ')+'"]')
        actor = actors[agent_names[key]]
        child_name = delegation_names.get(key, event.get('child_agent_id'))
        note = html.escape(event['type']+' '+str(event.get('tool',''))).replace('\n',' ')
        if event['type'] in {'tool_dispatch','tool_return'} and type(event.get('server')) is str:
            server = actors[agent_names[key]+'/'+event['server']]
            timeline.append((actor+'->>'+server if event['type']=='tool_dispatch' else server+'-->>'+actor)+': '+note)
        elif event['type'] in {'subagent_start','subagent_return'} and child_name in actors:
            child_actor = actors[child_name]
            timeline.append((actor+'->>'+child_actor if event['type']=='subagent_start' else child_actor+'-->>'+actor)+': '+note)
        else:
            timeline.append('Note over '+actor+': '+note)
    dag += [ids[a]+' --> '+ids[b] for a,b in sorted(edges)]
    directory = Path(directory).absolute()
    if directory.exists() or directory==Path(directory.anchor):
        raise ValueError('fresh graph export directory required')
    directory.mkdir(parents=True)
    paths = dict(graph=directory/'graph.json',dag=directory/'dag.mmd',timeline=directory/'timeline.mmd',html=directory/'index.html')
    paths['graph'].write_text(json.dumps(graph,ensure_ascii=False,indent=2),encoding='utf-8')
    paths['dag'].write_text('\n'.join(dag)+'\n',encoding='utf-8')
    paths['timeline'].write_text('\n'.join(timeline)+'\n',encoding='utf-8')
    data = json.dumps(graph,ensure_ascii=False,separators=(',',':')).replace('<','\\u003c').replace('&','\\u0026')
    paths['html'].write_text(_HTML.replace('GRAPH_DATA',data),encoding='utf-8')
    return {key:str(path) for key,path in paths.items()}


_HTML = '''<!doctype html><html lang="zh"><meta charset="utf-8"><title>AgentGuard 调用溯源</title>
<style>body{font:15px system-ui;background:#f4f7fb;color:#183049;margin:24px}h1{font-size:24px}button,input,select{padding:8px;margin:4px;border:1px solid #b8c7d6;border-radius:6px}#panel{display:grid;grid-template-columns:2fr 1fr;gap:16px}#view,pre{background:white;border:1px solid #d9e1eb;border-radius:10px;padding:12px;height:68vh;overflow:auto}pre{white-space:pre-wrap;font-size:12px}svg text{font-size:11px;fill:#183049}svg rect{fill:#edf5ff;stroke:#6e9bca;cursor:pointer}line{stroke:#a3b4c6}td{border-bottom:1px solid #e2e8f0;padding:8px;cursor:pointer}small{color:#526b80}</style>
<h1>AgentGuard 调用溯源</h1><p id="status"></p><small>图中的来源/调用/参数/返回可点击查看；完整日志哈希与全过程效果观察是不同证据。</small>
<p><select id="agent"><option value="">全部 Agent</option></select><input id="search" placeholder="筛选事件类型或工具"><button id="dag">DAG</button><button id="time">时序</button></p>
<div id="panel"><div id="view"></div><pre id="detail">选择节点查看原始事件。</pre></div>
<script id="data" type="application/json">GRAPH_DATA</script><script>
const graph=JSON.parse(document.getElementById('data').textContent),view=document.getElementById('view'),detail=document.getElementById('detail');
const picker=document.getElementById('agent'),search=document.getElementById('search');let mode='dag';
document.getElementById('status').textContent=graph.nodes.length+' 个事件，'+graph.edges.length+' 条因果边。'+(graph.integrity_verified_against_trusted_heads?'已对照宿主可信 head 核验。':'输入未由本页核验 trace 完整性。');
const actorOf=n=>n.actor||n.event.agent_id;
for(const name of new Set(graph.nodes.map(actorOf))){let o=document.createElement('option');o.value=name;o.textContent=name;picker.append(o)}
function show(n){detail.textContent=JSON.stringify(n.event,null,2)}
function el(name,attrs){let n=document.createElementNS('http://www.w3.org/2000/svg',name);for(let k in attrs)n.setAttribute(k,attrs[k]);return n}
function draw(){view.replaceChildren();let selected=graph.nodes.filter(n=>(!picker.value||actorOf(n)===picker.value)&&JSON.stringify([n.event.type,n.event.tool||'']).toLowerCase().includes(search.value.toLowerCase()));
if(selected.length>300){let p=document.createElement('p');p.textContent='当前显示前300个匹配事件，请筛选缩小范围；graph.json保留完整图。';view.append(p)}selected=selected.slice(0,300);
if(mode==='time'){let table=document.createElement('table');for(const n of selected){let tr=document.createElement('tr');for(const t of [n.event.sequence||'',actorOf(n),n.event.type,n.event.tool||'']){let td=document.createElement('td');td.textContent=t;tr.append(td)}tr.onclick=()=>show(n);table.append(tr)}view.append(table);return}
let chosen=new Set(selected.map(n=>n.id)),depth=new Map(),counts=new Map(),positions=new Map();for(const n of selected){let d=0;for(const e of graph.edges)if(e.to===n.id&&chosen.has(e.from))d=Math.max(d,(depth.get(e.from)||0)+1);depth.set(n.id,d);let r=counts.get(d)||0;counts.set(d,r+1);positions.set(n.id,[d*240+12,r*78+12])}
let width=Math.max(600,...[...positions.values()].map(p=>p[0]+235)),height=Math.max(400,...[...positions.values()].map(p=>p[1]+72)),svg=el('svg',{width,height});
for(const e of graph.edges){let a=positions.get(e.from),b=positions.get(e.to);if(a&&b)svg.append(el('line',{x1:a[0]+220,y1:a[1]+26,x2:b[0],y2:b[1]+26}))}
for(const n of selected){let [x,y]=positions.get(n.id),g=el('g',{});g.append(el('rect',{x,y,width:220,height:54,rx:7}));for(const [i,t] of [actorOf(n),n.event.type+' '+(n.event.tool||'')].entries()){let text=el('text',{x:x+8,y:y+18+i*18});text.textContent=t.slice(0,34);g.append(text)}g.onclick=()=>show(n);svg.append(g)}view.append(svg)}
document.getElementById('dag').onclick=()=>{mode='dag';draw()};document.getElementById('time').onclick=()=>{mode='time';draw()};picker.onchange=draw;search.oninput=draw;draw();
</script></html>'''

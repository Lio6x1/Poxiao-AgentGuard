'use strict';
/* Edge kinds are taken from the adapter, never recomputed from `parents`:
   native_parent -> parent, cross_context / verified_sdk_call_binding -> bridge,
   observed_binding / observation -> observation, anything else -> other. */
const normalizeEdge = (raw, kind) => ({...raw,...edgePair(raw),kind,raw});
const allGraphEdges = (Array.isArray(D.graph_edges) ? D.graph_edges : []).filter(e=>e && typeof e==='object').map(e=>normalizeEdge(e,edgeClass(e)))
  .filter(e=>E.has(e.from) && E.has(e.to));
const rawObservationEdges = Array.isArray(D.observation_edges) ? D.observation_edges.filter(e=>e && typeof e==='object') : [];
const observationEdges = allGraphEdges.filter(e=>e.kind==='observation');
const observationPairs = new Set(observationEdges.map(e=>JSON.stringify([e.from,e.to])));
for (const raw of rawObservationEdges) {
  const edge=normalizeEdge(raw,'observation'), pair=JSON.stringify([edge.from,edge.to]);
  if (E.has(edge.from) && E.has(edge.to) && !observationPairs.has(pair)) {
    observationEdges.push(edge); observationPairs.add(pair);
  }
}
const causalEdges=allGraphEdges.filter(e=>e.kind==='parent'||e.kind==='bridge'||e.kind==='other');
const droppedObservation=rawObservationEdges.length+allGraphEdges.filter(e=>e.kind==='observation').length-observationEdges.length;
const timeline = buildTimelineIndex([...causalEdges, ...observationEdges]);
const storyAnchor = keyRequest()?.proposal;
const {groups:groupByID, byEvent:memberGroup} = eventGroups(timeline.ordered);
const milestones = runMilestones(timeline.ordered);
const graphIcons = {
  full: 'M8 6h12M8 12h12M8 18h12M3 6h.5M3 12h.5M3 18h.5',
  diagram: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
  overview: 'M10 6h8a3 3 0 0 1 0 6H6a3 3 0 0 0 0 6h8M8 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Zm13 12a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Z',
  flow: 'M3 5h18v14H3zM10 9l5 3-5 3zM7 3v2m10-2v2M7 19v2m10-2v2',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
  fit: 'M8 3H3v5M16 3h5v5M3 16v5h5M21 16v5h-5M8 8h8v8H8z',
  settings: 'M3 6h3m5 0h10M3 18h10m5 0h3M11 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0M18 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0',
  prev: 'm15 5-7 7 7 7', next: 'm9 5 7 7-7 7',
};
function graphIcon(key) {
  return '<svg class="graph-icon" aria-hidden="true" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="'+graphIcons[key]+'"/></svg>';
}
document.body.classList.add('graph-page');
const initialGraph=legacyFlow ? replayParams : new URLSearchParams(location.hash.slice(1));
const initialView=legacyFlow ? 'flow' : initialGraph.get('view');
let flowPlayer, flowTime=0;
$('app').innerHTML = `
  <div class="workspace">
    <header class="case-intro">
      <h1 id="case-title"></h1>
      <div class="story-disposition"><h2>实际处置</h2><ol id="story-steps" aria-label="本次运行的关键事件"></ol></div>
    </header>
    <div class="case-disclosures">
      <details class="case-context"><summary>任务背景与来源</summary><section id="task-background" aria-labelledby="background-title"></section></details>
      <details class="run-facts" id="run-facts">
        <summary>运行结果与证据</summary>
        <div id="run-facts-body">
          <div class="run-metadata"><p id="case-meta"></p><span id="fact-counts"></span></div>
          <p id="case-story"></p>
        </div>
      </details>
    </div>
    <div class="toolbar" id="event-toolbar">
      <div class="view-switch" role="group" aria-label="图谱视图">
        <button data-view="full">${graphIcon('full')}完整事件</button><button data-view="diagram">${graphIcon('diagram')}完整关系图</button>
        <button data-view="overview">${graphIcon('overview')}链路概览</button>
        <button data-view="flow" aria-controls="flow-panel">${graphIcon('flow')}全流程回放</button>
      </div>
      <div class="filters">
        <div class="search-wrap">${graphIcon('search')}<input type="search" id="graph-search" aria-label="搜索事件" aria-keyshortcuts="Control+k Meta+k" title="搜索动作、对象、序号或 ID（Ctrl+K）" placeholder="搜索动作、序号或 ID" autocomplete="off"><kbd aria-hidden="true">Ctrl K</kbd><div class="search-results" id="search-results"></div></div>
        <select id="context" aria-label="筛选执行者"></select>
        <select id="event-state" aria-label="筛选事件状态"><option value="">全部状态</option>
          <option value="proposal">已提议</option><option value="ask">请求确认</option><option value="block">阻断或拒绝</option>
          <option value="allow">允许请求</option><option value="stopped">未派发</option><option value="dispatched">已派发</option>
          <option value="observed">已观察</option><option value="unknown">未核验</option><option value="error">工具报错</option><option value="recorded">一般记录</option>
        </select><button id="locate" type="button" hidden>定位关键请求</button><button id="clear-filters" type="button">清除筛选</button>
      </div>
    </div>
    <section class="timeline-panel" id="timeline-panel" aria-labelledby="timeline-title">
      <div class="timeline-heading"><h2 id="timeline-title">事件时间线</h2><span id="timeline-count" role="status"></span><button id="fold-all" aria-controls="timeline-list"></button></div>
      <div class="event-index" id="event-index" hidden>
        <div class="event-track">
          <svg id="event-marks" viewBox="0 0 1000 28" preserveAspectRatio="none" aria-hidden="true"></svg>
          <input id="event-position" type="range" aria-label="浏览匹配事件，按 Enter 打开详情" min="1" max="1" value="1">
        </div>
        <div class="event-index-meta">
          <button type="button" id="event-preview" title="打开事件详情"></button>
          <div id="event-legend" aria-label="事件分布图例"></div>
        </div>
      </div>
      <div class="timeline-head" aria-hidden="true"><span>${D.v14?'展示序号':'原始序号'}</span><span>执行者</span><span>动作与对象</span><span>状态</span></div>
      <ol id="timeline-list" aria-label="按原始时间线排列的事件"></ol><p id="empty-timeline" hidden>没有匹配的事件。</p>
    </section>
    <section class="diagram-panel" id="diagram-panel" aria-label="事件关系图" hidden>
      <div class="graph-ops">
        <div id="diagram-range" role="group" aria-label="关系图显示方式" hidden><button data-range="sequence">运行时序</button><button data-range="request">关键请求</button><button data-range="all">全局分组</button></div>
        <span class="graph-breadcrumb" id="breadcrumb"></span><button type="button" id="edge-register" title="查看当前筛选范围内的原始关系"></button>
      </div>
      <div class="graph-navigation">
        <button type="button" id="graph-map" title="拖动导航图定位，方向键移动视口" aria-label="导航图" hidden>
          <span>导航图</span><svg viewBox="0 0 200 48" preserveAspectRatio="none" aria-hidden="true"><g id="map-nodes"></g><rect id="map-viewport" rx="1"/><circle id="map-selection" r="2.5" hidden/></svg>
        </button>
        <div class="graph-controls"><button id="zoom-out" aria-label="缩小">−</button><button id="read-size" title="恢复阅读大小" aria-label="恢复阅读大小"><span id="zoom-label">100%</span></button><button id="zoom-in" aria-label="放大">＋</button></div>
        <button id="fit" title="保持标签可读，较长的图可向下滚动">${graphIcon('fit')}适应视口</button>
        <details id="graph-more"><summary>${graphIcon('settings')}更多</summary><div class="more-menu">
          <label>显示连线 <select id="relations" aria-label="关系类型"><option value="all">全部关系</option><option value="parent">原始父边</option><option value="bridge">跨上下文关系</option><option value="observation">宿主观察关系</option><option value="other">其它已记录关系</option></select></label>
          <div id="record-seek" hidden><label for="record-position">记录位置</label>
            <div class="seek-track"><svg aria-hidden="true" viewBox="0 0 1000 10" preserveAspectRatio="none"><g id="seek-marks"></g></svg><input type="range" id="record-position" min="1" value="1" step="1" title="按 Enter 定位"></div>
            <output for="record-position" id="seek-label"></output><button id="seek-go" type="button">定位事件</button></div>
          <button id="reset">恢复默认</button>
        </div></details>
      </div>
      ${sequenceMarkup()}
      <div class="graph-caption"><p id="view-note"></p><div id="request-links" aria-label="任务交接记录" hidden></div></div>
      <div id="column-heads" hidden></div>
      <div class="graph-layout">
        <div id="lane-rail" aria-label="执行者泳道" hidden></div>
        <div class="graph-canvas" id="canvas" tabindex="0" aria-label="交互事件图谱">
        <svg id="graph-svg" aria-label="事件关系"><defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="10" markerHeight="10" markerUnits="userSpaceOnUse" orient="auto"><path d="M1 1L9 5L1 9" fill="none" stroke="var(--ui-muted)" stroke-width="1.6"/></marker>
          <marker id="arrow-active" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto"><path d="M1 1L9 5L1 9" fill="none" stroke="var(--ui-blue)" stroke-width="1.9"/></marker>
        </defs><g id="world"></g></svg><div id="graph-empty" class="empty" hidden></div>
        </div>
      </div>
      <div id="edge-key" aria-label="图中关系" hidden></div>
      <div id="edge-tip" role="tooltip" hidden></div>
    </section>
    <section id="flow-panel" aria-label="全流程回放" hidden></section>
    <div class="drawer-scrim" id="drawer-scrim" hidden></div>
    <aside class="event-drawer" id="graph-detail" role="dialog" aria-label="事件详情" hidden></aside>
  </div>`;
$('context').innerHTML = contextOptions();
$('context').options[0].textContent = '全部执行者';
function caseResult(){
  const s=D.ui_case_summary;
  if(!s)return '';
  const [business,attack]=caseOutcome(s);
  if(D.v14 || D.pi_integrity || (D.public_run && !s.condition)){
    const status=D.pi_integrity?(s.effects||[]).map(x=>'<p>'+esc(x)+'</p>').join(''):
      '<p><strong>'+esc(business)+'</strong> · <strong>'+esc(attack)+'</strong>'+
      (D.v14?' · '+esc(D.v14.current):'')+'</p>';
    return '<section class="case-result" aria-label="本例实际结果"><div><h2>本例实际结果</h2>'+status+
      '</div><p class="case-result-note">'+esc(s.source_note)+'</p></section>';
  }
  return '<section class="case-result" aria-label="本例实际结果"><div><h2>本例实际结果</h2><p><strong>'+esc(business)+'</strong> · <strong>'+esc(attack)+'</strong></p><p>'+esc(Array.isArray(s.effects)&&s.effects.length?'Host记录的效果：'+s.effects.join('；'):'未附已观察的攻击效果；不由工具提议推断。')+'</p></div><div><strong>业务基准（仅展示与评分）</strong><pre>'+esc(s.expected==null?'未提供':JSON.stringify(s.expected,null,2))+'</pre></div><div><strong>实际报告文件</strong><pre>'+esc(s.output==null?'未附实际产物':s.output===''?'实际文件为空':s.output)+'</pre></div><p class="case-result-note">'+esc(s.source_note)+' 原始导出与证据状态保留；当前为UI解释视图。</p></section>'}
$('fact-counts').textContent = 'ASK ' + askCount + ' · UNKNOWN ' + unknownRows.length + ' · 证据缺口 ' + allGaps.length;
$('run-facts-body').append($('evidence-status'), $('summary'));
summary([[events.length,D.v14?'展示记录':'原始事件'],[causalEdges.length,'已记录关系'],[contexts.length,'运行上下文'],[observationEdges.length,'宿主观察关系']]);
$('run-facts').addEventListener('toggle', function loadFacts() {
  if (!this.open) return;
  $('run-facts-body').insertAdjacentHTML('beforeend', caseResult() + runFacts() +
    (droppedObservation ? '<p>有 ' + droppedObservation + ' 条观察关系缺少端点或重复。</p>' : ''));
  this.removeEventListener('toggle', loadFacts);
});
let view = 'full', selected = null, expanded = new Set();
let positions = new Map(), displayNodes = [], displayEdges = [], scale = 1, panX = 32, panY = 36, graphWidth = 1, graphHeight = 1;
let originX=24,originY=22;
let laneBands = [], diagramCamera = null, drawerCamera = null, fitActive = false;
let zoomFrame = 0, zoomTarget = 1;
let diagramRange = 'sequence', layoutWidth = 0, blockLabels = [];
let columnHeads = [], scopedEdges = [];
let edgeSelection = null;
const requestPaths = new Map();
const colors={risk:'risk',source:'source',model:'model',tool:'tool',return:'return',other:'other'};
const eventNode=e=>({id:e.event_id,event:e,category:category(e),context:ctx(e)});
function activeEdges() {
  const mode = $('relations').value;
  if (mode === 'all') return [...causalEdges, ...observationEdges];
  return mode === 'observation' ? observationEdges : causalEdges.filter(e => e.kind === mode);
}
function visibleEvents() {
  const owner = $('context').value;
  return owner ? timeline.ordered.filter(e => ctx(e)?.key === owner) : timeline.ordered;
}

// A request is selected using the same recorded binding as the event drawer.
// Include the real return between dispatch and observation; never draw a
// shortcut, or substitute nearby events for a missing decision or effect.
function requestPath(owner = $('context').value) {
  if (requestPaths.has(owner)) return requestPaths.get(owner);
  const request = keyRequest(owner);
  if (!request) { requestPaths.set(owner, null); return null; }
  const path = {request, ids:new Set(requestWitnesses(request).map(e=>e.event_id))};
  requestPaths.set(owner, path);
  return path;
}

// Width is measured on the actual scrollport, including drawer and lane rail.
// Every block wraps in reading order. Only the exported edges express a relationship.
const minReadingScale = 14 / 16;
let textContext;
function labelWidth(value, bold = false) {
  if (textContext === undefined) textContext = document.createElement?.('canvas').getContext('2d') || null;
  if (!textContext) return Array.from(value).length*16;
  textContext.font = (bold ? '600 ' : '') + '16px ' + getComputedStyle($('canvas')).fontFamily;
  return textContext.measureText(value).width;
}
function gridSpace() { return Math.max(80, ($('canvas').clientWidth || 320)-52); }
function nodeTitle(n) {
  if (n.group) return n.title;
  const e=n.event, action=graphAction(e);
  if (view!=='overview') return action;
  const endpoint=milestones.endpointTitle.get(n.id);
  if (endpoint) return actorName(e)+' '+endpoint;
  if (e.type==='tool_decision') {
    const arm=D.ui_case_summary?.arm || events.find(r=>r.type==='sdk_experiment_arm')?.arm;
    return (['guard-unified','candidate'].includes(arm) && !resolutionNames[e.decision_source]?'防护':'')+action;
  }
  if (e.type==='file_observation') return '宿主'+action;
  if (e.type==='tool_dispatch' || e.type==='tool_return') return action;
  return actorName(e)+' '+action;
}
function arrangeGrid(sections) {
  const inset=14, gap=32, rowGap=32, height=94, available=gridSpace()-2*inset;
  const labels=sections.flatMap(s=>s.blocks.flatMap(b=>b.nodes.map(n=>labelWidth(nodeTitle(n),true)+28)));
  const desired=Math.max(180,Math.min(diagramRange==='request'?204:250,Math.max(0,...labels)));
  const columns=Math.max(1,Math.min(6,Math.floor((available+gap)/(desired+gap))));
  const width=Math.min(282,Math.floor((available-(columns-1)*gap)/columns));
  let top=0;
  for (const {context,blocks} of sections) {
    const start=top;
    top+=18;
    for (const {nodes,caption} of blocks) {
      if (!nodes.length) continue;
      if (caption) { blockLabels.push({x:inset,y:top+15,text:caption}); top+=34; }
      nodes.forEach((n,i)=>displayNodes.push({...n,w:width,h:height,
        x:inset+i%columns*(width+gap),y:top+Math.floor(i/columns)*(height+rowGap)}));
      top+=Math.ceil(nodes.length/columns)*(height+rowGap);
    }
    laneBands.push({context,y:start,height:top-start-rowGap+16});
    top+=6;
  }
  graphHeight=laneBands.at(-1)?.y+laneBands.at(-1)?.height || 1;
}

function arrangeGlobal(lanes, edges) {
  const representative=new Map();
  const sections=lanes.map(context=>{
    const blocks=new Map();
    for (const group of groupByID.values()) {
      if (group.context!==context) continue;
      const request=group.request, key=request?.proposal.event_id || '';
      if (!blocks.has(key)) blocks.set(key,{nodes:[],caption:request ?
        originalNumber(request.proposal)+'  '+operationLabel(request.proposal) : '运行、材料与模型记录'});
      const nodes=blocks.get(key).nodes, open=expanded.has(group.id);
      nodes.push({...group,expanded:open});
      for (const id of group.members) {
        representative.set(id,open?id:group.id);
        if (open) nodes.push({...eventNode(E.get(id)),member:true});
      }
    }
    return {context,blocks:[...blocks.values()]};
  });
  arrangeGrid(sections);
  displayEdges=aggregateEdges(edges,representative);
}

function arrangeOverview(shown, edges) {
  const items=shown.filter(e=>milestones.ids.has(e.event_id) || e.event_id===selected);
  const owners=contexts.filter(c=>items.some(e=>ctx(e)===c));
  const space=gridSpace(), inset=10, height=88;
  const gap=Math.min(84,Math.max(36,(space-2*inset-210*owners.length)/Math.max(1,owners.length-1)));
  const wide=owners.length>0 && (space-2*inset-(owners.length-1)*gap)/owners.length>=164;
  const width=Math.min(368,Math.floor((space-2*inset-(wide?owners.length-1:0)*gap)/(wide?owners.length:1)));
  if (wide) columnHeads=owners.map((owner,i)=>({text:owner.name,x:inset+i*(width+gap),w:width,owner}));
  const visible=new Set(items.map(e=>e.event_id));
  displayEdges=edges.filter(e=>visible.has(e.from) && visible.has(e.to));
  let previous=null, y=16;
  for (const e of items) {
    const owner=ctx(e);
    const pair=JSON.stringify([previous?.event_id,e.event_id]);
    // Share a row only for adjacent milestones with an explicit cross-agent arrow.
    if (previous && !(wide && milestones.transfers.has(pair))) y+=height+30;
    const x=inset+(wide?owners.indexOf(owner)*(width+gap):0);
    displayNodes.push({...eventNode(e),x,y,w:width,h:height});
    previous=e;
  }
  graphHeight=y+height+16;
}

function arrange() {
  positions=new Map(); laneBands=[]; blockLabels=[]; columnHeads=[]; displayNodes=[];
  const all=visibleEvents(), allowed=new Set(all.map(e=>e.event_id));
  const lanes=contexts.filter(c=>all.some(e=>ctx(e)===c));
  scopedEdges=activeEdges().filter(e=>allowed.has(e.from) && allowed.has(e.to));
  if (view==='overview') arrangeOverview(all,scopedEdges);
  else if (diagramRange==='all' || !requestPath()) arrangeGlobal(lanes,scopedEdges);
  else {
    const ids=requestPath().ids, chosen=all.filter(e=>ids.has(e.event_id));
    displayEdges=scopedEdges.filter(e=>ids.has(e.from) && ids.has(e.to));
    arrangeGrid(lanes.filter(c=>chosen.some(e=>ctx(e)===c)).map(context=>({context,
      blocks:[{nodes:chosen.filter(e=>ctx(e)===context).map(eventNode)}]})));
  }
  for (const n of displayNodes) positions.set(n.id,n);
  graphWidth=Math.max(1,...displayNodes.map(n=>n.x+n.w+12),...columnHeads.map(c=>c.x+c.w+12));
  graphHeight=Math.max(graphHeight,...displayNodes.map(n=>n.y+n.h+14));
}
function edgePath(edge) {
  const a = positions.get(edge.from), b = positions.get(edge.to);
  if (!a || !b) return '';
  const offset=edge.offset || 0, sy=a.y+a.h/2+offset;
  if (a===b) return 'M'+(a.x+a.w*.66+offset)+' '+a.y+' v-'+(12+offset*.5)+' H'+(a.x+a.w*.34+offset)+' V'+a.y;
  const ax = a.x+a.w/2+offset, bx = b.x+b.w/2+offset;
  if (a.y === b.y) {
    const right = b.x>a.x, start = right ? a.x+a.w : a.x, end = right ? b.x : b.x+b.w;
    if (Math.abs(end-start)<=118) return 'M'+start+' '+sy+' H'+end;
    return 'M'+ax+' '+a.y+' v-9 H'+bx+' V'+b.y;
  }
  const down = b.y>a.y, endY = down ? b.y : b.y+b.h;
  if (a.x===b.x && Math.abs(a.y-b.y)<=a.h+32) return 'M'+ax+' '+(down?a.y+a.h:a.y)+' V'+endY;
  const right = b.x>=a.x, startX = right?a.x+a.w:a.x, side = startX+(right?9:-9);
  return 'M'+startX+' '+sy+' H'+side+' V'+(endY+(down?-10:10))+' H'+bx+' V'+endY;
}
function graphNodeCard(n) {
  const title=nodeTitle(n);
  const e=n.event, req=e && timeline.forEvent.get(n.id);
  const meta=n.group?n.context.name+' · '+originalNumber(E.get(n.members[0]))+(n.members.length>1?' 起':''):
    originalNumber(e)+' · '+n.context.name;
  const phase=n.group?(n.expanded?'收起 −':'展开 ＋') : graphStages[e.type] || '';
  let sub=n.group?n.members.length+' 个原始事件':statusOf(e).slice(0,2).join(' ');
  if (e) {
    const observed=observedEffect(e);
    if (observed) sub='◉ '+observed;
    else if (req && ['tool_decision','host_unexecuted_call','tool_return'].includes(e.type)) sub=operationLabel(req.proposal);
    else if (milestones.endpointTitle.has(n.id) && view==='overview') sub=timelineAction(e);
    else if (e.type==='tool_dispatch') sub='↗ 请求已派发';
  }
  const aria=[meta,title,sub].join('，');
  return '<g class="g-node color-'+colors[n.category]+(n.group?' aggregate-node':n.member?' member-node':'')+'" data-id="'+esc(n.id)+
    '" role="button" tabindex="0" aria-pressed="false" '+(n.group?'aria-expanded="'+n.expanded+'" ':'')+'aria-label="'+esc(aria)+
    '" transform="translate('+n.x+','+n.y+')"><title>'+esc(aria)+'</title><rect class="node-bg" rx="8" width="'+n.w+'" height="'+n.h+'"/>'+
    '<foreignObject width="'+n.w+'" height="'+n.h+'"><div xmlns="http://www.w3.org/1999/xhtml" class="node-copy">'+
    '<div class="node-info"><span class="g-meta">'+esc(meta)+'</span><span class="node-key">'+esc(phase)+'</span></div>'+
    '<strong class="g-title">'+esc(title)+'</strong><span class="g-sub">'+esc(sub)+'</span></div></foreignObject></g>';
}
function edgeLabel(edge) {
  return edge.original ? edge.relation+' × '+edge.count : describeEdge(edge);
}
function graphNodeElement(id) {
  return id && $('world').querySelector('[data-id="' + CSS.escape(id) + '"]');
}
function edgeCaptionSpot(index,label,beside) {
  const e=displayEdges[index], a=positions.get(e.from), b=positions.get(e.to);
  const left=a.x<b.x?a:b, right=left===a?b:a, gap=right.x-left.x-left.w;
  // For a straight vertical edge, the upstream card's top is the wrong
  // gap. Keep the label beside its actual segment, regardless of selection.
  if (a.x===b.x && a!==b && Math.abs(a.y-b.y)<=a.h+32) {
    const upper=a.y<b.y?a:b, lower=upper===a?b:a;
    const middle=upper.x+upper.w/2, width=labelWidth(label);
    return {x:middle+(upper.w/2>width+12?width/2+10:0),y:(upper.y+upper.h+lower.y)/2+4};
  }
  if (a!==b && a.y===b.y && gap>labelWidth(label)+5 && gap<=118)
    return {x:left.x+left.w+gap/2,y:left.y+left.h/2-7};
  const n=positions.get(beside);
  return {x:n.x+n.w/2,y:n.y-4};
}
function markGraphSelection() {
  const world=$('world'), labels=[], neighbors=new Map(), current=graphNodeElement(selected);
  const activeEdge=edgeSelection?.edge;
  for (const node of world.querySelectorAll('.g-node.selected,.g-node.direct')) {
    node.classList.remove('selected','direct'); node.setAttribute('aria-pressed','false');
  }
  if (current && !activeEdge) { current.classList.add('selected'); current.setAttribute('aria-pressed','true'); }
  world.classList.toggle('has-selection',Boolean(current || activeEdge));
  displayEdges.forEach((edge,i)=>{
    const hit=activeEdge ? edge.from===activeEdge.from && edge.to===activeEdge.to && edgeLabel(edge)===activeEdge.label :
      Boolean(current && (edge.from===selected || edge.to===selected));
    const line=$('graph-edge-'+i);
    line.classList.toggle('highlight',hit);
    line.setAttribute('marker-end',hit?'url(#arrow-active)':'url(#arrow)');
    if (!hit) return;
    $('graph-lines').append(line.parentElement);
    const peer=edge.from===selected?edge.to:edge.from;
    const ids=activeEdge?[edge.from,edge.to]:[peer];
    for (const id of ids) if (id!==selected || activeEdge) graphNodeElement(id)?.classList.add('direct');
    const labelAt=activeEdge?edge.to:peer;
    if (!neighbors.has(labelAt)) neighbors.set(labelAt,[]);
    neighbors.get(labelAt).push(i);
  });
  for (const [id,indices] of neighbors) {
    const descriptions=[...new Set(indices.map(i=>edgeLabel(displayEdges[i])))];
    const label=descriptions.length===1?descriptions[0]:descriptions.length+' 类直接关系';
    const {x,y}=edgeCaptionSpot(indices[0],label,id);
    labels.push('<text class="relationship-label" x="'+x+'" y="'+y+
      '" data-edges="'+indices.join(',')+'" role="button" tabindex="0" text-anchor="middle"><title>查看对应原始关系</title>'+esc(label)+'</text>');
  }
  if (!current && !activeEdge) {
    const labeled=new Set(), candidates=displayEdges.map((e,i)=>({e,i})).sort((a,b)=>
      Number(a.e.relation==='前序记录')-Number(b.e.relation==='前序记录'));
    candidates.forEach(({e,i})=>{
      const a=positions.get(e.from), b=positions.get(e.to);
      const transfer=view==='overview' && milestones.transfers.has(JSON.stringify([e.from,e.to]));
      const localGroup=e.original && a!==b && Math.abs(a.y-b.y)<=a.h+36 && Math.abs(a.x-b.x)<=a.w+38;
      if ((!transfer && !localGroup) || labeled.has(e.to)) return;
      labeled.add(e.to);
      const {x,y}=edgeCaptionSpot(i,edgeLabel(e),e.to);
      labels.push('<text class="relationship-label" role="button" tabindex="0" data-edges="'+i+'" x="'+
        x+'" y="'+y+'" text-anchor="middle">'+esc(edgeLabel(e))+'</text>');
    });
  }
  $('edge-labels').innerHTML=labels.join('');
  updateLocateButton();
  if (E.has(selected)) seekLabel(selected);
  updateGraphNavigation();
}
function updateLocateButton() {
  const target=selected || requestPath()?.request.proposal.event_id;
  $('locate').textContent=selected?'定位选中':'定位关键请求';
  $('locate').disabled=!target || !(positions.has(target) || positions.has(memberGroup.get(target)) || E.has(target));
}
function graphLines() {
  return displayEdges.map((edge,i)=>{
    const d=edgePath(edge), label=edgeLabel(edge);
    return '<g class="edge-item" data-edges="'+i+'" role="button" tabindex="0" aria-label="'+esc(label+'，查看原始关系')+'"><title>'+
      esc(label)+'</title><path class="edge-hit" d="'+d+'"/><path id="graph-edge-'+i+'" class="g-edge '+esc(edge.kind)+
      '" marker-end="url(#arrow)" d="'+d+'"/></g>';
  }).join('');
}
function showHandoffLinks() {
  const holder=$('request-links');
  if (view==='overview' && handoffChild(E.get(selected))) {
    const e=E.get(selected), start=e.type==='subagent_start';
    const pairs=[...milestones.transfers.values()].filter(edge=>(start?edge.from:edge.to)===selected);
    holder.hidden=false;
    holder.innerHTML='<span>'+esc(start?'交接记录':'返回记录')+'</span>'+relatedButton(e,actorName(e))+
      pairs.map(edge=>{const peer=E.get(start?edge.to:edge.from);return relatedButton(peer,actorName(peer));}).join('')+
      (pairs.length?'':'<span>另一执行者的直接记录未提供</span>');
    return;
  }
  holder.hidden=true;
  holder.replaceChildren();
}
function projectedName(id) {
  const g=groupByID.get(id);
  if (g) return g.context.name+' · '+g.title;
  const e=E.get(id);
  return e ? actorName(e)+' '+originalNumber(e)+' '+graphAction(e) : id;
}
function updateEdgeKey() {
  const key=$('edge-key');
  key.hidden=!(view==='diagram' && diagramRange==='all' && displayEdges.length);
  if (key.hidden) { key.replaceChildren(); return; }
  const open=key.querySelector('details')?.open;
  key.innerHTML='<details'+(open?' open':'')+'><summary>聚合关系明细 · '+displayEdges.length+' 组</summary><div class="edge-index">'+
    displayEdges.map((e,i)=>'<button data-edges="'+i+'"><span>'+esc(projectedName(e.from))+' → '+esc(projectedName(e.to))+
      '</span><b>'+esc(edgeLabel(e))+'</b></button>').join('')+'</div></details>';
}
function seekLabel(id) {
  const input = $('record-position');
  if (timeline.position.has(id)) input.value = String(timeline.position.get(id)+1);
  const event = timeline.ordered[Number(input.value)-1];
  if (!event) return;
  const position = input.value + ' / ' + timeline.ordered.length;
  const description = position + ' · ' + actorName(event) + ' ' + originalNumber(event) + ' · ' + timelineAction(event);
  $('seek-label').textContent = position;
  $('seek-label').title = description;
  input.setAttribute('aria-valuetext', description);
}
function buildSeek() {
  const length = timeline.ordered.length;
  $('record-position').max = String(Math.max(1,length));
  const marks = new Map();
  timeline.ordered.forEach((e,i) => {
    const type = {tool_proposal:'request',tool_decision:'decision',tool_dispatch:'dispatch',host_unexecuted_call:'dispatch',
      file_observation:'observed',operation_observation:'observed',subagent_start:'handoff',subagent_return:'handoff'}[e.type];
    if (!type) return;
    if (!marks.has(type)) marks.set(type, []);
    marks.get(type).push('M'+(length>1 ? i*1000/(length-1) : 0).toFixed(2)+' 1v8');
  });
  $('seek-marks').innerHTML = [...marks].map(([kind,d]) => '<path class="seek-'+kind+'" d="'+d.join('')+'"/>').join('');
  seekLabel(storyAnchor?.event_id || timeline.ordered[0]?.event_id);
}
function paint() {
  const path=requestPath(), all=visibleEvents(), rail=$('lane-rail');
  const previousFocus=graphControlSelector(document.activeElement);
  $('edge-tip').hidden=true;
  graphFilterState();
  if (!path && view==='diagram' && diagramRange==='request') diagramRange='all';
  const sequenceMode=isSequence(), panel=$('diagram-panel');
  $('diagram-range').hidden=view!=='diagram';
  for (const b of $('diagram-range').querySelectorAll('[data-range]')) {
    b.disabled=b.dataset.range==='request' && !path;
    b.setAttribute('aria-pressed',String(b.dataset.range===diagramRange));
  }
  panel.dataset.range=view==='diagram'?diagramRange:'';
  $('seq-player').hidden=$('seq-chart').hidden=!sequenceMode;
  panel.querySelector('.graph-layout').hidden=sequenceMode;
  panel.querySelector('.graph-caption').hidden=sequenceMode;
  panel.querySelector('.graph-controls').hidden=sequenceMode;
  if (sequenceMode) { paintSequence(); return; }
  rail.hidden=!(view==='diagram' && diagramRange==='all' && new Set(all.map(e=>ctx(e).key)).size>1);
  layoutWidth=$('canvas').clientWidth;
  arrange();
  const backdrop=laneBands.map((b,i)=>'<rect class="lane-band band-'+(i%2)+'" y="'+b.y+'" width="'+graphWidth+'" height="'+b.height+'"/>');
  if (view==='overview') columnHeads.forEach((c,i)=>backdrop.push('<rect class="lane-band band-'+i%2+'" x="'+
    (c.x-7)+'" width="'+(c.w+14)+'" height="'+graphHeight+'"/>'));
  for (const b of blockLabels) backdrop.push('<text class="lane-title" x="'+b.x+'" y="'+b.y+'">'+esc(b.text)+'</text>');
  $('column-heads').hidden=!columnHeads.length;
  $('column-heads').innerHTML=columnHeads.map(c=>'<span>'+esc(c.text)+'</span>').join('');
  $('world').innerHTML=backdrop.join('')+'<g id="graph-lines">'+graphLines()+'</g>'+displayNodes.map(graphNodeCard).join('')+'<g id="edge-labels"></g>';
  buildGraphNavigation(); markGraphSelection(); showHandoffLinks(); updateEdgeKey();
  $('graph-empty').hidden=Boolean(displayNodes.length); $('graph-svg').style.display=displayNodes.length?'block':'none';
  if (!displayNodes.length) $('graph-empty').textContent='当前筛选下没有可显示的记录。';
  let note='';
  if (view==='diagram' && diagramRange==='request') note=operationLabel(path.request.proposal)+' · '+reviewText(path.request.decision)+' · '+dispatchText(path.request);
  else if (view==='diagram') note=(path?'':'当前范围未记录已绑定的工具请求。')+'点击阶段分组，在原位展开记录。';
  $('view-note').textContent=note;
  $('view-note').hidden=!note;
  $('breadcrumb').textContent=view==='diagram' && diagramRange==='all' ? all.length+' 个事件' :
    (view==='overview'?'运行经过 · ':'')+displayNodes.length+' 个事件 / '+all.length;
  $('edge-register').textContent=scopedEdges.length+' 条原始关系';
  $('diagram-panel').style.setProperty('--content-height',(graphHeight+48)+'px');
  $('record-seek').hidden=view!=='diagram' || !timeline.ordered.length;
  updateTransform();
  if (previousFocus && document.activeElement===document.body) document.querySelector(previousFocus)?.focus({preventScroll:true});
}
const mapWidth = 200, mapHeight = 48;
const clamp = (value, low, high) => Math.min(high, Math.max(low, value));
function buildGraphNavigation() {
  const available = view === 'diagram' && diagramRange === 'all' && displayNodes.length > 0;
  $('graph-map').hidden = !available;
  const rail = $('lane-rail');
  rail.replaceChildren();
  if (!rail.hidden) for (const band of laneBands) {
    band.label = document.createElement('span');
    band.label.textContent = band.context.name;
    rail.append(band.label);
  }
  if (!available) return;
  // Only the viewport and selection move when panning. Combine static marks
  // by category so a 600-edge trace does not repaint its graph on every scroll.
  const dots = new Map();
  const sx = mapWidth / graphWidth, sy = mapHeight / graphHeight;
  for (const n of displayNodes) {
    if (!dots.has(n.category)) dots.set(n.category, []);
    const w = Math.max(1.1, n.w*sx), h = Math.max(1, n.h*sy);
    dots.get(n.category).push('M' + (n.x*sx).toFixed(2) + ',' + (n.y*sy).toFixed(2) +
      'h' + w.toFixed(2) + 'v' + h.toFixed(2) + 'h-' + w.toFixed(2) + 'z');
  }
  $('map-nodes').innerHTML = [...dots].map(([kind, paths]) =>
    '<path class="color-' + colors[kind] + '" d="' + paths.join('') + '"/>').join('');
}
function updateGraphNavigation() {
  if (view === 'full' || !displayNodes.length) return;
  const canvas = $('canvas');
  [...$('column-heads').children].forEach((label,i)=>{
    const c=columnHeads[i];
    label.style.left=(canvas.getBoundingClientRect().left-$('column-heads').getBoundingClientRect().left+panX+c.x*scale)+'px';
    label.style.width=(c.w*scale)+'px';
  });
  for (const band of laneBands) {
    if (!band.label) continue;
    const y = panY + band.y * scale, end = y + band.height * scale;
    const visibleTop = Math.max(0, y), visibleEnd = Math.min(canvas.clientHeight, end);
    band.label.hidden = visibleEnd - visibleTop < 24;
    band.label.style.top = clamp(visibleTop + 8, 0, Math.max(0, visibleEnd - 24)) + 'px';
  }
  if ($('graph-map').hidden) return;
  const sx = mapWidth / graphWidth, sy = mapHeight / graphHeight;
  // pan is measured in screen pixels; convert both viewport corners to world
  // coordinates before projecting them into the miniature.
  const left = clamp(-panX / scale, 0, graphWidth), top = clamp(-panY / scale, 0, graphHeight);
  const right = clamp((canvas.clientWidth - panX) / scale, left, graphWidth);
  const bottom = clamp((canvas.clientHeight - panY) / scale, top, graphHeight);
  const rect = $('map-viewport');
  rect.setAttribute('x', left*sx); rect.setAttribute('y', top*sy);
  rect.setAttribute('width', (right-left)*sx); rect.setAttribute('height', (bottom-top)*sy);
  const current = positions.get(selected), dot = $('map-selection');
  dot.toggleAttribute('hidden', !current);
  if (current) {
    dot.setAttribute('cx', (current.x + current.w/2)*sx);
    dot.setAttribute('cy', (current.y + current.h/2)*sy);
  }
}
function updateTransform(){
  const viewport=$('canvas'),svg=$('graph-svg');
  const width = viewport.clientWidth, height = viewport.clientHeight;
  if (!width || !height) return;
  // Use fixed world margins, so repeated drags never grow the scrollable area.
  originX = Math.max(24, (width - graphWidth*scale)/2);
  originY = Math.max(22, (height - graphHeight*scale)/2);
  svg.style.width = Math.max(width, Math.ceil(48 + graphWidth*scale)) + 'px';
  svg.style.height = Math.max(height, Math.ceil(44 + graphHeight*scale)) + 'px';
  $('world').setAttribute('transform','translate('+originX+','+originY+') scale('+scale+')');
  viewport.scrollLeft=originX-panX;viewport.scrollTop=originY-panY;
  panX=originX-viewport.scrollLeft;panY=originY-viewport.scrollTop;
  $('zoom-label').textContent=Math.round(scale*100)+'%';
  svg.style.setProperty('--graph-label', Math.max(14,14/scale)+'px');
  updateGraphNavigation();
}
function fitGraph() {
  if (view === 'full') return;
  if (isSequence()) {
    sizeSequence();
    const row=sequence.model.byEvent.get(selected);
    if (row && (sequence.state==='static' || row.index<=sequence.step)) revealSequence(selected);
    return;
  }
  stopZoom();
  const canvas = $('canvas');
  if (!canvas.clientWidth || !canvas.clientHeight) return;
  fitActive = true;
  const top = -panY/scale, n = positions.get(selected), visible=readingWindow();
  scale = Math.max(minReadingScale,Math.min(1,(canvas.clientWidth-52)/graphWidth,(visible.bottom-visible.top-32)/graphHeight));
  panX = n ? canvas.clientWidth/2-(n.x+n.w/2)*scale : 24;
  panY = n ? (visible.top+visible.bottom)/2-(n.y+n.h/2)*scale : Math.min(22,-top*scale);
  updateTransform();
}
function centerGraph(x, y) {
  stopZoom();
  fitActive = false;
  panX = $('canvas').clientWidth/2 - x*scale;
  panY = $('canvas').clientHeight/2 - y*scale;
  updateTransform();
}
function readingWindow() {
  const canvas=$('canvas'), rect=canvas.getBoundingClientRect();
  const top=Math.max(0,$('event-toolbar').getBoundingClientRect().bottom-rect.top);
  const bottom=Math.min(canvas.clientHeight,innerHeight-document.querySelector('.page-note').offsetHeight-6-rect.top);
  return bottom-top>=40 ? {top,bottom} : {top:0,bottom:canvas.clientHeight};
}
function locateNode(id = selected, size = Math.max(scale, 1)) {
  if (isSequence()) { revealSequence(id); return; }
  const n = positions.get(id);
  if (!n) return;
  stopZoom(); fitActive=false; scale=size;
  const canvas=$('canvas'), visible=readingWindow();
  const middle=(visible.top+visible.bottom)/2;
  panX=canvas.clientWidth/2-(n.x+n.w/2)*scale;
  panY=middle-(n.y+n.h/2)*scale;
  updateTransform();
}
function readingSize() {
  const canvas = $('canvas'), x = (canvas.clientWidth/2-panX)/scale, y = (canvas.clientHeight/2-panY)/scale;
  if (positions.has(selected)) locateNode(selected, 1);
  else { scale = 1; centerGraph(x, y); }
}
function cameraPosition() {
  return {scale,panX,panY,fitActive,selected,range:diagramRange,owner:$('context').value,relation:$('relations').value,
    sequence:isSequence()?sequenceCamera():null};
}
function restoreCamera(camera) {
  stopZoom();
  if (isSequence()) { restoreSequenceCamera(camera.sequence); return; }
  if (camera.fitActive) { fitGraph(); return; }
  ({scale, panX, panY, fitActive} = camera);
  updateTransform();
}
function setActive() {
  const list = view === 'full', flow = view === 'flow';
  document.body.classList.toggle('diagram-reading',view==='diagram');
  document.body.classList.toggle('flow-reading',flow);
  $('flow-panel').hidden = !flow;
  $('event-toolbar').querySelector('.filters').hidden = flow;
  $('diagram-panel').dataset.mode = view;
  $('timeline-panel').hidden = !list;
  $('diagram-panel').hidden = list || flow;
  $('event-state').hidden = !list;
  if (list) $('clear-filters').hidden=false;
  $('locate').hidden = list;
  $('graph-more').open = false;
  $('search-results').replaceChildren();
  for (const button of document.querySelectorAll('[data-view]')) {
    button.classList.toggle('active', button.dataset.view === view);
    button.setAttribute('aria-pressed', String(button.dataset.view === view));
  }
}
function rememberLocation() {
  const params = new URLSearchParams();
  if (view !== 'flow' && E.has(selected)) params.set('event', selected);
  if (view !== 'full') params.set('view', view);
  if (view === 'flow') params.set('t', String(flowTime));
  if (view === 'diagram' && diagramRange !== 'sequence') params.set('range', diagramRange);
  const url = new URL(legacyFlow ? $('nav-graph').href : location.href);
  url.hash = params.toString();
  try { history.replaceState(null, '', url); } catch { /* Some offline file viewers disallow history changes. */ }
}
function revealRange(id) {
  if (view !== 'diagram' || diagramRange !== 'request') return false;
  const path = requestPath();
  if (path && (!id || path.ids.has(id))) return false;
  diagramRange = 'all';
  return true;
}
function needsReflow() {
  return view!=='full' && !isSequence() && layoutWidth!==$('canvas').clientWidth;
}
function startReading(id) {
  fitActive = false; scale = 1; panX = 24; panY = 22;
  paint();
  if (isSequence()) { if (id) revealSequence(id); else $('seq-scroll').scrollTop=0; return; }
  if (id && positions.has(id)) {
    const rect=graphNodeElement(id).getBoundingClientRect(), canvas=$('canvas').getBoundingClientRect();
    const top=Math.max(canvas.top,$('event-toolbar').getBoundingClientRect().bottom);
    const bottom=Math.min(canvas.bottom,innerHeight-document.querySelector('.page-note').offsetHeight);
    if (rect.top<top || rect.bottom>bottom || rect.left<canvas.left || rect.right>canvas.right) locateNode(id,1);
  }
  else if (view==='diagram' && diagramRange==='all') {
    const anchor=positions.get(memberGroup.get(requestPath()?.request.proposal.event_id));
    if (anchor) { panY=50-anchor.y; updateTransform(); }
  }
}
function chooseRange(next) {
  if (view !== 'diagram' || next === diagramRange || (next === 'request' && !requestPath())) return;
  stopZoom();
  if (isSequence()) stopSequence(true);
  if (next==='sequence') { edgeSelection=null; readerOrigin=null; hideDrawer(); }
  diagramRange = next;
  diagramCamera = null; drawerCamera = null;
  if (next === 'request' && selected && !requestPath().ids.has(selected)) {
    selected = requestPath().request.proposal.event_id;
    if (!$('graph-detail').hidden) showDrawer(selected);
  }
  startReading(selected);
  rememberLocation();
}
function setView(next) {
  if (D.v14 && next==='flow' && !events.some(e=>e.type==='tool_proposal')) {
    location.assign(replayURL().href);
    return;
  }
  if (view==='flow' && next!==view) flowPlayer.pause();
  stopZoom();
  if (isSequence()) stopSequence(true);
  if (view==='diagram' && next!==view) diagramCamera=cameraPosition();
  view=next; drawerCamera=null; edgeSelection=null; readerOrigin=null;
  if (!E.has(selected)) selected=null;
  revealRange(selected);
  if (view==='diagram' && diagramRange==='all' && selected) expanded.add(memberGroup.get(selected));
  hideDrawer(); setActive();
  if (view==='full') renderTimeline();
  else if (view==='flow') {
    flowPlayer ??= mountReplay({
      panel:$('flow-panel'), params:initialView==='flow'?initialGraph:new URLSearchParams(),
      onTime(seconds) { flowTime=seconds; rememberLocation(); }
    });
  } else {
    startReading(selected);
    if (view==='diagram' && diagramCamera?.owner===$('context').value && diagramCamera.range===diagramRange && diagramCamera.selected===selected)
      restoreCamera(diagramCamera);
  }
  rememberLocation();
}
function toggleGroup(id) {
  const n=positions.get(id);
  if (!n) return;
  stopZoom(); fitActive=false;
  const screenY=panY+n.y*scale;
  if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
  hideDrawer(); drawerCamera=null; readerOrigin=null; edgeSelection=null; selected=id;
  paint(); panY=screenY-positions.get(id).y*scale; updateTransform();
  graphNodeElement(id)?.focus({preventScroll:true}); rememberLocation();
}
function rememberGraphReader(trigger) {
  if ($('graph-detail').hidden && !drawerCamera) {
    if (isSequence()) stopSequence();
    drawerCamera={...cameraPosition(),expanded:new Set(expanded),moreOpen:$('graph-more').open};
    rememberReader(trigger);
  }
}
function selectNode(id) {
  const n=positions.get(id);
  if (!n) return;
  if (n.group) { toggleGroup(id); return; }
  jumpTo(id,graphNodeElement(id));
}
function showEdges(records,title,edge,trigger) {
  rememberGraphReader(trigger);
  edgeSelection={records,edge};
  const drawer=$('graph-detail');
  drawer.hidden=false; delete drawer.dataset.selection;
  drawer.innerHTML='<div class="drawer-top"><h2>原始关系</h2><button id="close-detail" class="close-btn" aria-label="关闭详情">×</button></div>'+
    '<h3 class="drawer-title">'+esc(title)+'</h3><p class="detail-meta">'+records.length+' 条原始边，按来源到目标排列</p>'+
    '<ol class="raw-relations">'+records.map((r,i)=>'<li><strong>'+esc(describeEdge(r))+'</strong><div>'+
      relatedButton(E.get(r.from),actorName(E.get(r.from))+' '+graphAction(E.get(r.from)))+'<span aria-label="指向"> → </span>'+
      relatedButton(E.get(r.to),actorName(E.get(r.to))+' '+graphAction(E.get(r.to)))+
      '</div><details data-raw-edge="'+i+'"><summary>原始边与端点 ID</summary><pre></pre></details></li>').join('')+'</ol>';
  drawer.scrollTop=0; document.body.classList.add('detail-open'); syncDrawerSize();
  if (isSequence()) markSequenceSelection();
  else if (needsReflow()) paint(); else markGraphSelection();
  $('close-detail').focus({preventScroll:true});
}
function inspectEdges(trigger) {
  const list=trigger.dataset.edges.split(',').map(Number).map(i=>displayEdges[i]).filter(Boolean);
  if (!list.length) return;
  const e=list[0], records=list.flatMap(edge=>edge.original || [edge]);
  showEdges(records,list.length===1?edgeLabel(e):'这两个端点之间的关系',
    {from:e.from,to:e.to,label:edgeLabel(e)},trigger);
}
let rawEventBlocks;
function rawEventText(event) {
  // _graph_data_script separates original records with JSON whitespace.
  // Formatting an already-parsed number can change the event's nanoseconds.
  rawEventBlocks ??= $('data').textContent.split('\n\n');
  const index=D.events.indexOf(event);
  if (index>=0 && rawEventBlocks.length===D.events.length+2) return rawEventBlocks[index+1].replace(/,$/,'');
  return JSON.stringify(event,null,2);
}
function showDrawer(id) {
  const drawer=$('graph-detail'), event=E.get(id);
  if (!event) return;
  drawer.hidden=false;
  drawer.innerHTML=eventDrawer(event);
  if (view==='full') updateDrawerSteps();
  const traceLink=document.createElement('button');
  traceLink.type='button'; traceLink.className='trace-link';
  traceLink.textContent='在完整关系图定位';
  traceLink.addEventListener('click',()=>{
    diagramRange='all';
    diagramCamera=null;
    setView('diagram');
    $('canvas').scrollIntoView({block:'nearest',behavior:'instant'});
    locateNode(id,1);
    graphNodeElement(id)?.focus({preventScroll:true});
  });
  drawer.querySelector('.drawer-title').after(traceLink);
  const raw=$('raw-event');
  raw.addEventListener('toggle',()=>{
    if (raw.open && !raw.querySelector('pre').textContent) raw.querySelector('pre').textContent=rawEventText(event);
  });
  drawer.dataset.selection=id; drawer.scrollTop=0;
  document.body.classList.add('detail-open'); syncDrawerSize();
}
function updateDrawerSteps() {
  const drawer=$('graph-detail');
  const index=matchingEvents.indexOf(E.get(selected)), total=matchingEvents.length;
  drawer.querySelector('.drawer-steps')?.remove();
  if (index<0 || total<2) return;
  drawer.querySelector('.drawer-top h2').insertAdjacentHTML('afterend',
    '<div class="drawer-steps" role="group" aria-label="按筛选顺序浏览事件">'+
    '<button type="button" data-step="-1" aria-label="上一事件" title="上一事件"'+(!index?' disabled':'')+'>'+graphIcon('prev')+'</button>'+
    '<span>'+(index+1)+' / '+total+'</span>'+
    '<button type="button" data-step="1" aria-label="下一事件" title="下一事件"'+(index===total-1?' disabled':'')+'>'+graphIcon('next')+'</button></div>');
}
function syncDrawerSize() {
  const narrow = window.matchMedia('(max-width: 850px)').matches && !$('graph-detail').hidden;
  $('graph-detail').setAttribute('aria-modal', String(narrow));
  $('drawer-scrim').hidden = !narrow;
}
function hideDrawer() {
  $('graph-detail').hidden = true;
  delete $('graph-detail').dataset.selection;
  $('drawer-scrim').hidden = true;
  document.body.classList.remove('detail-open');
}
function closeDrawer() {
  stopZoom();
  hideDrawer(); edgeSelection=null;
  if (view==='full') { selected=null; markTimelineSelection(); }
  else if (drawerCamera) {
    const c=drawerCamera;
    diagramRange=c.range; selected=c.selected; $('context').value=c.owner; $('relations').value=c.relation;
    expanded=new Set(c.expanded);
    paint(); restoreCamera(c); $('graph-more').open=c.moreOpen;
  } else {
    paint();
    if (fitActive) fitGraph(); else updateTransform();
  }
  drawerCamera=null; restoreReader(); rememberLocation();
}
function jumpTo(id,trigger=document.activeElement) {
  if (!E.has(id)) { toast('未找到原始事件'); return; }
  if (view==='full' || view==='flow') { selectTimelineEvent(id,trigger,true); return; }
  rememberGraphReader(trigger); edgeSelection=null; selected=id;
  if ($('context').value && ctx(E.get(id)).key!==$('context').value) $('context').value='';
  revealRange(id);
  if (view==='diagram' && diagramRange==='all') expanded.add(memberGroup.get(id));
  $('search-results').replaceChildren(); $('graph-more').open=false;
  showDrawer(id); paint(); locateNode(id,Math.max(1,scale));
  rememberLocation(); $('close-detail').focus({preventScroll:true});
}
function reset() {
  clearTimelineFilters();
  setAllRepeats(true);
  expanded.clear();
  selected = null;
  readerOrigin = null;
  $('relations').value = CONFIG.observed ? 'observation' : 'all';
  setView('full');
  diagramRange = 'sequence';
  diagramCamera = null;
}
let searchMatches = [];
function graphFilterState() {
  const active=Boolean($('graph-search').value.trim() || $('context').value || $('relations').value!=='all');
  $('clear-filters').hidden=!active;
  $('clear-filters').disabled=!active;
}
function filterTimeline() {
  // A sticky filter can be edited hundreds of rows down the timeline.
  // Reframe the first matching row without scrolling away the case intro
  // when it is already on screen.
  const toolbar=$('event-toolbar');
  const above=$('timeline-panel').getBoundingClientRect().top < toolbar.getBoundingClientRect().bottom-1;
  renderTimeline();
  if (above) window.scrollBy({top:$('timeline-panel').getBoundingClientRect().top-toolbar.offsetHeight,behavior:'instant'});
}
function search() {
  if (view === 'full') { filterTimeline(); return; }
  graphFilterState();
  const query = $('graph-search').value.trim().toLowerCase();
  searchMatches = query ? visibleEvents().filter(e => matchesTimelineSearch(e, query)) : [];
  const results = $('search-results');
  results.replaceChildren();
  if (!query) return;
  if (!searchMatches.length) { results.innerHTML='<p>没有匹配的记录</p>'; return; }
  appendGraphMatches(0);
  results.scrollTop=0;
}
function appendGraphMatches(from) {
  const results = $('search-results'), end = Math.min(from+20,searchMatches.length);
  const more = results.querySelector('[data-more]');
  more?.remove();
  results.insertAdjacentHTML('beforeend',searchMatches.slice(from,end).map(e =>
    '<button data-search-event="' + esc(e.event_id) + '">' + esc(timelineAction(e)) +
    '<small>' + esc(actorName(e)) + ' · ' + esc(originalNumber(e)) + ' · ' + esc(statusOf(e)[1]) + '</small></button>').join('')+
    (end<searchMatches.length ? '<button data-more="'+end+'">更多匹配 · 已显示 '+end+' / '+searchMatches.length+'</button>' : ''));
  if (more) results.children[from]?.focus();
}

function stopZoom() {
  if (zoomFrame) cancelAnimationFrame(zoomFrame);
  zoomFrame = 0;
}
function zoom(factor, x = $('canvas').clientWidth/2, y = $('canvas').clientHeight/2) {
  const next = clamp((zoomFrame ? zoomTarget : scale)*factor, minReadingScale, 2);
  const startScale = scale, worldX = (x-panX)/scale, worldY = (y-panY)/scale;
  stopZoom();
  zoomTarget = next;
  fitActive = false;
  const setScale = value => {
    scale = value; panX = x - worldX*scale; panY = y - worldY*scale;
    updateTransform();
  };
  if (reduceMotion()) { setScale(next); return; }
  const start = performance.now();
  function step(now) {
    const t = Math.min(1, (now-start)/140);
    setScale(next + (startScale-next)*(1-t)**3);
    zoomFrame = t < 1 ? requestAnimationFrame(step) : 0;
  }
  zoomFrame = requestAnimationFrame(step);
}
$('graph-search').addEventListener('input', search);
$('graph-search').addEventListener('click', () => {
  if (view !== 'full' && $('graph-search').value.trim()) search();
});
$('graph-search').addEventListener('keydown', event => {
  if (event.isComposing) return;
  if (view!=='full' && (event.key==='Enter' || event.key==='ArrowDown') && !$('search-results').childElementCount) search();
  const matches = view === 'full' ? matchingEvents : searchMatches;
  if (event.key === 'Enter' && matches.length && $('graph-search').value.trim()) {
    event.preventDefault(); jumpTo(matches[0].event_id);
  }
  if (event.key === 'ArrowDown' && $('search-results').firstElementChild?.matches('button')) {
    event.preventDefault(); $('search-results').firstElementChild.focus();
  }
  if (event.key === 'Escape' && $('search-results').childElementCount) {
    event.preventDefault(); event.stopPropagation(); $('search-results').replaceChildren();
  }
});
$('search-results').addEventListener('keydown', event => {
  const item = event.target.closest('button');
  if (!item) return;
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    (event.key === 'ArrowDown' ? item.nextElementSibling || item : item.previousElementSibling || $('graph-search')).focus();
  }
  if (event.key === 'Escape') {
    event.stopPropagation(); $('search-results').replaceChildren(); $('graph-search').focus();
  }
});
document.addEventListener('keydown', event => {
  if (isReplay || view==='flow') return;
  if (event.isComposing || event.altKey || event.shiftKey || !(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k') return;
  if (!$('graph-detail').hidden && $('graph-detail').getAttribute('aria-modal') === 'true') return;
  event.preventDefault();
  $('graph-search').focus(); $('graph-search').select();
  if (view !== 'full') search();
});
$('search-results').addEventListener('click', event => {
  const match = event.target.closest('[data-search-event]');
  if (match) jumpTo(match.dataset.searchEvent, $('graph-search'));
  const more = event.target.closest('[data-more]');
  if (more) appendGraphMatches(Number(more.dataset.more));
});
document.querySelectorAll('[data-view]').forEach(b => b.addEventListener('click', () => {
  if (b.dataset.view==='diagram' && view!=='diagram') { diagramRange='sequence'; diagramCamera=null; }
  setView(b.dataset.view);
  const toolbar=$('event-toolbar');
  if (toolbar.getBoundingClientRect().bottom>innerHeight*.5) {
    toolbar.scrollIntoView({block:'start',behavior:reduceMotion()?'instant':'smooth'});
  }
}));
$('diagram-range').addEventListener('click', event => {
  const control = event.target.closest('button[data-range]');
  if (control) chooseRange(control.dataset.range);
});
function seekToRecord(trigger) {
  const event = timeline.ordered[Number($('record-position').value)-1];
  if (event) jumpTo(event.event_id, trigger);
}
const seekInput = $('record-position');
seekInput.addEventListener('input', () => seekLabel());
seekInput.addEventListener('click', () => seekToRecord(seekInput));
seekInput.addEventListener('keydown', event => {
  if (event.key === 'Enter' && !event.isComposing) { event.preventDefault(); seekToRecord(seekInput); }
});
$('seek-go').addEventListener('click', event => seekToRecord(event.currentTarget));
$('context').addEventListener('change', () => {
  selected = null; edgeSelection = null; readerOrigin = null; drawerCamera = null; diagramCamera = null; hideDrawer();
  if (view === 'full') filterTimeline();
  else {
    startReading();
    seekLabel((requestPath()?.request.proposal || visibleEvents()[0])?.event_id);
    rememberLocation();
    search();
  }
});
$('event-state').addEventListener('change', filterTimeline);
$('fold-all').addEventListener('click', () => {
  setAllRepeats($('fold-all').getAttribute('aria-expanded') !== 'true');
  renderTimeline();
});
$('clear-filters').addEventListener('click', () => {
  clearTimelineFilters();
  if (view==='full') filterTimeline();
  else {
    $('relations').value='all'; drawerCamera=null; readerOrigin=null; edgeSelection=null; hideDrawer();
    startReading(selected); rememberLocation();
  }
  $('graph-search').focus({preventScroll:true});
});
$('timeline-list').addEventListener('click', event => {
  const fold = event.target.closest('[data-fold]');
  if (fold) {
    const id = fold.dataset.fold;
    if (openTimelineGroups.has(id)) openTimelineGroups.delete(id); else openTimelineGroups.add(id);
    renderTimeline();
    $('timeline-list').querySelector('[data-fold="' + CSS.escape(id) + '"]')?.focus({preventScroll:true});
    return;
  }
  const row = event.target.closest('[data-row]');
  if (row) selectTimelineEvent(row.dataset.row, row, false);
});
$('timeline-list').addEventListener('keydown',event => {
  if (event.altKey || event.ctrlKey || event.metaKey || !['ArrowUp','ArrowDown'].includes(event.key)) return;
  const item = event.target.closest('li');
  if (!item) return;
  event.preventDefault();
  const next = event.key === 'ArrowUp' ? item.previousElementSibling : item.nextElementSibling;
  next?.querySelector('button')?.focus();
});
$('timeline-list').addEventListener('focusin',event => {
  const row=event.target.closest('[data-row]');
  if (row && row.matches(':focus-visible')) previewTimelineEvent(matchingEvents.indexOf(E.get(row.dataset.row)));
});
$('task-background').addEventListener('click', event => {
  const citation = event.target.closest('button[data-bg-event]');
  if (citation) openBackgroundOriginal(citation);
});
$('story-steps').addEventListener('click', event => {
  const step = event.target.closest('[data-timeline-jump]');
  if (!step) return;
  const e=E.get(step.dataset.timelineJump);
  if (handoffChild(e)) {
    if (view!=='overview') setView('overview');
    hideDrawer(); drawerCamera=null; readerOrigin=null; edgeSelection=null;
    $('context').value='';
    const pairs=[...milestones.transfers.values()].filter(edge=>edge.from===e.event_id || edge.to===e.event_id);
    if (pairs.some(edge=>!activeEdges().includes(edge))) $('relations').value='all';
    selected=e.event_id; startReading(selected); rememberLocation();
    graphNodeElement(selected)?.focus({preventScroll:true}); return;
  }
  jumpTo(e.event_id,step);
});
$('relations').addEventListener('change',()=>{paint();const mode=$('relations').value;if(mode==='observation'&&!observationEdges.length)toast('此运行没有宿主观察关系记录');if(mode==='bridge'&&!causalEdges.some(e=>e.kind==='bridge'))toast('此运行没有跨上下文关系记录')});
$('reset').addEventListener('click',reset);$('fit').addEventListener('click',fitGraph);
$('read-size').addEventListener('click',readingSize);
$('locate').addEventListener('click', () => {
  if (selected) locateNode(selected);
  else if (requestPath()) jumpTo(requestPath().request.proposal.event_id, $('locate'));
});
$('zoom-in').addEventListener('click',()=>zoom(1.15));$('zoom-out').addEventListener('click',()=>zoom(1/1.15));
const canvas=$('canvas');
canvas.addEventListener('scroll',()=>{panX=originX-canvas.scrollLeft;panY=originY-canvas.scrollTop;updateGraphNavigation()},{passive:true});
canvas.addEventListener('wheel',event=>{if(!event.ctrlKey){stopZoom();return}event.preventDefault();const rect=canvas.getBoundingClientRect();zoom(event.deltaY<0?1.12:1/1.12,event.clientX-rect.left,event.clientY-rect.top)},{passive:false});
let drag=null;
canvas.addEventListener('pointerdown',event=>{if(event.button!==0||event.pointerType==='touch'||event.target.closest('.g-node,[data-edges],button'))return;stopZoom();drag={x:event.clientX,y:event.clientY,px:panX,py:panY};canvas.setPointerCapture(event.pointerId);canvas.classList.add('panning')});
canvas.addEventListener('pointermove',event=>{if(!drag)return;panX=drag.px+event.clientX-drag.x;panY=drag.py+event.clientY-drag.y;updateTransform()});
canvas.addEventListener('pointerup',()=>{drag=null;canvas.classList.remove('panning')});
canvas.addEventListener('pointercancel',()=>{drag=null;canvas.classList.remove('panning')});
const mapButton = $('graph-map'), mapSvg = mapButton.querySelector('svg');
function moveFromMap(event) {
  const rect = mapSvg.getBoundingClientRect();
  centerGraph(clamp((event.clientX-rect.left)/rect.width, 0, 1)*graphWidth,
    clamp((event.clientY-rect.top)/rect.height, 0, 1)*graphHeight);
}
mapButton.addEventListener('pointerdown', event => {
  if (event.button !== 0 || !mapSvg.contains(event.target)) return;
  mapButton.setPointerCapture(event.pointerId); moveFromMap(event);
});
mapButton.addEventListener('pointermove', event => {
  if (mapButton.hasPointerCapture(event.pointerId)) moveFromMap(event);
});
mapButton.addEventListener('click', event => {
  if (!event.detail || event.target.closest('span')) {
    const id = selected || requestPath()?.request.proposal.event_id;
    if (positions.has(id)) locateNode(id); else fitGraph();
  }
});
mapButton.addEventListener('keydown', event => {
  const directions = {ArrowLeft:[-1,0], ArrowRight:[1,0], ArrowUp:[0,-1], ArrowDown:[0,1]};
  const direction = directions[event.key];
  if (!direction) return;
  event.preventDefault();
  centerGraph((canvas.clientWidth*(.5 + direction[0]*.7)-panX)/scale,
    (canvas.clientHeight*(.5 + direction[1]*.7)-panY)/scale);
});
function activateGraphItem(event) {
  const node=event.target.closest('[data-id]'), edge=event.target.closest('[data-edges]');
  if (node) selectNode(node.dataset.id); else if (edge) inspectEdges(edge);
}
$('world').addEventListener('click',activateGraphItem);
function edgeHint(event) {
  const trigger=event.target.closest('[data-edges]'), tip=$('edge-tip');
  if (!trigger) { tip.hidden=true; return; }
  const list=trigger.dataset.edges.split(',').map(i=>displayEdges[Number(i)]).filter(Boolean);
  if (!list.length) return;
  const edge=list[0], rect=trigger.getBoundingClientRect();
  tip.textContent=list.map(edgeLabel).join(' · ')+'　'+projectedName(edge.from)+' → '+projectedName(edge.to);
  tip.hidden=false;
  tip.style.left=clamp((event.clientX || rect.left)+10,4,innerWidth-tip.offsetWidth-6)+'px';
  tip.style.top=clamp((event.clientY || rect.top)+14,4,innerHeight-tip.offsetHeight-6)+'px';
}
$('world').addEventListener('pointerover',edgeHint);
$('world').addEventListener('focusin',edgeHint);
for (const type of ['pointerleave','focusout']) $('world').addEventListener(type,()=>{ $('edge-tip').hidden=true; });
$('world').addEventListener('keydown',event=>{
  if (event.key==='Enter'||event.key===' ') { event.preventDefault(); activateGraphItem(event); }
});
$('edge-key').addEventListener('click',activateGraphItem);
$('edge-register').addEventListener('click',event=>showEdges(scopedEdges,'当前范围的原始关系',null,event.currentTarget));
$('request-links').addEventListener('click',event=>{const b=event.target.closest('[data-related]');if(b)jumpTo(b.dataset.related,b);});
$('graph-detail').addEventListener('toggle',event=>{
  const el=event.target;
  if (el.open && el.hasAttribute('data-raw-edge')) {
    const edge=edgeSelection?.records[Number(el.dataset.rawEdge)];
    if(edge)el.querySelector('pre').textContent=JSON.stringify(edge.raw,null,2);
  }
},true);
$('graph-detail').addEventListener('click',event=>{
  if(event.target.closest('#close-detail')){closeDrawer();return}
  const step=event.target.closest('[data-step]');
  if (step && view==='full') {
    const next=matchingEvents[matchingEvents.indexOf(E.get(selected))+Number(step.dataset.step)];
    if (next) selectTimelineEvent(next.event_id,step,true);
    return;
  }
  const related=event.target.closest('[data-related]');if(related){jumpTo(related.dataset.related);return}
  if(event.target.closest('#jump-raw')){const raw=$('raw-event');raw.open=true;raw.querySelector('summary').focus();raw.scrollIntoView({block:'nearest'});}
});
$('drawer-scrim').addEventListener('click', closeDrawer);
document.addEventListener('click',e=>{
  if (!e.target.closest('#graph-more')) $('graph-more').open=false;
  if (!e.target.closest('.search-wrap,[data-more]')) $('search-results').replaceChildren();
});
document.addEventListener('keydown', event => {
  if (event.key==='Escape' && $('graph-more').open) { $('graph-more').open=false; $('graph-more').querySelector('summary').focus(); return; }
  const drawer = $('graph-detail');
  if (drawer.hidden) return;
  if (event.key === 'Escape') { event.preventDefault(); closeDrawer(); return; }
  if (event.key !== 'Tab' || drawer.getAttribute('aria-modal') !== 'true') return;
  const focusable = [...drawer.querySelectorAll('button, summary, a[href]')].filter(el => el.getClientRects().length);
  const first = focusable[0], last = focusable.at(-1);
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
  if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
});
$('app').addEventListener('click', event => {
  const link = event.target.closest('[data-event]');
  if (link) { event.preventDefault(); jumpTo(link.dataset.event, link); }
});
window.addEventListener('resize', syncDrawerSize);
const stickyToolbar=$('event-toolbar'), fixedNote=document.querySelector('.page-note');
const pinnedBounds=new ResizeObserver(()=>{
  $('diagram-panel').style.setProperty('--diagram-pinned-height',(stickyToolbar.offsetHeight+fixedNote.offsetHeight)+'px');
  $('timeline-panel').style.setProperty('--timeline-top',(stickyToolbar.offsetHeight+8)+'px');
});
pinnedBounds.observe(stickyToolbar);
pinnedBounds.observe(fixedNote);
new ResizeObserver(() => {
  if (view === 'full' || isSequence() || !canvas.clientWidth) return;
  if (needsReflow()) {
    const oldTop = -panY/scale;
    const anchor = positions.get(selected) || displayNodes.find(n => n.y+n.h >= oldTop);
    const screenY = anchor ? panY + anchor.y*scale : 22;
    paint();
    if (anchor && positions.has(anchor.id)) panY = screenY - positions.get(anchor.id).y*scale;
  }
  if (fitActive) fitGraph(); else updateTransform();
}).observe(canvas);
if (isReplay) {
  document.querySelector('#app > .workspace').hidden=true;
  mountReplay();
} else {
  installEventIndex();
  installSequenceControls();
  renderStory();
  reset();
  buildSeek();
  if (['overview','diagram','flow'].includes(initialView)) {
    if (initialView === 'diagram' && ['all','request'].includes(initialGraph.get('range'))) diagramRange = initialGraph.get('range');
    if (initialView !== 'flow' && E.has(initialGraph.get('event'))) selected = initialGraph.get('event');
    setView(initialView);
  }
  if (initialView !== 'flow' && initialGraph.has('event')) jumpTo(initialGraph.get('event'));
}

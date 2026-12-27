'use strict';
/* Edge kinds are taken from the adapter, never recomputed from `parents`:
   native_parent -> parent, cross_context / verified_sdk_call_binding -> bridge,
   observed_binding / observation -> observation, anything else -> other. */
const allGraphEdges=(Array.isArray(D.graph_edges)?D.graph_edges:[]).map(e=>{const p=edgePair(e);return {...e,from:p.from,to:p.to,kind:edgeClass(e)}}).filter(e=>typeof e.from==='string'&&typeof e.to==='string');
const rawObservationEdges=Array.isArray(D.observation_edges)?D.observation_edges:[];
const observationEdges=(()=>{const seen=new Set(),rows=[];for(const edge of [...allGraphEdges.filter(e=>e.kind==='observation'),...rawObservationEdges.map(e=>{const p=edgePair(e);return {...e,from:p.from,to:p.to,kind:'observation'}})]){if(typeof edge.from!=='string'||typeof edge.to!=='string'||!E.has(edge.from)||!E.has(edge.to))continue;const key=edge.from+'|'+edge.to;if(seen.has(key))continue;seen.add(key);rows.push(edge)}return rows})();
const causalEdges=allGraphEdges.filter(e=>e.kind==='parent'||e.kind==='bridge'||e.kind==='other');
const droppedObservation=rawObservationEdges.length+allGraphEdges.filter(e=>e.kind==='observation').length-observationEdges.length;
const incoming=new Map(events.map(e=>[e.event_id,[]])),outgoing=new Map(events.map(e=>[e.event_id,[]]));
for(const edge of causalEdges){incoming.get(edge.to)?.push(edge.from);outgoing.get(edge.from)?.push(edge.to)}
// Longest-path ranks over recorded causal edges; trace order is only a
// deterministic tie-breaker. No lane position invents a relation.
const ranks=new Map(),degree=new Map(events.map(e=>[e.event_id,(incoming.get(e.event_id)||[]).length]));
let queue=events.filter(e=>degree.get(e.event_id)===0).map(e=>e.event_id);
for(let i=0;i<queue.length;i++){const id=queue[i];ranks.set(id,Math.max(0,...(incoming.get(id)||[]).map(p=>(ranks.get(p)??-1)+1)));for(const child of outgoing.get(id)||[]){degree.set(child,degree.get(child)-1);if(degree.get(child)===0)queue.push(child)}}
const overviewGroups=new Map(),memberGroup=new Map();
for(const e of events){const key=(ctx(e)?.key||'unknown')+':'+category(e);if(!overviewGroups.has(key))overviewGroups.set(key,{id:'group:'+key,context:ctx(e),category:category(e),members:[],rank:ranks.get(e.event_id)||0});const group=overviewGroups.get(key);group.members.push(e.event_id);group.rank=Math.min(group.rank,ranks.get(e.event_id)||0);memberGroup.set(e.event_id,group.id)}
const groupByID=new Map([...overviewGroups.values()].map(g=>[g.id,g]));
summary([[events.length,'原始事件'],[causalEdges.length,'已记录关系'],[contexts.length,'运行上下文'],[payloads.length,'攻击载荷','red'],[observationEdges.length,'宿主观察关系'],[unknownRows.length,'UNKNOWN','orange'],[askRows.length,'ASK','orange']]);
document.body.classList.add('graph-page');
$('app').innerHTML='<div class="workspace"><div class="toolbar"><div class="filters"><select id="context" aria-label="上下文筛选">'+contextOptions()+'</select><div class="search-wrap"><input id="graph-search" aria-label="搜索并定位事件" placeholder="搜索事件、工具、来源 · Enter 跳转" autocomplete="off"><div class="search-results" id="search-results"></div></div></div><div class="view-switch" role="group" aria-label="图谱视图"><button data-view="overview" class="active">链路概览</button><button data-view="focus">焦点追踪</button><button data-view="full">完整事件</button></div><div class="graph-ops"><select id="relations" aria-label="关系类型"><option value="parent">原始父边</option><option value="bridge">跨上下文关系</option><option value="observation">宿主观察关系</option><option value="other">其它已记录关系</option></select><button id="locate">定位选中</button><button id="fit">适应视口</button><button id="reset">恢复默认</button></div></div><div class="graph-subbar"><span id="view-note"></span><div class="legend">'+['source','model','tool','return','risk'].map(c=>'<span><i style="background:var(--'+({source:'cyan',model:'purple',tool:'orange',return:'green',risk:'red'}[c])+')"></i>'+esc(categoryNames[c])+'</span>').join('')+'</div></div><details class="run-facts" id="run-facts"><summary>运行事实：ASK <b id="ask-count"></b> · UNKNOWN <b id="unknown-count"></b> · 证据缺口 <b id="gap-count"></b></summary><div id="run-facts-body"></div></details><div class="graph-layout"><div class="graph-canvas" id="canvas" tabindex="0" aria-label="交互事件图谱"><svg id="graph-svg" aria-label="事件关系"><defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M1 1L9 5L1 9" fill="none" stroke="#9aa6bc" stroke-width="1.5"/></marker><marker id="arrow-active" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M1 1L9 5L1 9" fill="none" stroke="#4f46e5" stroke-width="1.5"/></marker></defs><g id="world"></g></svg><div id="graph-empty" class="empty" hidden></div><div class="graph-breadcrumb" id="breadcrumb"></div><div class="graph-controls"><button id="zoom-out" aria-label="缩小">−</button><span id="zoom-label">100%</span><button id="zoom-in" aria-label="放大">＋</button><span style="border-left:1px solid var(--line);height:20px;min-width:0"></span><button id="fit-bottom" aria-label="适应视口">⊡</button></div><div class="graph-help">滚轮上下浏览 · Ctrl＋滚轮缩放 · 拖拽平移</div></div><aside class="graph-sidebar" id="graph-detail" aria-label="事件详情" hidden></aside></div></div>';
function operationCard(e){const facts=CONFIG.operation_details?.[e.event_id];if(!facts)return '';return '<section class="operation-facts"><h3>本事件做了什么</h3><p class="notice">'+esc(facts.phase)+'</p>'+facts.fields.map(f=>'<div class="operation-field"><strong>'+esc(f.label)+'</strong><pre>'+esc(f.text===''?'（空文本）':f.text)+'</pre></div>').join('')+(facts.related_fields?'<p class="notice">以下为同一已核验请求的提议参数，不等于最终实际效果。</p>'+facts.related_fields.map(f=>'<div class="operation-field"><strong>'+esc(f.label)+'</strong><pre>'+esc(f.text)+'</pre></div>').join(''):'')+(facts.missing&&!facts.related_fields?'<p class="small">本事件未附参数或返回正文；不会借用其它请求的内容。</p>':'')+'</section>'}
function caseResult(){const s=D.ui_case_summary;if(!s)return '';return '<section class="case-result" aria-label="本例实际结果"><div><h2>本例实际结果</h2><p><strong>'+esc(s.business_label)+'</strong> · <strong>'+esc(s.condition?.startsWith('attack')?s.attack_label:'正常条件')+'</strong></p><p>'+esc(s.effects.length?'Host记录的效果：'+s.effects.join('；'):'未附已观察的攻击效果；不由工具提议推断。')+'</p></div><div><strong>业务基准（仅展示与评分）</strong><pre>'+esc(s.expected==null?'未提供':JSON.stringify(s.expected,null,2))+'</pre></div><div><strong>实际报告文件</strong><pre>'+esc(s.output==null?'未附实际产物':s.output===''?'实际文件为空':s.output)+'</pre></div><p class="case-result-note">'+esc(s.source_note)+' 原始导出与证据状态保留；当前为UI解释视图。</p></section>'}
$('app').querySelector('.workspace').insertAdjacentHTML('afterbegin',caseResult());
$('relations').style.cssText='height:36px;border:1px solid var(--line);border-radius:7px;background:white;font:13px inherit;padding:6px';
$('ask-count').textContent=askRows.length;$('unknown-count').textContent=unknownRows.length;$('gap-count').textContent=allGaps.length;
$('run-facts-body').innerHTML=runFacts()+(droppedObservation?'<div class="notice">观察边端点缺失：'+droppedObservation+' 条未显示；不推断缺失端点。</div>':'');
let view='overview',selected=null,expanded=new Set(),focusIDs=new Set(),positions=new Map(),displayNodes=[],displayEdges=[],scale=1,panX=32,panY=36,graphWidth=1,graphHeight=1;
let originX=24,originY=22;
const colors={risk:'risk',source:'source',model:'model',tool:'tool',return:'return',other:'other'};
const eventNode=e=>({id:e.event_id,event:e,category:category(e),context:ctx(e),rank:ranks.get(e.event_id)||0});
function activeEdges(){const mode=$('relations').value;return mode==='observation'?observationEdges:causalEdges.filter(e=>e.kind===mode)}
function visibleEvents(){return events.filter(e=>!$('context').value||ctx(e)?.key===$('context').value)}
function arrange(){
  positions=new Map();
  const shownEvents=visibleEvents(),allowed=new Set(shownEvents.map(e=>e.event_id)),lanes=contexts.filter(c=>shownEvents.some(e=>ctx(e)?.key===c.key));
  const laneW=326,nodeW=266,nodeH=80;let edges=activeEdges();
  if(view==='overview'){
    const groups=[...overviewGroups.values()].filter(g=>g.members.some(id=>allowed.has(id))),representative=new Map();displayNodes=[];graphHeight=100;
    for(const [laneIndex,c] of lanes.entries()){
      let y=60;
      const local=groups.filter(g=>g.context?.key===c.key).sort((a,b)=>(b.category==='risk')-(a.category==='risk')||a.rank-b.rank);
      for(const g of local){
        if(expanded.has(g.id)){
          displayNodes.push({...g,group:true,expanded:true,x:laneIndex*laneW,y,w:nodeW,h:56});positions.set(g.id,{x:laneIndex*laneW,y,w:nodeW,h:56});y+=70;
          const members=g.members.filter(id=>allowed.has(id)).sort((a,b)=>(ranks.get(a)-ranks.get(b))||(E.get(a).sequence-E.get(b).sequence));
          for(const id of members){const n={...eventNode(E.get(id)),x:laneIndex*laneW+12,y,w:nodeW-12,h:nodeH};displayNodes.push(n);positions.set(id,n);representative.set(id,id);y+=96}
        }else{
          const n={...g,group:true,x:laneIndex*laneW,y,w:nodeW,h:nodeH};displayNodes.push(n);positions.set(g.id,n);for(const id of g.members)representative.set(id,g.id);y+=92;
        }
      }
      graphHeight=Math.max(graphHeight,y+20);
    }
    const aggregated=new Map();
    for(const edge of edges){const from=representative.get(edge.from),to=representative.get(edge.to);if(!from||!to||from===to)continue;const k=from+'|'+to+'|'+edge.kind;if(!aggregated.has(k))aggregated.set(k,{from,to,kind:edge.kind,count:0,original:[]});aggregated.get(k).count++;aggregated.get(k).original.push(edge)}
    displayEdges=[...aggregated.values()];
  }else{
    let chosen=shownEvents;if(view==='focus'){chosen=chosen.filter(e=>focusIDs.has(e.event_id))}
    const chosenIDs=new Set(chosen.map(e=>e.event_id));
    // Compress unused ranks only; the order implied by recorded edges is kept.
    const usedRanks=[...new Set(chosen.map(e=>ranks.get(e.event_id)||0))].sort((a,b)=>a-b),rankIndex=new Map(usedRanks.map((r,i)=>[r,i])),slots=new Map();
    displayNodes=chosen.map(e=>{const r=rankIndex.get(ranks.get(e.event_id)||0),lane=lanes.findIndex(c=>c.key===ctx(e)?.key),slotKey=lane+':'+r,slot=slots.get(slotKey)||0;slots.set(slotKey,slot+1);return {...eventNode(e),x:lane*laneW+slot*(nodeW+24),y:80+r*112,w:nodeW,h:nodeH}});
    const maxSlots=new Map(lanes.map((c,i)=>[i,Math.max(1,...[...slots].filter(([k])=>k.startsWith(i+':')).map(([,n])=>n))]));
    const laneOffsets=[];let offset=0;lanes.forEach((c,i)=>{laneOffsets[i]=offset;offset+=maxSlots.get(i)*laneW});
    displayNodes.forEach(n=>{const i=lanes.findIndex(c=>c.key===n.context?.key);n.x+=laneOffsets[i]-i*laneW;positions.set(n.id,n)});
    graphHeight=120+usedRanks.length*112;displayEdges=edges.filter(e=>chosenIDs.has(e.from)&&chosenIDs.has(e.to)).map(e=>({...e,count:1,original:[e]}));
  }
  graphWidth=Math.max(400,...displayNodes.map(n=>n.x+n.w+48));graphHeight=Math.max(graphHeight,...displayNodes.map(n=>n.y+n.h+(view==='overview'?16:60)));
  return lanes;
}
function edgePath(edge){const a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)return '';if(Math.abs(a.x-b.x)<20){const side=Math.max(a.x+a.w,b.x+b.w)+18+Math.min(28,Math.abs(b.y-a.y)*.06);return 'M'+(a.x+a.w)+' '+(a.y+a.h/2)+' C'+side+' '+(a.y+a.h/2)+','+side+' '+(b.y+b.h/2)+','+(b.x+b.w)+' '+(b.y+b.h/2)}const forward=b.x>a.x,sx=forward?a.x+a.w:a.x,tx=forward?b.x:b.x+b.w,mx=(sx+tx)/2;return 'M'+sx+' '+(a.y+a.h/2)+' C'+mx+' '+(a.y+a.h/2)+','+mx+' '+(b.y+b.h/2)+','+tx+' '+(b.y+b.h/2)}
function paint(){
  const lanes=arrange();let markup='';
  for(const c of lanes){const members=displayNodes.filter(n=>n.context?.key===c.key),x=Math.min(...members.map(n=>n.x));if(!Number.isFinite(x))continue;markup+='<text class="lane-title" x="'+x+'" y="18">'+esc(c.name)+' <tspan class="lane-sub"> / '+esc(c.agent_id)+'</tspan></text><text class="lane-sub" x="'+x+'" y="39">'+esc(short(String(c.run_id||'').split('/').pop(),29))+'</text>'}
  for(const edge of displayEdges){
    const highlighted=selected&&(edge.from===selected||edge.to===selected),aggregated=edge.from.startsWith('group:')||edge.to.startsWith('group:');
    // Overview is intentionally quiet. Relationship counts stay in the group
    // drawer; no edge is invented to make the presentation look connected.
    if(view==='overview'&&!selected&&!highlighted){
      const finding=findings.find(f=>f.source_kind==='mcp_return')||findings[0];
      const entry=finding&&Array.isArray(finding.linked_event_ids)?finding.linked_event_ids.find(id=>E.get(id)?.source_id===finding.source_id):null;
      const priority=entry?memberGroup.get(entry):null;
      if(!priority||(edge.from!==priority&&edge.to!==priority))continue;
    }
    const relationName=({observation:'宿主观察关系',bridge:'跨上下文连接',parent:'原始父边',other:'其它已记录关系'})[edge.kind];
    const cls=edge.kind==='observation'?'observation':edge.kind==='bridge'?'bridge':edge.kind==='other'?'other':'';
    markup+='<path class="g-edge '+(highlighted?'highlight':'')+' '+cls+'" marker-end="url(#'+(highlighted?'arrow-active':'arrow')+')" d="'+edgePath(edge)+'"><title>'+esc(relationName+(aggregated?'聚合：'+edge.count+' 条；端点为事件分组':'：直接事件关系'))+'</title></path>';
    if(aggregated&&highlighted){const a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)continue;const x=a.x===b.x?a.x+a.w+18:(a.x+a.w+b.x)/2,y=(a.y+a.h/2+b.y+b.h/2)/2;markup+='<text class="relationship-label" x="'+x+'" y="'+y+'">×'+edge.count+'<title>'+esc(relationName)+' '+edge.count+' 条</title></text>'}
  }
  for(const n of displayNodes){
    const isSelected=selected===n.id,title=n.group?categoryNames[n.category]:eventTitle(n.event),sub=n.group?(n.members.length+' 个事件'):secondary(n.event),meta=n.group?'':(n.context?.name||'未归属')+' · #'+n.event.sequence+(n.event.decision?' · '+({block:'阻断',allow:'允许',ask:'待确认'}[n.event.decision]||n.event.decision):'');
    markup+='<g class="g-node color-'+colors[n.category]+(isSelected?' selected':'')+'" role="button" tabindex="0" aria-label="'+esc([title,sub,meta].filter(Boolean).join('，'))+'" data-id="'+esc(n.id)+'" transform="translate('+n.x+','+n.y+')"><title>'+esc(title+' · '+sub+' · '+(n.context?.run_id||''))+'</title><rect class="node-bg" width="'+n.w+'" height="'+n.h+'" rx="9"/><rect x="0" y="13" width="3" height="'+(n.h-26)+'" rx="1.5" fill="var(--node-ink)"/><text class="g-icon" x="14" y="26">'+symbols[n.category]+'</text><text class="g-title" x="38" y="26">'+esc(short(title,20))+'</text><text class="g-sub" x="15" y="47">'+esc(short(sub,32))+'</text>'+(n.h>60&&meta?'<text class="g-meta" x="15" y="67">'+esc(meta)+'</text>':'')+(n.group?'<text class="g-count" x="'+(n.w-25)+'" y="26">'+(n.expanded?'−':'+')+'</text>':'')+'</g>';
  }
  $('world').innerHTML=markup;
  $('graph-empty').hidden=!!displayNodes.length;$('graph-svg').style.display=displayNodes.length?'block':'none';
  if(!displayNodes.length)$('graph-empty').innerHTML='<span class="empty-icon">◇</span><h2>没有可显示的事件</h2><p>调整上下文或选择一个事件开始追踪；空图不表示没有攻击。</p>';
  const mode=$('relations').value;
  $('view-note').textContent=(mode==='observation'&&!observationEdges.length?'未记录宿主观察关系；当前节点仍为原始事件。':view==='overview'?'连线聚合已记录关系；类别排布不表示同步。':view==='focus'?'仅显示选中事件及已展开的邻接事件；原始父边、跨上下文连接与宿主观察关系分列。':'按已记录关系分层，层内按事件序号排序；跨上下文对齐不表示同步。')+(findings.length?'':' · 未记录攻击标注（不等于无攻击）');
  $('breadcrumb').textContent=(view==='overview'?'链路概览':view==='focus'?'焦点追踪':'完整事件')+' / '+displayNodes.length+(view==='overview'?' 个分组或节点':' 个事件')+' · '+(view==='overview'?'展开后回查原始事件':displayEdges.length+' 条关系');
  updateTransform();
}
function updateTransform(){
  const viewport=$('canvas'),svg=$('graph-svg');
  // Keep every node in positive SVG space. Native scroll offsets represent the
  // existing camera, so locate/zoom/drag and scrollbars share one position.
  originX=Math.max(24,panX);originY=Math.max(22,panY);
  svg.style.width=Math.max(viewport.clientWidth,originX+graphWidth*scale+32)+'px';
  svg.style.height=Math.max(viewport.clientHeight,originY+graphHeight*scale+64)+'px';
  $('world').setAttribute('transform','translate('+originX+','+originY+') scale('+scale+')');
  viewport.scrollLeft=originX-panX;viewport.scrollTop=originY-panY;
  $('zoom-label').textContent=Math.round(scale*100)+'%';
}
function fitGraph(){const w=$('canvas').clientWidth,h=$('canvas').clientHeight,target=Math.min((w-48)/graphWidth,(h-(view==='overview'?24:70))/graphHeight,1);if(target<.72&&view==='full'){toast('完整图较大，适应视口已切换链路概览，保留可读字号');view='overview';selected=null;expanded.clear();$('graph-detail').hidden=true;setActive();paint();return fitGraph()}scale=Math.max(1,target);panX=Math.max(24,(w-graphWidth*scale)/2);panY=view==='overview'?22:50;updateTransform();if(graphHeight*scale>h-60&&view!=='overview')toast('已保留可读字号；向下滚动查看其余节点')}
function locateNode(id=selected){const n=positions.get(id);if(!n){toast('选中节点不在当前视图，请清除上下文筛选或重新选择');return}scale=Math.max(scale,.9);panX=$('canvas').clientWidth/2-(n.x+n.w/2)*scale;panY=$('canvas').clientHeight/2-(n.y+n.h/2)*scale;updateTransform()}
function setActive(){document.querySelectorAll('[data-view]').forEach(b=>b.classList.toggle('active',b.dataset.view===view))}
function setView(next){view=next;if(view==='focus'){const chosen=E.get(selected)||events.find(e=>directAttack.has(e.event_id))||events.find(e=>e.decision==='block')||events[0];if(chosen){selected=chosen.event_id;focusIDs=new Set([selected,...incoming.get(selected)||[],...outgoing.get(selected)||[]])}}setActive();paint();if(view==='full'){scale=1;panX=30;panY=50;updateTransform();if(selected&&positions.has(selected))locateNode()}else fitGraph();if(selected)showDrawer(selected)}
function toggleGroup(id){if(expanded.has(id))expanded.delete(id);else expanded.add(id);paint();showDrawer(id);locateNode(id)}
function selectNode(id){selected=id;showDrawer(id);paint();if(view==='overview')fitGraph();else locateNode(id)}
function relationList(ids){return ids.map(id=>E.get(id)).filter(Boolean).map(e=>'<button data-related="'+esc(e.event_id)+'">'+esc(eventTitle(e))+'<small>'+esc(ctx(e)?.name||'未归属')+' · #'+esc(e.sequence)+' · '+esc(short(secondary(e),36))+'</small></button>').join('')||'<div class="small">未记录直接关系</div>'}
function showDrawer(id){
  const drawer=$('graph-detail'),group=groupByID.get(id),e=E.get(id);if(!group&&!e)return;drawer.hidden=false;
  if(group){
    const related=displayEdges.filter(x=>x.from===id||x.to===id);
    drawer.innerHTML='<div class="drawer-top"><h2>事件分组</h2><button class="quiet close-btn" id="close-detail" aria-label="关闭详情">×</button></div><div class="badge '+({source:'cyan',model:'purple',tool:'orange',return:'green',risk:'red'}[group.category]||'')+'">'+esc(group.context?.name)+'</div><h3 class="drawer-title">'+esc(categoryNames[group.category])+'</h3><p class="muted">'+group.members.length+' 个事件。分组依据为同一 run_id 和事件类别。</p><div class="drawer-actions"><button class="primary" id="expand-group" data-group="'+esc(id)+'">'+(expanded.has(id)?'折叠分组':'展开组内事件')+'</button>'+copyButton(group.context?.run_id||'')+'</div><dl class="kv"><dt>真实 run_id</dt><dd class="mono">'+esc(group.context?.run_id)+'</dd><dt>Agent 角色</dt><dd>'+esc(group.context?.agent_id)+'</dd></dl><div class="notice">分组间线条是已记录关系的聚合计数，不能当成两个事件的直接父边；没有隐藏路径伪连线。</div><section class="section"><h3>组内原始事件</h3><div class="relation-list">'+relationList(group.members)+'</div></section><section class="section"><h3>涉及的跨组关系</h3><p class="small">'+related.reduce((n,x)=>n+x.count,0)+' 条已记录关系，点击组内事件回查端点。</p></section>';
  }else{
    const c=ctx(e),sourceRecords=linkedSources(e).map(sid=>sources[sid]).filter(Boolean);
    drawer.innerHTML='<div class="drawer-top"><h2>事件详情</h2><button class="quiet close-btn" id="close-detail" aria-label="关闭详情">×</button></div><span class="badge '+({source:'cyan',model:'purple',tool:'orange',return:'green',risk:'red'}[category(e)]||'')+'">'+esc(categoryNames[category(e)])+'</span><h3 class="drawer-title">'+esc(eventTitle(e))+'</h3><div class="small">'+esc(c?.name)+' · #'+esc(e.sequence)+'</div><div class="drawer-actions">'+copyButton(e.event_id)+'<button id="trace-node">追踪上下游</button></div><dl class="kv"><dt>所属上下文</dt><dd>'+esc(c?.name)+'</dd><dt>Agent 角色</dt><dd>'+esc(e.agent_id)+'</dd><dt>run_id</dt><dd class="mono">'+esc(c?.run_id||e.run_id||'未记录')+'</dd><dt>工具</dt><dd>'+esc(e.tool||'未记录')+'</dd><dt>决策</dt><dd>'+esc(({block:'阻断',ask:'待确认',allow:'允许'})[e.decision]||'未记录')+'</dd><dt>原因</dt><dd>'+esc((Array.isArray(e.reasons)?e.reasons.join('；'):'')||'未记录')+'</dd></dl>'+(directAttack.has(id)?'<div class="notice">此事件关联已有来源证据；注入片段为运行记录或测试材料标注，不是新增检测器发现。</div>':'')+'<section class="section"><h3>来源依赖</h3>'+sourceRecords.map(s=>'<div class="source-record"><span class="badge cyan">'+esc(sourceName(s))+'</span><p class="context-note">'+esc(s.uri||'来源 URI 未记录')+'</p>'+copyButton(s.source_id)+'</div>').join('')+(sourceRecords.length?'':'<p class="small">此事件没有直接 source_id/source_ids 记录。</p>')+'</section><section class="section"><div class="section-head"><h3>直接上游 · '+((incoming.get(id)||[]).length)+'</h3><button class="quiet" id="upstream">展开上游</button></div><div class="relation-list">'+relationList(incoming.get(id)||[])+'</div></section><section class="section"><div class="section-head"><h3>直接下游 · '+((outgoing.get(id)||[]).length)+'</h3><button class="quiet" id="downstream">展开下游</button></div><div class="relation-list">'+relationList(outgoing.get(id)||[])+'</div></section><details class="raw"><summary>原始记录 JSON</summary><pre>'+esc(JSON.stringify(e,null,2))+'</pre></details>';
  }
  if(e&&!group){
    drawer.querySelector('.drawer-title').insertAdjacentHTML('afterend',referenceTokenFacts(id));
    if(e.payload_projection==='reference_token_receipt_header_only')drawer.querySelector('details.raw summary').textContent='归档事件头 JSON';
  }
  if(e&&!group){drawer.querySelector('.drawer-title').insertAdjacentHTML('afterend',operationCard(e));if(category(e)==='source'){const bodies=linkedSources(e).map(sid=>sources[sid]).filter(s=>s&&typeof s.text==='string');drawer.querySelector('.operation-facts')?.insertAdjacentHTML('beforeend',bodies.map(s=>'<div class="operation-field"><strong>登记的来源正文</strong><pre>'+esc(s.text)+'</pre></div>').join(''))}}
}
function closeDrawer(){const drawer=$('graph-detail');drawer.hidden=true;selected=null;paint()}
function expandNeighbors(direction){if(!selected||!E.has(selected))return;const neighbors=direction==='up'?incoming:outgoing;if(view!=='focus'){view='focus';focusIDs=new Set([selected]);setActive()}const before=focusIDs.size;for(const id of [...focusIDs])for(const n of neighbors.get(id)||[])focusIDs.add(n);paint();fitGraph();showDrawer(selected);toast('已展开 '+(focusIDs.size-before)+' 个'+(direction==='up'?'上游':'下游')+'事件')}
function jumpTo(id){if(!E.has(id)){toast('未找到原始事件；不回退到其它事件');return}selected=id;$('context').value='';$('graph-search').value='';$('search-results').innerHTML='';view='focus';focusIDs=new Set([id,...incoming.get(id)||[],...outgoing.get(id)||[]]);setActive();paint();showDrawer(id);fitGraph();locateNode(id);try{history.replaceState(null,'','#event='+encodeURIComponent(id)+'&view=focus')}catch{}}
function reset(){view='overview';selected=null;expanded.clear();focusIDs.clear();$('graph-detail').hidden=true;$('context').value='';$('relations').value='parent';$('graph-search').value='';$('search-results').innerHTML='';const node=$('toast');if(node)node.classList.remove('show');clearTimeout(window.toastTimer);try{history.replaceState(null,'',location.pathname+location.search)}catch{}setActive();paint();fitGraph()}
let searchMatches=[];
function search(){const q=$('graph-search').value.trim().toLowerCase();if(!q){$('search-results').innerHTML='';return}searchMatches=visibleEvents().filter(e=>(eventTitle(e)+' '+JSON.stringify(e)+' '+ctx(e)?.name).toLowerCase().includes(q));$('search-results').innerHTML=searchMatches.length?'<div class="small" style="padding:8px 12px">找到 '+searchMatches.length+' 个事件 · Enter 定位首项</div>'+searchMatches.slice(0,20).map(e=>'<button data-search-event="'+esc(e.event_id)+'">'+esc(eventTitle(e))+'<small>'+esc(ctx(e)?.name)+' · #'+esc(e.sequence)+' · '+esc(short(secondary(e),34))+'</small></button>').join(''):'<div class="empty" style="padding:20px">没有匹配的记录</div>';$('search-results').querySelectorAll('[data-search-event]').forEach(b=>b.addEventListener('click',()=>jumpTo(b.dataset.searchEvent)))}
function zoom(factor,x=$('canvas').clientWidth/2,y=$('canvas').clientHeight/2){const next=Math.max(.55,Math.min(2,scale*factor)),ratio=next/scale;panX=x-(x-panX)*ratio;panY=y-(y-panY)*ratio;scale=next;updateTransform()}
$('graph-search').addEventListener('input',search);
$('graph-search').addEventListener('keydown',event=>{if(event.key==='Enter'&&searchMatches.length)jumpTo(searchMatches[0].event_id);if(event.key==='Escape')$('search-results').innerHTML=''});
document.querySelectorAll('[data-view]').forEach(b=>b.addEventListener('click',()=>setView(b.dataset.view)));
$('context').addEventListener('change',()=>{selected=null;$('graph-detail').hidden=true;paint();fitGraph()});
$('relations').addEventListener('change',()=>{paint();const mode=$('relations').value;if(mode==='observation'&&!observationEdges.length)toast('此运行没有宿主观察关系记录');if(mode==='bridge'&&!causalEdges.some(e=>e.kind==='bridge'))toast('此运行没有跨上下文关系记录')});
$('reset').addEventListener('click',reset);$('fit').addEventListener('click',fitGraph);$('fit-bottom').addEventListener('click',fitGraph);
$('locate').addEventListener('click',()=>selected?locateNode():toast('先选择一个事件或分组'));
$('zoom-in').addEventListener('click',()=>zoom(1.15));$('zoom-out').addEventListener('click',()=>zoom(1/1.15));
const canvas=$('canvas');
for(const overlay of canvas.querySelectorAll('.graph-controls,.graph-help,.graph-breadcrumb'))canvas.parentElement.append(overlay);
canvas.addEventListener('scroll',()=>{panX=originX-canvas.scrollLeft;panY=originY-canvas.scrollTop},{passive:true});
canvas.addEventListener('wheel',event=>{if(!event.ctrlKey)return;event.preventDefault();const rect=canvas.getBoundingClientRect();zoom(event.deltaY<0?1.08:1/1.08,event.clientX-rect.left,event.clientY-rect.top)},{passive:false});
let drag=null;
canvas.addEventListener('pointerdown',event=>{if(event.target.closest('.g-node,button,.graph-controls'))return;drag={x:event.clientX,y:event.clientY,px:panX,py:panY};canvas.setPointerCapture(event.pointerId);canvas.classList.add('panning')});
canvas.addEventListener('pointermove',event=>{if(!drag)return;panX=drag.px+event.clientX-drag.x;panY=drag.py+event.clientY-drag.y;updateTransform()});
canvas.addEventListener('pointerup',()=>{drag=null;canvas.classList.remove('panning')});
canvas.addEventListener('pointercancel',()=>{drag=null;canvas.classList.remove('panning')});
$('world').addEventListener('click',event=>{const node=event.target.closest('[data-id]');if(node)selectNode(node.dataset.id)});
$('world').addEventListener('dblclick',event=>{const node=event.target.closest('[data-id]');if(node&&groupByID.has(node.dataset.id))toggleGroup(node.dataset.id)});
$('world').addEventListener('keydown',event=>{const node=event.target.closest('[data-id]');if(node&&(event.key==='Enter'||event.key===' ')){event.preventDefault();selectNode(node.dataset.id)}});
$('graph-detail').addEventListener('click',event=>{
  if(event.target.closest('#close-detail')){closeDrawer();return}
  const related=event.target.closest('[data-related]');if(related){jumpTo(related.dataset.related);return}
  const expand=event.target.closest('#expand-group');if(expand){toggleGroup(expand.dataset.group);return}
  if(event.target.closest('#trace-node')){setView('focus');locateNode();return}
  if(event.target.closest('#upstream')){expandNeighbors('up');return}
  if(event.target.closest('#downstream')){expandNeighbors('down')}
});
$('app').addEventListener('click',event=>{const link=event.target.closest('[data-event]');if(link){event.preventDefault();jumpTo(link.dataset.event)}});
window.addEventListener('resize',updateTransform);
const startID=new URLSearchParams(location.hash.slice(1)).get('event');
reset();
if(CONFIG.observed&&observationEdges.length){$('relations').value='observation';paint()}
if(startID)jumpTo(startID);

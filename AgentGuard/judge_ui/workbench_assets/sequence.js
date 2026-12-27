/* A sequence is a partition of the exported, interleaved timeline. The
   per-context sequence numbers are labels only. Edges are never synthesized. */
function sequenceProjection(ordered, edges, key) {
  const rows = [], byEvent = new Map(), index = new Map(ordered.map((e,i) => [e.event_id,i]));
  const cross = new Set(), pairs = new Map(), ends = new Map();
  const pins = new Set(key ? requestWitnesses(key).map(e => e.event_id) : []);
  const consecutive = (a,b) => b && timeline.position.get(b.event_id) === timeline.position.get(a.event_id)+1;
  for (const edge of edges) {
    const a = E.get(edge.from), b = E.get(edge.to);
    if (!index.has(edge.from) || !index.has(edge.to) || ctx(a).key === ctx(b).key) continue;
    cross.add(edge.from); cross.add(edge.to);
    if (!['parent','bridge'].includes(edge.kind) || !milestones.transfers.has(JSON.stringify([edge.from,edge.to])) || !consecutive(a,b)) continue;
    pairs.set(edge.from, edge);
  }
  for (const request of timeline.requests.values()) {
    const facts = requestWitnesses(request).filter(e => !['subagent_start','subagent_return'].includes(e.type));
    ends.set(request.proposal.event_id, Math.max(-1,...facts.map(e => index.get(e.event_id) ?? -1)));
  }
  function boundary(e) {
    return pins.has(e.event_id) || cross.has(e.event_id) ||
      ['subagent_start','subagent_return','file_observation','host_unexecuted_call','tool_target_refusal'].includes(e.type) ||
      (e.type === 'tool_decision' && e.decision !== 'allow') || (e.type === 'tool_return' && e.result?.isError === true);
  }
  for (let i=0; i<ordered.length;) {
    const first = ordered[i], pair = pairs.get(first.event_id);
    let end=i, message=null, proposal=first.type==='tool_proposal'?first:null;
    if (pair && ordered[i+1]?.event_id === pair.to) {
      end=i+1; message=pair;
    } else if (!boundary(first)) {
      const adjacent=next=>consecutive(ordered[end],next) && ctx(next)===ctx(first) && !boundary(next);
      if (!proposal) {
        while (adjacent(ordered[end+1]) && ordered[end+1].type!=='tool_proposal') end++;
        const next=ordered[end+1];
        // Put a contiguous model exchange and the following proposal in one
        // reading step; the individual events keep their own request bindings.
        if (adjacent(next) && next.type==='tool_proposal' && ends.has(next.event_id) &&
            ordered.slice(i,end+1).every(e=>category(e)==='model')) {
          proposal=next; end++;
        }
      }
      if (proposal) {
        const limit=ends.get(proposal.event_id) ?? end;
        while (end<limit && adjacent(ordered[end+1]) && ordered[end+1].type!=='tool_proposal') end++;
      }
    }
    const members=ordered.slice(i,end+1);
    const row={index:rows.length,members,message,proposal,edges:[],messages:[],loops:[]};
    rows.push(row);
    for (const e of members) byEvent.set(e.event_id,row);
    i=end+1;
  }
  const localRelations=new Set(['处置提议','依据决定派发','工具返回','宿主核对返回','记录未派发']);
  for (const edge of edges) {
    const from=byEvent.get(edge.from), to=byEvent.get(edge.to);
    if (!from || !to) continue;
    // The playback must have revealed BOTH endpoints, even for a back-reference.
    const row=rows[Math.max(from.index,to.index)];
    row.edges.push(edge);
    if (ctx(E.get(edge.from))!==ctx(E.get(edge.to))) row.messages.push(edge);
    else if (pins.has(edge.from) && pins.has(edge.to) && localRelations.has(describeEdge(edge))) row.loops.push(edge);
  }
  const counts=new Map();
  for (const e of ordered) counts.set(ctx(e).key,(counts.get(ctx(e).key)||0)+1);
  const lanes=contexts.filter(c=>counts.has(c.key));
  return {rows,byEvent,counts,lanes,edges,columns:new Map(lanes.map((c,i)=>[c.key,i])),...sequenceSideRoutes(rows,byEvent)};
}

function sequenceSideRoutes(rows,byEvent) {
  const routes=rows.flatMap(row=>row.loops.map((edge,i)=>{
    const a=byEvent.get(edge.from).index, b=byEvent.get(edge.to).index;
    return {edge,key:row.index+','+i,lane:ctx(E.get(edge.from)).key,start:Math.min(a,b),end:Math.max(a,b)};
  })).sort((a,b)=>a.start-b.start || a.end-b.end);
  const trackEnds=new Map(), gutters=new Map();
  for (const route of routes) {
    if (!trackEnds.has(route.lane)) trackEnds.set(route.lane,[]);
    const ends=trackEnds.get(route.lane), free=ends.findIndex(last=>last<=route.start);
    route.track=free<0 ? ends.length : free;
    ends[route.track]=route.end;
  }
  for (const [lane,ends] of trackEnds) gutters.set(lane,30+Math.min(32,8*(ends.length-1)));
  for (const route of routes) {
    const intervals=trackEnds.get(route.lane).length-1;
    route.inset=24+route.track*(gutters.get(route.lane)-30)/Math.max(1,intervals);
  }
  return {routes,gutters};
}

function sequenceAction(e) {
  const request=timeline.forEvent.get(e.event_id);
  const effect=observedEffect(e);
  if (effect && ['file_observation','operation_observation'].includes(e.type)) return effect;
  if (e.type==='tool_decision' && request) return reviewText(e)+' · '+operationLabel(request.proposal);
  if (e.type==='tool_return') {
    const server=compactLocator(e.server);
    const receipt=server ? '收到 '+server+(e.result?.isError===true?' 的错误返回':' 的返回') : graphAction(e);
    return request ? receipt+' · '+operationLabel(request.proposal) : receipt;
  }
  return milestones.endpointTitle.get(e.event_id) || graphAction(e);
}
function sequenceBatchTitle(row) {
  const first=row.members[0];
  if (row.proposal) return graphAction(row.proposal);
  const types=new Set(row.members.map(e=>e.type));
  if (types.has('tool_registration') && types.has('source_input')) return '登记任务材料与工具';
  if (types.has('semantic_assessment') || types.has('host_assessment')) return '记录模型与宿主审查';
  if (types.has('source_input') && types.has('sdk_model_input')) return '登记材料与模型调用';
  if (types.has('sdk_model_input') || types.has('api_input_witness')) return '记录模型输入与响应';
  if ([...types].every(t=>t==='source_input' || t==='source_observation')) return '登记与核对材料来源';
  return sequenceAction(first);
}
function sequenceEventButton(e, endpoint=false) {
  const [symbol,state]=statusOf(e);
  const label=sequenceAction(e), owner=actorName(e);
  return '<button class="seq-node'+(endpoint?' seq-endpoint':'')+'" data-sq-event="'+esc(e.event_id)+
    '" aria-label="'+esc([owner,originalNumber(e),label].join('，'))+'"><strong>'+esc(label)+'</strong>'+
    '<small><span class="seq-owner">'+esc(owner)+' · </span>'+esc(originalNumber(e))+
    ' <span class="seq-state">'+esc(symbol+' '+state)+'</span></small></button>';
}

const sequence = {model:null, scope:null, open:new Set(), rowElements:[], step:-1, state:'static', timer:0};
const isSequence = () => view==='diagram' && diagramRange==='sequence';
function sequenceMarkup() {
  return '<div id="seq-player" aria-label="时序播放" hidden>'+
    '<div class="seq-playback"><button type="button" id="seq-prev" title="上一步" aria-label="上一步">'+graphIcon('prev')+'</button>'+
    '<button type="button" id="seq-play">查看完整过程</button>'+
    '<button type="button" id="seq-next" title="下一步" aria-label="下一步">'+graphIcon('next')+'</button></div>'+
    '<label class="seq-progress"><input type="range" min="1" max="1" value="1" step="1" id="seq-progress" aria-label="演绎进度"><output id="seq-count" for="seq-progress"></output></label>'+
    '<select id="seq-speed" aria-label="播放速度"><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="3">3×</option></select>'+
    '<button id="seq-static" hidden>显示全图</button><button id="seq-transfer" hidden>定位交接</button></div>'+
    '<div id="seq-chart" hidden><div id="seq-scroll" tabindex="0" aria-label="运行时序，可纵向滚动">'+
    '<div id="seq-head"></div><div id="seq-sheet"><div id="seq-body" role="list" aria-label="按原始时间排列的步骤"></div>'+
    '<svg id="seq-paths" aria-hidden="true" focusable="false"></svg></div></div></div>';
}
function sequenceRecords(row) {
  const count=row.edges.length;
  return count ? '<button class="seq-count" data-sq-edges="'+row.index+'" aria-label="查看此步的 '+count+' 条原始关系">'+count+' 条关系</button>' : '';
}
function sequenceLane(e) {
  return sequence.model.columns.get(ctx(e).key);
}
function sequenceColumnStyle(e) {
  const gutter=sequence.model.gutters.get(ctx(e).key);
  return '--col:'+(sequenceLane(e)+2)+(gutter?';--sq-gutter:'+gutter+'px':'');
}
function sequenceLaneClass(column) { return ' seq-ink-'+column%4; }
function sequenceWire(edge,row,i) {
  const a=E.get(edge.from), b=E.get(edge.to), left=sequenceLane(a), right=sequenceLane(b);
  const low=Math.min(left,right), high=Math.max(left,right), count=high-low+1;
  const label=describeEdge(edge);
  const source=actorName(a)+' '+originalNumber(a), target=actorName(b)+' '+originalNumber(b);
  const endpoints=source+' → '+target;
  const otherEndpoint=!row.message || edge.from!==row.message.from || edge.to!==row.message.to;
  return '<button class="seq-wire'+(left>right?' reverse':'')+(otherEndpoint?' separate-records':'')+'" data-sq-wire="'+row.index+','+i+
    '" aria-label="'+esc(label+'，'+endpoints+'，查看原始关系')+'" style="--from:'+(low+2)+';--to:'+(high+3)+';--wire-width:'+((count-1)*100/count)+'%">'+
    '<span class="seq-wire-label">'+esc(label)+'</span><span class="seq-line" aria-hidden="true"><i></i></span>'+
    '<span class="seq-wire-ends">'+esc(source)+' <b aria-hidden="true">→</b> '+esc(target)+'</span></button>';
}
function sequenceLoop(edge,row,i) {
  const from=E.get(edge.from), to=E.get(edge.to);
  const step=sequence.model.byEvent.get(edge.from).index+1;
  const origin=['来自第 '+step+' 步',actorName(from),from.type==='tool_dispatch' ? short(from.tool,36) : actorRole(from)]
    .filter(Boolean).join(' · ');
  const action=sequenceAction(from), pair=originalNumber(from)+' → '+originalNumber(to);
  const caption=describeEdge(edge)+' · '+pair, key=row.index+','+i;
  return '<div class="seq-local" style="'+sequenceColumnStyle(to)+'">'+
    '<button type="button" data-sq-loop="'+key+'" title="查看这条原始关系" aria-label="'+esc(caption+'，查看原始关系')+'">'+
    esc(caption)+'</button>'+
    '<button type="button" data-sq-source="'+key+'" title="定位来源事件并查看证据" aria-label="'+
    esc([origin,originalNumber(from),action,'查看来源事件'].join('，'))+'">'+
    '<span>'+esc(origin)+'</span><span class="seq-source-action">'+esc(action)+'</span></button></div>';
}
function sequenceCard(row) {
  const first=row.members[0], last=row.members.at(-1), expanded=sequence.open.has(first.event_id);
  if (row.members.length===1) return sequenceEventButton(first);
  const id='seq-members-'+row.index;
  const request=row.proposal && timeline.forEvent.get(row.proposal.event_id);
  const witness=request && request.effects.find(e=>row.members.includes(e) && observedEffect(e));
  const fact=witness ? observedEffect(witness) : request?.decision && row.members.includes(request.decision) ? reviewText(request.decision) : '';
  return '<button type="button" class="seq-node seq-group" data-sq-group="'+row.index+'" aria-controls="'+id+'" aria-expanded="'+expanded+'">'+
    '<strong>'+esc(sequenceBatchTitle(row))+'</strong>'+(fact?'<span class="seq-fact">'+esc(fact)+'</span>':'')+
    '<small><span class="seq-owner">'+esc(actorName(first))+' · </span>'+
    esc(originalNumber(first)+'–'+originalNumber(last))+' · '+row.members.length+' 个事件</small>'+
    '<span class="seq-fold" aria-hidden="true">'+(expanded?'−':'+')+'</span></button>'+
    '<div class="seq-members" id="'+id+'"'+(expanded?'':' hidden')+'>'+(expanded?row.members.map(e=>sequenceEventButton(e)).join(''):'')+'</div>';
}
function sequenceRowContent(row) {
  const first=row.members[0];
  const cell=(e,body)=>'<div class="seq-cell'+(row.message?.to===e.event_id?' seq-receiver':'')+
    sequenceLaneClass(sequenceLane(e))+'" style="'+sequenceColumnStyle(e)+'">'+body+'</div>';
  let html='<div class="seq-number" aria-label="第 '+(row.index+1)+' 步">'+String(row.index+1).padStart(2,'0')+'</div>';
  if (row.message) html+=row.members.map(e=>cell(e,sequenceEventButton(e,true))).join('');
  else html+=cell(first,sequenceCard(row));
  for (const [i,edge] of row.messages.entries()) html+=sequenceWire(edge,row,i);
  for (const [i,edge] of row.loops.entries()) html+=sequenceLoop(edge,row,i);
  html+=sequenceRecords(row);
  return html;
}
function markSequenceSelection() {
  const model=sequence.model;
  if (!model) return;
  const active=new Set(), near=new Set();
  if (edgeSelection?.edge) {
    active.add(edgeSelection.edge.from); active.add(edgeSelection.edge.to);
  } else if (E.has(selected)) {
    active.add(selected);
    for (const edge of scopedEdges) {
      if (edge.from===selected) near.add(edge.to);
      if (edge.to===selected) near.add(edge.from);
    }
  }
  const chart=$('seq-chart');
  chart.classList.toggle('tracking',active.size>0);
  for (const card of chart.querySelectorAll('[data-sq-event]')) {
    const id=card.dataset.sqEvent;
    card.setAttribute('aria-pressed',String(active.has(id))); card.classList.toggle('near',near.has(id));
  }
  for (const head of $('seq-head').querySelectorAll('[data-lane]')) {
    head.classList.toggle('following',[...active].some(id=>ctx(E.get(id))?.key===head.dataset.lane));
  }
  for (const group of chart.querySelectorAll('[data-sq-group]')) {
    group.classList.toggle('near',model.rows[Number(group.dataset.sqGroup)].members.some(e=>active.has(e.event_id) || near.has(e.event_id)));
  }
  for (const button of chart.querySelectorAll('[data-sq-wire],[data-sq-loop]')) {
    const wire=button.hasAttribute('data-sq-wire');
    const [r,i]=(wire?button.dataset.sqWire:button.dataset.sqLoop).split(',').map(Number);
    const edge=model.rows[r][wire?'messages':'loops'][i];
    button.classList.toggle('following',edgeSelection?.edge?edgeSelection.records.includes(edge):active.has(edge.from)||active.has(edge.to));
  }
  scheduleSequencePaths();
}
let sequencePathFrame=0;
function scheduleSequencePaths() {
  if (sequencePathFrame || !isSequence() || !sequence.model) return;
  sequencePathFrame=requestAnimationFrame(()=>{
    sequencePathFrame=0;
    if (isSequence()) drawSequencePaths();
  });
}
function drawSequencePaths() {
  const layer=$('seq-paths'), origin=layer.getBoundingClientRect(), {model,rowElements}=sequence;
  if (!origin.width) return;
  const card=id=>rowElements[model.byEvent.get(id).index].querySelector('[data-sq-event="'+CSS.escape(id)+'"]');
  const shapes=[];
  for (const {edge,key,end,inset} of model.routes) {
    if (rowElements[end].hidden) continue;
    const from=card(edge.from).getBoundingClientRect(), to=card(edge.to).getBoundingClientRect();
    const down=from.top<to.top;
    const x1=from.left-origin.left, x2=to.left-origin.left;
    const y1=from.top-origin.top+from.height*(down ? 0.7 : 0.3);
    const y2=to.top-origin.top+to.height*(down ? 0.3 : 0.7);
    const rail=Math.min(x1,x2)-inset, bend=Math.min(6,Math.abs(y2-y1)/2)*(down?1:-1);
    const path='M '+x1+' '+y1+' H '+(rail+6)+' Q '+rail+' '+y1+' '+rail+' '+(y1+bend)+
      ' V '+(y2-bend)+' Q '+rail+' '+y2+' '+(rail+6)+' '+y2+' H '+(x2-2);
    const label=rowElements[end].querySelector('[data-sq-loop="'+key+'"]');
    shapes.push('<g data-sq-route="'+key+'" class="seq-route'+(label.classList.contains('following')?' following':'')+'">'+
      '<title>'+esc(label.getAttribute('aria-label'))+'</title><path class="seq-route-hit" d="'+path+'"/>'+
      '<path class="seq-route-line" d="'+path+'"/><circle class="seq-route-start" cx="'+x1+'" cy="'+y1+'" r="4.5"/>'+
      '<path class="seq-route-tip" d="M '+x2+' '+y2+' l -14 -7 v 14 z"/></g>');
  }
  layer.innerHTML=shapes.join('');
}
function sizeSequence() {
  if (!isSequence() || !sequence.model) return;
  const width=$('seq-scroll').clientWidth;
  $('seq-chart').classList.toggle('stacked',width>0 && width<Math.max(490,sequence.model.lanes.length*170+120));
  scheduleSequencePaths();
}
function paintSequence() {
  graphFilterState();
  updateLocateButton();
  const scope=JSON.stringify([$('context').value,$('relations').value]);
  if (scope!==sequence.scope) {
    stopSequence(true);
    const ordered=visibleEvents(), ids=new Set(ordered.map(e=>e.event_id));
    scopedEdges=activeEdges().filter(e=>ids.has(e.from) && ids.has(e.to));
    sequence.model=sequenceProjection(ordered,scopedEdges,keyRequest($('context').value));
    sequence.scope=scope; sequence.open.clear();
    const {lanes,counts,rows}=sequence.model;
    $('seq-chart').style.setProperty('--lanes',Math.max(1,lanes.length));
    $('seq-chart').style.setProperty('--sq-stacked-gutter',Math.max(0,...sequence.model.gutters.values())+'px');
    $('seq-head').innerHTML='<span class="seq-clock">时序 ↓</span>'+lanes.map((lane,i)=>
      '<span class="seq-participant'+sequenceLaneClass(i)+'" data-lane="'+esc(lane.key)+'"><strong>'+esc(lane.name)+
      '</strong><small>'+counts.get(lane.key)+' 个事件</small></span>').join('');
    const rails=lanes.map((lane,i)=>'<i class="seq-rail'+sequenceLaneClass(i)+'" style="--col:'+(i+2)+'"></i>').join('');
    $('seq-body').innerHTML=rows.map(r=>'<div class="seq-row" role="listitem" data-sq-row="'+r.index+'">'+
      '<div class="seq-rails" aria-hidden="true">'+rails+'</div><div class="seq-content">'+sequenceRowContent(r)+'</div></div>').join('') ||
      '<p class="seq-empty">当前筛选下没有事件。</p>';
    sequence.rowElements=Array.from($('seq-body').children).slice(0,rows.length);
    $('seq-scroll').scrollTop=0;
  } else scopedEdges=sequence.model.edges;
  const model=sequence.model;
  $('breadcrumb').textContent=model.byEvent.size+' 个事件';
  $('edge-register').textContent=scopedEdges.length+' 条原始关系';
  $('seq-transfer').hidden=!model.rows.some(r=>r.messages.length);
  $('view-note').textContent=''; $('view-note').hidden=true; $('request-links').hidden=true;
  $('column-heads').hidden=true; $('graph-map').hidden=true; $('edge-key').hidden=true; $('edge-tip').hidden=true;
  $('record-seek').hidden=!model.rows.length;
  sizeSequence(); markSequenceSelection(); updateSequencePlayer();
}

function refreshSequenceRow(row) {
  sequence.rowElements[row.index].querySelector('.seq-content').innerHTML=sequenceRowContent(row);
}
function scrollSequenceTo(element) {
  if (!element) return;
  const port=$('seq-scroll'), r=element.getBoundingClientRect(), rect=port.getBoundingClientRect();
  const toolbar=$('event-toolbar').getBoundingClientRect().bottom;
  const top=Math.max(rect.top+$('seq-head').offsetHeight,toolbar)+5;
  const footer=document.querySelector('.page-note').getBoundingClientRect().top;
  const bottom=Math.min(rect.bottom,footer)-6;
  if (r.top>=top && r.bottom<=bottom) return;
  port.scrollTop+=r.top-top-Math.max(0,(bottom-top-r.height)/3);
  // At the last revealed row the inner scroll can reach its limit before
  // the row clears the page footer. Follow the remaining distance on the page.
  if (!$('drawer-scrim').hidden) return;
  const target=element.getBoundingClientRect();
  const shift=target.top<toolbar ? target.top-toolbar-4 : Math.max(0,Math.min(target.bottom,rect.bottom)-footer+4);
  if (shift) window.scrollBy({top:shift,behavior:'instant'});
}
function revealSequence(id) {
  const row=sequence.model.byEvent.get(id);
  if (!row) return;
  if (sequence.state!=='static' && row.index>sequence.step) seekSequence(row.index);
  if (!row.message && row.members.length>1 && !sequence.open.has(row.members[0].event_id)) {
    sequence.open.add(row.members[0].event_id); refreshSequenceRow(row);
  }
  markSequenceSelection();
  scrollSequenceTo(sequence.rowElements[row.index].querySelector('[data-sq-event="'+CSS.escape(id)+'"]'));
}
function sequenceCamera() {
  return {top:$('seq-scroll').scrollTop,open:new Set(sequence.open),step:sequence.step,state:sequence.state==='playing'?'paused':sequence.state};
}
function restoreSequenceCamera(camera) {
  if (!camera || !sequence.model) return;
  for (const row of sequence.model.rows) {
    const id=row.members[0].event_id;
    if (sequence.open.has(id)===camera.open.has(id)) continue;
    if (camera.open.has(id)) sequence.open.add(id); else sequence.open.delete(id);
    refreshSequenceRow(row);
  }
  clearTimeout(sequence.timer);
  sequence.state=camera.state; sequence.step=camera.step;
  updateSequenceRows(); markSequenceSelection();
  $('seq-scroll').scrollTop=camera.top;
}
function updateSequencePlayer() {
  const count=sequence.model?.rows.length || 0;
  const player=$('seq-play'), seek=$('seq-progress'), all=sequence.state==='static', n=all?count:sequence.step+1;
  player.textContent={static:'查看完整过程',playing:'暂停',paused:'继续',done:'重播'}[sequence.state];
  player.dataset.state=sequence.state;
  player.disabled=!count; seek.disabled=!count; seek.max=String(Math.max(1,count)); seek.value=String(Math.max(1,n));
  $('seq-prev').disabled=sequence.step<=0;
  $('seq-next').disabled=!count || sequence.step>=count-1;
  seek.setAttribute('aria-valuetext',all?'静态全图，共 '+count+' 步':'第 '+n+' 步，共 '+count+' 步');
  $('seq-count').textContent=all?'共 '+count+' 步':n+' / '+count+' 步';
  $('seq-static').hidden=all;
}
function updateSequenceRows(animate=false) {
  const all=sequence.state==='static';
  for (const [i,row] of sequence.rowElements.entries()) {
    row.hidden=!all && i>sequence.step;
    const current=!all && i===sequence.step;
    row.classList.toggle('current',current);
    row.classList.toggle('arriving',current && animate && !reduceMotion());
    if (current) row.setAttribute('aria-current','step'); else row.removeAttribute('aria-current');
  }
  updateSequencePlayer();
  scheduleSequencePaths();
}
function stopSequence(reset=false) {
  clearTimeout(sequence.timer);
  if (reset) { sequence.step=-1; sequence.state='static'; }
  else if (sequence.state==='playing') sequence.state='paused';
  if (sequence.model) updateSequenceRows();
}
function seekSequence(index,animate=false) {
  const rows=sequence.model.rows;
  if (!rows.length) return;
  clearTimeout(sequence.timer);
  sequence.step=clamp(index,0,rows.length-1);
  if (!animate) sequence.state=sequence.step===rows.length-1?'done':'paused';
  updateSequenceRows(animate);
  scrollSequenceTo(sequence.rowElements[sequence.step]);
}
function scheduleSequence() {
  if (sequence.state!=='playing') return;
  const row=sequence.model.rows[sequence.step], speed=Number($('seq-speed').value);
  clearTimeout(sequence.timer);
  sequence.timer=setTimeout(()=>{
    if (!isSequence() || sequence.state!=='playing') return;
    if (sequence.step+1>=sequence.model.rows.length) {
      sequence.state='done'; updateSequenceRows(); return;
    }
    seekSequence(sequence.step+1,true); scheduleSequence();
  }, (row.messages.length?2050:row.loops.length?1550:1250)/speed);
}
function installSequenceControls() {
  for (const [id,delta] of [['seq-prev',-1],['seq-next',1]]) {
    $(id).addEventListener('click',()=>{
      if (!$('graph-detail').hidden) closeDrawer();
      seekSequence(sequence.step+delta);
      if ($(id).disabled) $('seq-play').focus({preventScroll:true});
    });
  }
  $('seq-play').addEventListener('click',()=>{
    if (sequence.state==='playing') { stopSequence(); return; }
    if (!$('graph-detail').hidden) closeDrawer();
    const restart=sequence.state!=='paused' || sequence.step===sequence.model.rows.length-1;
    sequence.state='playing';
    if (restart) { $('seq-scroll').scrollTop=0; seekSequence(0,true); }
    else updateSequencePlayer();
    scheduleSequence();
  });
  $('seq-progress').addEventListener('input',e=>seekSequence(Number(e.target.value)-1));
  $('seq-speed').addEventListener('change',()=>{
    $('seq-chart').style.setProperty('--sq-speed',$('seq-speed').value); scheduleSequence();
  });
  $('seq-static').addEventListener('click',()=>{
    stopSequence(true); $('seq-play').focus({preventScroll:true});
  });
  $('seq-transfer').addEventListener('click',()=>{
    const rows=sequence.model.rows.filter(r=>r.messages.length);
    if (!rows.length) return;
    const top=$('seq-scroll').getBoundingClientRect().top+$('seq-head').offsetHeight+6;
    const row=sequence.state==='static' ? rows.find(r=>sequence.rowElements[r.index].getBoundingClientRect().top>top+8) || rows[0] :
      rows.find(r=>r.index>sequence.step) || rows[0];
    if (sequence.state!=='static') seekSequence(row.index);
    const element=sequence.rowElements[row.index];
    const wire=element.querySelector('[data-sq-wire]');
    $('seq-scroll').scrollTop+=element.getBoundingClientRect().top-top;
    wire?.focus({preventScroll:true});
  });
  $('seq-body').addEventListener('click',event=>{
    const button=event.target.closest('button');
    if (!button) return;
    stopSequence();
    const d=button.dataset;
    if (d.sqEvent) { jumpTo(d.sqEvent,button); return; }
    if (d.sqGroup!=null) {
      const row=sequence.model.rows[Number(d.sqGroup)], id=row.members[0].event_id;
      if (sequence.open.has(id)) sequence.open.delete(id); else sequence.open.add(id);
      refreshSequenceRow(row); markSequenceSelection();
      sequence.rowElements[row.index].querySelector('[data-sq-group]').focus({preventScroll:true}); return;
    }
    if (d.sqEdges!=null) {
      const row=sequence.model.rows[Number(d.sqEdges)];
      showEdges(row.edges,'时序第 '+(row.index+1)+' 步的原始关系',null,button); return;
    }
    const [r,i]=(d.sqWire || d.sqLoop || d.sqSource).split(',').map(Number);
    const edge=sequence.model.rows[r][d.sqWire?'messages':'loops'][i];
    if (d.sqSource) { jumpTo(edge.from,button); return; }
    showEdges([edge],describeEdge(edge),{from:edge.from,to:edge.to,label:describeEdge(edge)},button);
  });
  $('seq-paths').addEventListener('click',event=>{
    const route=event.target.closest('[data-sq-route]');
    if (route) $('seq-body').querySelector('[data-sq-loop="'+route.dataset.sqRoute+'"]').click();
  });
  const observer=new ResizeObserver(sizeSequence);
  observer.observe($('seq-scroll')); observer.observe($('seq-body'));
  window.addEventListener('resize',sizeSequence);
  document.addEventListener('visibilitychange',()=>{if (document.hidden && isSequence()) stopSequence();});
  window.addEventListener('pagehide',()=>stopSequence());
}

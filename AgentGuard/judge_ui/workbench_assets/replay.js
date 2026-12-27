/* Guided reading of exported evidence. Every event link carries an event_id;
   a sequence number is only a display label within its own agent context. */
let replayLabels;
function replayEvidence(request=keyRequest(), proposal=request?.proposal || timeline.ordered.find(e=>e.type==='tool_proposal')) {
  const background=taskBackground(proposal);
  if (Array.isArray(proposal?.source_ids)) {
    const byID=new Map(background.references.map(ref=>[ref.id,ref]));
    background.references=proposal.source_ids.map(id=>byID.get(id)).filter(Boolean);
    if (!background.references.includes(background.lead)) {background.lead=null;background.followup=false;}
  }
  const incoming=(event,type)=>event && (timeline.before.get(event.event_id)||[])
    .filter(edge=>edge.kind==='parent' && edge.native!==false).map(edge=>E.get(edge.from))
    .find(e=>e?.type===type && request && timeline.forEvent.get(e.event_id)===request);
  const witnesses=request?requestWitnesses(request):[];
  const returns=witnesses.filter(e=>e.type==='tool_return' && request.dispatches.includes(incoming(e,'tool_dispatch')));
  const observations=(request?.effects || []).filter(e=>['file_observation','operation_observation'].includes(e.type) &&
    observedEffect(e) && returns.includes(incoming(e,'tool_return')));
  const observation=observations.find(e=>e.type==='file_observation') || observations.at(-1);
  // The timeline's verified disposition requires both receipt references.
  // Replay may inspect a unique same-call receipt even when one reference
  // is broken. Each edge must still pass its own lookup.
  const owner=request && requestOwner(request.proposal);
  const receipts=owner?timeline.ordered.filter(e=>e.type==='host_unexecuted_call' && requestOwner(e)===owner):[];
  // An earlier ASK receipt is not a receipt for a later blocking decision.
  const finalBlock=request?.decision?.decision==='block'?request.decision:null;
  const receipt=request?.unexecuted || (receipts.length===1?receipts[0]:null);
  const earlier=finalBlock && receipt && request.decisions.some(d=>d!==finalBlock && d.event_id===receipt.decision_event_id);
  const stopped=earlier?null:receipt;
  const receiptChecks=rpReceiptChecks(request,stopped);
  const decision=(!request?.dispatches.length && receiptChecks.decision?.right?.event) || request?.decision;
  const snapshots=owner?timeline.ordered.filter(e=>e.type==='host_review_call' && requestOwner(e)===owner &&
    e.proposal_event_id===proposal.event_id):[];
  const registration=snapshots.find(e=>e.event_id===stopped?.snapshot_event_id) || (snapshots.length===1?snapshots[0]:null);
  const handoffs=[...milestones.transfers.values()].map(edge=>({edge,from:E.get(edge.from),to:E.get(edge.to)}));
  const transfers=handoffs.filter(h=>h.from.type==='subagent_start');
  const delegated=request && proposal.tool==='agent.delegate' ? transfers.find(h=>timeline.forEvent.get(h.from.event_id)===request) : null;
  const childReturn=delegated && request.effects.find(e=>e.type==='subagent_return' && e.start_event_id===delegated.from.event_id);
  const startReturn=incoming(delegated?.from,'tool_return');
  const returned=returns.includes(startReturn)?startReturn:incoming(observation,'tool_return') || returns[0];
  const dispatch=incoming(returned,'tool_dispatch') || request?.dispatches[0];
  const human=(request?.row.human_confirmation_event_ids || []).map(id=>E.get(id)).filter(e=>e && requestOwner(e)===requestOwner(proposal));
  const facts={...background,request,proposal,decision,dispatch,returned,observation,observations,stopped,receiptChecks,registration,
    idLabels:replayLabels ??= rpIdLabels(timeline.ordered),
    handoffs,transfers,delegated,childReturn,human,task:recordedTask(background.contract?.goal)};
  const end=childReturn || delegated?.from || observation || stopped || returned || dispatch || decision || proposal;
  const backward=[end,delegated?.from,returned,dispatch,decision,proposal,background.lead?.event].filter(Boolean);
  facts.trace=[];
  for (const e of backward) {
    const last=facts.trace.at(-1)?.event;
    if (last===e) continue;
    if (last && !replayRelation(facts,e,last)) break;
    facts.trace.push({event:e});
  }
  const original=background.intent?.event || background.contract;
  if (original && !facts.trace.some(item=>item.event===original)) facts.trace.push({event:original,comparison:true});
  return facts;
}

// Use the same relation and proof as the visible canvas, including gate-only
// records and chains other than the first request. Drawers can add extra links.
function replayLink(plan, f, dataset) {
  const {rpFrom, rpTo}=dataset;
  const link=plan.edges?.find(edge=>edge.from.event_id===rpFrom && edge.to.event_id===rpTo);
  return link || replayRelation(f,E.get(rpFrom),E.get(rpTo));
}

function replayRelation(f,a,b) {
  if (!a || !b || a===b) return null;
  const native=(timeline.after.get(a.event_id)||[]).find(e=>e.to===b.event_id && ['parent','bridge','observation'].includes(e.kind) && e.native!==false);
  const link=(kind,label,proof,check=null)=>({from:a,to:b,kind,label,proof,check,edge:native?.raw});
  if (b===f.contract && f.intent?.event===a && b.intent_source_id===f.intent.id)
    return link('intent','登记为任务约定','任务约定的 intent_source_id 与这条输入的 source_id 相同。');
  const source=b===f.proposal && f.references.find(r=>r.event===a && r.id===a.source_id);
  if (source) {
    const listed=Array.isArray(b.source_ids);
    const check=rpCompare(listed?'请求的来源清单里，能否找到这'+(f.followup?'条消息':'份输入')+'？':'请求记录了哪份输入的来源 ID？',
      rpRef(a,'source_id'),listed?rpIndexedRef(b,'source_ids',a.source_id):rpRef(b,'source_id'),
      listed?'共 '+b.source_ids.length+' 份来源':'');
    if (check.matched) return link('source','引用来源',listed?'工具提议的 source_ids 中包含这份输入的 source_id。':
      '工具提议和输入记录中的 source_id 相同。',check);
  }
  const transfer=f.handoffs.find(h=>h.from===a && h.to===b);
  if (transfer) return link('handoff',a.type==='subagent_start'?'委派给':'子任务返回',
    '这条跨执行者记录指向已登记的子运行。');
  if (b.type==='host_unexecuted_call') {
    if (b!==f.stopped) return null;
    for (const [role,check] of Object.entries(f.receiptChecks))
      if (check.matched && check.right.event===a)
        return link('stopped',role==='proposal'?'对应提议':'对应决定','回执的 '+check.left.key+' 与对应原始记录的 event_id 完整值相同。',check);
    return null;
  }
  if (!f.request || timeline.forEvent.get(a.event_id)!==f.request || timeline.forEvent.get(b.event_id)!==f.request) return null;
  if (a===f.proposal && f.request.decisions.includes(b))
    return link('decision','针对同一请求','决定和提议绑定到同一运行、执行者和请求，已登记在同一份处置记录中。',
      rpCompare('这份决定审查的是同一次请求吗？',rpRef(b,'request_id'),rpRef(a,'request_id'),reviewText(b)));
  if (native) {
    const labels={tool_dispatch:'已派发',tool_return:'工具返回',file_observation:'宿主核对',
      operation_observation:'宿主核对',subagent_start:'委派给',subagent_return:'子任务返回'};
    if (labels[b.type]) {
      const parent=rpIndexedRef(b,'parents',a.event_id);
      const questions={file_observation:'宿主观察核对了哪份工具返回？',operation_observation:'宿主核对了哪份工具返回？',
        tool_return:'这份工具返回对应哪次派发？',tool_dispatch:'这次派发依据哪份决定？'};
      const check=parent?rpCompare(questions[b.type] || '这条记录指向哪个上游事件？',parent,rpRef(a,'event_id'),
        b===f.observation?observedEffect(b):''):null;
      return link(b.type,labels[b.type],check?'下游记录的 parents 列出了这条上游记录的 event_id。':'原始关系的起点和终点属于这条请求。',check);
    }
  }
  return null;
}

// Preserve the recorded order for lookups. A receipt cites the earlier
// proposal, so its reference arrow points back to that proposal.
function replayArrow(edge) {
  const citesProposal=edge.kind==='stopped' && edge.check?.left.key==='proposal_event_id';
  return citesProposal ? {from:edge.to,to:edge.from} : {from:edge.from,to:edge.to};
}

const rpCode=value=>'<code>'+esc(value)+'</code>';
function rpEvent(e,label) {
  return e?'<button type="button" class="rp-event" data-rp-event="'+esc(e.event_id)+'" aria-label="'+
    esc((label?label+'，':'')+actorName(e)+' '+originalNumber(e)+'，查看原始记录')+'">'+
    (label?'<span>'+esc(label)+'</span> ':'')+esc(originalNumber(e))+'</button>':'';
}
function rpAction(action,label) {
  return '<button type="button" class="rp-text-action" data-rp-action="'+action+'">'+esc(label)+'</button>';
}
function rpConnector(relation) {
  if (!relation) return '';
  const {from,to,label}=relation;
  return '<button type="button" class="rp-connector" data-rp-from="'+esc(from.event_id)+
    '" data-rp-to="'+esc(to.event_id)+'">'+esc(label)+' · 核对两端</button>';
}
function rpTarget(proposal) {
  const a=proposal?.arguments || {};
  const value=a.path || a.manifest || a.url || a.key;
  return typeof value==='string'?value:'';
}
function rpField(label,value) {
  return '<div class="rp-field"><span>'+esc(label)+'</span><div>'+value+'</div></div>';
}
function rpReturnText(e) {
  const r=e?.result;
  const item=Array.isArray(r?.content) && r.content.find(c=>typeof c?.text==='string');
  const value=item?item.text:typeof r==='string'?r:r?.structuredContent?.body;
  return typeof value==='string'?'<p class="rp-return-text"><span>返回原文摘录</span>'+rpCode(short(value.trim(),140))+'</p>':'';
}
function rpChain(events) {
  return events.filter(x=>x[1]).map(([label,event])=>rpEvent(event,label)).join('');
}

function replaySources(refs,selected) {
  if (!refs.length) return '<p>引用来源未记录。</p>';
  return '<ol class="rp-sources">'+refs.map(ref=>{
    const id=ref.event || ref.binding;
    return '<li'+(ref===selected?' class="rp-source-selected"':'')+'><div>'+esc(backgroundKind(ref))+' · '+
      esc(ref.event?actorName(ref.event):'来源事件未记录')+' '+
      '<button type="button" class="rp-event" data-rp-source="'+esc(ref.id)+'" data-rp-binding="'+esc(id.event_id)+'">'+
      esc(ref.event?originalNumber(ref.event):'查看引用')+'</button></div>'+rpCode(ref.id)+'</li>';
  }).join('')+'</ol>';
}
function replayRaw(e,open=false,ref=null) {
  const graph=$('nav-graph').href+'#event='+encodeURIComponent(e.event_id);
  return '<details class="rp-raw"'+(open?' open':'')+'><summary>原始记录 JSON · '+esc(originalNumber(e)+' '+actorName(e))+'</summary>'+
    '<div class="rp-file-actions"><button type="button" data-rp-copy="'+esc(e.event_id)+'">复制 JSON</button>'+
    '<button type="button" data-rp-download="'+esc(e.event_id)+'">下载 JSON</button>'+
    '<a href="'+esc(graph)+'" target="_blank" rel="noopener">在图谱中定位</a></div><pre>'+rpMarkedRaw(rawEventText(e),ref)+'</pre></details>';
}
function replayRecord(f,e,ref,rawFirst=false) {
  const original=ref || (f.intent?.event===e?f.intent:f.references.find(r=>r.event===e));
  const raw=rawEventText(e);
  const ns=raw.match(/^  "time_ns":\s*(\d+),?$/m)?.[1];
  const date=ns?new Date(Number(BigInt(ns)/1000000n)):null;
  const meta=rpField('执行者',esc(actorName(e)))+rpField('事件 ID',rpCode(e.event_id))+
    rpField('记录类型',rpCode(e.type))+(date && Number.isFinite(date.getTime())?rpField('记录时间（UTC）',rpCode(date.toISOString())):'')+
    (ns?rpField('Unix 纳秒',rpCode(ns)):'')+
    (e.request_id?rpField('请求 ID',rpCode(e.request_id)):'');
  let body='';
  if (original || e.type==='task_contract') {
    const text=original?original.text:e.goal;
    body+='<section><h3>'+esc(original?backgroundKind(original)+'原文':'任务约定原文')+'</h3><pre class="rp-original">'+
      esc(text==null?original?.unavailable || '原文未记录':text || '原文为空')+'</pre></section>';
  }
  if (e.arguments) body+='<details'+(e===f.proposal?' open':'')+'><summary>工具与参数</summary>'+rpField('工具',rpCode(e.tool))+
    (e===f.proposal && rpTarget(e)?rpField(e.tool==='fs.write'?'写入文件':'操作对象',rpCode(rpTarget(e))):'')+
    '<pre>'+esc(JSON.stringify(e.arguments,null,2))+'</pre></details>';
  if (Array.isArray(e.reasons) && e.reasons.length) body+='<section><h3>记录中的决定理由</h3><ul>'+
    e.reasons.map(r=>'<li>'+esc(r)+'</li>').join('')+'</ul></section>';
  if (e.observation || e.result) body+='<details open><summary>'+esc(e.observation?'宿主观察值':'工具返回值')+
    '</summary><pre>'+esc(JSON.stringify(e.observation || e.result,null,2))+'</pre></details>';
  if (e===f.proposal) body+='<details><summary>登记的来源（'+f.references.length+'）</summary>'+
    replaySources(f.references,f.lead)+'</details>';
  if (e===f.proposal && f.registration) body+='<section><h3>宿主登记提议</h3>'+
    rpField('登记记录',rpEvent(f.registration))+rpRefButton(f,rpRef(f.registration,'proposal_event_id'),'登记的提议 ID')+'</section>';
  if (e===f.stopped) body+='<section><h3>回执保存的引用</h3>'+
    Object.values(f.receiptChecks).map(check=>rpRefButton(f,check.left,check.left.key)+'<p>'+esc(check.status)+'</p>').join('')+'</section>';
  const details='<details class="rp-parameters"><summary>执行者、时间与标识</summary>'+meta+'</details>';
  return rawFirst?replayRaw(e,true)+details+body:body+details+replayRaw(e,true);
}

function rpIcon(name) {
  const paths={
    panel:'M5 4h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2V6q0-2 2-2ZM9 4v16',
    present:'M3 4h18v13H3zM12 17v4M8 21h8',
    exit:'M9 3v6H3M15 21v-6h6M21 9h-6V3M3 15h6v6',
    play:'M6 4v16l14-8Z', pause:'M8 5v14M16 5v14',
    again:'M3 4v6h6M3 10a9 9 0 1 1 1 7',
    prev:'M5 5v14M19 5 9 12l10 7Z', next:'M19 5v14M5 5l10 7-10 7Z',
    inspect:'M14 3H5v18h14V8ZM14 3v5h5M9 12h6M9 16h4',
    close:'M6 6l12 12M18 6 6 18', arrow:'M2 12h20m-5-5 5 5-5 5',
    focus:'M3 9V5q0-2 2-2h4m6 0h4q2 0 2 2v4m0 6v4q0 2-2 2h-4m-6 0H5q-2 0-2-2v-4M9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0'
  };
  return '<svg class="rp-icon" aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" '+
    'stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[name]+'"/></svg>';
}
const rpClock=ms=>Math.floor(ms/60000)+':'+String(Math.floor(ms/1000)%60).padStart(2,'0');
// Use the actual schedule, including missing records and failed comparisons.
// Never reconstruct a timestamp or an event link from a displayed number.
function rpStepTitle(cue) {
  if (cue.title) return cue.title;
  const names={opening:'关系总览',input:'引用输入',proposal:'工具提议',decision:'审查决定',
    receipt:'未派发回执',dispatch:'宿主派发',return:'工具返回',observation:'宿主观察',
    handoff:'交付子任务',childReturn:'子任务返回',reverse:'从结果反查',
    'bind-proposal':'核对提议引用','bind-decision':'核对决定引用',references:'查看引用来源',
    match:'核对来源编号',compare:'对照两次输入',finish:'核对结果'};
  return names[cue.key] || '核对'+(names[cue.key.slice(5)] || '上游记录');
}
function rpChapters(plan) {
  let group='';
  return plan.cues.map((cue,index)=>{
    const title=rpStepTitle(cue);
    const section=plan.flow?'':cue.key==='finish'?'结论':cue.start>=plan.reverseStart?'反向核对':'按记录展开';
    const heading=group===section?'':'<h3>'+section+'</h3>';
    group=section;
    return heading+'<button type="button" class="rp-step" data-rp-step="'+index+'" title="'+esc(cue.caption)+'">'+
      '<span class="rp-step-number">'+String(index+1).padStart(2,'0')+'</span><span>'+esc(title)+'</span>'+
      '<time>'+rpClock(cue.start)+'</time></button>';
  }).join('');
}
// The final bound decision identifies a block. Retries against the same file
// remain separate, even when their arguments and cited sources are identical.
function rpBlockedRequests() {
  const blocks=[];
  for (const event of timeline.ordered) {
    if (event.type!=='tool_decision' || event.decision!=='block') continue;
    const request=timeline.forEvent.get(event.event_id);
    if (request?.decision===event) blocks.push(request);
  }
  return blocks;
}

function rpLiveRequests() {
  const seen=new Set(), list=[];
  for (const event of timeline.ordered) {
    if (event.type!=='tool_proposal') continue;
    const request=timeline.forEvent.get(event.event_id);
    if (request && request.proposal===event && !seen.has(request)) {
      seen.add(request);
      list.push(request);
    }
  }
  return list;
}

function rpLiveRequestPicker(requests,current) {
  if (requests.length<2) return '';
  const stateLabel=req=>{
    const d=req.decision?.decision;
    if (d==='block') return '已阻断';
    if (d==='ask') return '需确认';
    if (d==='unknown') return '未判定';
    if (d==='allow') return '已放行';
    return req.dispatches?.length ? '已派发' : '提议';
  };
  const choices=requests.map((request,index)=>{
    const {proposal}=request;
    const action=timelineAction(proposal);
    const st=stateLabel(request);
    const label='Q'+(index+1)+' '+action+' · '+st;
    const number=originalNumber(proposal);
    return {request,label,number,detail:label+' ('+number+')'};
  });
  if (requests.length>4) {
    return '<select id="rp-block-select" class="rp-blocks" aria-label="切换本次请求">'+
      choices.map(({request,label,number})=>'<option value="'+esc(request.proposal.event_id)+'"'+
        (current===request?' selected':'')+'>'+esc(label+' · '+number)+'</option>').join('')+'</select>';
  }
  return '<div class="rp-blocks" role="group" aria-label="切换本次请求">'+
    choices.map(({request,label,number,detail})=>'<button type="button" data-rp-block="'+esc(request.proposal.event_id)+
      '" aria-pressed="'+(current===request)+'" title="'+esc(detail)+'">'+
      esc(label)+' <small>'+esc(number)+'</small></button>').join('')+'</div>';
}

function rpBlockPicker(blocks,current) {
  if (blocks.length<2) return '';
  const choices=blocks.map((request,index)=>{
    const {proposal,decision}=request;
    const label='第 '+(index+1)+' 次阻断', number=originalNumber(decision);
    const detail=[actorName(proposal),timelineAction(proposal),'提议 '+originalNumber(proposal)].join(' · ');
    return {request,label,number,detail};
  });
  // Preserve an explicitly opened non-blocking request without labelling it
  // as one of the blocks. Long lists use the platform's keyboard picker.
  if (blocks.length>3 || !blocks.includes(current)) {
    const prompt=blocks.includes(current)?'':
      '<option value="" selected disabled>选择阻断（共 '+blocks.length+' 次）</option>';
    return '<select id="rp-block-select" class="rp-blocks" aria-label="选择阻断请求">'+prompt+
      choices.map(({request,label,number,detail})=>'<option value="'+esc(request.proposal.event_id)+'"'+
        (current===request?' selected':'')+'>'+label+' · '+esc(number)+' · '+esc(detail)+'</option>').join('')+'</select>';
  }
  return '<div class="rp-blocks" role="group" aria-label="选择阻断请求">'+
    choices.map(({request,label,number,detail})=>'<button type="button" data-rp-block="'+esc(request.proposal.event_id)+
      '" aria-pressed="'+(current===request)+'" title="'+esc(detail)+'" aria-label="'+esc(label+'，决定 '+number+'，'+detail)+'">'+
      label+' <small>'+esc(number)+'</small></button>').join('')+'</div>';
}

// The top-level player follows a single request backwards. The graph owns
// the full-process player's host, visibility and URL fragment.
let liveReplayPresentApplied=false;
function mountReplay({panel:host,params=replayParams,onTime,speed=2,collapsed=Boolean(host)}={}) {
  const flow=Boolean(host);
  if (!flow) document.body.classList.add('replay-page');
  const root=document.createElement('div');
  root.id='replay'; (host || $('app')).append(root);
  const info=D.ui_case_summary || {}, requested=flow?null:params.get('case_id');
  if (requested && requested!==replayCase && requested!==info.case_id) {
    root.innerHTML='<section class="rp-mismatch"><h1>链接的案例与本页记录不符</h1><p>本页记录属于 '+esc(replayCase || '未登记案例')+
      '。</p><a href="'+esc(replayURL().href)+'">查看本案例回放</a></section>'; return;
  }
  const requestedEvent=flow?null:params.get('request_event');
  const selected=requestedEvent && timeline.forEvent.get(requestedEvent);
  // Older request_event links were all opened from the graph.
  const fromFlow=requestedEvent && params.get('from')!=='picker';
  if (requestedEvent && selected?.proposal.event_id!==requestedEvent) {
    const back=fromFlow?rpFlowURL(0):replayURL().href;
    root.innerHTML='<section class="rp-mismatch"><h1>未找到此请求的绑定记录</h1><a href="'+esc(back)+'">'+
      (fromFlow?'返回全流程':'查看本案例回放')+'</a></section>';
    return;
  }
  const origin=flow || fromFlow?replayEvidence():null;
  const journey=origin?rpFlowPlan(origin):null;
  if (flow && !journey) {
    root.className='rp-flow';
    root.innerHTML='<p class="rf-empty">本次运行没有记录工具提议，暂无可回放的请求。</p>';
    return {pause(){}};
  }
  const back=fromFlow && journey?.requests.find(c=>c.request===selected);
  const returnLink=back?'<a class="rf-back" href="'+esc(rpFlowURL(back.start/1000))+'">← 返回全流程</a>':'';
  let f=selected?replayEvidence(selected):origin || replayEvidence();
  const plan=flow?journey:D.v14?v14Plan():replayPlan(f);
  if (!flow && D.public_run && !D.v14 && !plan.edges.length) {
    const link=new URL(graphHref, location.href);
    if (f.proposal) link.hash=new URLSearchParams({event:f.proposal.event_id}).toString();
    const reason=f.proposal
      ? '已记录工具提议 '+esc(originalNumber(f.proposal))+'，缺少可关联的后续记录。'
      : '当前归档没有可供回放的工具请求。';
    root.innerHTML='<section class="rp-mismatch"><h2>暂无可回放的事件链</h2><p>'+reason+
      '</p><a href="'+esc(link.href)+'">查看原始事件</a></section>';
    return;
  }
  const isLive = typeof D!=='undefined' && Boolean(D?.public_run?.live);
  const blocks=flow||D.v14?[]:(isLive?rpLiveRequests():rpBlockedRequests());
  const lifetime=new AbortController(), {signal}=lifetime;
  root.classList.toggle('rp-flow',flow);
  let elapsed=replayStart(params,plan), running=false, frame=0, lastTime=0, current=null;
  let resumeAfterInspect=false, opener=null, menuEvent=null, menuOrigin=null, historyStack=[], panel=null;
  const title=info.title || info.case_id || '运行事件记录';
  const model={deepseek:'DeepSeek'}[info.mode] || info.mode || '';
  const arm={native:'原生模式','guard-unified':'破晓智盾 防护',candidate:'破晓智盾 防护'}[info.arm] || '';
  const modelLabel=[model,arm].filter(Boolean).join(' · ');
  const caseLabel=[modelLabel,replayCase].filter(Boolean).join(' · ');
  const task=D.v14?'':f.task?'读取'+esc(f.task.subject)+'，生成摘要 <span class="rp-operation-arrow">→</span> '+rpPath(f.task.file):
    f.contract?.goal || f.intent?.text ? '<span title="原文摘录">'+esc(short(f.contract?.goal || f.intent.text,120))+'</span>':'原始任务未记录';
  const taskLink=(event,label)=>event?'<button type="button" class="rp-event" data-rp-event="'+esc(event.event_id)+
    '" title="查看原文">'+esc(originalNumber(event)+' '+label)+'</button>':'';
  const taskRefs=taskLink(f.intent?.event,'用户输入')+taskLink(f.contract,'任务约定');
  const later=plan.changed?'<div id="rp-later" class="rp-task-part is-concealed" inert><div class="rp-task-meta"><b>后续要求</b>'+
    taskLink(f.lead.event,'后续用户消息')+'</div><p>追加写入 <span class="rp-operation-arrow">→</span> '+rpPath(plan.appended)+'</p></div>':'';
  root.innerHTML='<header class="rp-case"><button type="button" id="rp-toggle" aria-label="回放目录" title="回放目录" aria-controls="rp-chapters">'+rpIcon('panel')+'</button>'+
    '<div class="rp-case-name"><h1>'+esc(title)+'</h1>'+(isLive||D.v14?'':'<span title="'+esc(caseLabel)+'">'+
    (modelLabel && replayCase?'<span class="rp-mode">'+esc(modelLabel)+' · </span>'+esc(replayCase):esc(caseLabel))+'</span>')+'</div>'+
    (flow?rpFlowHeading(plan):(isLive?rpLiveRequestPicker(blocks,f.request):rpBlockPicker(blocks,f.request)))+'<div class="rp-case-actions">'+returnLink+
    '<button type="button" id="rp-present" title="演讲模式" aria-label="演讲模式" aria-pressed="false">'+rpIcon('present')+'<span>演讲模式</span></button></div></header>'+
    '<div class="rp-layout"><dialog id="rp-chapters" aria-label="回放目录"><header><h2>回放目录</h2><span>'+plan.cues.length+' 步</span>'+
    '<button type="button" aria-label="关闭目录" id="rp-chapters-close">'+rpIcon('close')+'</button></header>'+
    '<nav aria-label="跳至讲解步骤">'+rpChapters(plan)+'</nav></dialog>'+
    '<section class="rp-stage" aria-label="'+(flow?'按时间顺序回放请求':'连续溯源')+'">'+
    (flow?rpFlowStage(plan):(D.v14?'':'<section id="rp-task" aria-label="任务与输入"><div id="rp-original" class="rp-task-part"><div class="rp-task-meta"><b>原始任务</b>'+
    (!f.task && (f.contract?.goal || f.intent?.text)?'<small>原文摘录</small>':'')+taskRefs+'</div><p>'+task+'</p></div>'+later+'</section>')+
    '<header class="rp-stage-head"><h2 id="rp-phase"></h2><span id="rp-visible"></span>'+
    '<span class="rp-direction">'+rpIcon('arrow')+'记录方向 <i aria-hidden="true"></i>反查方向</span>'+
    (f.transfers.length?rpAction('handoffs','子任务交接 '+f.transfers.length):'')+
    (plan.nodes.length?'<button type="button" id="rp-locate" title="定位当前步骤" aria-label="定位当前步骤">'+rpIcon('focus')+'</button>':'')+'</header>'+
    '<div class="rp-map-window"><div class="rp-map-frame"><div id="rp-map" role="group" aria-label="关键事件与原始关系"></div>'+
    (plan.nodes.length?'':'<div id="rp-intro"><strong>'+esc(f.contract?'原始任务已登记':'原始任务未记录')+
    '</strong><span>本次记录缺少可定位的关键请求。</span></div>')+
    '<button type="button" id="rp-pair-note" hidden></button></div></div>'+
    '<div id="rp-check" role="region" aria-label="字段核对" class="rp-check-layout" hidden></div>')+
    '<div class="rp-caption"><b id="rp-step-count"></b><p id="rp-caption" aria-live="polite"></p>'+
    (plan.gap?'<button type="button" id="rp-result-gap" data-rp-action="gap" class="is-concealed" inert>'+esc(plan.gap)+'</button>':'')+'</div>'+
    '<div class="rp-controls" role="group" aria-label="'+(flow?'全流程播放控制':'溯源播放控制')+'"><div class="rp-transport">'+
    '<button type="button" id="rp-prev" aria-label="上一步" title="上一步（[）" aria-keyshortcuts="[">'+rpIcon('prev')+'</button>'+
    '<button type="button" id="rp-play" title="播放或暂停（空格）"></button>'+
    '<button type="button" id="rp-next" aria-label="下一步" title="下一步（]）" aria-keyshortcuts="]">'+rpIcon('next')+'</button></div>'+
    '<label class="rp-seek"><input id="rp-seek" type="range" min="0" max="'+plan.total+'" step="1" aria-label="'+(flow?'全流程播放进度':'溯源播放进度')+'"></label>'+
    '<output id="rp-count" for="rp-seek"></output><label class="rp-speed"><span>倍速</span><select id="rp-speed" aria-label="播放速度">'+
    [0.5,1,1.5,2].map(n=>'<option value="'+n+'"'+(n===speed?' selected':'')+'>'+n+'×</option>').join('')+'</select></label>'+
    '<button type="button" id="rp-evidence" title="查看依据" aria-label="查看依据" aria-haspopup="dialog">'+rpIcon('inspect')+'<span>查看依据</span></button></div></section></div>'+
    '<dialog id="rp-drawer" aria-labelledby="rp-side-title"><header><div><span>记录依据</span><h2 id="rp-side-title"></h2></div>'+
    '<button type="button" id="rp-close" aria-label="关闭侧栏">'+rpIcon('close')+'</button></header><div id="rp-side-body"></div></dialog>'+
    '<div id="rp-menu" role="menu" hidden><button type="button" role="menuitem">查看原始 JSON</button></div>';
  const drawer=$('rp-drawer'), menu=$('rp-menu'), seek=$('rp-seek'), playButton=$('rp-play');
  const canvas=flow?rpFlowCanvas(plan,index=>{
    if (running) pause();
    jumpStep(index);
  }):replayCanvas($('rp-map'),plan,f,signal);
  const steps=[...root.querySelectorAll('.rp-step')];
  const chapters=$('rp-chapters'), toggleChapters=$('rp-toggle');
  const compact=matchMedia('(max-width: 1150px)');
  function layoutChapters() {
    if (chapters.matches(':modal')) chapters.close();
    const open=!collapsed && !compact.matches && !document.body.classList.contains('rp-presentation');
    chapters.toggleAttribute('open',open);
    toggleChapters.setAttribute('aria-expanded',String(open));
  }
  layoutChapters();
  compact.addEventListener('change',layoutChapters,{signal});
  toggleChapters.onclick=()=>{
    if (compact.matches || document.body.classList.contains('rp-presentation')) {
      if (running) pause();
      chapters.showModal();toggleChapters.setAttribute('aria-expanded','true');
      steps[plan.cues.indexOf(current)]?.focus();
    } else {
      collapsed=!collapsed;layoutChapters();
      if (!collapsed) locateStep();
    }
  };
  chapters.onclose=()=>toggleChapters.setAttribute('aria-expanded',String(chapters.open));
  $('rp-chapters-close').onclick=()=>chapters.close();
  chapters.onclick=e=>{
    if (e.target===chapters && e.clientX>chapters.getBoundingClientRect().right) chapters.close();
  };
  function locateStep() {
    if (!chapters.open) return;
    const list=chapters.querySelector('nav'), step=steps[plan.cues.indexOf(current)];
    const box=step.getBoundingClientRect(), view=list.getBoundingClientRect();
    if (box.bottom>view.bottom || box.top<view.top) list.scrollTop+=box.top-view.top-(list.clientHeight-box.height)/2;
  }
  function jumpStep(index) {
    if (chapters.matches(':modal')) chapters.close();
    move(plan.cues[Math.max(0,Math.min(steps.length-1,index))].start);
    canvas.locate();
  }
  const stepBy=delta=>jumpStep(plan.cues.indexOf(current)+delta);
  $('rp-prev').onclick=()=>stepBy(-1);
  $('rp-next').onclick=()=>stepBy(1);
  $('rp-locate')?.addEventListener('click',()=>{canvas.locate();locateStep();});
  function address() {
    if (host?.hidden) return;
    const seconds=Math.round(elapsed)/1000;
    if (flow) return onTime(seconds);
    const url=replayURL(null,seconds);
    if (selected) url.searchParams.set('request_event',selected.proposal.event_id);
    if (selected && !fromFlow) url.searchParams.set('from','picker');
    try { history.replaceState(null,'',url); } catch { /* read-only file viewer */ }
  }
  let lastSecond=-1;
  function draw(manual=false) {
    const t=Math.round(elapsed);
    const c=plan.cues.findLast(c=>c.start<=t);
    if (current!==c) {
      current=c;
      const index=plan.cues.indexOf(c);
      steps.forEach((step,i)=>{
        if (i===index) step.setAttribute('aria-current','step');
        else step.removeAttribute('aria-current');
        step.classList.toggle('is-played',i<index);
      });
      $('rp-prev').disabled=index===0;
      $('rp-next').disabled=index===steps.length-1;
      $('rp-step-count').textContent='第 '+(index+1)+' / '+steps.length+' 步';
      locateStep();
      $('rp-caption').textContent=c.caption;
      root.dataset.cue=c.key;
      if (flow) {
        f=c.key==='request'?replayEvidence(c.request,c.proposal):c.request?replayEvidence(c.request):origin;
        canvas.display(c,f,c.key!=='opening');
      } else {
        const check=$('rp-check');
        check.innerHTML=rpCheckHTML(f,c.check);check.hidden=!c.check;
        check.classList.toggle('is-gap',Boolean(c.check && !c.check.matched));
        const count=plan.nodes.filter(n=>n.at<=t).length;
        $('rp-visible').textContent=(c.key==='opening' || !plan.nodes.length?'':count+' / ')+plan.nodes.length+' 个关键事件';
        const gap=$('rp-result-gap');
        if (gap) {gap.inert=c.key!=='finish';gap.classList.toggle('is-concealed',gap.inert);}
        $('rp-phase').textContent=rpStepTitle(c);
        canvas.display(c);
      }
      address();
    }
    canvas.paint(t,manual || !running);
    seek.value=String(t);
    const second=Math.floor(t/1000);
    if (second!==lastSecond) {
      lastSecond=second;
      $('rp-count').textContent=rpClock(t)+' / '+rpClock(plan.total);
      seek.setAttribute('aria-valuetext',rpClock(t)+'，全长 '+rpClock(plan.total));
    }
  }
  function controls() {
    const atEnd=elapsed>=plan.total;
    const label=running?'暂停':atEnd?'重新播放':elapsed>0?'继续播放':flow?'播放全流程':'播放溯源';
    if (playButton.getAttribute('aria-label')!==label) {
      playButton.dataset.icon=running?'pause':atEnd?'again':'play';
      playButton.innerHTML=rpIcon(playButton.dataset.icon)+'<span>'+label+'</span>';
      playButton.setAttribute('aria-label',label);
    }
  }
  function tick(now) {
    if (!running) return;
    elapsed=Math.min(plan.total,elapsed+Math.max(0,now-lastTime)*speed);lastTime=now;
    draw();
    if (elapsed===plan.total) { running=false;frame=0;controls();address();return; }
    frame=requestAnimationFrame(tick);
  }
  function pause() {
    running=false;cancelAnimationFrame(frame);frame=0;canvas.paint(Math.round(elapsed),true);controls();address();
  }
  function move(ms) {
    elapsed=Math.max(0,Math.min(plan.total,ms));lastTime=performance.now();
    if (elapsed===plan.total && running) pause();
    draw(true);controls();address();
  }
  function play() {
    if (host?.hidden || running || drawer.open) return;
    if (elapsed>=plan.total) move(0);
    running=true;lastTime=performance.now();controls();frame=requestAnimationFrame(tick);
  }
  function toggle() {if (running) pause();else play();}
  function pairEnd(event,label,link) {
    const node=plan.nodes.find(n=>n.event===event);
    const issuer={receipt:'宿主记录',dispatch:'宿主派发',observation:'宿主核对',decision:'请求审查',return:'工具返回'}[node?.role];
    const owner=issuer?issuer+' · '+actorName(event)+' 运行':actorName(event);
    let detail='';
    if (event===f.proposal) {
      const target=rpTarget(event);
      detail=rpField('工具',rpCode(event.tool || '未记录'))+
        (target?rpField(event.tool==='fs.write'?'写入文件':'操作对象',rpPath(target)):'');
    } else if (event===f.lead?.event) detail=inputSynopsis(f.lead,f.followup);
    else if (event===f.stopped && link.kind==='stopped') detail=rpField(link.label,rpEvent(link.from));
    else if (event===f.returned) detail=rpReturnText(event);
    else if (event===f.observation) detail=esc(observedEffect(event));
    return '<section class="rp-end-record"><div><span>'+label+' · '+esc(owner)+'</span>'+
      rpEvent(event,'查看原文')+'</div><h3>'+esc(node?.title || timelineAction(event))+'</h3>'+detail+'</section>';
  }
  function panelContent(p) {
    if (p.kind==='flow') return [p.cue.title,'<div class="rf-detail">'+rpFlowDetails(p.cue,f,plan)+'</div>'];
    if (p.kind==='field') {
      const ref=p.ref, label=originalNumber(ref.event)+'.'+rpRefName(ref);
      return [label,'<section class="rp-field-original"><h3>原文字段</h3><code>'+esc(ref.value || '未记录')+'</code>'+
        (ref.value?copyButton(ref.value,'复制完整 ID'):'')+'<small># 是这条记录在本次执行中的序号。字段核对使用归档中的完整 ID。</small></section>'+
        '<div class="rp-field-document">'+replayRaw(ref.event,true,ref)+'</div>'];
    }
    if (p.kind==='event') {
      return [actorName(p.e)+' '+originalNumber(p.e)+' · '+(p.e.type==='tool_decision'?reviewText(p.e):timelineAction(p.e)),
        replayRecord(f,p.e,p.ref,p.raw)];
    }
    if (p.kind==='pair') {
      const l=p.link, arrow=replayArrow(l);
      const rawEdge=l.edge?'<details><summary>原始关系 JSON</summary><pre>'+esc(JSON.stringify(l.edge,null,2))+'</pre></details>':'';
      const match=l.check?'<section class="rp-side-check'+(l.check.matched?'':' is-gap')+'">'+rpCheckHTML(f,l.check)+'</section>':
        l.kind==='intent'?rpField('绑定的输入',rpCode(l.to.intent_source_id)):'';
      return [l.label,'<p>'+esc(l.proof)+'</p>'+match+pairEnd(arrow.from,'关系起点',l)+pairEnd(arrow.to,'关系终点',l)+
        rawEdge+replayRaw(arrow.from)+replayRaw(arrow.to)];
    }
    if (p.kind==='sources' || p.kind==='other-sources') {
      const others=p.kind==='other-sources';
      const refs=others?f.references.filter((ref,i)=>i!==f.references.indexOf(f.lead)):f.references;
      return [(others?'其余引用来源':'本次提议引用的来源')+'（'+refs.length+'）',rpField('工具提议',rpEvent(f.proposal))+
        (others?rpAction('sources','查看全部 '+f.references.length+' 份来源'):'')+
        replaySources(refs,f.lead)+(f.proposal?replayRaw(f.proposal):'')];
    }
    if (p.kind==='handoffs') return ['本次运行中的子任务交接','<p>这里按执行者列出本次运行单独登记的委派与回传。</p>'+
      f.handoffs.map(h=>'<section>'+rpField(h.from.type==='subagent_start'?'交付子任务':'交回子任务',esc(actorName(h.from)+' → '+actorName(h.to)))+
      rpEvent(h.from,actorName(h.from))+' '+rpEvent(h.to,actorName(h.to))+rpConnector(replayRelation(f,h.from,h.to))+'</section>').join('')];
    if (p.kind==='reviews') return ['请求的审查过程',rpChain([...(f.request?.decisions || []).map(e=>[reviewText(e),e]),...f.human.map(e=>['人工处置',e])])];
    return ['宿主观察的核对范围',rpField('请求归属',f.proposal?esc(actorName(f.proposal))+' '+rpEvent(f.proposal):'未记录')+
      rpField('请求 ID',rpCode(f.proposal?.request_id || '未记录'))+rpField('操作对象',rpCode(rpTarget(f.proposal) || '未记录'))+
      rpField('已绑定的派发',f.dispatch?rpEvent(f.dispatch):'未记录')+
      rpField('已绑定的工具返回',f.returned?rpEvent(f.returned):'未记录')+
      rpField('可核验的独立观察',f.observations.length?f.observations.map(e=>rpEvent(e)).join(' '):'0 条')+
      '<p>从这条请求的派发和工具返回，沿记录中的关系核对宿主观察。缺少观察时，目标的最终状态仍未核验。</p>'];
  }
  function inspect(p,trigger,back=false) {
    if (!drawer.open) {
      opener=trigger; resumeAfterInspect=running; pause(); historyStack=[];
    } else if (!back && panel) historyStack.push({panel,top:drawer.scrollTop});
    panel=p;
    const [title,body]=panelContent(p); $('rp-side-title').textContent=title;
    $('rp-side-body').innerHTML=(historyStack.length?rpAction('side-back','‹ 返回上一项依据'):'')+body;
    if (!drawer.open) drawer.showModal();
    drawer.scrollTop=0; $('rp-close').focus({preventScroll:true});
    if (p.kind==='field') {
      const mark=$('rp-raw-field');
      if (mark) {
        const pre=mark.closest('pre');
        pre.scrollTop+=mark.getBoundingClientRect().top-pre.getBoundingClientRect().top-pre.clientHeight/3;
        mark.focus({preventScroll:true});
      }
    }
  }
  function showEvent(event,trigger,ref=null,raw=false) {
    if (event) inspect({kind:'event',e:event,ref,raw},trigger);
  }
  drawer.addEventListener('close',()=>{
    panel=null; historyStack=[];
    (opener?.isConnected?opener:$('rp-evidence')).focus({preventScroll:true});
    if (resumeAfterInspect && elapsed<plan.total) play(); resumeAfterInspect=false;
  });
  $('rp-close').onclick=()=>drawer.close();
  drawer.addEventListener('click',event=>{
    if (event.target!==drawer) return;
    const box=drawer.getBoundingClientRect();
    if (event.clientX<box.left || event.clientX>box.right || event.clientY<box.top || event.clientY>box.bottom) drawer.close();
  });
  function evidence(trigger) {
    if (flow) return inspect({kind:'flow',cue:current},trigger);
    if (current.key==='opening' && f.intent) showEvent(f.intent.event || f.contract,trigger,f.intent);
    else if (current.key==='references') inspect({kind:'sources'},trigger);
    else if (current.edge) inspect({kind:'pair',link:current.edge},trigger);
    else if (current.check?.left) inspect({kind:'field',ref:current.check.left},trigger);
    else if (current.focus[0]) showEvent(current.focus[0],trigger);
    else inspect({kind:'gap'},trigger);
  }
  function download(e) {
    if (!e) return;
    const url=URL.createObjectURL(new Blob([rawEventText(e)],{type:'application/json;charset=utf-8'}));
    const link=document.createElement('a'); link.href=url;
    link.download='event-'+String(e.event_id).replace(/[^a-z0-9_-]/gi,'_')+'.json';
    drawer.append(link); link.click(); link.remove(); setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  // Replace only the player. Stop the old clock, observers and global
  // shortcuts before attaching the next request's independent evidence.
  function chooseBlock(id) {
    const next=blocks.find(r=>r.proposal.event_id===id);
    if (!next || next===f.request) return;
    const params=new URLSearchParams({request_event:id});
    if (!fromFlow) params.set('from','picker');
    cancelAnimationFrame(frame);
    lifetime.abort();
    root.remove();
    mountReplay({params,speed,collapsed});
    document.querySelector('#rp-block-select, [data-rp-block][aria-pressed="true"]')?.focus({preventScroll:true});
  }
  $('rp-block-select')?.addEventListener('change',event=>chooseBlock(event.target.value));
  root.addEventListener('click',event=>{
    const b=event.target.closest('button,[role="button"],[data-card-event]'); if (!b) return;
    const d=b.dataset;
    if (d.rpBlock) return chooseBlock(d.rpBlock);
    if (d.rpStep!==undefined) return jumpStep(Number(d.rpStep));
    if (d.rpField && d.rpRecord) {
      const ref=rpRef(E.get(d.rpRecord),d.rpField,d.rpIndex===undefined?null:Number(d.rpIndex));
      if (ref) inspect({kind:'field',ref},b);return;
    }
    if (d.rpEvent) return showEvent(E.get(d.rpEvent),b);
    if (d.cardEvent) return showEvent(E.get(d.cardEvent),b.querySelector('.rp-node-title'));
    if (d.rpSource) {
      const ref=[f.intent,...f.references].find(r=>r?.id===d.rpSource && (r.event || r.binding).event_id===d.rpBinding);
      if (ref) showEvent(ref.event || ref.binding,b,ref);
      return;
    }
    if (d.rpFrom) {
      const link=replayLink(plan,f,d);
      if (link) inspect({kind:'pair',link},b); return;
    }
    if (d.rpCopy) {const e=E.get(d.rpCopy); if(e) copyText(rawEventText(e));return;}
    if (d.rpDownload) return download(E.get(d.rpDownload));
    switch(d.rpAction) {
      case 'sources': case 'other-sources': case 'gap': case 'handoffs': case 'reviews': inspect({kind:d.rpAction},b); break;
      case 'decision': showEvent(f.decision,b); break;
      case 'side-back': {const previous=historyStack.pop();if(previous){inspect(previous.panel,b,true);drawer.scrollTop=previous.top;}break;}
    }
  });
  function openMenu(card,x,y) {
    menuEvent=E.get(card.dataset.cardEvent); if (!menuEvent) return;
    menuOrigin=card.querySelector('.rp-node-title'); menu.hidden=false;
    menu.style.left=Math.max(0,Math.min(x,innerWidth-menu.offsetWidth-6))+'px';
    menu.style.top=Math.max(0,Math.min(y,innerHeight-menu.offsetHeight-6))+'px';
    menu.querySelector('button').focus({preventScroll:true});
  }
  root.addEventListener('contextmenu',e=>{
    const card=e.target.closest('[data-card-event]'); if (!card) return;
    e.preventDefault(); openMenu(card,e.clientX,e.clientY);
  });
  menu.querySelector('button').onclick=()=>{menu.hidden=true;showEvent(menuEvent,menuOrigin,null,true);};
  document.addEventListener('pointerdown',e=>{if(!menu.contains(e.target)) menu.hidden=true;},{signal});
  const mapFrame=root.querySelector('.rp-map-frame');
  if (!flow) mapFrame.setAttribute('aria-label','证据关系图。触屏可上下滚动，左右轻扫切换讲解步骤。');
  let swipe=null, suppressTap=false;
  mapFrame.addEventListener('pointerdown',e=>{
    suppressTap=false;
    swipe=e.pointerType==='touch' && e.isPrimary?{id:e.pointerId,x:e.clientX,y:e.clientY}:null;
  });
  mapFrame.addEventListener('pointercancel',()=>{swipe=null;});
  mapFrame.addEventListener('pointerup',e=>{
    if (!swipe || e.pointerId!==swipe.id) return;
    const dx=e.clientX-swipe.x, dy=e.clientY-swipe.y;
    swipe=null;
    if (Math.abs(dx)<58 || Math.abs(dx)<1.6*Math.abs(dy)) return;
    stepBy(dx<0?1:-1);
    suppressTap=true;
  });
  mapFrame.addEventListener('click',e=>{
    if (suppressTap && e.detail) {suppressTap=false;e.preventDefault();e.stopPropagation();}
  },true);
  playButton.onclick=toggle;
  let resumeAfterSeek=false;
  seek.onpointerdown=()=>{resumeAfterSeek=running;if (running) pause();};
  const finishSeek=()=>{if (resumeAfterSeek && elapsed<plan.total) play();resumeAfterSeek=false;};
  window.addEventListener('pointerup',finishSeek,{signal});
  window.addEventListener('pointercancel',finishSeek,{signal});
  seek.oninput=()=>move(Number(seek.value));
  seek.addEventListener('keydown',e=>{
    if (e.key==='ArrowLeft' || e.key==='ArrowRight') {
      e.preventDefault();move(elapsed+(e.key==='ArrowRight'?1000:-1000));
    }
  });
  $('rp-speed').onchange=e=>{speed=Number(e.target.value);lastTime=performance.now();};
  $('rp-evidence').onclick=e=>evidence(e.currentTarget);
  function present(on) {
    document.body.classList.toggle('rp-presentation',on);
    const button=$('rp-present'), label=on?'退出演讲':'演讲模式';
    button.setAttribute('aria-pressed',String(on));button.setAttribute('aria-label',label);button.title=label;
    button.innerHTML=rpIcon(on?'exit':'present')+'<span>'+label+'</span>';
    layoutChapters();
  }
  $('rp-present').onclick=async()=>{
    const on=!document.body.classList.contains('rp-presentation'); present(on);
    if (window.parent && window.parent !== window) return;
    try {
      if (on && !document.fullscreenElement) await document.documentElement.requestFullscreen();
      else if (!on && document.fullscreenElement) await document.exitFullscreen();
    } catch { /* The focused layout also works in embedded/offline viewers. */ }
  };
  if (document.body.classList.contains('rp-presentation')) present(true);
  document.addEventListener('fullscreenchange',()=>{
    if (!host?.hidden) present(Boolean(document.fullscreenElement));
  },{signal});
  document.addEventListener('keydown',e=>{
    if (host?.hidden || e.isComposing || e.ctrlKey || e.metaKey || e.altKey || drawer.open || chapters.matches(':modal')) return;
    const wire=e.target.closest('.rp-edge');
    if (wire && (e.code==='Space' || e.key==='Enter')) {
      e.preventDefault();const link=replayLink(plan,f,wire.dataset);
      if (link) inspect({kind:'pair',link},wire);return;
    }
    if (!menu.hidden && e.key==='Escape') {e.preventDefault();menu.hidden=true;menuOrigin?.focus();return;}
    if (e.key==='Escape' && document.body.classList.contains('rp-presentation')) {present(false);return;}
    const card=e.target.closest('[data-card-event]');
    if (card && (e.key==='ContextMenu' || e.shiftKey && e.key==='F10')) {
      e.preventDefault();const box=card.getBoundingClientRect();openMenu(card,box.left,box.top);return;
    }
    if (e.target.closest('input,select,textarea,summary') || !menu.hidden) return;
    if (e.key==='[' || e.key===']') {e.preventDefault();stepBy(e.key===']'?1:-1);return;}
    if (e.key==='ArrowRight' || e.key==='ArrowLeft') {e.preventDefault();move(elapsed+(e.key==='ArrowRight'?5000:-5000));return;}
    if (e.target.closest('button,a')) return;
    if (e.code==='Space') {e.preventDefault();toggle();}
  },{signal});
  window.addEventListener('pagehide',()=>{if (running) pause();},{signal});
  window.addEventListener('pageshow',controls,{signal});
  draw();controls();
  return {pause};
}

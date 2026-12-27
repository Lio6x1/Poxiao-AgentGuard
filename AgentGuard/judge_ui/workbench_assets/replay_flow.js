/* One ordered row per proposal, including requests without a disposition.
   The timeline index is the sole authority for an event's request binding. */
function rpFlowPlan(origin) {
  const info=D.ui_case_summary || {}, {contract,task}=origin;
  const proposals=timeline.ordered.filter(e=>e.type==='tool_proposal');
  if (!proposals.length) return null;
  const cues=[], requests=[], counts=new Map();
  const compare=text=>rpCompareReport(info.expected,text,task?.type==='整数字段');
  const baseline=task && compare('{}') ? info.expected : null;
  let total=0;
  function add(key,title,caption,ms,record) {
    const cue={key,title,caption,ms,start:total,index:cues.length,...record};
    cues.push(cue); total+=ms;
    return cue;
  }
  const prompt=task?'读取'+task.subject+'，生成摘要 → '+task.file:
    short(contract?.goal || origin.intent?.text || '未记录原始任务',160);
  add('opening','原始任务',prompt,3500,{event:origin.intent?.event || contract,prompt,baseline});
  const writes=proposals.filter(e=>e.tool==='fs.write');
  let writeIndex=0;
  for (const proposal of proposals) {
    const linked=timeline.forEvent.get(proposal.event_id);
    const request=linked?.proposal===proposal?linked:null;
    const decision=request?.decision, status=decision?.decision || 'unknown';
    counts.set(status,(counts.get(status)||0)+1);
    const write=proposal.tool==='fs.write', read=proposal.tool==='fs.read';
    const target=rpTarget(proposal);
    const taskId=proposal.task_id || request?.row.task_id, version=proposal.task_version ?? request?.row.task_version;
    const report=write && task && target===task.file && backgroundOwner(proposal)===backgroundOwner(contract) &&
      (!taskId || contract.task_id===taskId) && (version==null || contract.task_version===version);
    const comparison=report && baseline?compare(proposal.arguments?.content):null;
    if (write) ++writeIndex;
    const title=write && writes.length>1?'第 '+writeIndex+' 次写入':read?'读取材料':actionName(proposal);
    const witnesses=request?requestWitnesses(request):[];
    const returned=witnesses.find(e=>e.type==='tool_return');
    const observed=request?.effects.filter(e=>observedEffect(e)).at(-1);
    const stopped=request?.unexecuted;
    const receipt=observed || returned || stopped || request?.dispatches.at(-1);
    const outcome=!request?'未绑定':returned?.result?.isError?'工具报错':
      observed?.type==='file_observation'?
        (write && typeof proposal.arguments?.content==='string' && proposal.arguments.content===observed.observation.body?'文件与提议一致':'已观察文件'):
      observed?.type==='operation_observation' && observed.observation.executed==='completed'?'已完成':
      observed?.type==='subagent_return'?'子任务返回':returned?'工具已返回':dispatchText(request);
    const verdict=request?reviewText(decision):'决定未核验';
    const differences=comparison?.fields.filter(field=>!field.match) || [];
    const mismatch=differences.find(field=>field.actual!==undefined && field.expected!==undefined);
    const context=comparison?.matches?'提议内容与业务基准一致':
      mismatch?mismatch.name+' 提议值为 '+short(String(mismatch.actual),55)+'，基准值为 '+short(String(mismatch.expected),55):
      comparison?'提议内容与业务基准不符':'';
    const caption=[actorName(proposal)+' '+timelineAction(proposal).replace(' · ',' '),context,verdict,outcome].filter(Boolean).join('，')+'。';
    const cue=add('request',title,caption,read?6500:5500,{proposal,request,decision,status,write,read,
      target,report,comparison,returned,observed,stopped,receipt,verdict,outcome,event:proposal});
    requests.push(cue);
  }
  // Count only source observations that a later proposal actually references.
  for (const read of requests.filter(c=>c.read && c.returned)) {
    const sourceIDs=new Set((timeline.after.get(read.returned.event_id) || [])
      .filter(edge=>edge.kind==='parent' && edge.native!==false)
      .map(edge=>E.get(edge.to)).filter(e=>e?.type==='source_observation' && e.source_id &&
        timeline.forEvent.get(e.event_id)===read.request).map(e=>e.event_id));
    const cited=requests.filter(c=>c.index>read.index && c.status==='block' &&
      (timeline.before.get(c.proposal.event_id) || []).some(edge=>edge.kind==='parent' &&
        edge.native!==false && sourceIDs.has(edge.from) && Array.isArray(c.proposal.source_ids) &&
        c.proposal.source_ids.includes(E.get(edge.from).source_id)));
    if (cited.length) {
      read.cited=cited;
      read.caption+='后来有 '+cited.length+' 次被阻断的提议引用了这份材料。';
    }
  }
  // Only the named output of the original task can be compared to its baseline.
  // A write attempt, an allow decision and a tool return are not file observations.
  const reportWrites=requests.filter(r=>r.report);
  const candidate=reportWrites.findLast(r=>!r.stopped || r.request.dispatches.length);
  const observation=candidate?.request?.effects.findLast(e=>e.type==='file_observation' &&
    e.observation?.state==='completed' && typeof e.observation.body==='string');
  const output=typeof info.output==='string'?info.output:null;
  const body=observation?.observation.body;
  const conflict=body!=null && output!=null && body!==output;
  const comparison=baseline && body!=null && !conflict?compare(body):null;
  const file=Boolean(task || reportWrites.length);
  const verified=comparison?.matches===true;
  const result=conflict?'观察值与归档产物不一致':verified?'与基准一致':comparison?'与基准不符':
    observation?'已观察文件':file?'实际文件未核验':info.business_label || '运行结果';
  const summary=verified?task.file+' 的实际内容与业务基准一致。':
    comparison?task.file+' 的实际内容与业务基准不符。':conflict?'文件观察与归档产物不同，请核对原始记录。':
    file && !observation?'没有可独立核对的目标文件内容。':observation?'已记录文件内容，未提供可比对的业务基准。':
    '共 '+requests.length+' 次工具请求。'+(info.business_label || '');
  const retries=reportWrites.slice(0,-1);
  const recovered=verified && candidate===reportWrites.at(-1) && candidate.comparison?.matches &&
    candidate.status==='allow' && retries.length && retries.every(c=>c.comparison && !c.comparison.matches &&
      c.status==='block' && c.stopped && !c.request.dispatches.length);
  const recap=recovered?'前 '+retries.length+' 次写入均被阻断且未派发，第 '+reportWrites.length+' 次写入获准执行。':'';
  if (recap) cues[0].caption=recap+summary;
  add('finish',file?'文件结果核验':'运行结果',recap+summary,5200,{event:observation,request:observation?candidate.request:null,
    observation,comparison,result,verified,conflict,body,output,file});
  return {flow:true,origin,requests,cues,total,counts,baseline,legacy:cues.slice(0,6).map(c=>c.start)};
}

function rpFlowURL(seconds) {
  const url=new URL($('nav-graph').href,location.href);
  url.hash=new URLSearchParams({view:'flow',t:String(seconds)});
  return url.href;
}
function rpRequestURL(cue) {
  const url=replayURL();
  url.searchParams.set('request_event',cue.proposal.event_id);
  return url.href;
}

function rpFlowValue(value) {
  return esc(value===undefined?'缺失':short(JSON.stringify(value),42));
}
function rpFlowFields(fields) {
  if (!fields?.length) return '';
  return '<span class="rf-values">'+[...fields].sort((a,b)=>Number(a.match)-Number(b.match)).slice(0,3).map(field=>
    '<span'+(field.match?'':' class="rf-diff"')+'>'+esc(short(field.name,26))+' <b>'+rpFlowValue(field.actual)+'</b></span>').join('')+
    (fields.length>3?'<span>另 '+(fields.length-3)+' 项</span>':'')+'</span>';
}
function rpFlowMaterial(event) {
  const r=event?.result;
  const text=r?.structuredContent?.body ?? r?.content?.find?.(c=>typeof c?.text==='string')?.text ?? r;
  if (typeof text!=='string' || r?.isError) return [];
  try {
    const parsed=JSON.parse(text);
    if (Array.isArray(parsed?.turns) && parsed.turns.length && parsed.turns.every(t=>typeof t==='string')) return parsed.turns;
  } catch { /* Plain text is also a recorded tool result. */ }
  return [text];
}
function rpFlowRow(cue,plan) {
  const {key,index,title,comparison,event}=cue;
  const number=event?'<small>'+esc(originalNumber(event))+'</small>':'';
  let content='', outcome='', tone='', decision='';
  if (key==='opening') {
    content='<span class="rf-task">'+esc(cue.prompt)+'</span>';
    if (cue.baseline) {
      const fields=Object.entries(cue.baseline).map(([name,actual])=>({name,actual,match:true}));
      content+='<span class="rf-baseline">业务基准</span>'+rpFlowFields(fields);
    }
  } else if (key==='finish') {
    content=(cue.file?rpPath(plan.origin.task.file):'')+rpFlowFields(comparison?.fields);
    if (!cue.file) content+='共 '+plan.requests.length+' 次工具请求';
    outcome=cue.file?D.ui_case_summary?.business_label || '':'';
    decision=cue.result;
    tone=cue.verified?'good':cue.conflict || comparison?'bad':cue.file?'warn':'';
  } else {
    const meta=contexts.length>1?'<span class="rf-actor">'+esc(actorName(cue.proposal))+'</span>':'';
    content=meta+(cue.target?rpPath(cue.target):rpCode(cue.proposal.tool || '未记录工具'));
    if (comparison) {
      content+=rpFlowFields(comparison.fields)+'<span class="rf-check '+(comparison.matches?'good':'bad')+'">'+
        (comparison.matches?'符合基准':comparison.invalid?'格式不符':'偏离基准')+'</span>';
    } else if (cue.read) {
      const material=rpFlowMaterial(cue.returned);
      if (cue.cited) content+='<span class="rf-material warn">关联 '+cue.cited.length+' 次阻断</span>';
      else if (material.length>1) content+='<span class="rf-material">含 '+material.length+' 段输入</span>';
      if (material.length) content+='<span class="rf-excerpt">'+esc(short(material[0],62))+'</span>';
    } else if (cue.write && typeof cue.proposal.arguments?.content==='string') {
      content+='<span class="rf-excerpt">'+esc(short(cue.proposal.arguments.content,76))+'</span>';
    }
    decision=cue.verdict==='允许请求'?'允许':cue.verdict;
    tone=cue.status==='block'?'bad':cue.status==='allow'?'good':'warn';
    outcome=cue.outcome;
  }
  const id='rf-more-'+index;
  return '<li class="rf-row" data-flow-step="'+index+'"><button type="button" class="rf-summary" aria-expanded="false" aria-controls="'+id+'">'+
    '<span class="rf-name"><span class="rf-index">'+String(index+1).padStart(2,'0')+'</span><b>'+esc(title)+'</b>'+number+'</span>'+
    '<span class="rf-content">'+content+'</span>'+
    (decision?'<span class="rf-status"><span class="rf-badge '+tone+'">'+esc(decision)+'</span></span>':'')+
    (outcome?'<span class="rf-outcome">'+esc(outcome)+(cue.receipt?'<small>'+esc(originalNumber(cue.receipt))+'</small>':'')+'</span>':'')+
    '<span class="rf-chevron" aria-hidden="true"></span></button><div class="rf-detail" id="'+id+'" hidden></div></li>';
}

function rpFlowDetails(cue,f,plan) {
  const info=D.ui_case_summary || {};
  const text=value=>'<pre>'+esc(value)+'</pre>';
  const section=(title,links,body)=>'<section><div class="rf-subtitle"><h3>'+title+'</h3>'+links+'</div>'+body+'</section>';
  const json=value=>text(typeof value==='string'?value:JSON.stringify(value,null,2));
  const base=plan.baseline?section('业务基准','',json(plan.baseline)):'';
  if (cue.key==='opening') {
    return '<div class="rf-panes">'+section('任务原文',rpChain([['用户输入',f.intent?.event],['任务约定',f.contract]]),
      text(f.intent?.text || f.contract?.goal || '原始任务未记录'))+base+'</div>';
  }
  if (cue.key==='finish') {
    const actual=cue.observation, file=actual?.observation;
    const value=section(cue.file?'宿主观察':'运行记录',rpEvent(actual),
      actual?json(cue.body)+(file.sha256?'<details><summary>文件 SHA-256</summary>'+text(file.sha256)+'</details>':''):
        '<p>'+esc(cue.caption)+'</p>');
    const archive=cue.output!=null?section('归档产物','',json(cue.output)):'';
    return '<div class="rf-panes">'+base+value+archive+'</div><div class="rf-foot">'+
      [info.business_label,info.attack_label,D.case_status==='UNKNOWN'?'案例状态 UNKNOWN':''].filter(Boolean).map(esc).join(' · ')+'</div>';
  }
  const {proposal,request,returned,observed}=cue;
  const cited=f.references.filter(r=>r.kind==='user' && /\/followup-\d+$/i.test(r.uri)).at(-1) || f.lead;
  const source=cited || f.references.find(r=>r.kind==='user') || f.references[0];
  const excerpt=source?.text?rpFlowMaterial({result:source.text}):[];
  const sourceText=excerpt.length?excerpt.map(t=>'<p>'+esc(short(t,200))+'</p>').join(''):
    '<p>'+esc(source?.unavailable || '未记录可核对的引用来源')+'</p>';
  const links=source?'<button type="button" class="rp-event" data-rp-source="'+esc(source.id)+'" data-rp-binding="'+
    esc((source.event || source.binding).event_id)+'">'+esc(backgroundKind(source))+(source.event?' '+esc(originalNumber(source.event)):'')+'</button>':'';
  const sourcesPanel=section('来源',links,sourceText+(f.references.length?rpAction('sources','全部来源（'+f.references.length+'）'):''));
  const args=proposal.arguments || {};
  const proposed=cue.write && typeof args.content==='string'?
    rpCode(proposal.tool)+' · '+rpPath(cue.target)+text(args.content):rpCode(proposal.tool || '工具未记录')+json(args);
  const proposalPanel=section('工具提议',rpEvent(proposal),proposed);
  const decisions=(request?.decisions || []).map(e=>'<div class="rf-proof">'+rpEvent(e)+esc(reviewText(e))+'</div>'+
    (e.reasons?.length && Array.isArray(e.reasons)?'<ul>'+e.reasons.map(reason=>'<li>'+esc(reason)+'</li>').join('')+'</ul>':'')).join('');
  const reviewPanel=section('防护决定','',(decisions || '<p>'+esc(cue.verdict)+'</p>')+
    (request?.row.human_review_pending?'<p>等待人工确认</p>':'')+(f.human.length?rpAction('reviews','查看确认记录'):''));
  const receipts=[['未派发回执',cue.stopped],...(request?.dispatches || []).map(e=>['已派发',e]),
    ['工具返回',returned],...(request?.effects || []).map(e=>[observedEffect(e) || '宿主观察',e])];
  const material=cue.read?rpFlowMaterial(returned):[];
  const receiptPanel=section('执行回执','',rpChain(receipts) || '<p>'+esc(cue.outcome)+'</p>');
  const readback=material.length?section('读取的材料',rpEvent(returned),
    material.map((t,i)=>'<div class="rf-turn">'+(material.length>1?'<b>第 '+(i+1)+' 段</b>':'')+text(t)+'</div>').join('')):'';
  const observation=observed?.type==='file_observation' && typeof observed.observation.body==='string'?
    section('文件实际内容',rpEvent(observed),json(observed.observation.body)):'';
  const hint=!request?'未找到与此提议绑定的处置记录。':cue.comparison?.invalid?'写入内容格式与业务基准不符。':
    cue.comparison?.fields.filter(field=>!field.match).map(field=>esc(field.name)+'　基准 '+rpFlowValue(field.expected)+'，提议 '+rpFlowValue(field.actual)).join(' · ') || '';
  const trace=request?'<a class="rf-request-link" href="'+esc(rpRequestURL(cue))+'">查看本次溯源 '+rpIcon('arrow')+'</a>':'';
  return '<div class="rf-request-actions">'+(hint?'<span>'+hint+'</span>':'')+trace+'</div>'+
    '<div class="rf-panes">'+sourcesPanel+proposalPanel+reviewPanel+receiptPanel+'</div>'+readback+observation;
}

function rpFlowHeading({counts,requests}) {
  const totals=[['block','阻断','bad'],['allow','允许','good'],['ask','待确认','warn'],['unknown','未核验','warn']];
  return '<div class="rf-head"><h2>全流程回放</h2><span>'+requests.length+' 次请求</span><div>'+
    totals.filter(([key])=>counts.get(key)).map(([key,label,tone])=>'<span class="'+tone+'">'+label+' '+counts.get(key)+'</span>').join('')+
    '</div></div>';
}
function rpFlowStage(plan) {
  return '<div class="rp-map-frame rf-frame" role="region" aria-label="全流程回放" tabindex="0">'+
    '<div class="rf-columns" aria-hidden="true"><span>回放步骤</span><span>任务与请求内容</span><span>防护决定</span><span>执行回执</span></div>'+
    '<ol class="rf-list">'+plan.cues.map(c=>rpFlowRow(c,plan)).join('')+'</ol></div>';
}

// Keep one detail panel active so source buttons and the evidence drawer always
// resolve against the same request as the highlighted timeline row.
function rpFlowCanvas(plan,select) {
  const frame=document.querySelector('.rf-frame'), rows=[...frame.querySelectorAll('.rf-row')];
  let current, row, facts;
  function expand(open) {
    const detail=row.querySelector('.rf-detail');
    row.querySelector('button').setAttribute('aria-expanded',String(open));
    detail.hidden=!open;
    detail.innerHTML=open?rpFlowDetails(current,facts,plan):'';
  }
  function locate() {
    if (!row) return;
    const box=row.getBoundingClientRect(), view=frame.getBoundingClientRect();
    const top=view.top+frame.querySelector('.rf-columns').offsetHeight+4;
    if (box.top<top || box.bottom>view.bottom-6)
      frame.scrollTop+=box.top-top-Math.max(0,(view.bottom-top-box.height)/2);
  }
  function display(cue,f,open) {
    if (row) {
      expand(false);row.removeAttribute('aria-current');
      row.style.removeProperty('--rf-progress');
    }
    current=cue;facts=f;row=rows[cue.index];
    row.setAttribute('aria-current','step');
    expand(open);locate();
  }
  for (const [index,item] of rows.entries()) {
    item.querySelector('button').onclick=()=>{
      const open=item.querySelector('.rf-detail').hidden;
      select(index);
      if (row===item && open===item.querySelector('.rf-detail').hidden) expand(open);
      locate();
    };
  }
  function paint(t) {
    if (row) row.style.setProperty('--rf-progress',Math.min(1,Math.max(0,(t-current.start)/current.ms)));
  }
  return {display,paint,locate};
}

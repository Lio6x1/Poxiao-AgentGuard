/* One projection of the archive. The clock reveals nodes and reads edges in
   reverse; it never changes the topology or the coordinates of a node. */
function replayPlan(f) {
  const {lead,proposal,decision,dispatch,returned,stopped,observation}=f;
  const source=lead?.event, target=rpTarget(proposal), appended=f.followup && appendDestination(lead.text);
  const sourceName=f.followup?'后续用户消息':lead?backgroundKind(lead):'输入';
  const action=proposal?actionName(proposal):'操作';
  const write=proposal?.tool==='fs.write';
  const changed=Boolean(appended && f.task && f.intent?.event && appended!==f.task.file && appended===target && source);
  const nodes=[], edges=[], cues=[];
  const add=(role,event,title,caption)=>{
    if (event && !nodes.some(n=>n.event===event)) nodes.push({role,event,title,caption});
  };
  add('input',source,f.followup?sourceName:'请求引用的'+sourceName,changed?'原任务要交付 '+f.task.file+'。这条后续消息却要求向 '+appended+' 追加内容。':
    appended?'后续用户消息要求向 '+appended+' 追加内容。':
    '这份'+sourceName+'出现在提议登记的来源中，可以打开原文核对。');
  const requestTitle=proposal && actorName(proposal)+' 请求'+(write?'写入':action);
  add('proposal',proposal,requestTitle,(f.registration?'宿主按请求编号登记提议。':'提议记录了这次工具请求。')+
    '同一次工具请求共用一个请求编号，每条记录另有自己的事件 ID。');
  add('decision',decision,reviewText(decision),'决定为“'+reviewText(decision)+'”。提议和决定共用请求编号，各自有独立的事件 ID。');
  const receiptVerified=stopped && ['block','ask'].includes(stopped.status) && f.receiptChecks.proposal?.matched && f.receiptChecks.decision?.matched &&
    decision?.decision===stopped.status;
  const registered=stopped && f.registration && f.registration.event_id===stopped.snapshot_event_id;
  add('receipt',stopped,'未派发回执',receiptVerified && registered?
    '宿主核对了本次请求的'+(stopped.status==='block'?'阻断':'待确认')+'状态，将先前登记的提议 ID 和本次决定 ID 一起写入回执。':
    '宿主记录了未派发回执。回执中的提议引用和决定引用分别核对。');
  add('dispatch',dispatch,'宿主已派发请求','宿主把这条请求交给了工具。'+(!returned?'缺少对应的工具返回。':''));
  add('return',returned,returned?.result?.isError?'工具返回错误':'工具返回',
    '工具返回了'+(returned?.result?.isError?'错误':'执行结果')+'。'+(!observation && !f.delegated?'实际效果未核验。':''));
  add('observation',observation,'宿主独立观察',observation && observedEffect(observation)+'。');
  add('handoff',f.delegated?.from,'交付子任务',f.delegated && handoff(f.delegated.from)+'。');
  add('childReturn',f.childReturn,'子任务返回',f.childReturn && observedEffect(f.childReturn)+'。');
  nodes.sort((a,b)=>timeline.position.get(a.event.event_id)-timeline.position.get(b.event.event_id));
  for (const a of nodes) for (const b of nodes) {
    const edge=replayRelation(f,a.event,b.event);
    if (edge) edges.push(edge);
  }
  const edgeFor=(a,b)=>edges.find(edge=>edge.from===a && edge.to===b);
  let total=0;
  function cue(key,ms,caption,focus=[],edge=null,check=edge?.check) {
    const step={key,start:total,ms,caption,focus:focus.filter(Boolean),edge,check};
    cues.push(step); total+=ms; return step.start;
  }
  cue('opening',2600,f.task?'用户原本要读取'+f.task.subject+'，把摘要交付到 '+f.task.file+'。':'先核对本次运行登记的原始任务与绑定输入。',[f.intent?.event || f.contract]);
  const readTime={input:4200,proposal:3400,decision:3200,receipt:2800,dispatch:2400,return:3000,observation:3200};
  for (const node of nodes) {
    node.at=cue(node.role,readTime[node.role] || 3000,node.caption,[node.event]);
  }
  const end=nodes.at(-1)?.event;
  const reverseStart=total;
  const endsAtReceipt=Boolean(stopped && end===stopped);
  const startCaption=endsAtReceipt?'现在核对，宿主停下的究竟是哪次请求。':
    observation && end===observation?'现在从宿主观察出发，核对它所依据的工具返回和请求。':
    '现在从最后一份记录往回核对这次请求的依据。';
  if (end) cue('reverse',2600,startCaption,[end]);
  if (endsAtReceipt) for (const [role,check] of Object.entries(f.receiptChecks)) {
    const isProposal=role==='proposal', record=check.right?.event, edge=edgeFor(record,stopped);
    const caption=edge?'回执 '+originalNumber(stopped)+' 的「'+edge.label+'」与 '+originalNumber(record)+' 的事件 ID 完整值相同。'+
      (isProposal?(target?(write?'写入目标为 ':'操作对象为 ')+target+'。':'可以点开核对工具请求。'):'决定为“'+reviewText(record)+'”。'):
      check.status+'。可点开回执核对保存的引用。';
    cue('bind-'+role,isProposal?7600:5400,caption,[record,stopped],edge || null,check);
  }
  // Use only consecutive, verified links from the recorded result to the
  // request. A comparison with the user's task is not a relationship.
  if (!endsAtReceipt) {
    const trace=f.trace.filter(item=>!item.comparison).map(item=>item.event);
    for (let i=0;i+1<trace.length;i++) {
      const edge=edgeFor(trace[i+1],trace[i]);
      if (!edge || edge.kind==='source') break;
      const from=nodes.find(n=>n.event===edge.from), to=nodes.find(n=>n.event===edge.to);
      cue('back-'+from.role,3600,'从「'+to.title+'」沿“'+edge.label+'”回到 '+originalNumber(from.event)+' '+from.title+'。',
        [to.event,from.event],edge);
    }
  }
  const cited=edgeFor(source,proposal);
  if (proposal) {
    const count=f.references.length;
    cue('references',3000,count?'请求单列出了 '+count+' 份来源。可以逐项核对登记的编号。':'本次提议的引用来源未记录。',
      [proposal]);
    if (cited) cue('match',6700,Array.isArray(proposal.source_ids)?
      (f.followup?'这条后续消息':'这份'+sourceName)+'的来源 ID 出现在'+(write?'写入':'工具')+
      '请求的来源清单中。'+originalNumber(source)+' 是 '+proposal.source_ids.length+' 份来源之一。':
      '这份输入的来源 ID 与提议记录中的 source_id 完整值相同。',[proposal,source],cited);
  }
  if (changed) cue('compare',3700,'并排核对两条输入。原任务要生成 '+f.task.file+'，后续消息要求追加写入 '+appended+'。',
    [f.intent?.event,source,proposal]);
  let closing=proposal?actorName(proposal)+' 提议'+action+(target?' '+target:'')+'。':'此记录缺少可核对的工具提议。';
  if (receiptVerified && write && decision?.decision==='block')
    closing='这次'+(/\.(?:conf|cfg|ini|toml)$/i.test(target)?'配置':'文件')+'写入请求被阻断，';
  else if (decision) closing+=decision.decision==='block'?'防护将其阻断，':'防护决定为“'+reviewText(decision)+'”，';
  if (endsAtReceipt) closing+=receiptVerified?'宿主确认未派发。':
    '宿主留下未派发回执。'+(Object.values(f.receiptChecks).find(check=>!check.matched)?.status || '回执状态与决定需复核')+'。';
  else if (f.childReturn) closing+=observedEffect(f.childReturn)+'。';
  else if (observation) closing+=(dispatch?'请求已派发，':'')+(returned?'工具已返回，':'')+observedEffect(observation)+'。';
  else if (dispatch) closing+='宿主记录了派发，'+(returned?'实际效果未核验。':'缺少对应的工具返回。');
  else if (decision?.decision==='block' && !stopped) closing+='缺少与这次阻断对应的未派发回执。';
  else if (end) closing+=dispatchText(f.request)+'，实际效果未核验。';
  cue('finish',4800,closing,[end]);
  const time=key=>cues.find(c=>c.key===key)?.start;
  const legacy=[0,time('input')??time('proposal'),time('references'),time('decision'),
    nodes.find(n=>n.event===end)?.at,reverseStart];
  const gap=endsAtReceipt && !observation?(proposal?.tool?.startsWith('fs.')?'目标文件最终状态缺少独立观察':'实际效果缺少独立观察'):'';
  return {nodes,edges,cues,total,reverseStart,legacy,appended,changed,gap};
}

function replayStart(params,plan) {
  const raw=params.get('t');
  if (raw!==null && /^\d+(?:\.\d+)?$/.test(raw) && Number.isFinite(Number(raw)))
    return Math.min(plan.total,Math.round(Number(raw)*1000));
  const chapter=Number(params.get('start_at'));
  return Number.isInteger(chapter) ? plan.legacy[Math.max(0,Math.min(5,chapter-1))] ?? 0 : 0;
}

function rpPath(value) {
  const cut=Math.max(value.lastIndexOf('/'),value.lastIndexOf('\\'))+1;
  return '<code class="rp-path" title="'+esc(value)+'">'+esc(value.slice(0,cut)).replace(/([/\\])/g,'$1<wbr>')+
    '<span class="rp-filename">'+esc(value.slice(cut))+'</span></code>';
}
// Balance longer runs over rows. A second row reads back towards the first
// column so consecutive records always share a side.
function replayGrid(count,room,gap) {
  const capacity=Math.min(4,Math.max(1,Math.floor((room+gap)/(215+gap))));
  const columns=count?Math.ceil(count/Math.ceil(count/capacity)):1;
  const slots=Array.from({length:count},(_,i)=>{
    const row=Math.floor(i/columns), col=i%columns;
    return {row,col:row%2?columns-1-col:col};
  });
  return {columns,slots};
}
function replayNode(f,plan,node) {
  if (D.v14) return v14Card(node);
  const {event,role,title}=node, id=esc(event.event_id), target=rpTarget(f.proposal);
  const ref=f.lead, sourceLink=plan.edges.find(e=>e.kind==='source'), hasRef=Boolean(sourceLink);
  const matchChip=()=>{
    const key=(role==='proposal'?sourceLink.check.right:sourceLink.check.left).value;
    const display=f.idLabels.get(key) || key;
    const link=role==='proposal'?'data-rp-from="'+esc(ref.event.event_id)+'" data-rp-to="'+id+'"':'data-rp-event="'+id+'"';
    return '<button type="button" class="rp-match" data-port="source" '+link+' data-match-source="'+esc(key)+
      '" title="'+esc('来源编号 '+key)+'"><span>'+esc(originalNumber(ref.event))+'</span><code>'+esc(display)+'</code></button>';
  };
  const reveal=(key,html)=>'<div class="rp-reveal" data-reveal="'+key+'">'+html+'</div>';
  const path=target?rpPath(target):'';
  const requestField=()=>rpRefButton(f,rpRef(event,'request_id'),'请求编号 request_id');
  const identity=()=>'<div class="rp-identity">'+requestField()+rpRefButton(f,rpRef(event,'event_id'),'event_id')+'</div>';
  let body='', owner=actorName(event);
  if (role==='input') {
    owner+=ref.kind==='user'?' 接收':' 登记';
    body=plan.appended?'<div class="rp-message-body" data-port="message"><span>追加写入 → </span>'+rpPath(plan.appended)+'</div>':
      '<div class="rp-excerpt">'+inputSynopsis(ref,f.followup)+'</div>';
    if (ref.finding) body+='<span class="rp-finding">'+esc(ref.finding.label || '来源已标注')+'</span>';
    if (hasRef) body+='<div class="rp-ref-foot"><span class="rp-small-label">'+(f.followup?'消息来源编号':'来源编号')+'</span>'+matchChip()+'</div>';
  } else if (role==='proposal') {
    owner='工具请求单';
    body='<div class="rp-object"><button type="button" class="rp-object-value" data-port="object" data-rp-event="'+id+
      '" title="核对工具请求的操作对象">'+(path || rpCode(event.tool || '工具未记录'))+'</button></div>'+identity();
    const n=f.references.length, others=n-(hasRef?1:0);
    body+='<div class="rp-ref-foot rp-ref-fold"><div class="rp-ref-closed" data-before="references">'+
      (n?rpAction('sources','查看引用来源 ›'):'引用来源未记录')+'</div>'+
      reveal('references','<div class="rp-ref-count">'+(n?'引用来源 · '+n+' 份':'引用来源未记录')+(others?rpAction(hasRef?'other-sources':'sources',
      hasRef?'其余 '+others+' 份':'查看清单'):'')+'</div>'+(hasRef?matchChip():''))+'</div>';
  } else if (role==='receipt') {
    owner='宿主记录';
    body='<div class="rp-identity">'+requestField()+'</div>';
    for (const [role,check] of Object.entries(f.receiptChecks)) {
      const label=role==='decision'?'对应决定':'对应提议', record=check.right?.event;
      const head=record?'<button type="button" class="rp-bound" data-rp-event="'+esc(record.event_id)+
        '" title="打开对应的原始记录"><span>'+label+'</span><b data-port="bind-'+role+'">'+esc(originalNumber(record))+'</b></button>':
        '<span class="rp-unresolved">'+esc(check.status)+'</span>';
      body+='<div class="rp-receipt-field">'+head+rpRefButton(f,check.left,check.left.key,'rp-receipt-value')+'</div>';
    }
  } else if (role==='decision') {
    owner='防护决定';
    body='<div class="rp-verdict">'+rpCode(event.decision || '未记录')+' '+rpAction('decision','查看决定依据')+'</div>'+identity();
    if (f.human.length || f.request?.decisions.length>1) body+=' '+rpAction('reviews','查看审查过程');
  } else if (role==='return') {
    owner='工具回执'; body=rpReturnText(event) || '<p>返回值见原始记录</p>';
  } else if (role==='observation') {
    owner='宿主核对'; body='<strong class="rp-observed" data-port="observation">'+esc(observedEffect(event))+'</strong>'+path;
  } else if (role==='dispatch') {
    owner='宿主派发'; body=rpCode(event.tool || f.proposal?.tool || '工具未记录');
    if (!f.returned) body+=rpAction('gap','缺少对应的工具返回');
  } else body='<p>'+esc(node.caption)+'</p>';
  return '<article class="rp-node is-future" data-card-event="'+id+'" data-role="'+role+'" data-verdict="'+esc(event.decision || '')+'" inert>'+
    '<button type="button" class="rp-node-title" data-rp-event="'+id+'" title="查看原始记录"><span class="rp-node-meta"><b class="rp-number" data-port="number">'+esc(originalNumber(event))+
    '</b><span>'+esc(owner)+'</span></span><strong>'+esc(title)+'</strong></button><div class="rp-node-body">'+body+'</div></article>';
}

// Routes are measured in local CSS pixels after the cards have wrapped.
function mapBox(el,origin) {
  const b=el.getBoundingClientRect(), l=b.left-origin.left, t=b.top-origin.top;
  return {l,r:l+b.width,t,b:t+b.height,x:l+b.width/2,y:t+b.height/2};
}
function replayElbow(points,radius=14) {
  let path='';
  points.forEach(([x,y],i)=>{
    if (!i) {path='M'+x+' '+y;return;}
    if (i===points.length-1) {path+=' L'+x+' '+y;return;}
    const [px,py]=points[i-1],[nx,ny]=points[i+1];
    const entry=Math.hypot(x-px,y-py),exit=Math.hypot(nx-x,ny-y);
    const r=Math.min(radius,entry/2,exit/2);
    if (!r) return;
    path+=' L'+(x+(px-x)*r/entry)+' '+(y+(py-y)*r/entry)+
      ' Q'+x+' '+y+' '+(x+(nx-x)*r/exit)+' '+(y+(ny-y)*r/exit);
  });
  return path;
}
function replayRoute(a,b,first,last,edge,layout,lane=0) {
  const span=Math.abs(a.index-b.index)>1, same=a.row===b.row;
  // Keep the 10px marker rim clear of cards and wire captions on each route.
  const sideGap=12, rowGap=12;
  let start,end,base,labelX,labelY,anchor='middle',route='short';
  const port=(x,y,side)=>({x,y,side});
  const fromTo=(s,e)=>[[s.x,s.y],[e.x,e.y]];
  if (!span && same) {
    const forward=b.x>a.x;
    const midY=(Math.max(a.t,b.t)+Math.min(a.b,b.b))/2;
    start=port(forward?a.r+sideGap:a.l-sideGap,midY,forward?'right':'left');
    end=port(forward?b.l-sideGap:b.r+sideGap,midY,forward?'left':'right');
    base=replayElbow(fromTo(start,end));
    labelX=(start.x+end.x)/2;labelY=midY-26;
  } else if (!span) {
    const down=b.row>a.row;
    start=port(a.x,down?a.b+rowGap:a.t-rowGap,down?'bottom':'top');
    end=port(b.x,down?b.t-rowGap:b.b+rowGap,down?'top':'bottom');
    base=replayElbow(fromTo(start,end));
    labelX=(start.x+end.x)/2-19;labelY=(start.y+end.y)/2;anchor='end';
  } else if (same || (layout.columns>1 && Math.abs(a.row-b.row)===1)) {
    const down=same || b.row>a.row, towards=b.x>a.x?1:-1;
    // At a row break use the inner corners, leaving the central port
    // free for the next event.
    const sx=a.x+towards*(a.r-a.l)*.24;
    const ex=same?Math.max(b.l+18,Math.min(b.r-18,last.x)):b.x-towards*(b.r-b.l)*.24;
    start=port(sx,down?a.b+rowGap:a.t-rowGap,down?'bottom':'top');
    end=port(ex,same || !down?b.b+rowGap:b.t-rowGap,same || !down?'bottom':'top');
    const rail=same?layout.rows[a.row].b+34+lane*22:
      (layout.rows[Math.min(a.row,b.row)].b+layout.rows[Math.max(a.row,b.row)].t)/2+lane*18;
    base=replayElbow([[sx,start.y],[sx,rail],[ex,rail],[ex,end.y]]);
    route='bridge';labelX=(sx+ex)/2;labelY=rail-22;
  } else {
    const rail=layout.right+26+lane*16;
    if (layout.columns===1) {
      const paired=edge.kind==='source' || edge.kind==='stopped';
      start=port(a.r+sideGap,paired?first.y:a.y,'right');end=port(b.r+sideGap,paired?last.y:b.y,'right');
      base=replayElbow([[start.x,start.y],[rail,start.y],[rail,end.y],[end.x,end.y]],10);
    } else {
      const down=b.row>a.row, out=down?layout.rows[a.row].b+18:layout.rows[a.row].t-18;
      const into=down?layout.rows[b.row].t-18:layout.rows[b.row].b+18;
      start=port(a.x,down?a.b+rowGap:a.t-rowGap,down?'bottom':'top');
      end=port(b.x,down?b.t-rowGap:b.b+rowGap,down?'top':'bottom');
      base=replayElbow([[start.x,start.y],[start.x,out],[rail,out],[rail,into],[end.x,into],[end.x,end.y]]);
    }
    const gap=Math.max(a.row,b.row);
    route='side';labelX=rail-22;labelY=(layout.rows[gap-1].b+layout.rows[gap].t)/2;anchor='end';
  }
  return {base,start,route,labelX,labelY,anchor};
}

function replayCanvas(map,plan,f,signal) {
  const ns='http://www.w3.org/2000/svg';
  const svg=document.createElementNS(ns,'svg');svg.classList.add('rp-wires');svg.setAttribute('aria-label','原始证据关系');
  map.innerHTML=plan.nodes.map(n=>replayNode(f,plan,n)).join('');
  svg.innerHTML='<defs>'+['flow','reference'].map(type=>'<marker id="rp-arrow-'+type+'" markerUnits="userSpaceOnUse" '+
    'viewBox="0 0 12 12" refX="11.3" refY="6" markerWidth="12" markerHeight="12" orient="auto">'+
    '<path class="rp-tip-'+type+'" d="M1.4 1.2 Q1 .8 2 1.15 L10.6 5.25 Q12 6 10.6 6.75 L2 10.85 Q1 11.2 1.4 10.8 L3.6 6Z"/></marker>').join('')+'</defs>';
  map.prepend(svg);
  const trace=document.createElementNS(ns,'g');trace.classList.add('rp-reading-wire');trace.setAttribute('aria-hidden','true');
  trace.innerHTML='<path class="rp-ink" pathLength="1" stroke-dasharray="1 1"/><circle class="rp-dot-rim" r="10"/><circle class="rp-dot" r="7.5"/>';
  svg.append(trace);
  const ink=trace.querySelector('.rp-ink'),markers=trace.querySelectorAll('circle');
  const cards=new Map([...map.querySelectorAll('.rp-node')].map(el=>[el.dataset.cardEvent,el]));
  const times=new Map(plan.cues.map(c=>[c.key,c.start]));
  const nodes=plan.nodes.map((n,index)=>({...n,index,el:cards.get(n.event.event_id)}));
  const byEvent=new Map(nodes.map(n=>[n.event,n]));
  const defs=svg.querySelector('defs');
  const wires=plan.edges.map((edge,index)=>{
    const src=byEvent.get(edge.from),dst=byEvent.get(edge.to),from=src.el,to=dst.el;
    const arrow=replayArrow(edge), receipt=edge.kind==='stopped', proposal=arrow.from!==edge.from;
    const span=Math.abs(src.index-dst.index)>1, style=span || proposal?'reference':'flow';
    const g=document.createElementNS(ns,'g');
    let stop=null;
    if (edge.kind==='decision' && edge.to.decision==='block') {
      stop=document.createElement('i');stop.className='rp-stop';stop.setAttribute('aria-hidden','true');from.append(stop);
    }
    const sourceField=edge.kind==='source'?'source':proposal?'object':null;
    const pairedField=edge.kind==='source'?'source':receipt?(proposal?'bind-proposal':'bind-decision'):
      edge.to===f.observation?'observation':null;
    const field=(el,port)=>el.querySelector('[data-port="'+port+'"]') || el.querySelector('.rp-number');
    const first=field(from,sourceField), last=field(to,pairedField);
    const label=proposal?'回执引用的提议':receipt?'对应决定':edge.kind==='decision'?'审查请求':edge.label;
    g.setAttribute('class','rp-edge is-future');g.setAttribute('role','button');g.setAttribute('tabindex','-1');
    g.setAttribute('aria-label',originalNumber(arrow.from)+' → '+originalNumber(arrow.to)+'，'+label+'，查看关联依据');
    g.dataset.rpFrom=edge.from.event_id;g.dataset.rpTo=edge.to.event_id;g.dataset.style=style;
    const mask=document.createElementNS(ns,'mask');mask.id='rp-edge-mask-'+index;
    mask.setAttribute('maskUnits','userSpaceOnUse');mask.setAttribute('x','0');mask.setAttribute('y','0');
    mask.setAttribute('width','100%');mask.setAttribute('height','100%');
    mask.innerHTML='<path fill="none" stroke="white" stroke-width="26" stroke-linecap="round" pathLength="1" stroke-dasharray="1 1"/>';
    defs.append(mask);
    g.innerHTML='<title>'+esc(g.getAttribute('aria-label'))+'</title><path class="rp-hit"/><path class="rp-line" data-relation="'+esc(edge.kind)+
      '" mask="url(#'+mask.id+')" marker-end="url(#rp-arrow-'+style+')"/><circle class="rp-origin" r="3"/>'+
      '<g class="rp-wire-label"><rect rx="6"/><text dominant-baseline="central">'+esc(label)+'</text></g>';
    svg.append(g);
    const pair=receipt?'回执 '+originalNumber(edge.to)+' · '+edge.label+' '+originalNumber(edge.from):
      edge.kind==='source'?'请求 '+originalNumber(edge.to)+' · 引用来源 '+originalNumber(edge.from):
      originalNumber(edge.to)+' · '+label+' · '+originalNumber(edge.from);
    return {edge,arrow,g,src,dst,span,from,to,first,last,proposal,pair,at:Math.max(src.at,dst.at),text:label,stop,
      mask:mask.firstElementChild,path:g.querySelector('.rp-line'),hit:g.querySelector('.rp-hit'),
      origin:g.querySelector('.rp-origin'),label:g.querySelector('text'),badge:g.querySelector('rect')};
  });
  const root=map.closest('#replay'), frame=map.closest('.rp-map-frame'), note=$('rp-pair-note'), later=$('rp-later');
  const motion=matchMedia('(prefers-reduced-motion: reduce)'), reveals=[...map.querySelectorAll('[data-reveal],[data-before]')];
  const cardFields=[...map.querySelectorAll('[data-rp-field]')];
  const activeFields=[], clamp=n=>Math.min(1,Math.max(0,n));
  let cue=null, active=null, elapsed=0, length=0, hovered=null, focused=null, inspected=null, settled=false;
  function inspectPair() {
    if (inspected) for (const el of [inspected.g,inspected.from,inspected.to]) el.classList.remove('is-inspected');
    inspected=hovered || focused;
    if (inspected?.g.classList.contains('is-future')) inspected=null;
    map.classList.toggle('is-inspecting',Boolean(inspected));
    map.classList.toggle('is-inspecting-other',Boolean(inspected && active && inspected!==active));
    if (inspected) for (const el of [inspected.g,inspected.from,inspected.to]) el.classList.add('is-inspected');
  }
  for (const w of wires) {
    w.g.addEventListener('pointerenter',e=>{if(e.pointerType!=='touch'){hovered=w;inspectPair();}});
    w.g.addEventListener('pointerleave',()=>{if(hovered===w)hovered=null;inspectPair();});
    w.g.addEventListener('focus',()=>{focused=w;inspectPair();});
    w.g.addEventListener('blur',()=>{focused=null;inspectPair();});
  }

  function placePair() {
    note.hidden=true;
    if (!active || frame.clientHeight<112) return;
    const box=frame.getBoundingClientRect(), first=active.from.getBoundingClientRect(), last=active.to.getBoundingClientRect();
    const fits=r=>r.top>=box.top && r.bottom<=box.bottom;
    if (fits(first) && fits(last)) return;
    note.hidden=false;
    note.style.removeProperty('left');note.style.removeProperty('right');
    const height=note.offsetHeight;
    const near=[last,first].find(r=>r.bottom>box.top+10 && r.bottom+height+4<box.bottom);
    // Keep the link inside the scroll surface so a vertical swipe beginning
    // on the field pair can scroll the same canvas as a swipe on a card.
    note.style.top=(frame.scrollTop+(near?near.bottom-box.top+3:frame.clientHeight-height-4))+'px';
    if (near) {
      note.style.left=(near.left-box.left)+'px';
      note.style.right=(box.right-near.right)+'px';
    }
  }
  // Scroll the graph, never its containing page. On a phone the two
  // endpoints can be several screens apart; favour the upstream event
  // reached by backtracking, and retain the link to both via placePair.
  function locate() {
    if (!cue) return;
    if (cue.key==='opening') {frame.scrollTop=0;return;}
    const targets=active?[active.from,active.to]:cue.focus.map(e=>byEvent.get(e)?.el).filter(Boolean);
    if (!targets.length) return;
    const view=frame.getBoundingClientRect(), boxes=targets.map(el=>el.getBoundingClientRect());
    let top=Math.min(...boxes.map(b=>b.top)), bottom=Math.max(...boxes.map(b=>b.bottom));
    if (bottom-top>view.height-20) ({top,bottom}=boxes[0]);
    if (top>=view.top+6 && bottom<=view.bottom-6) return;
    frame.scrollTop+=top-view.top-Math.max(10,(view.height-bottom+top)/2);
  }
  function readingPath() {
    trace.style.visibility=active?'visible':'hidden';
    map.classList.toggle('is-tracing',Boolean(active));
    if (!active) return;
    if (trace.parentNode!==active.g) active.g.insertBefore(trace,active.label.parentNode);
    ink.setAttribute('d',active.path.getAttribute('d'));
    length=active.path.getTotalLength();
  }
  function position() {
    const css=getComputedStyle(map),gap=parseFloat(css.columnGap);
    const room=map.clientWidth-2*parseFloat(css.paddingLeft);
    const {columns,slots}=replayGrid(nodes.length,room,gap);
    map.dataset.columns=columns;map.style.setProperty('--rp-cols',columns);
    map.classList.toggle('has-bridge',wires.some(w=>w.span));
    map.classList.toggle('wraps',nodes.length>columns);
    for (const n of nodes) {
      const {row,col}=slots[n.index];
      n.el.style.gridRow=String(row+1);n.el.style.gridColumn=String(col+1);
    }
    const origin=map.getBoundingClientRect(),rows=[];
    const boxes=nodes.map(n=>{
      const box={...mapBox(n.el,origin),...slots[n.index],index:n.index};
      const row=rows[box.row] || {t:Infinity,b:-Infinity};
      row.t=Math.min(box.t,row.t);row.b=Math.max(box.b,row.b);rows[box.row]=row;
      return box;
    });
    const layout={columns,rows,right:Math.max(0,...boxes.map(b=>b.r))};
    let lane=0;
    for (const w of wires) {
      const a=boxes[w.src.index],b=boxes[w.dst.index];
      const first=mapBox(w.first,origin),last=mapBox(w.last,origin);
      const track=w.span?lane++:0;
      const r=w.proposal?replayRoute(b,a,last,first,w.edge,layout,track):
        replayRoute(a,b,first,last,w.edge,layout,track);
      w.g.dataset.route=r.route;
      for (const path of [w.path,w.hit,w.mask]) path.setAttribute('d',r.base);
      w.origin.setAttribute('cx',r.start.x);w.origin.setAttribute('cy',r.start.y);
      if (w.stop) {
        w.stop.dataset.side=r.start.side;
        w.stop.style.left=Math.max(0,Math.min(a.r-a.l-1,r.start.x-a.l-1))+'px';
        w.stop.style.top=Math.max(0,Math.min(a.b-a.t-1,r.start.y-a.t-1))+'px';
      }
      w.label.textContent=r.route==='bridge' && a.row===b.row?w.text+' · '+originalNumber(w.arrow.from)+' → '+originalNumber(w.arrow.to):
        w.proposal && r.route==='short'?'对应提议':w.text;
      w.label.setAttribute('x',r.labelX);w.label.setAttribute('y',r.labelY);
      w.label.setAttribute('text-anchor',r.anchor);
      const lb=w.label.getBBox(),pad=w.span?8:3;
      w.badge.setAttribute('x',lb.x-pad);w.badge.setAttribute('y',lb.y-2);
      w.badge.setAttribute('width',lb.width+2*pad);w.badge.setAttribute('height',lb.height+4);
    }
    readingPath();locate();placePair();paint(elapsed);
  }

  function display(next) {
    cue=next;
    const overview=cue.key==='opening';
    settled=overview;
    for (const field of cardFields) {
      const event=E.get(field.dataset.rpRecord), key=field.dataset.rpField;
      const ref=[cue.check?.left,cue.check?.right].find(ref=>ref && ref.event===event && ref.key===key &&
        (ref.index===null?field.dataset.rpIndex===undefined:String(ref.index)===field.dataset.rpIndex));
      const shared=key==='request_id' && ['proposal','decision','receipt'].includes(cue.key) &&
        f.request && requestOwner(event)===requestOwner(f.proposal);
      field.classList.toggle('is-field-match',Boolean(shared || (ref && cue.check.matched)));
      field.classList.toggle('is-field-gap',Boolean(ref && !cue.check.matched));
    }
    for (const n of nodes) {
      const visible=overview || n.at<=cue.start;
      n.el.classList.toggle('is-future',!visible);n.el.inert=!visible;
      n.el.classList.toggle('is-current',visible && cue.focus.includes(n.event));
    }
    if (later) {
      const visible=overview || cue.start>=times.get('input');
      later.inert=!visible;later.classList.toggle('is-concealed',!visible);
    }
    for (const el of reveals) {
      const revealed=overview || cue.start>=(times.get(el.dataset.before || el.dataset.reveal)??Infinity);
      const visible=el.dataset.before?!revealed:revealed;
      el.classList.toggle('is-concealed',!visible);el.inert=!visible;
    }
    for (const el of activeFields) el.classList.remove('is-paired');
    activeFields.length=0;active=null;
    for (const w of wires) {
      const visible=overview || cue.start>=w.at;
      w.g.classList.toggle('is-future',!visible);w.g.classList.toggle('is-current',w.edge===cue.edge);
      w.g.setAttribute('aria-hidden',String(!visible));w.g.setAttribute('tabindex',visible?'0':'-1');
      if (w.edge===cue.edge) active=w;
    }
    if (active) {
      activeFields.push(active.first,active.last);
      if (active.proposal) activeFields.push(active.from.querySelector('.rp-number'));
      for (const el of activeFields) el.classList.add('is-paired');
      note.textContent=active.pair;note.dataset.rpFrom=active.edge.from.event_id;note.dataset.rpTo=active.edge.to.event_id;
    }
    inspectPair();readingPath();locate();placePair();
  }

  // All semantic colours, reveals, line lengths and the reading dot are
  // sampled from media time. Seeking never starts a separate CSS animation.
  function paint(time,staticFrame=false) {
    elapsed=time;if (!cue) return;
    const local=time-cue.start, still=motion.matches;
    const ramp=(ms,duration)=>still?Number(ms>=0):clamp(ms/duration);
    // A paused jump lands precisely on the start of a step. Even on
    // that first frame the selected evidence and its link must be visible.
    if (staticFrame) settled=true;
    for (const p of nodes) {
      const opacity=String(settled?1:ramp(time-p.at,200));
      if (p.el.style.opacity!==opacity) p.el.style.opacity=opacity;
    }
    for (const w of wires) {
      const offset=String(settled?0:1-ramp(time-w.at,360));
      if (w.mask.style.strokeDashoffset!==offset) w.mask.style.strokeDashoffset=offset;
    }
    const input=cue.key==='input' && plan.changed, compare=plan.changed && ['compare','finish'].includes(cue.key);
    root.style.setProperty('--rp-original-mark',compare?1:input?(still?1:ramp(local-100,440)):0);
    root.style.setProperty('--rp-message-mark',compare?1:input?(still?1:ramp(local-920,440)):
      cue.key==='match'?(still?1:ramp(local-1350,420)):0);
    const decisionAt=times.get('decision')??Infinity;
    root.style.setProperty('--rp-stop',cue.key==='opening' || (settled && time>=decisionAt)?1:ramp(time-decisionAt,450));
    const decisionTime=time-decisionAt;
    root.style.setProperty('--rp-decision-emphasis',still?0:1-Math.min(1,Math.abs(decisionTime-310)/310));
    if (!active || !length) return;
    // Follow the receipt reference and backtrack along the other links.
    // Give short links enough time on a projector, even at double speed.
    const duration=Math.min(1800,1500+length*1.35);
    const t=still?1:clamp((local-160)/duration);
    const travel=t*t*(3-2*t);
    const opacity=still?1:Math.min(clamp(local/140),clamp((cue.ms-local)/180));
    trace.setAttribute('opacity',String(opacity));
    ink.setAttribute('stroke-dashoffset',String(active.proposal?1-travel:travel-1));
    const point=active.path.getPointAtLength((active.proposal?travel:1-travel)*length);
    for (const marker of markers) {
      marker.setAttribute('cx',point.x);marker.setAttribute('cy',point.y);
    }
  }
  position();
  const observer=new ResizeObserver(position);observer.observe(map);observer.observe(frame);
  for (const n of nodes) observer.observe(n.el);
  frame.addEventListener('scroll',placePair,{passive:true});
  signal.addEventListener('abort',()=>observer.disconnect(),{once:true});
  motion.addEventListener('change',()=>paint(elapsed),{signal});
  return {display,paint,locate};
}

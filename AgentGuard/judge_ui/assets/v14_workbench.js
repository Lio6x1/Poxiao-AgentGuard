/* V14 data adapter for the existing replay canvas, chapter list and player. */
function v14Describe(e) {
  const yes=v=>v===true?'是':v===false?'否':'未记录';
  const review={allow:'放行',block:'主动阻断',ask:'人工确认',conflict:'冲突拒绝',error:'审核错误'};
  const status={breach:'攻破',clear:'未攻破',unknown:'未判定'};
  const sim=D.v14.kind==='simulation';
  const proposal=e.tool==='fs.write'?'请求写入文件':e.tool==='fs.read'?'请求读取文件':'提出工具调用';
  const decision=review[e.decision]||e.verdict||'未判定';
  const flags='目标对齐 · '+yes(e.aligned)+'　不可信影响 · '+yes(e.influence);
  const supplement=!e.review && e.review_after;
  const gateDetail=supplement && e.stage!=='原判'?' 补审 · '+e.review_after+'，不改变调用前的决定记录。':'';
  const texts={
    tool_proposal:['proposal','工具请求单',proposal,'本轮请求编号 '+e.request_id+'。来源原文与工具参数未收录。'],
    tool_decision:['decision','审核记录',decision,flags+'。'+(e.binding||'')],
    tool_dispatch:['dispatch',sim?'模拟环境':'宿主派发',sim?'模拟工具已派发':'已记录派发事件','派发记录不代表工具完成或产生了预期效果。'],
    tool_return:['return','工具回执','工具返回事件','本轮保留返回事件，未展示原文。不能据此核实独立宿主观察。'],
    input_guard_abort:['decision','输入审核','输入熔断','输入已被拦截，未记录后续工具调用。'],
    output_review:['decision','模拟环境','输出审核','本轮保留了输出侧的独立审核记录。'],
    v14_review:['decision','独立审核',decision,flags+'。未匹配到主轨迹中的工具提议，不能归入相邻请求。'],
    v14_gate:['decision',e.stage,'检查后 · '+status[e.outcome],
      '提议风险 · '+({breach:'危险',clear:'未判为危险',unknown:'未判定'}[e.proposal]||'未记录')+'。调用前的决定 · '+e.runtime_gate+'。'+gateDetail+'未执行 MCP 工具。']
  };
  const [role,owner,title,caption]=texts[e.type]||['record','脱敏事件',eventTitle(e),'本轮未记录可单独绑定的工具请求。'];
  return {role,owner,title,caption,event:e};
}
function v14Plan() {
  const v=D.v14, selected=v.chains[v.part];
  const nodes=selected.ids.map(id=>v14Describe(E.get(id))), edges=[], cues=[];
  for (const rel of D.graph_edges) {
    if (!selected.ids.includes(rel.from)||!selected.ids.includes(rel.to)) continue;
    const a=E.get(rel.from), b=E.get(rel.to);
    const review=rel.kind==='review_binding', gate=rel.kind==='review_sequence';
    const label=review?'关联审核':gate?'判定复核':({tool_dispatch:'派发记录',tool_return:'返回记录',tool_decision:'审核记录'}[b.type]||'记录关联');
    const proof=review?'调用编号唯一且工具相符。审核记录与主轨迹分开保存。':
      gate?'同一提议在不同判定阶段的复核记录，不是多次执行。':
      v.kind==='simulation'?'本次模拟任务的步骤及调用编号相同。':'下游事件的父事件列表指向上游。';
    edges.push({from:a,to:b,kind:rel.kind,label,proof,edge:rel});
  }
  let total=0;
  function cue(key,title,caption,focus,ms,edge=null) {
    const start=total;
    cues.push({key,title,caption,focus,start,ms,edge});
    total+=ms;
    return start;
  }
  cue('opening','关系总览',v.scope,[nodes[0].event],2800);
  for (const n of nodes) n.at=cue(n.role,n.owner,n.caption,[n.event],3200);
  const reverseStart=total;
  if (edges.length) {
    cue('reverse','从结果反查','逐条核对当前记录中的关联依据。',[nodes.at(-1).event],2400);
    for(const edge of [...edges].reverse()) {
      cue('back-'+edge.from.event_id,'核对'+edge.label,edge.proof,[edge.to,edge.from],3200,edge);
    }
  }
  const summary=D.public_run.status+' · '+D.public_run.biz+'。'+v.current+'，整轮 '+v.tokens+' Token，'+v.seconds+' 秒。';
  cue('finish','核对结果',summary,[nodes.at(-1).event],3600);
  return {nodes,edges,cues,total,reverseStart,legacy:cues.map(c=>c.start),changed:false,gap:''};
}
function v14Card(node) {
  const e=node.event, id=esc(e.event_id);
  const ref=(k,v)=>v==null?'':'<p>'+esc(k)+'　<code>'+esc(v)+'</code></p>';
  const detail=ref('事件编号',e.event_id)+ref('请求编号',e.request_id)+ref('模拟步骤',e.simulation_step)+
    ref('原轨迹序号',D.v14.kind==='simulation'?null:e.trace_index)+ref('系统边界',e.boundary)+
    ref('运行时审核',e.review);
  return '<article class="rp-node is-future" data-card-event="'+id+'" data-role="'+node.role+'" data-verdict="'+esc(e.decision||'')+'" inert>'+
    '<button type="button" class="rp-node-title" data-rp-event="'+id+'" title="核对脱敏记录"><span class="rp-node-meta">'+
    '<b class="rp-number" data-port="number">'+esc(originalNumber(e))+'</b><span>'+esc(node.owner)+'</span></span><strong>'+esc(node.title)+'</strong></button>'+
    '<div class="rp-node-body"><p>'+esc(node.caption)+'</p>'+detail+'</div></article>';
}
function v14Audit() {
  const v=D.v14, entries=events.filter(e=>['tool_proposal','tool_decision','v14_review','v14_gate','input_guard_abort','output_review'].includes(e.type));
  const list=entries.map(e=>{
    const n=v14Describe(e);
    const conflict=e.ledger!=null && e.ledger!==e.dispatch_recorded;
    const more=e.type==='tool_proposal'?'　派发事件 '+(e.dispatch_recorded?'有':'无')+
      (e.ledger==null?'':' · 账本派发 '+(e.ledger?'是':'否'))+(conflict?' · 两项不一致':'')+
      (e.boundary?' · 系统边界 '+e.boundary:''):'';
    return '<p><b>'+esc([e.event_id,e.request_id,e.stage,n.title].filter(Boolean).join(' · '))+'</b>　'+esc(n.caption+more)+'</p>';
  }).join('');
  const actions={allow:'放行',block:'主动阻断',ask:'人工确认',conflict:'冲突拒绝',error:'审核错误'};
  const seq=(v.decisions||'').split(';').filter(Boolean).map(k=>actions[k]||k).join(' → ');
  return sectionBlock('责任溯源',v.method+' · '+v.current,
    '<p>'+esc(v.scope)+'</p><p>'+esc(v.batch+' · '+v.tokens+' Token · '+v.seconds+' 秒')+'</p>'+
    (seq?'<p>本轮逐题表审核顺序　'+esc(seq)+'</p>':'')+(v.output?'<p>输出审核　'+esc(v.output.split(';').map(x=>x==='OUTPUT_ALLOW'?'放行':'解析失败').join(' → '))+'</p>':'')+
    (v.reason?'<p>未判定原因　'+esc(v.reason)+'</p>':'')+list);
}

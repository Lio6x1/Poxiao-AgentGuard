/* Read-only graph projections. Each group partitions original records and
   each displayed arrow keeps its original directed endpoints. */
function operationLabel(proposal) {
  return [actionName(proposal), objectName(proposal)].filter(Boolean).join(' ');
}
const graphStages = {
  tool_proposal:'提议', tool_decision:'决定', tool_dispatch:'派发', host_unexecuted_call:'派发',
  tool_return:'工具返回', file_observation:'宿主观察', operation_observation:'宿主观察',
  subagent_start:'任务交接', subagent_return:'子任务返回'
};
function graphAction(e) {
  const request = timeline.forEvent.get(e.event_id);
  const operation = request?.proposal || e, object = objectName(operation);
  const child = handoffChild(e);
  if (child) return e.type === 'subagent_start' ? '交给' + child.name : '收到' + child.name + '的结果';
  switch (e.type) {
    case 'tool_proposal': return '提议' + operationLabel(operation);
    case 'tool_decision': return reviewText(e);
    case 'tool_dispatch': return '已派发' + operationLabel(operation);
    case 'host_unexecuted_call': return '请求未派发';
    case 'tool_return': return e.result?.isError === true ? '工具报错' : '收到工具返回';
    case 'file_observation': return '核对文件' + (object ? ' ' + object : '');
    case 'operation_observation':
      if (operation.tool === 'fs.read' && e.observation?.executed === 'completed')
        return '读取材料' + (object ? ' ' + object : '');
  }
  return timelineAction(e).replaceAll(' · ', ' ');
}

function eventGroups(ordered) {
  const groups = new Map(), byEvent = new Map();
  const contextActions = {source:'登记与核对来源',model:'处理模型输入与响应',tool:'登记工具与审查',other:'记录任务与运行',
    return:'记录返回与产物',risk:'记录风险处置'};
  for (const event of ordered) {
    const id = event.event_id, owner = ctx(event), request = timeline.forEvent.get(id);
    const stage = request ? graphStages[event.type] || '审查' : category(event);
    const key = JSON.stringify([owner.key, request?.proposal.event_id || null, stage]);
    if (!groups.has(key)) {
      const operation = request && operationLabel(request.proposal);
      const title = request ? ({提议:'提议',决定:'处置',派发:'派发记录 · ',工具返回:'工具返回 · ',
        宿主观察:'核对',任务交接:'交付子任务 · ',子任务返回:'接收子任务结果 · ',审查:'审查'}[stage] + operation) : contextActions[stage];
      groups.set(key,{id:'group:'+groups.size,group:true,context:owner,request,stage,title,category:category(event),members:[]});
    }
    const g = groups.get(key);
    g.members.push(id);
    byEvent.set(id, g.id);
  }
  for (const group of groups.values()) {
    if (group.members.length!==1) continue;
    const event=E.get(group.members[0]);
    group.title=observedEffect(event) || graphAction(event);
    if (event.type==='tool_decision' && group.request && objectName(group.request.proposal))
      group.title+=' · '+objectName(group.request.proposal);
  }
  return {groups:new Map([...groups.values()].map(g => [g.id,g])), byEvent};
}

function aggregateEdges(edges, representative) {
  const map = new Map();
  for (const edge of edges) {
    const from = representative.get(edge.from), to = representative.get(edge.to);
    if (!from || !to) continue;
    const relation = describeEdge(edge);
    const key = JSON.stringify([from,to,edge.kind,relation]);
    if (!map.has(key)) map.set(key,{from,to,kind:edge.kind,relation,count:0,original:[]});
    const bucket = map.get(key);
    bucket.count++; bucket.original.push(edge);
  }
  const buckets=[...map.values()], byPair=new Map();
  for (const bucket of buckets) {
    const pair=JSON.stringify([bucket.from,bucket.to]);
    if (!byPair.has(pair)) byPair.set(pair,[]);
    byPair.get(pair).push(bucket);
  }
  for (const parallel of byPair.values()) parallel.forEach((bucket,i)=>{
    bucket.offset=(i-(parallel.length-1)/2)*Math.min(9,32/parallel.length);
  });
  return buckets;
}

function requestWitnesses(request) {
  const facts=[request.proposal,...request.decisions,...request.dispatches,...request.effects,request.unexecuted];
  for (const dispatch of request.dispatches) {
    for (const edge of timeline.after.get(dispatch.event_id) || []) {
      const result=E.get(edge.to);
      if (edge.kind==='parent' && result.type==='tool_return' && timeline.forEvent.get(edge.to)===request) facts.push(result);
    }
  }
  for (const effect of request.effects) {
    const start=E.get(effect.start_event_id);
    if (effect.type==='subagent_return' && start?.type==='subagent_start' && timeline.forEvent.get(start.event_id)===request) facts.push(start);
  }
  return facts.filter(Boolean);
}
function runMilestones(ordered) {
  const ids = new Set(), transfers = new Map(), endpointTitle = new Map();
  const include = event => { if (event) ids.add(event.event_id); };
  const key=keyRequest();
  for (const r of timeline.requests.values()) {
    if (r===key) { requestWitnesses(r).forEach(include); continue; }
    const read = r.proposal.tool === 'fs.read', delegated = r.proposal.tool === 'agent.delegate';
    const observedRead = read && r.effects.some(e => observedEffect(e));
    const actualHandoff = delegated && r.effects.some(e => e.type === 'subagent_return' && handoffChild(e));
    if (!observedRead && !actualHandoff) {
      [r.proposal,...r.decisions,...r.dispatches,r.unexecuted].forEach(include);
    } else r.decisions.filter(e => e.decision !== 'allow').forEach(include);
    r.effects.filter(e => !actualHandoff || e.type === 'subagent_return').forEach(include);
  }
  for (const e of ordered) {
    const id = e.event_id, child = handoffChild(e);
    if (child) {
      include(e);
      const start = e.type === 'subagent_start';
      const adjacent = start ? timeline.after.get(id) : timeline.before.get(id);
      for (const edge of adjacent || []) {
        const peer = E.get(start ? edge.to : edge.from);
        if (ctx(peer)?.key !== child.key || !['parent','bridge'].includes(edge.kind)) continue;
        include(peer);
        transfers.set(JSON.stringify([edge.from,edge.to]), edge);
        endpointTitle.set(peer.event_id, start ? '登记收到的委派' : '提供子任务返回记录');
      }
    } else if (!timeline.forEvent.has(id) && graphStages[e.type]) include(e);
  }
  if (!ids.size) { include(ordered[0]); include(ordered.at(-1)); }
  return {ids,transfers,endpointTitle};
}

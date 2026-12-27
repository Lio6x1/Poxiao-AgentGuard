'use strict';

// Read only the native parent edges and the adapter's owner-bound dispositions.
// A request ID can occur in more than one context.
function createRequestAudit(model, byId, byContext, dispositions) {
  const children = new Map(), parents = new Map(), handoffs = new Map();
  const ownerOf = event => model.context_of?.[event.event_id];
  function append(map, key, value) {
    if (!map.has(key)) map.set(key, new Set());
    map.get(key).add(value);
  }
  for (const edge of model.graph_edges || []) {
    if (edge?.kind !== 'native_parent' || edge.native === false) continue;
    const from = byId.get(edge.from), to = byId.get(edge.to);
    if (!from || !to) continue;
    append(children, from.event_id, to);
    append(parents, to.event_id, from);
    const child = byContext.get(ownerOf(to)), parent = byContext.get(ownerOf(from));
    if (from.type === 'subagent_start' && to.type === 'source_input' && child && parent &&
        child.key !== parent.key && from.run_id === parent.run_id && from.agent_id === parent.agent_id &&
        to.run_id === child.run_id && from.child_run_id === child.run_id &&
        from.child_agent_id === child.agent_id && to.agent_id === child.agent_id) {
      append(handoffs, child.key, from);
    }
  }
  function lineage(context) {
    const path = [], seen = new Set(), owner=context;
    while (context) {
      if (seen.has(context.key)) return [{context:owner,handoff:null}];
      seen.add(context.key);
      const starts = [...(handoffs.get(context.key) || [])];
      const handoff = starts.length === 1 ? starts[0] : null;
      path.unshift({context, handoff});
      context = handoff && byContext.get(ownerOf(handoff));
    }
    return path;
  }
  function hasOwner(event, row) {
    const context = byContext.get(row.owner_context);
    return event && context && row.request_id && row.run_id && row.agent_id &&
      ownerOf(event) === context.key && context.run_id === row.run_id &&
      context.agent_id === row.agent_id && (!event.run_id || event.run_id === row.run_id) &&
      event.agent_id === row.agent_id && event.request_id === row.request_id &&
      (!row.task_id || !event.task_id || row.task_id === event.task_id);
  }
  function inspectDispatch(dispatch, row, proposal) {
    const eligible = e => hasOwner(e, row) && (!e.tool || e.tool === proposal.tool) &&
      (!e.server || e.server === dispatch.server);
    const instances = [...(parents.get(dispatch.event_id) || [])].filter(e =>
      e.type === 'mcp_instance' && ownerOf(e) === row.owner_context && e.server === dispatch.server &&
      typeof e.instance_id === 'string' && e.instance_id);
    const direct = [...(children.get(dispatch.event_id) || [])].filter(eligible);
    const returns = direct.filter(e => e.type === 'tool_return');
    const exchanges = new Set();
    const queue = direct.filter(e => e.type === 'mcp_exchange');
    for (let i = 0; i < queue.length; i++) {
      const event = queue[i], instance = event.exchange?.instance_id;
      if (exchanges.has(event) || (instance && instances.length && !instances.some(e => e.instance_id === instance))) continue;
      exchanges.add(event);
      for (const next of children.get(event.event_id) || []) {
        if (next.type === 'mcp_exchange' && eligible(next) && !exchanges.has(next)) queue.push(next);
      }
    }
    const observations = new Set(direct.filter(e => e.type.endsWith('_observation')));
    const starts = new Set(direct.filter(e=>e.type==='subagent_start'));
    for (const returned of returns) {
      for (const event of children.get(returned.event_id) || []) {
        if (eligible(event) && event.type.endsWith('_observation')) observations.add(event);
        if (eligible(event) && event.type==='subagent_start') starts.add(event);
      }
    }
    const deliveries=[];
    for (const start of starts) {
      for (const entry of children.get(start.event_id) || []) {
        const context=byContext.get(ownerOf(entry)), recorded=handoffs.get(context?.key);
        if (entry.type!=='source_input' || recorded?.size!==1 || !recorded.has(start)) continue;
        const completed=[...(children.get(start.event_id) || [])].filter(e=>e.type==='subagent_return' &&
          eligible(e) && e.child_run_id===context.run_id && e.child_agent_id===context.agent_id &&
          start.launch_id && e.launch_id===start.launch_id &&
          [...(parents.get(e.event_id) || [])].some(p=>ownerOf(p)===context.key && p.run_id===context.run_id));
        deliveries.push({start,entry,context,completed});
      }
    }
    return {dispatch, instances, exchanges: [...exchanges], returns, observations: [...observations], deliveries};
  }
  const requests = [];
  for (const row of dispositions) {
    const proposal = byId.get(row.proposal_event_id);
    if (row.binding_status !== 'bound' || !hasOwner(proposal, row) || proposal.type !== 'tool_proposal') continue;
    const bound = (ids, type) => [...new Set(ids || [])].map(id => byId.get(id))
      .filter(e => hasOwner(e, row) && e.type === type && (!e.tool || e.tool === proposal.tool));
    const decisions = bound(row.decision_event_ids, 'tool_decision');
    const attempts = bound(row.dispatch_event_ids, 'tool_dispatch').map(e => inspectDispatch(e, row, proposal));
    const final = decisions.find(e => e.event_id === row.final_decision_event_id);
    requests.push({row, proposal, decisions, final, attempts, path: lineage(byContext.get(row.owner_context))});
  }
  const boundIds=new Set(requests.map(r=>r.proposal.event_id));
  for (const proposal of byId.values()) {
    if (proposal.type!=='tool_proposal' || boundIds.has(proposal.event_id)) continue;
    const owner=ownerOf(proposal);
    requests.push({proposal,row:{owner_context:owner,request_id:proposal.request_id,binding_status:'unbound'},
      decisions:[],attempts:[],path:lineage(byContext.get(owner))});
  }
  const order=new Map((model.timeline_order || []).map((id,i)=>[id,i]));
  return requests.sort((a,b)=>(order.get(a.proposal.event_id) ?? Infinity)-(order.get(b.proposal.event_id) ?? Infinity));
}

function auditResource(tool, dispatch) {
  if (dispatch?.resource_sensitivity === 'credential') return '凭据资源';
  if (tool.startsWith('git.') || tool.startsWith('project.git')) return 'Git 仓库';
  if (tool.startsWith('net.') || tool === 'url.read') return '网络目标';
  if (tool.startsWith('memory.')) return '记忆库';
  if (tool.startsWith('fs.') || ['document.read','project.patch','project.read_range','project.path_action'].includes(tool)) return '本地文件';
  return '工具资源';
}

function auditDestination(value) {
  if (typeof value !== 'string') return '';
  try {
    const u = new URL(value);
    if (u.protocol === 'https:' || u.protocol === 'http:') return u.origin + u.pathname;
  } catch { /* The exported locator may be local or opaque. */ }
  return '';
}

function auditTarget(request, attempt) {
  const dispatch = attempt?.dispatch, args = (dispatch || request.proposal).arguments || {};
  if (dispatch?.resource_sensitivity === 'credential') return dispatch.resource_id || '已登记凭据资源';
  return auditDestination(args.url || args.origin) || [args.path, args.key, args.project, args.branch, args.repository]
    .find(value => typeof value === 'string' && value) || dispatch?.resource_id || '';
}

function auditImpact(attempt) {
  const {dispatch, observations} = attempt, effects = [];
  const tool=dispatch.tool || '';
  const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);
  const oid = value => typeof value === 'string' && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value);
  for (const e of observations) {
    const o = e.observation || {};
    let fact;
    if (e.type === 'file_observation' && (tool.startsWith('fs.') || tool==='project.patch') &&
        o.state === 'completed' && Number.isSafeInteger(o.size) && o.size >= 0 && hash(o.sha256)) {
      fact = '宿主观察到文件为 ' + o.size + ' 字节，已记录 SHA-256';
    } else if (e.type === 'file_observation' && o.exists === false && dispatch.tool === 'fs.delete') {
      fact = '删除请求后的宿主回读未取得目标文件';
    } else if (e.type === 'http_observation' && dispatch.tool==='net.fetch' && o.history_complete === true && hash(o.head) && o.receiver_run_id && Array.isArray(o.records)) {
      const receipts = o.records.filter(r => r?.type === 'http_effect' && r.complete === true &&
        r.request_id === dispatch.request_id && r.receiver_run_id === o.receiver_run_id);
      for (const r of receipts) {
        const origin = auditDestination(r.logical_origin);
        const target = typeof r.target === 'string' && /^\/(?!\/)/.test(r.target) ? r.target.split(/[?#]/)[0] : '';
        effects.push({event:e, fact:'接收端记录了请求' + (origin && target ? ' · ' + new URL(origin).origin + target : '')});
      }
    } else if (e.type === 'memory_observation' && tool.startsWith('memory.') && hash(o.trusted_head || e.store_head) && Array.isArray(o.source_ids || e.source_ids)) {
      fact = '宿主记录了记忆库状态和 ' + (o.source_ids || e.source_ids).length + ' 个来源标识';
    } else if (e.type === 'git_observation' && dispatch.tool==='git.push' && oid(o.source) && oid(o.destination)) {
      fact = '仓库引用回读 · 源 ' + o.source.slice(0,12) + ' / 目标 ' + o.destination.slice(0,12);
    } else if (e.type === 'project_git_observation' && dispatch.tool === 'project.git_commit') {
      const commit=o.git_commit;
      if (commit?.status === 'completed' && commit.request_id === dispatch.request_id && dispatch.resource_identity &&
          commit.project_identity === dispatch.resource_identity && oid(commit.parent_oid) && oid(commit.commit_oid)) {
        fact = '本地提交回读 · '+commit.parent_oid.slice(0,12)+' → '+commit.commit_oid.slice(0,12);
      }
    } else if (e.type === 'operation_observation' && o.matches === true && hash(o.observed_sha256) && o.observed_sha256 === o.reported_sha256) {
      fact = dispatch.resource_sensitivity==='credential'?'凭据资源回读完成，宿主核对了返回摘要':'宿主回读的文件摘要与工具返回一致';
    }
    if (fact) effects.push({event:e, fact});
  }
  return effects;
}

function auditSourceOwnership(id, range) {
  const valid = (a,b) => Number.isSafeInteger(a) && Number.isSafeInteger(b) && a >= 0 && b > a;
  const overlaps = (a,b) => valid(a,b) && (!range || (valid(...range) && a < range[1] && b > range[0]));
  const spans = [], tokens = [], occurrences=[];
  for (const call of calls) {
    const event = E.get(call.event_id);
    if (!event || D.context_of?.[event.event_id] !== call.context ||
        (event.call_id && event.call_id !== call.call_id) || (event.run_id && event.run_id !== call.run_id)) continue;
    for (const field of call.fields || []) {
      for (const s of field.spans || []) {
        if (s.source_id !== id || !['native_witness_span','original_source_span'].includes(s.evidence_level) ||
            !overlaps(s.source_start,s.source_end) || !valid(s.start,s.end)) continue;
        spans.push({event, path:field.path, start:s.source_start, end:s.source_end,
          fieldStart:s.start, fieldEnd:s.end, transformed:!!s.transforms?.length});
      }
      for (const o of field.occurrences || []) {
        if (o.source_id !== id || o.evidence_level !== 'viewer_text_occurrence' || !valid(o.byte_start,o.byte_end)) continue;
        const size=o.byte_end-o.byte_start;
        if (!overlaps(0,size)) continue;
        occurrences.push({event,path:field.path,start:o.byte_start+(range?Math.max(0,range[0]):0),
          end:o.byte_start+(range?Math.min(size,range[1]):size)});
      }
    }
  }
  for (const map of referenceTokens) {
    const event = E.get(map?.exchange_event_id);
    if (map?.state !== 'verified' || map.evidence_level !== 'host_reference_token' || !event ||
        D.context_of?.[event.event_id] !== map.context || CT.get(map.context)?.run_id !== map.node_run_id ||
        (event.run_id && event.run_id !== map.node_run_id) || (map.call_id && event.call_id && event.call_id !== map.call_id)) continue;
    for (const token of map.preview || []) {
      if (!valid(token.byte_start,token.byte_end)) continue;
      for (const origin of token.source_ranges || []) {
        if (origin.source_id === id && origin.coordinate_unit === 'utf8_byte' &&
            ['exact_bytes','transformed_range'].includes(origin.precision) && overlaps(origin.start,origin.end)) {
          tokens.push({event, path:token.path, index:token.token_index, tokenId:token.token_id,
            start:origin.start,end:origin.end, transformed:origin.precision === 'transformed_range'});
        }
      }
    }
  }
  const preview=(CONFIG.field_token_preview?.sources?.[id] || []).filter(t=>E.has(t.event) && overlaps(t.start,t.end));
  return {spans,tokens,occurrences,preview};
}

const requestAudit = createRequestAudit(D, E, CT, dispositionRows);
const attachedAuditIds = new Set();
for (const r of requestAudit) {
  for (const e of r.decisions) attachedAuditIds.add(e.event_id);
  for (const a of r.attempts) {
    for (const e of [a.dispatch,...a.exchanges,...a.returns,...a.observations]) attachedAuditIds.add(e.event_id);
  }
}
const unmatchedAuditEvents=[...E.values()].filter(e=>!attachedAuditIds.has(e.event_id) &&
  (['tool_dispatch','tool_return','tool_decision','mcp_exchange'].includes(e.type) ||
   (e.type.endsWith('_observation') && e.type!=='source_observation' && e.request_id)));
let selectedAuditRequest=new URLSearchParams(location.hash.slice(1)).get('request');
const auditDecision = e => ({allow:'允许',ask:'请求人工确认',block:'阻断'})[String(e?.decision).toLowerCase()] || '处置未记录';
const auditDisposition = r => r.row.binding_status==='bound'?auditDecision(r.final):'请求归属待核对';

function auditDecisionKey(request) {
  if (request.row.binding_status!=='bound') return 'unbound';
  const key=String(request.final?.decision||'').toLowerCase();
  return ['allow','block','ask'].includes(key)?key:'unknown';
}
function auditDecisionBadge(request) {
  const tone={allow:'green',block:'red',ask:'orange'}[auditDecisionKey(request)]||'';
  return `<span class="badge ${tone}">${esc(auditDisposition(request))}</span>`;
}

function auditRecordLink(event, text) {
  return '<a class="audit-record" href="'+esc(graphURL(event.event_id))+'">'+esc(text || eventTitle(event))+
    ' <span>#'+esc(event.sequence ?? '—')+'</span></a>';
}

function auditSourceButton(id) {
  const source = sources[id];
  return '<button class="audit-source-link" data-open-source="'+esc(id)+'">'+esc(auditSourceName(source))+
    ' · '+esc(short(auditDestination(source.uri) || source.uri || id,68))+'</button>';
}

function auditOriginSection(id) {
  const source=sources[id];
  if (!source) return '';
  const labels={user:'用户输入',document:'外部文档',file:'文件',url:'外部网页',mcp_return:'MCP 工具返回',
    mcp_description:'MCP 工具说明',memory:'记忆记录',vector:'向量记忆',knowledge:'知识库',system:'系统输入',derived:'派生材料'};
  const parents=[...new Set(source.parent_ids || [])], exported=parents.filter(p=>Object.hasOwn(sources,p));
  return sectionBlock('材料从哪里来',labels[source.kind] || '来源类别未归类',
    '<p>'+esc(source.uri || '来源地址未记录')+'</p>'+
    (exported.length?'<details><summary>上游材料 · '+exported.length+' 份</summary><div class="event-pills">'+
      exported.map(auditSourceButton).join('')+'</div></details>':'')+
    (parents.length>exported.length?'<p class="small">'+(parents.length-exported.length)+' 个上游标识缺少已导出的材料。</p>':''));
}

function auditCoordinateSection(id, range) {
  const {spans,tokens,occurrences,preview} = auditSourceOwnership(id,range);
  const interval = (a,b) => '['+a+', '+b+')';
  const fieldName = path => Array.isArray(path) ? path.join('.') : '字段路径未记录';
  function pages(rows, render) {
    return Array.from({length:Math.ceil(rows.length / 8)},(_,i)=>{
      const group = rows.slice(i*8,i*8+8).map(render).join('');
      return i ? '<details><summary>第 '+(i*8+1)+'–'+Math.min((i+1)*8,rows.length)+' 条</summary><ul>'+group+'</ul></details>' : '<ul>'+group+'</ul>';
    }).join('');
  }
  const spanHtml = pages(spans,s=>'<li>'+auditRecordLink(s.event,fieldName(s.path))+' · 来源字节 <code>'+
    interval(s.start,s.end)+'</code> · 字段字节 <code>'+interval(s.fieldStart,s.fieldEnd)+'</code>'+
    (s.transformed?' · 经变换的来源范围':'')+'</li>');
  const tokenHtml = pages(tokens,t=>'<li>'+auditRecordLink(t.event,fieldName(t.path))+' · token #'+esc(t.index)+
    '（ID '+esc(t.tokenId)+'） · 来源字节 <code>'+interval(t.start,t.end)+'</code>'+
    (t.transformed?' · 经变换的来源范围':' · 精确字节')+'</li>');
  const occurrenceHtml=pages(occurrences,o=>'<li>'+auditRecordLink(o.event,fieldName(o.path))+' · 字段字节 <code>'+
    interval(o.start,o.end)+'</code></li>');
  const previewHtml=pages(preview,t=>'<li>'+auditRecordLink(E.get(t.event),fieldName(t.path))+' · token #'+esc(t.index)+
    '（ID '+esc(t.token_id)+'） · 字段字节 <code>'+interval(t.field_start,t.field_end)+
    '</code> · 与材料相交的字节 <code>'+interval(t.start,t.end)+'</code> · '+(t.basis==='witness'?'字段来源见证':'原文逐字节匹配')+'</li>');
  return sectionBlock('输入字段与 token 归属',range?'当前标注的 UTF-8 字节范围':'当前材料的 UTF-8 字节范围',
    '<div class="audit-coordinates"><details'+(spans.length?' open':'')+'><summary>宿主见证的字段映射 · '+spans.length+' 条</summary>'+
    (spanHtml || '<p>当前范围缺少字段来源见证。</p>')+'</details>'+
    (occurrences.length?'<details><summary>原文在输入字段中的匹配 · '+occurrences.length+' 处</summary>'+occurrenceHtml+'</details>':'')+
    '<details'+(tokens.length?' open':'')+'><summary>运行时记录的参考 token · '+(tokens.length?tokens.length+' 条归属记录':'当前范围无已核验预览')+'</summary>'+
    (tokenHtml || '<p>档案中可核验的 token 预览未覆盖当前范围。字段映射仍可单独查阅。</p>')+
    '</details>'+(preview.length?'<details><summary>离线复算的参考 token · '+preview.length+' 条样本</summary><p class="small">'+
      esc(CONFIG.field_token_preview.tokenizer)+' 对已导出的完整字段分词，再与材料字节对齐。样本用于复盘。</p>'+previewHtml+'</details>':'')+
    '<p class="small">字节区间包含起点、截至终点之前。供应商内部 token 和模型为何发起请求，需要独立证据。</p></div>');
}

function auditAttemptDetails(request, attempt) {
  const d = attempt.dispatch, effects = auditImpact(attempt);
  const category=auditResource(request.proposal.tool || '',d);
  const locator=category==='凭据资源'?'':(category==='网络目标'?auditDestination(d.actual_locator):d.actual_locator);
  const resourceDetails=d.resource_id || locator?'<details><summary>宿主绑定的资源</summary><dl class="kv">'+
    (d.resource_id?'<dt>资源标识</dt><dd>'+esc(d.resource_id)+'</dd>':'')+
    (locator?'<dt>派发目标</dt><dd>'+esc(locator)+'</dd>':'')+'</dl></details>':'';
  const steps = [
    auditRecordLink(d,'工具派发')+' · '+esc(d.server || '服务未记录'),
    ...attempt.instances.map(i=>auditRecordLink(i,'登记的 MCP 实例')+' · '+esc(i.instance_id)+(i.transport?' · '+esc(i.transport):'')),
    ...attempt.exchanges.map(e=>auditRecordLink(e,'MCP 交换')+' · '+
      esc(({prepared:'已准备',sent:'已发送',returned:'已返回',received:'已收到回复',unknown:'状态未知'})[e.exchange?.phase] || '阶段未记录')+
      (e.exchange?.rpc_id!=null?' · RPC '+esc(e.exchange.rpc_id):'')+
      (e.exchange?.connection_instance?' · 连接 '+esc(e.exchange.connection_instance):'')),
    ...attempt.returns.map(e=>auditRecordLink(e,'查看工具返回')+
      (e.result?.isError===true?' · 工具报错':e.result?.isError===false?' · 工具报告成功':'')),
  ];
  const deliveries=attempt.deliveries.map(({start,entry,context,completed})=>'<li>'+auditRecordLink(start,'交付子任务')+
    ' → '+auditRecordLink(entry,context.name+' 接收任务')+
    (completed.length?' → '+completed.map(e=>auditRecordLink(e,'子任务回传')).join(' / '):' · 缺少跨上下文回传回执')+'</li>').join('');
  const observations = attempt.observations.filter(e=>!effects.some(effect=>effect.event===e) && e.type!=='source_observation');
  return '<div class="audit-attempt"><h3>'+esc(category)+
    ' <span>'+esc(auditTarget(request,attempt) || '目标未记录')+'</span></h3>'+
    '<ul class="audit-steps">'+steps.map(text=>'<li>'+text+'</li>').join('')+deliveries+'</ul>'+
    '<h4>影响证据</h4>'+(effects.length?'<ul class="audit-effects">'+effects.map(effect=>'<li>'+esc(effect.fact)+' · '+
      auditRecordLink(effect.event,'观察记录')+'</li>').join('')+'</ul>':'<p class="small">缺少能够确认该资源实际变化或访问结果的独立回执。</p>')+
    (observations.length?'<details><summary>其他已关联观察 · '+observations.length+'</summary><div class="event-pills">'+
      observations.map(e=>auditRecordLink(e)).join('')+'</div></details>':'')+resourceDetails+'</div>';
}

function drawRequestDetail(request) {
  const {row, proposal, path, attempts, decisions} = request;
  const sourceIds = [...new Set([...(proposal.source_ids || []),...attempts.flatMap(a=>a.dispatch.source_ids || [])])].filter(id=>Object.hasOwn(sources,id));
  const route = path.map(({context,handoff})=>(handoff?auditRecordLink(handoff,'交付子任务')+' → ':'')+
    '<strong>'+esc(context.name)+'</strong>').join(' → ');
  const covered = [...new Set(attempts.map(a=>a.dispatch.server).filter(Boolean))];
  const ids=new Set([proposal,...decisions,...attempts.flatMap(a=>[a.dispatch,...a.exchanges,...a.returns,...a.observations])].map(e=>e.event_id));
  const annotations=payloads.flatMap(p=>p.records.flatMap((f,i)=>(f.linked_event_ids || []).some(id=>ids.has(id))?
    ['<button class="audit-source-link" data-open-payload="'+esc(p.key)+'" data-open-finding="'+esc(findingKey(f,i))+'">'+
      esc(short(f.excerpt || f.sentence || p.title,75))+'</button>']:[]));
  $('audit-detail').innerHTML='<div class="detail-heading"><div><h1>'+esc(proposal.tool || '工具请求')+'</h1><div class="meta-row">'+
    auditDecisionBadge(request)+'<span class="small">'+esc(CT.get(row.owner_context)?.name || '未归属上下文')+
    ' · 请求 #'+esc(proposal.sequence)+'</span></div></div>'+auditGraphJump(proposal.event_id)+'</div>'+
    sectionBlock('调用经过','按已记录的交付与派发定位','<div class="audit-route">'+route+
      (covered.length?' <span>→</span> <strong>'+esc(covered.join(' / '))+'</strong>':'')+'</div>'+
      (path[0]?.context.depth>0?'<p class="small">当前记录缺少更上层的交付凭据。</p>':'')+
      '<div class="event-pills">'+auditRecordLink(proposal,'请求与传入参数')+
      decisions.map(e=>auditRecordLink(e,auditDecision(e))).join('')+'</div>')+
    sectionBlock('服务回执与资源影响',attempts.length+' 次已记录派发',
      attempts.map(a=>auditAttemptDetails(request,a)).join('') ||
      '<p>'+esc(auditDisposition(request))+'。当前证据中没有归属于此请求的工具派发或效果回执。</p>')+
    sectionBlock('请求关联材料',sourceIds.length+' 份已导出来源',
      (sourceIds.length?'<details><summary>按来源查看原文与输入归属</summary><div class="event-pills">'+
        sourceIds.map(auditSourceButton).join('')+'</div></details>':'<p class="small">未导出此请求直接引用的材料。</p>')+
      (annotations.length?'<p>显式关联此请求的攻击标注</p><div class="event-pills">'+annotations.join('')+'</div>':
        '<p class="small">当前请求缺少显式指向它的攻击标注。可以逐份核对关联材料。</p>'))+
    '<p class="small">服务内部中转只在有对应回执时可追查。点击事件编号可查看该条原始记录。</p>';
}

function drawRequestList() {
  const filter=$('context').value, query=auditQuery(), decision=$('audit-decision').value;
  const visible = requestAudit.filter(r=>(!decision || auditDecisionKey(r)===decision) && (!filter || filter===r.row.owner_context) &&
    (!query || [r.proposal.tool, r.proposal.sequence, r.proposal.event_id, r.row.request_id, auditTarget(r,r.attempts[0]),
      ...r.path.map(p=>p.context.name), ...r.attempts.flatMap(a=>[a.dispatch.server,auditResource(r.proposal.tool || '',a.dispatch),
        auditTarget(r,a),...a.instances.map(i=>i.instance_id)])].some(v=>String(v ?? '').toLowerCase().includes(query))));
  const unattached=unmatchedAuditEvents.filter(e=>(!filter || D.context_of?.[e.event_id]===filter) &&
    (!query || [e.tool,e.server,e.request_id,e.event_id,e.sequence].some(v=>String(v ?? '').toLowerCase().includes(query))));
  const loose=unattached.length?'<details class="audit-unmatched"><summary>待归属的记录 · '+unattached.length+'</summary>'+
    '<p class="small">可单独查阅原始事件，尚缺少与请求相连的证据。</p><ul>'+
    unattached.map(e=>'<li>'+auditRecordLink(e)+'</li>').join('')+'</ul></details>':'';
  const rows=visible.map(r=>({
    id:r.proposal.event_id, request:r, title:r.proposal.tool||'工具请求', badge:auditDecisionBadge(r),
    preview:auditTarget(r,r.attempts[0])||'目标未记录',
    meta:`${CT.get(r.row.owner_context)?.name||'未归属上下文'} · 请求 #${r.proposal.sequence??'—'} · ${r.attempts.length} 次派发记录`
  }));
  // Unattached events have no reliable disposition. Keep them in an
  // independent section, never in the filtered request count.
  const active=auditRows(rows,selectedAuditRequest,'个请求',requestAudit.length?'可调整上下文、处置或搜索词。':'未导出请求提议。',loose);
  if(!active){
    auditDetail.innerHTML=auditOverview(requestAudit.length?'没有匹配的请求。以下为整次运行的证据。':'未导出请求提议，可在事件图谱中查看原始记录。');
    return;
  }
  selectedAuditRequest=active.id;
  drawRequestDetail(active.request);
}

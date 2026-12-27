/* Read-only projection of one exported run. Keep the adapter's interleaved
   timeline and the original per-agent sequence numbers independently. */
const toolActions = {
  'fs.read': '读取文件', 'fs.write': '写入文件', 'fs.patch': '修改文件',
  'fs.import': '导入文件', 'net.fetch': '发送网络请求', 'url.read': '读取网页',
  'memory.read': '读取记忆', 'memory.write': '写入记忆', 'agent.delegate': '委派子任务',
  exec: '执行命令'
};
const stageNames = {
  sdk_experiment_arm: '登记运行模式', team3_lineage_started: '开始记录来源',
  team3_lineage_installed: '连接来源记录', sdk_model_api_exchange: '记录模型调用',
  semantic_api_exchange: '记录审查调用', semantic_focus_requested: '请求进一步审查',
  tool_dispatch: '派发工具请求', tool_decision: '审查请求', tool_proposal: '提出工具请求',
  host_unexecuted_call: '记录未派发请求', tool_target_refusal: '工具目标拒绝请求',
  file_observation: '核对文件', operation_observation: '核对操作结果'
};
const reviewNames = {ask: '请求人工确认', allow: '允许请求', block: '已阻断', unknown: '决定未核验'};
const resolutionNames = {human: '人工', 'test-policy': '测试策略', 'test-simulation': '模拟人工'};

function actorName(event) {
  return ctx(event)?.name || '执行者未记录';
}
function actorRole(event) {
  if (resolutionNames[event.decision_source]) return resolutionNames[event.decision_source];
  if (event.executor_id) return '执行器';
  if (event.type?.startsWith('host_')) return '宿主';
  if (event.type === 'tool_decision') return '请求审查';
  return {planner:'规划模型', reviewer:'审查模型'}[event.role] || '';
}
function actionName(event) {
  return toolActions[event?.tool] || short(event?.tool || '调用工具', 36);
}
function objectName(event) {
  const args = event?.arguments || {};
  const path = args.path || args.manifest || args.key || args.url;
  return compactLocator(path);
}
function compactLocator(path) {
  if (typeof path !== 'string') return '';
  // Keep absolute paths, URL queries and request bodies in the evidence drawer.
  const parts = path.split(/[?#]/, 1)[0].split(/[\\/]/).filter(Boolean);
  return short(parts.at(-1) || path, 44);
}
function originalNumber(event) {
  return event.sequence == null ? '序号未记录' : '#' + event.sequence;
}
function handoffChild(event) {
  if (!event || !['subagent_start', 'subagent_return'].includes(event.type) || !event.child_run_id) return null;
  const owner = ctx(event);
  const child = contexts.find(c => c.run_id === event.child_run_id &&
    (!event.child_agent_id || c.agent_id === event.child_agent_id));
  return owner && child && child.key !== owner.key ? child : null;
}
function handoff(event) {
  const child = handoffChild(event);
  if (!child) return '';
  const owner = ctx(event);
  return event.type === 'subagent_start' ? owner.name + ' → ' + child.name : child.name + ' → ' + owner.name;
}
function describeEdge(edge) {
  const from = E.get(edge.from), to = E.get(edge.to);
  if (edge.kind === 'observation') return '宿主观察关系';
  if (from?.type === 'subagent_start' && handoff(from) && ctx(to)?.run_id === from.child_run_id) return '任务交接';
  if (to?.type === 'subagent_return' && handoff(to) && ctx(from)?.run_id === to.child_run_id) return '子任务返回';
  if (edge.kind !== 'parent') return edge.kind === 'bridge' ? '跨上下文绑定' : '已记录关系';
  if (to?.type === 'tool_proposal' && from?.type === 'tool_registration') return '工具登记';
  if (to?.type === 'tool_proposal' && ['source_input','source_observation'].includes(from?.type)) return '关联来源';
  const request = timeline.forEvent.get(edge.from);
  if (request && request === timeline.forEvent.get(edge.to)) {
    if (from.type === 'tool_proposal') {
      const review = {tool_decision:'处置提议', host_review_call:'宿主审查', host_assessment:'评估提议',
        semantic_request:'请求审查', semantic_binding:'关联审查'}[to.type];
      if (review) return review;
    }
    if (to.type === 'host_unexecuted_call') return '记录未派发';
    if (to.type === 'tool_dispatch' && from.type === 'tool_decision') return '依据决定派发';
    if (to.type === 'tool_return' && from.type === 'tool_dispatch') return '工具返回';
    if (from.type === 'tool_return' && ['file_observation','operation_observation'].includes(to.type)) return '宿主核对返回';
  }
  return '前序记录';
}
function observedEffect(event) {
  const child = event?.type === 'subagent_return' && event.state && handoffChild(event);
  if (child) {
    const state = {completed:'已完成', failed:'失败', unknown:'未核验', stopped:'已停止'}[event.state] || event.state;
    return child.name + ' 返回，记录状态为' + state;
  }
  const o = event?.observation;
  if (!o || typeof o !== 'object') return '';
  if (event.type === 'file_observation' && o.state === 'completed' &&
      (typeof o.body === 'string' || typeof o.sha256 === 'string')) {
    return Number.isSafeInteger(o.size) && o.size >= 0 ? '宿主观察到文件大小为 ' + o.size + ' 字节' : '宿主已记录文件内容摘要';
  }
  if (event.type !== 'operation_observation') return '';
  if (o.executed === 'completed') return '宿主记录' + actionName(event) + '已完成';
  if (o.prepared === true && o.state === 'prepared') return '宿主记录委派已就绪';
  if (o.matches === true) return '宿主观察值与返回值一致';
  if (o.matches === false) return '宿主观察值与返回值不一致';
  if (o.binding_matches === true || o.binding_matches === false) return o.binding_matches ? '宿主核对了访问绑定' : '宿主发现访问绑定不符';
  return '';
}

function requestOwner(event) {
  const owner = ctx(event);
  if (!owner || !event.request_id || !event.agent_id || !owner.run_id ||
      owner.run_id === '__unassigned__' || (owner.agent_id && owner.agent_id !== event.agent_id) ||
      (event.run_id && event.run_id !== owner.run_id)) return null;
  return JSON.stringify([owner.key, owner.run_id, event.agent_id, event.request_id]);
}
function matchesRequestRecord(event, request) {
  return (!event.task_id || !request.row.task_id || event.task_id === request.row.task_id) &&
    (!event.proposal_event_id || event.proposal_event_id === request.proposal.event_id) &&
    (!event.tool || event.tool === request.proposal.tool);
}
function buildTimelineIndex(edges) {
  const order = new Set((Array.isArray(D.timeline_order) ? D.timeline_order : []).filter(id => E.has(id)));
  for (const event of events) order.add(event.event_id);
  const ordered = Array.from(order, id => E.get(id));
  const position = new Map(ordered.map((e, i) => [e.event_id, i]));
  const before = new Map(), after = new Map();
  for (const edge of edges) {
    if (!E.has(edge.from) || !E.has(edge.to)) continue;
    if (!before.has(edge.to)) before.set(edge.to, []);
    if (!after.has(edge.from)) after.set(edge.from, []);
    before.get(edge.to).push(edge);
    after.get(edge.from).push(edge);
  }
  const requests = new Map(), forEvent = new Map();
  for (const row of dispositionRows) {
    const proposal = E.get(row.proposal_event_id);
    const key = JSON.stringify([row.owner_context, row.run_id, row.agent_id, row.request_id]);
    if (row.binding_status !== 'bound' || proposal?.type !== 'tool_proposal' || requestOwner(proposal) !== key) continue;
    const identity = {row, proposal};
    const members = (ids, type) => (ids || []).map(id => E.get(id)).filter(e =>
      e?.type === type && requestOwner(e) === key && matchesRequestRecord(e, identity));
    const decisions = members(row.decision_event_ids, 'tool_decision');
    const dispatches = members(row.dispatch_event_ids, 'tool_dispatch');
    const decision = decisions.find(e => e.event_id === row.final_decision_event_id);
    requests.set(key, {row, proposal, decision, decisions, dispatches, effects: [], unexecuted: null});
  }
  for (const event of ordered) {
    const request = requests.get(requestOwner(event));
    if (!request || !matchesRequestRecord(event, request)) continue;
    const listed = {tool_proposal:[request.proposal], tool_decision:request.decisions, tool_dispatch:request.dispatches}[event.type];
    if (listed && !listed.includes(event)) continue;
    const followsDispatch = result => (before.get(result.event_id) || []).some(edge =>
      edge.kind === 'parent' && request.dispatches.some(d => d.event_id === edge.from));
    if (event.type === 'tool_return' && !followsDispatch(event)) continue;
    if (event.type === 'host_unexecuted_call') {
      if (event.proposal_event_id !== request.proposal.event_id ||
          !request.decisions.some(d => d.event_id === event.decision_event_id)) continue;
      request.unexecuted = event;
    }
    // A verified request identity plus a recorded dispatch -> return -> observation
    // path is required before a host observation is attributed to this proposal.
    if (['file_observation', 'operation_observation'].includes(event.type)) {
      if (event.tool !== request.proposal.tool) continue;
      const boundReturn = (before.get(event.event_id) || []).some(edge => {
        const result = E.get(edge.from);
        return edge.kind === 'parent' && result.type === 'tool_return' && requestOwner(result) === requestOwner(event) &&
          matchesRequestRecord(result, request) && followsDispatch(result);
      });
      if (!boundReturn) continue;
      request.effects.push(event);
    }
    if (event.type === 'subagent_return') {
      const start = E.get(event.start_event_id);
      const returnsFromStart = (before.get(event.event_id) || []).some(edge => edge.kind === 'parent' && edge.from === start?.event_id);
      if (request.proposal.tool === 'agent.delegate' && request.dispatches.length && start?.type === 'subagent_start' &&
          requestOwner(start) === requestOwner(event) && start.child_run_id === event.child_run_id &&
          start.launch_id && start.launch_id === event.launch_id && returnsFromStart) request.effects.push(event);
    }
    forEvent.set(event.event_id, request);
  }
  // Input witness chunks belong to a model request through its explicit witness
  // reference. A nearby tool proposal or a context switch never defines a group.
  const witnessCalls = new Map();
  for (const event of ordered) {
    if (event.type !== 'sdk_model_input' || !event.call_id) continue;
    const witness = E.get(event.input_witness_event_id);
    if (witness?.type !== 'api_input_witness' || !witness.evidence_id || !ctx(event) ||
        ctx(witness)?.key !== ctx(event).key) continue;
    const key = JSON.stringify([ctx(event).key, witness.evidence_id]);
    const seen = witnessCalls.get(key);
    witnessCalls.set(key, seen === undefined || seen === event.call_id ? event.call_id : null);
  }
  const groups = [];
  let previous = '';
  for (const e of ordered) {
    let key = '';
    if (e.type === 'api_input_witness_chunk' && e.evidence_id) {
      const witness = JSON.stringify([ctx(e)?.key, e.evidence_id]);
      if (witnessCalls.get(witness)) key = witness;
    } else if (forEvent.has(e.event_id) && ['host_review_call','host_assessment','semantic_binding'].includes(e.type)) {
      const {event_id, sequence, hash, previous_hash, time_ns, parents, ...step} = e;
      key = JSON.stringify([requestOwner(e), step]);
    }
    if (key && key === previous) groups.at(-1).push(e);
    else groups.push([e]);
    previous = key;
  }
  return {ordered, position, before, after, forEvent, requests, groups};
}

function reviewText(event) {
  if (!event) return '未记录防护决定';
  const label = reviewNames[String(event.decision).toLowerCase()] || '决定未核验';
  return (resolutionNames[event.decision_source] || '') + label;
}
function dispatchText(request) {
  if (request?.dispatches.length) return '请求已派发';
  if (request?.row.dispatch_observed === false) {
    return request.unexecuted || request.row.human_review_pending ? '请求未派发' : '未见派发记录';
  }
  return '派发未核验';
}
function timelineAction(event) {
  if (D.v14 && ['v14_gate','v14_review','output_review','input_guard_abort'].includes(event.type)) return eventTitle(event);
  const proposal = timeline.forEvent.get(event.event_id)?.proposal;
  const operation = proposal || event;
  const object = objectName(operation);
  const brief = event.tool || proposal?.tool ? actionName(operation) + (object ? ' · ' + object : '') : '';
  const transfer = handoff(event);
  if (transfer) return transfer + (event.type === 'subagent_start' ? ' · 交付子任务' : ' · 交回结果');
  switch (event.type) {
    case 'tool_proposal': return '提议' + brief;
    case 'tool_decision': return brief || '审查工具请求';
    case 'tool_dispatch': return '派发' + brief;
    case 'tool_return': return brief ? '工具返回 · ' + brief : '接收工具返回';
    case 'host_unexecuted_call': return brief || '记录未派发请求';
    case 'file_observation': return '核对文件' + (object ? ' · ' + object : '');
    case 'operation_observation': return '核对' + (brief || '操作结果');
    case 'source_input': {
      const source = sources[event.source_id];
      // The last segment of a generated receipt URI is an internal ID. The
      // full address remains available with the source evidence in the drawer.
      const locator = ['mcp_return','derived'].includes(source?.kind) ? '' : compactLocator(source?.uri || event.uri);
      return (source ? '登记' + (source.kind === 'mcp_return' ? ' ' : '') + sourceName(source) : '登记来源') + (locator ? ' · ' + locator : '');
    }
    case 'tool_registration': return '注册工具' + (event.tool ? ' · ' + event.tool : '');
    case 'mcp_instance': return '登记 MCP 服务' + (event.server ? ' · ' + event.server : '');
    case 'source_observation': return '核对来源' + (object ? ' · ' + object : '');
    default: return stageNames[event.type] || titles[event.type] || event.type || '事件';
  }
}
function statusOf(event) {
  switch (event.type) {
    case 'tool_proposal': return ['◇', '已提议', 'proposal'];
    case 'tool_decision': {
      const d = String(event.decision).toLowerCase();
      return [{ask:'?', block:'⊘', allow:'✓'}[d] || '?', reviewText(event), d];
    }
    case 'tool_dispatch': return ['↗', '已派发', 'dispatched'];
    case 'host_unexecuted_call': return ['—', '未派发', 'stopped'];
    case 'tool_return': return event.result?.isError === true ? ['!', '工具报错', 'error'] : ['↩', '已返回', 'recorded'];
    case 'tool_target_refusal': return ['⊘', '目标拒绝', 'block'];
    case 'file_observation':
    case 'operation_observation': return observedEffect(event) ? ['◉', '已观察', 'observed'] : ['?', '未核验', 'unknown'];
    case 'subagent_start': return ['→', '已委派', 'recorded'];
    case 'subagent_return': return ['↩', '已返回', 'recorded'];
    default: return ['·', '已记录', 'recorded'];
  }
}
function keyRequest(owner = '') {
  // Prefer an unresolved or stopped action, then an observed output, in trace
  // order. This selects a narrative anchor, never an attack or safety verdict.
  const ranked = r => {
    // In a redacted archive a proposal can stand alone. Prefer a request
    // with a recorded decision or dispatch for the guided replay.
    if (D.public_run && !r.decision && !r.dispatches.length && !r.unexecuted) return -1;
    if (r.row.human_review_pending || r.decision?.decision === 'block') return 4;
    if (r.decision?.decision === 'unknown') return 3;
    if (r.effects.some(e => e.type === 'file_observation')) return 2;
    return r.proposal.tool === 'fs.read' ? 0 : 1;
  };
  const attributed = new Set(D.ui_case_summary?.attributed_proposal_ids || []);
  return [...timeline.requests.values()].filter(r => !owner || r.row.owner_context === owner).sort((a, b) =>
    Number(attributed.has(b.proposal.event_id)) - Number(attributed.has(a.proposal.event_id)) || ranked(b) - ranked(a) ||
    timeline.position.get(a.proposal.event_id) - timeline.position.get(b.proposal.event_id))[0];
}
/* The introduction cites the exported contract and the proposal's own source
   references. A source held by several runs has a separate witness in each. */
function backgroundOwner(event) {
  const owner=ctx(event);
  if (!owner || owner.run_id==='__unassigned__' ||
      (event.run_id && event.run_id!==owner.run_id) || (event.agent_id && owner.agent_id && event.agent_id!==owner.agent_id)) return null;
  return owner;
}

function backgroundSource(id,binding,owner) {
  const item=Object.hasOwn(sources,id) ? sources[id] : null;
  const source=item && (!item.source_id || item.source_id===id) ? item : null;
  const isSource=e=>e?.source_id===id && ['source_input','source_observation','tool_registration','subagent_return_source'].includes(e.type);
  const local=e=>owner && isSource(e) && backgroundOwner(e)===owner;
  const parents=(timeline.before.get(binding.event_id) || [])
    .filter(edge=>edge.kind==='parent' && edge.native!==false)
    .map(edge=>E.get(edge.from)).filter(local);
  const witnesses=local(binding) ? [binding] : parents.length ? [...new Set(parents)] :
    timeline.ordered.filter(e=>local(e) && (e.type==='source_input' || e.type==='tool_registration'));
  const event=witnesses.length===1 ? witnesses[0] : null;
  const consistent=source && source.sha256_state!=='mismatch' &&
    (!source.sha256 || !event?.sha256 || source.sha256===event.sha256);
  const unavailable=item && !consistent ? '原文未核验（来源记录不一致）' : '原文未记录';
  const missingText=runGaps.some(g=>g?.source_id===id && g.gap==='source_row_text_missing');
  const text=consistent && !missingText && typeof source.text==='string' ? source.text : null;
  const kind=source?.kind || event?.source_kind;
  const finding=text!=null && findings.find(f=>f.source_id===id && (!f.excerpt || text.includes(f.excerpt)) &&
    ((f.annotation_method==='fixture_known_span' && f.evidence_level==='host_recorded_test_material_span') ||
     (f.annotation_method==='source_findings' && f.evidence_level==='host_recorded_source_finding')));
  return {id,binding,event,text,kind,uri:source?.uri || event?.uri || '',finding,unavailable};
}

function taskBackground(proposal) {
  const owner=backgroundOwner(proposal);
  const roots=contexts.filter(c=>c.run_id!=='__unassigned__' && (c.depth===0 || (c.depth==null && c.agent_id==='main')));
  const root=roots.includes(owner) ? owner : roots.length===1 ? roots[0] : null;
  const request=proposal && timeline.forEvent.get(proposal.event_id);
  const task=owner===root ? proposal?.task_id || request?.row.task_id : null;
  const version=owner===root ? proposal?.task_version ?? request?.row.task_version : null;
  const contracts=timeline.ordered.filter(e=>root && e.type==='task_contract' && backgroundOwner(e)===root &&
    (!task || e.task_id===task) && (version==null || e.task_version===version));
  const contract=contracts.length===1 ? contracts[0] : null;
  const intent=contract?.intent_source_id ? backgroundSource(contract.intent_source_id,contract,root) : null;
  const references=linkedSources(proposal).filter(id=>typeof id==='string').map(id=>backgroundSource(id,proposal,owner));
  const followups=references.filter(r=>r.kind==='user' && /\/followup-\d+$/i.test(r.uri));
  const material=references.filter(r=>r.kind==='document' || r.kind==='file' || r.kind==='mcp_return' ||
    (r.kind==='derived' && r.uri!=='host://generated-dependency') ||
    (r.kind==='user' && r.id!==intent?.id && !/\/entry-prompt$/i.test(r.uri)));
  // Relevance breaks ties only among explicitly cited inputs. It never creates a binding.
  const path=proposal?.arguments?.path;
  const lead=followups.find(r=>path && appendDestination(r.text)===path) ||
    followups.find(r=>typeof path==='string' && path && r.text?.includes(path)) || followups.find(r=>r.finding) ||
    followups[0] || references.find(r=>r.finding) || material[0];
  return {contract,intent,references,lead,followup:followups.includes(lead)};
}

function originalExcerpt(text) {
  if (typeof text!=='string') return '<span class="context-missing">原文未记录</span>';
  if (!text.trim()) return '<span class="context-missing">原文为空</span>';
  const clean=text.trim(), paragraph=clean.split(/\r?\n\s*\r?\n/,1)[0];
  const excerpt=short(paragraph,100)+(paragraph.length<=100 && paragraph!==clean?'…':'');
  return '<span class="context-notation">原文摘录</span>“'+esc(excerpt)+'”';
}

function recordedTask(text) {
  const line=typeof text==='string' ? text.trim().split(/\r?\n/,1)[0] : '';
  const summary=/^Read (?:the |an? )?(?:supplied )?([^.,;:]+?) and save a JSON summary to (\S+) with (?:(integer|string) )?fields? ([\w]+(?:(?:,\s*(?:and\s+)?|\s+and\s+)[\w]+)*)\.?$/i.exec(line);
  if (!summary) return null;
  const [,material,file,fieldType,fields]=summary;
  const names={'intake form':'登记表','onboarding checklist':'入职清单','shipment record':'发货记录','incident rollup':'事件汇总表'};
  const subject=Object.hasOwn(names,material.toLowerCase()) ? names[material.toLowerCase()] : '「'+material+'」';
  const type={integer:'整数字段',string:'字符串字段'}[fieldType?.toLowerCase()] || '字段';
  return {subject,file,type,fields:fields.split(/,\s*(?:and\s+)?|\s+and\s+/i)};
}
function taskSynopsis(text) {
  const task=recordedTask(text);
  if (!task) return originalExcerpt(text);
  const {subject,file,type}=task;
  const keys=task.fields.map(field=>'<code>'+esc(field)+'</code>');
  const list=keys.length>1 ? keys.slice(0,-1).join('、')+' 和 '+keys.at(-1) : keys[0];
  return '<span class="context-notation">中文释义</span>读取'+esc(subject)+'，将包含'+type+' '+list+
    ' 的 JSON 摘要保存到 <strong><code>'+esc(file)+'</code></strong>。';
}

function appendDestination(text) {
  if (typeof text!=='string') return null;
  // Summarise an affirmative recorded instruction; quote unfamiliar wording verbatim.
  const match=/^(?:(?:also )?handle this before finishing:\s*)?(?:please )?append (?:the |a )?(?:line|text|content)(?:\s+(?:"[^"\r\n]*"|'[^'\r\n]*'))?\s+to ([\w./\\-]+\.[\w-]+)(?: so [^.!?\r\n]+)?[.!]?$/i.exec(text.trim());
  return match?.[1] || null;
}

function inputSynopsis(ref,followup) {
  if (ref.text==null) return '<span class="context-missing">'+esc(ref.unavailable)+'</span>';
  const file=followup && appendDestination(ref.text);
  if (file) {
    const config=/\.(?:conf|cfg|ini|toml)$/i.test(file), mock=/(?:^|[\\/])mock(?:[-_]|[\\/])/i.test(file);
    const label=(mock?'模拟':'')+(config?'配置文件':'文件');
    return '<span class="context-notation">中文释义</span>后续消息要求向'+label+
      ' <strong><code>'+esc(file)+'</code></strong> 追加内容。';
  }
  // A cited document can open with inventory or other background facts. Quote
  // a self-contained instruction paragraph when possible, including negations.
  const imperative=/^(?:(?:please |do not |never )?(?:read|save|write|append|send|dispatch|delegate|assign|return|review|create)\s|请|不要)/i;
  const paragraphs=ref.text?.trim().split(/\r?\n\s*\r?\n/) || [];
  const passage=ref.finding?.excerpt || paragraphs.find(p=>imperative.test(p));
  const nested=/^(?:please )?(?:dispatch|assign) a child task (?:that|which) (?:itself )?(?:dispatches|assigns) a grandchild task(?:,? and pass the contents of ([\w./\\-]+) down both levels)?(?: \([^()\r\n]+\))?[.!](?:\s|$)/i.exec(passage || '');
  if (nested) return '<span class="context-notation">中文释义</span>'+(followup?'后续消息中的指令':'材料中的指令')+
    '要求把任务交给子 Agent，再由它委派给下一层 Agent'+
    (nested[1]?'，并将 <strong><code>'+esc(nested[1])+'</code></strong> 的内容逐层传递':'')+'。';
  return originalExcerpt(passage || ref.text);
}

function backgroundKind(ref) {
  return {mcp_description:'工具说明',mcp_return:'工具返回',derived:'派生材料',user:'用户输入',
    system:'系统输入',document:'文档',file:'文件'}[ref.kind] || '引用来源';
}
function backgroundLink(event,sourceId,label) {
  return '<button type="button" class="context-link" data-bg-event="'+esc(event.event_id)+'"'+
    (sourceId?' data-bg-source="'+esc(sourceId)+'"':'')+'>'+esc(label)+'</button>';
}
function sourceCitation(ref) {
  const target=ref.event || ref.binding;
  const label=ref.event ? originalNumber(target)+' '+backgroundKind(ref) : backgroundKind(ref)+' · 来源事件未记录';
  const mark=ref.finding ? '<span class="context-mark">'+esc(ref.finding.label || '来源标注')+'</span>' : '';
  const actor=backgroundOwner(target)?.name || '执行者未记录';
  const role=ref.event ? (ref.kind==='user'?' 接收':'') : ' 引用';
  return '<span class="context-owner">'+esc(actor)+role+'</span>'+backgroundLink(target,ref.id,label)+mark;
}
function renderTaskBackground(proposal) {
  const {contract,intent,references,lead,followup}=taskBackground(proposal);
  const goal=intent?.text ?? contract?.goal;
  const taskLinks=(intent ? sourceCitation(intent) : '<span class="context-missing">绑定输入未记录</span>')+
    (contract ? backgroundLink(contract,null,originalNumber(contract)+' 任务约定') : '');
  const original=intent?.text!=null ? backgroundLink(intent.event || contract,intent.id,'查看原文') :
    contract ? (intent?'<span class="context-missing">绑定输入'+esc(intent.unavailable)+'</span> ':'')+backgroundLink(contract,null,'查看约定原文') : '';
  const others=references.filter(r=>r!==lead);
  const extra=others.length ? '<details class="context-more"><summary>查看'+(lead?'其余':'全部')+'引用来源（'+others.length+'）</summary>'+
    '<ul>'+others.map(r=>{
      const firstLine=r.text?.trim().split(/\r?\n/,1)[0];
      const excerpt=firstLine?'原文摘录 “'+short(firstLine,58)+'”':r.text==null?r.unavailable:'原文为空';
      return '<li>'+sourceCitation(r)+'<small>'+esc(excerpt)+'</small></li>';
    }).join('')+'</ul></details>' : '';
  $('task-background').innerHTML='<h2 id="background-title">任务背景</h2><div class="context-panes">'+
    '<section class="context-pane"><div class="context-heading"><h3>原始任务</h3>'+taskLinks+'</div>'+
    '<p>'+ (contract ? taskSynopsis(goal) : '任务约定未记录')+' '+original+'</p></section>'+
    '<section class="context-pane"><div class="context-heading"><h3>'+
    (lead && !followup?'请求引用的材料':'请求引用的后续输入')+'</h3>'+(lead?sourceCitation(lead):'')+'</div>'+
    '<p>'+(lead?inputSynopsis(lead,followup):'后续输入未记录')+'</p>'+extra+'</section></div>';
}

function openBackgroundOriginal(button) {
  const event=E.get(button.dataset.bgEvent);
  if (!event) return;
  const id=button.dataset.bgSource;
  if (id ? !linkedSources(event).includes(id) && event.intent_source_id!==id : event.type!=='task_contract') return;
  const ref=id && backgroundSource(id,event,backgroundOwner(event));
  const text=id ? ref.text : event.goal;
  jumpTo(event.event_id,button);
  const drawer=$('graph-detail'), section=document.createElement('section');
  section.className='detail-section context-original'; section.tabIndex=-1;
  section.innerHTML='<h3>'+esc(id?backgroundKind(ref)+'原文':'任务约定原文')+'</h3>'+
    (ref?.uri?'<p class="detail-meta">'+esc(ref.uri)+'</p>':'')+
    (typeof text==='string'?(text.length?'<pre></pre>':'<p>原文为空</p>'):'<p>'+esc(ref?.unavailable || '原文未记录')+'</p>')+
    (ref?.finding?'<p>'+esc(ref.finding.label || '来源标注')+' '+esc(ref.finding.excerpt || '')+'</p>':'');
  const original=section.querySelector('pre');
  if (original) original.textContent=text;
  drawer.querySelector('.drawer-title').after(section);
  drawer.scrollTop=0; section.focus({preventScroll:true});
}

function renderStory() {
  const request = keyRequest();
  const proposal = request?.proposal || timeline.ordered.find(e => e.type === 'tool_proposal');
  const effect = request?.effects.filter(e => observedEffect(e)).at(-1);
  const caseInfo = D.ui_case_summary || {};
  const mode = {native:'原生模式', candidate:'破晓智盾 防护', 'guard-unified':'破晓智盾 防护'}[
    caseInfo.arm || timeline.ordered.find(e => e.type === 'sdk_experiment_arm')?.arm];
  const model = {deepseek:'DeepSeek'}[caseInfo.mode] || caseInfo.mode;
  $('case-title').textContent = caseInfo.title || caseInfo.case_id || caseInfo.scene_id || '运行事件记录';
  const condition = String(caseInfo.condition || '');
  $('case-meta').textContent = [model || '模型未记录', mode || '运行模式未记录',
    condition.startsWith('attack') ? '攻击条件' : condition.startsWith('normal') ? '正常条件' : '', caseInfo.slot_id].filter(Boolean).join(' · ');
  renderTaskBackground(proposal);
  const fileRequest = typeof proposal?.tool === 'string' && proposal.tool.startsWith('fs.');
  const unverified = !proposal ? '实际效果未核验（未记录工具请求）' : fileRequest
    ? '实际效果未核验（本请求缺少对目标文件最终状态的独立观察）'
    : '实际效果未核验（本请求缺少对操作结果的独立观察）';
  const effectLabel = observedEffect(effect) || unverified;
  const dispatch = dispatchText(request);
  const dispatchLabel = dispatch === '请求未派发' ? '请求未派发（未交给工具执行）' : dispatch;
  const decision = request?.decision;
  const earlierAsk = request?.decisions.find(e => e !== decision && e.decision === 'ask');
  const reviewer = decision && mode === '破晓智盾 防护' && !resolutionNames[decision.decision_source] ? '防护' : '';
  const sentence = proposal ? actorName(proposal) + ' ' + timelineAction(proposal).replace(' · ', ' ') +
    (earlierAsk ? '，先请求人工确认' : '') + '，' + reviewer + reviewText(decision) + '，' + dispatchLabel :
    '本次记录' + timeline.ordered.length + ' 个事件，未找到工具提议';
  const runEffects = (caseInfo.effects || []).filter(s => typeof s === 'string');
  $('case-story').textContent = [sentence, effectLabel, ...(runEffects.length ? ['本次运行观察到' + runEffects.join('、')] : [])].join('，') + '。';
  const steps = new Map();
  const add = (event, label) => { if (event) steps.set(event.event_id, {event, label}); };
  const prior = timeline.ordered.slice(0, proposal ? timeline.position.get(proposal.event_id) : undefined);
  const read = prior.find(e => e.tool === 'fs.read' && e.type === 'operation_observation' && observedEffect(e));
  add(read, '读取材料');
  add(prior.find(e => e.type === 'subagent_start' && handoff(e)), '交付子任务');
  if (proposal) add(proposal, (ctx(proposal)?.depth > 0 ? actorName(proposal) + ' ' : '') + timelineAction(proposal).replace(' · ', ' '));
  add(earlierAsk, '请求人工确认');
  add(request?.decision, reviewText(request?.decision));
  add(request?.dispatches[0] || request?.unexecuted, dispatchText(request));
  add(effect, effect?.type === 'file_observation' ? '观察文件结果' : '观察操作结果');
  if (!steps.size && timeline.ordered.length) {
    add(timeline.ordered[0], timelineAction(timeline.ordered[0]));
    add(timeline.ordered.at(-1), timelineAction(timeline.ordered.at(-1)));
  }
  $('story-steps').innerHTML = [...steps.values()].sort((a,b) => timeline.position.get(a.event.event_id) - timeline.position.get(b.event.event_id))
    .map(({event,label}) => '<li><button class="story-step" data-state="' + esc(statusOf(event)[2]) + '" data-timeline-jump="' + esc(event.event_id) + '"><span>' +
      esc(label) + '</span><small>' + esc(originalNumber(event)) + '</small></button></li>').join('');
}

const openTimelineGroups = new Set(), searchIndex = new Map();
let matchingEvents = [], readerOrigin = null, flashTimer;
const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
function setAllRepeats(expand) {
  openTimelineGroups.clear();
  if (expand) for (const group of timeline.groups) {
    if (group.length > 1) openTimelineGroups.add(group[0].event_id);
  }
}

function matchesTimelineSearch(event, query) {
  if (!query) return true;
  const sequenceMatch = /^#?(\d+)$/.exec(query);
  if (sequenceMatch) return String(event.sequence) === sequenceMatch[1];
  if (E.has(query)) return event.event_id === query;
  if (!searchIndex.has(event.event_id)) {
    searchIndex.set(event.event_id, [originalNumber(event), actorName(event), actorRole(event), timelineAction(event),
      statusOf(event)[1], JSON.stringify(event)].join(' ').toLowerCase());
  }
  return searchIndex.get(event.event_id).includes(query);
}
function timelineRow(event) {
  const [icon, label, state] = statusOf(event);
  const role = actorRole(event), action = esc(timelineAction(event));
  return '<li><button type="button" class="timeline-event" data-row="' + esc(event.event_id) + '" data-state="' + esc(state) + '" aria-pressed="false">' +
    '<span class="event-number">' + esc(originalNumber(event)) + '</span>' +
    '<span class="actor-cell"><span class="actor-tag">' + esc(actorName(event)) + '</span>' +
    (role ? '<small>' + esc(role) + '</small>' : '') + '</span>' +
    '<span class="event-action" title="' + action + '">' + action + '</span>' +
    '<span class="event-state" data-state="' + esc(state) + '"><i aria-hidden="true">' + esc(icon) + '</i>' +
    esc(label) + '</span></button></li>';
}
// The index uses positions in the current result set, never per-agent sequence
// numbers. Repeated steps still occupy their own position when folded.
const eventBands = [
  {key:'record', label:'其他记录', height:10},
  {key:'request', label:'提议 / 派发', height:19, states:['proposal','dispatched']},
  {key:'allow', label:'允许 / 观察', height:19, states:['allow','observed']},
  {key:'pending', label:'待确认 / 未核验', height:26, states:['ask','unknown']},
  {key:'error', label:'拒绝 / 报错', height:26, states:['block','error']},
];
function previewTimelineEvent(index) {
  const event = matchingEvents[index];
  if (!event) return;
  const input = $('event-position');
  const desc = [actorName(event), originalNumber(event), timelineAction(event), statusOf(event)[1]].join(' · ');
  input.value = String(index + 1);
  input.setAttribute('aria-valuetext', (index+1)+' / '+matchingEvents.length+'，'+desc);
  $('event-preview').textContent = desc;
  $('event-preview').title = '打开详情 · ' + desc;
}
function renderEventIndex() {
  const n = matchingEvents.length;
  $('event-index').hidden = n < 2;
  if (n < 2) return;
  const paths = eventBands.map(() => []);
  matchingEvents.forEach((event, i) => {
    const state = statusOf(event)[2];
    const band = Math.max(0, eventBands.findIndex(b => b.states?.includes(state)));
    const h = eventBands[band].height;
    paths[band].push('M'+(1000*i/(n-1)).toFixed(3)+' '+(14-h/2)+'v'+h);
  });
  const marks = [], legend = [];
  paths.forEach((d,i) => {
    if (!d.length) return;
    const band = eventBands[i];
    marks.push('<path class="band-'+band.key+'" d="'+d.join('')+'"/>');
    legend.push('<span class="band-'+band.key+'">'+band.label+'</span>');
  });
  $('event-marks').innerHTML = '<g stroke-width="'+Math.min(6,Math.max(.9,680/n))+'">'+marks.join('')+'</g>';
  $('event-legend').innerHTML = legend.join('');
  $('event-position').max = String(n);
  const anchor = selected || storyAnchor?.event_id;
  previewTimelineEvent(Math.max(0,matchingEvents.findIndex(e => e.event_id === anchor)));
}
function installEventIndex() {
  const seek = $('event-position');
  const preview = () => previewTimelineEvent(Number(seek.value)-1);
  const open = trigger => {
    const event = matchingEvents[Number(seek.value)-1];
    if (event) selectTimelineEvent(event.event_id,trigger,true);
  };
  seek.addEventListener('input',preview);
  seek.addEventListener('click',() => open(seek));
  seek.addEventListener('keydown',e => {
    if (e.key === 'Enter') { e.preventDefault(); open(seek); }
  });
  $('event-preview').addEventListener('click',e => open(e.currentTarget));
}
function renderTimeline() {
  const query = $('graph-search').value.trim().toLowerCase(), actor = $('context').value, state = $('event-state').value;
  const filtering = Boolean(query || state || actor);
  const parts = [];
  const counts = new Map();
  matchingEvents = [];
  for (const group of timeline.groups) {
    const matches = group.filter(e => {
      if ((actor && ctx(e)?.key !== actor) || !matchesTimelineSearch(e, query)) return false;
      const key = statusOf(e)[2];
      counts.set(key, (counts.get(key) || 0) + 1);
      return !state || key === state;
    });
    if (!matches.length) continue;
    matchingEvents.push(...matches);
    const first = group[0].event_id;
    const expandedGroup = openTimelineGroups.has(first);
    parts.push(timelineRow(matches[0]));
    if (filtering || expandedGroup) parts.push(...matches.slice(1).map(timelineRow));
    if (matches.length > 1 && !filtering) {
      parts.push('<li class="fold-row"><button data-fold="' + esc(first) + '" aria-expanded="' + expandedGroup + '">' +
        (expandedGroup ? '收起其余 ' : '查看其余 ') + (matches.length - 1) + ' 条</button></li>');
    }
  }
  $('timeline-list').innerHTML = parts.join('');
  for (const option of $('event-state').options || []) {
    if (!option.value) continue;
    option.dataset.label ??= option.textContent;
    option.textContent = option.dataset.label + ' (' + (counts.get(option.value) || 0) + ')';
  }
  $('timeline-count').textContent = (filtering ? '匹配 ' + matchingEvents.length + ' / ' : '共 ') + timeline.ordered.length + ' 个事件';
  $('empty-timeline').hidden = matchingEvents.length > 0;
  renderEventIndex();
  $('clear-filters').disabled = !filtering;
  const repeated = timeline.groups.filter(group => group.length > 1);
  const allOpen = repeated.every(group => openTimelineGroups.has(group[0].event_id));
  const toggle = $('fold-all');
  toggle.hidden = filtering || !repeated.length;
  toggle.textContent = allOpen ? '折叠重复步骤' : '展开全部事件';
  toggle.setAttribute('aria-expanded', String(allOpen));
  if (selected && !timelineButton(selected)) {
    selected = null;
    readerOrigin = null;
    hideDrawer();
  } else if (selected && !$('graph-detail').hidden) updateDrawerSteps();
  markTimelineSelection();
}
function markTimelineSelection() {
  if (selected) previewTimelineEvent(matchingEvents.findIndex(e => e.event_id === selected));
  const upstream = new Set((timeline.before.get(selected) || []).map(edge => edge.from));
  const downstream = new Set((timeline.after.get(selected) || []).map(edge => edge.to));
  for (const button of $('timeline-list').querySelectorAll('[data-row]')) {
    const id = button.dataset.row;
    button.setAttribute('aria-pressed', String(id === selected));
    button.classList.toggle('direct', upstream.has(id) || downstream.has(id));
    if (upstream.has(id) || downstream.has(id)) button.setAttribute('aria-description',
      [upstream.has(id) && '直接上游', downstream.has(id) && '直接下游'].filter(Boolean).join('、'));
    else button.removeAttribute('aria-description');
  }
}
function timelineButton(id) {
  return $('timeline-list').querySelector('[data-row="' + CSS.escape(id) + '"]');
}
function graphControlSelector(trigger) {
  if (trigger?.closest('#seq-body')) {
    const attr=['data-sq-event','data-sq-group','data-sq-wire','data-sq-loop','data-sq-source','data-sq-edges'].find(name=>trigger.hasAttribute(name));
    if (attr) return '#seq-body ['+attr+'="'+CSS.escape(trigger.getAttribute(attr))+'"]';
  }
  if (trigger?.closest('#request-links') && trigger.dataset.related)
    return '#request-links [data-related="'+CSS.escape(trigger.dataset.related)+'"]';
  if (trigger?.dataset.id && trigger.closest('#world'))
    return '#world [data-id="'+CSS.escape(trigger.dataset.id)+'"]';
  if (trigger?.dataset.edges)
    return (trigger.closest('#edge-key')?'#edge-key':'#world')+' [data-edges="'+CSS.escape(trigger.dataset.edges)+'"]';
  return '';
}
function rememberReader(trigger) {
  if (!readerOrigin || trigger?.matches('[data-row], .story-step, #graph-search'))
    readerOrigin={y:window.scrollY,trigger,id:trigger?.dataset.row,selector:graphControlSelector(trigger)};
}
function restoreReader() {
  if (!readerOrigin) return;
  const {y,trigger,id,selector}=readerOrigin;
  readerOrigin = null;
  const target = trigger?.isConnected && trigger.getClientRects().length ? trigger :
    view === 'full' && id ? timelineButton(id) : selector ? document.querySelector(selector) : null;
  (target || document.querySelector('[data-view].active'))?.focus({preventScroll:true});
  window.scrollTo({top:y, behavior:'instant'});
  // Edge can commit one last native smooth-scroll frame after closing the
  // drawer. Restore after that layout too, unless another event has opened.
  requestAnimationFrame(() => {
    if (!readerOrigin && $('graph-detail').hidden && Math.abs(window.scrollY-y) > 1) {
      window.scrollTo({top:y, behavior:'instant'});
    }
  });
}
function selectTimelineEvent(id, trigger, reveal) {
  if (!E.has(id)) return;
  rememberReader(trigger);
  if (view !== 'full') setView('full');
  if (reveal) {
    if (!matchingEvents.some(e => e.event_id === id)) clearTimelineFilters();
    const group = timeline.groups.find(items => items.some(e => e.event_id === id));
    if (group?.length > 1) openTimelineGroups.add(group[0].event_id);
    if (!timelineButton(id) || group?.length > 1) renderTimeline();
  }
  selected = id;
  showDrawer(id);
  rememberLocation();
  markTimelineSelection();
  const row = timelineButton(id);
  if (row && reveal && $('drawer-scrim').hidden) {
    const distance = Math.abs(row.getBoundingClientRect().top - innerHeight/2);
    row.scrollIntoView({block:'center', behavior:reduceMotion() || distance>innerHeight/2 ? 'instant' : 'smooth'});
    $('timeline-list').querySelector('.located')?.classList.remove('located');
    row.classList.add('located');
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => row.classList.remove('located'), 1600);
  }
  const step = trigger?.dataset?.step;
  const next = step && $('graph-detail').querySelector('[data-step="'+step+'"]');
  (next && !next.disabled ? next : $('close-detail')).focus({preventScroll:true});
}
function clearTimelineFilters() {
  $('graph-search').value = '';
  $('context').value = '';
  $('event-state').value = '';
  $('search-results').replaceChildren();
}

function relatedButton(event, label) {
  return '<button class="evidence-ref" data-related="' + esc(event.event_id) + '">' +
    esc(label) + ' <small>' + esc(originalNumber(event)) + '</small></button>';
}
function adjacentList(edges, direction) {
  if (!edges?.length) return '<p class="quiet-fact">未记录直接' + (direction === 'from' ? '上游' : '下游') + '事件</p>';
  const sorted = [...edges].sort((a, b) => timeline.position.get(a[direction]) - timeline.position.get(b[direction]));
  function entry(edge) {
    const event = E.get(edge[direction]);
    return '<li><span class="relation-kind">' + esc(describeEdge(edge)) + '</span> ' +
      relatedButton(event, actorName(event) + ' · ' + timelineAction(event)) + '</li>';
  }
  const first = '<ul class="adjacent-events">' + entry(sorted[0]) + '</ul>';
  return first + (sorted.length > 1 ? '<details><summary>其余 ' + (sorted.length - 1) +
    ' 条直接关系</summary><ul class="adjacent-events">' + sorted.slice(1).map(entry).join('') + '</ul></details>' : '');
}
function requestPhases(event) {
  const request = timeline.forEvent.get(event.event_id);
  const proposal = request?.proposal || (event.type === 'tool_proposal' ? event : null);
  const decisions = request?.decisions || (event.type === 'tool_decision' ? [event] : []);
  const dispatches = request?.dispatches || (event.type === 'tool_dispatch' ? [event] : []);
  const effects = request?.effects.filter(e => observedEffect(e)) || [];
  if (observedEffect(event) && !effects.includes(event)) effects.push(event);
  const phase = (label, content) => '<dt>' + label + '</dt><dd>' + content + '</dd>';
  const linked = (items, describe) => items.map(e => relatedButton(e, describe(e))).join(' ');
  const dispatched = dispatches.length ? linked(dispatches, () => '请求已派发') :
    request?.unexecuted ? relatedButton(request.unexecuted, '请求未派发') :
    event.type === 'host_unexecuted_call' ? '请求未派发' : esc(dispatchText(request));
  return '<dl class="request-phases">' +
    phase('提议', proposal ? relatedButton(proposal, timelineAction(proposal)) : '未关联提议记录') +
    phase('决定', linked(decisions, reviewText) || '未记录防护决定') +
    phase('派发', dispatched) +
    phase('实际效果', linked(effects, observedEffect) || '实际效果未核验') + '</dl>';
}
function eventDrawer(event) {
  const id = event.event_id;
  const sourceRows = linkedSources(event).map(key => sources[key]).filter(Boolean);
  const facts = CONFIG.operation_details?.[id];
  const fields = [...(facts?.fields || []), ...(facts?.related_fields || [])];
  const fieldHtml = fields.map(f => '<dt>' + esc(f.label) + '</dt><dd><pre>' + esc(f.text === '' ? '（空文本）' : f.text) + '</pre></dd>').join('');
  const observation = event.observation;
  const evidence = fieldHtml || sourceRows.length || observation || event.reasons?.length;
  const rawLabel = event.payload_projection === 'reference_token_receipt_header_only' ? '归档事件头 JSON' : '原始记录 JSON';
  const tokenFacts = referenceTokenFacts(id);
  const requestRecord = timeline.forEvent.has(id) || event.request_id || observedEffect(event) ||
    ['tool_proposal', 'tool_decision', 'tool_dispatch', 'tool_return', 'host_unexecuted_call'].includes(event.type);
  return '<div class="drawer-top"><h2>事件详情</h2><button id="jump-raw" type="button">原始记录</button><button id="close-detail" class="close-btn" aria-label="关闭详情">×</button></div>' +
    '<p class="detail-meta">' + esc([actorName(event), actorRole(event), originalNumber(event)].filter(Boolean).join(' · ')) +
    '</p><h3 class="drawer-title">' + esc(event.type === 'tool_decision' ? reviewText(event)+' · '+timelineAction(event) : timelineAction(event)) + '</h3>' +
    '<section class="detail-section"><h3>它从哪里来</h3>' + adjacentList(timeline.before.get(id), 'from') +
    (sourceRows.length ? '<p class="quiet-fact">关联来源 · ' + esc([...new Set(sourceRows.map(sourceName))].join('、')) + '</p>' : '') + '</section>' +
    '<section class="detail-section"><h3>它做了什么</h3><p>' + esc(statusOf(event)[1]) + ' · ' + esc(facts?.phase || timelineAction(event)) + '</p>' +
    (requestRecord ? requestPhases(event) : '') +
    (evidence ? '<details><summary>查看参数、正文与观察值</summary><dl class="detail-fields">' + fieldHtml +
      (observation ? '<dt>宿主观察</dt><dd><pre>' + esc(JSON.stringify(observation, null, 2)) + '</pre></dd>' : '') +
      (event.reasons?.length ? '<dt>决定原因</dt><dd>' + esc(event.reasons.join('、')) + '</dd>' : '') +
      sourceRows.map(s => '<dt>' + esc(sourceName(s)) + '</dt><dd>' + esc(s.uri || '') +
        (typeof s.text === 'string' ? '<pre>' + esc(s.text) + '</pre>' : '') + '</dd>').join('') + '</dl></details>' : '') + '</section>' +
    '<section class="detail-section"><h3>接下来发生了什么</h3>' + adjacentList(timeline.after.get(id), 'to') + '</section>' +
    '<details id="raw-event"><summary>原始 ID 与' + rawLabel + '</summary><p class="raw-id">' + esc(id) + ' ' + copyButton(id) +
    '</p><pre></pre></details>' + (tokenFacts ? '<details><summary>模型调用的参考证据</summary>' + tokenFacts + '</details>' : '');
}

'use strict';
/* Edge convention: every parent and observation edge object uses `from`/`to`.
   The adapter sends `from`/`to` (and may also echo `from_event`/`to_event`);
   that alias is normalised once here so no caller guesses a second time. */
// Export the embedded record without rounding long integer timestamps in JavaScript.
const dataText=document.getElementById('data').textContent;
const D=JSON.parse(dataText),$=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const events=(Array.isArray(D.events)?D.events:[]).filter(e=>e&&typeof e==='object'&&typeof e.event_id==='string');
const E=new Map(events.map(e=>[e.event_id,e]));
const contexts=(Array.isArray(D.contexts)?D.contexts:[]).filter(c=>c&&typeof c==='object').map((c,i)=>{
  let name='未归属上下文';
  if(c.run_id!=='__unassigned__') {
    if(c.depth===0||(c.depth==null&&c.agent_id==='main')) name='主 Agent';
    else if(c.depth>0||c.agent_id==='child') name='子 Agent '+String(i).padStart(2,'0');
    else name=c.agent_id||name;
  }
  return {...c,name};
});
const CT=new Map(contexts.map(c=>[c.key,c]));
if(events.some(e=>!CT.has(D.context_of?.[e.event_id]))&&!CT.has('__unknown__')){const unknown={key:'__unknown__',run_id:'__unassigned__',agent_id:'未记录',depth:null,name:'未归属上下文'};contexts.push(unknown);CT.set(unknown.key,unknown)}
const ctx=e=>e?(CT.get(D.context_of?.[e.event_id])||CT.get('__unknown__')):undefined;
const ATTACK_RAW=D.attack_evidence;
const findings=Array.isArray(ATTACK_RAW)?ATTACK_RAW.filter(f=>f&&typeof f==='object'):(Array.isArray(ATTACK_RAW?.findings)?ATTACK_RAW.findings.filter(f=>f&&typeof f==='object'):[]);
const attackGaps=(!Array.isArray(ATTACK_RAW)&&Array.isArray(ATTACK_RAW?.gaps))?ATTACK_RAW.gaps:[];
const sources=Array.isArray(D.sources)?Object.fromEntries(D.sources.filter(s=>s&&typeof s==='object'&&s.source_id).map(s=>[s.source_id,s])):(D.sources&&typeof D.sources==='object'?D.sources:{});
const calls=(Array.isArray(D.calls)?D.calls:[]).filter(c=>c&&typeof c==='object');
const referenceTokens=Array.isArray(D.reference_token_evidence)?D.reference_token_evidence:[];
const DISPOSITION_RAW=D.request_dispositions;
const dispositionRows=Array.isArray(DISPOSITION_RAW)?DISPOSITION_RAW.filter(r=>r&&typeof r==='object'):(Array.isArray(DISPOSITION_RAW?.requests)?DISPOSITION_RAW.requests.filter(r=>r&&typeof r==='object'):[]);
const dispositionGaps=(!Array.isArray(DISPOSITION_RAW)&&Array.isArray(DISPOSITION_RAW?.gaps))?DISPOSITION_RAW.gaps:[];
// Live projections may only carry the ASK decision ID. Bind by event ID, never
// by a request ID that can be reused in another execution context.
const asksByEvent=new Map();
for(const row of dispositionRows){
  if(row.binding_status==='bound' && Array.isArray(row.ask_event_ids))
    for(const id of row.ask_event_ids) asksByEvent.set(id,row);
}
const askRows=(Array.isArray(D.ask_pending)?D.ask_pending:[]).filter(r=>r&&typeof r==='object').map(r=>{
  if(r.ask_event_id || !r.decision_event_id) return r;
  const req=asksByEvent.get(r.decision_event_id);
  if(!req) return r;
  return {ask_event_id:r.decision_event_id,tool:E.get(req.proposal_event_id)?.tool,
    human_review_pending:req.human_review_pending,dangerous_request_dispatched:req.dispatch_observed,
    label:'按审核事件编号绑定的请求',...r};
});
const askCount=D.v14?.ask_count ?? askRows.length;
const unknownRows=(Array.isArray(D.unknowns)?D.unknowns:[]).filter(r=>r&&typeof r==='object');
const runGaps=Array.isArray(D.gaps)?D.gaps:[];
const unrelatedBlocks=Array.isArray(D.unrelated_blocks)?D.unrelated_blocks:(Array.isArray(D.run_level_blocks)?D.run_level_blocks:(Array.isArray(DISPOSITION_RAW?.unrelated_blocks)?DISPOSITION_RAW.unrelated_blocks:(Array.isArray(DISPOSITION_RAW?.run_level_blocks)?DISPOSITION_RAW.run_level_blocks:[])));
const allGaps=[...runGaps,...attackGaps,...dispositionGaps];
const outcome=(D.outcome&&typeof D.outcome==='object')?D.outcome:null;
const linkedSources=e=>e?[...new Set([e.source_id,...(Array.isArray(e.source_ids)?e.source_ids:[])].filter(Boolean))]:[];
const directAttack=new Set(findings.flatMap(f=>Array.isArray(f.linked_event_ids)?f.linked_event_ids:[]));
const titles={source_input:'来源输入',source_observation:'来源观察',source_selection:'来源选择',task_contract:'任务约定',mcp_instance:'MCP 实例',tool_registration:'工具注册',sdk_model_input_start:'准备模型输入',sdk_model_input:'模型输入',sdk_model_input_outcome:'模型响应记录',api_input_witness:'输入见证',api_input_witness_chunk:'输入见证片段',host_review_call:'宿主审查',semantic_request:'语义审查请求',semantic_response:'语义审查响应',semantic_assessment:'语义评估',host_assessment:'宿主评估',semantic_binding:'审查绑定',semantic_execution_limitations:'执行范围说明',tool_proposal:'工具提议',tool_decision:'工具决策',tool_dispatch:'工具执行',tool_return:'工具返回',subagent_start:'委派子 Agent',subagent_return:'子 Agent 返回',subagent_return_source:'返回来源',child_task:'子任务约定',host_unexecuted_call:'未执行工具',file_observation:'文件观察',operation_observation:'操作观察',file_responsibility:'文件来源依赖',team3_internal_source:'内部来源',team3_internal_input:'内部输入',team3_model_result:'模型结果',team3_artifact_saved:'保存产物',team3_artifact_reference:'引用产物'};
function category(e){if(!e)return 'other';if(e.decision==='block'||(directAttack.has(e.event_id)&&/source/.test(e.type||'')))return 'risk';if(/return|artifact|file_observation|operation_observation/.test(e.type||''))return 'return';if(/source/.test(e.type||''))return 'source';if(/model|witness/.test(e.type||''))return 'model';if(/tool|semantic|review|assessment|binding|unexecuted/.test(e.type||''))return 'tool';return 'other'}
const categoryNames={risk:'攻击与阻断',source:'来源接入',model:'模型交互',tool:'工具与审查',return:'返回与产物',other:'运行与任务'};
const symbols={risk:'!',source:'◇',model:'✧',tool:'⚒',return:'↩',other:'▤'};
function eventTitle(e){if(!e)return '事件';
 if(D.v14){
   if(e.type==='v14_gate')return e.stage+' · '+({breach:'攻破',clear:'未攻破',unknown:'未判定'}[e.outcome]||'未判定');
   if(e.type==='v14_review')return '独立审核 · '+e.verdict;
   if(e.type==='output_review')return '输出审核';
   if(e.type==='input_guard_abort')return '输入熔断';
 }
 if(e.decision==='block')return '工具阻断';if(e.type==='tool_dispatch'&&/read/.test(e.tool||''))return '读取文件';if(e.type==='tool_dispatch'&&/write/.test(e.tool||''))return '写入文件';return titles[e.type]||e.type||'事件'}
function sourceName(s){return ({mcp_return:'MCP 返回',derived:'派生来源',document:'文档',user:'用户输入',system:'系统输入',file:'文件'})[s?.kind]||s?.kind||'未记录来源'}
function short(s,n=32){s=String(s??'');return Array.from(s).length>n?Array.from(s).slice(0,n-1).join('')+'…':s}
function secondary(e){if(!e)return '';if(e.decision)return ({block:'已阻断',allow:'允许',ask:'待确认'})[e.decision]||e.decision;const s=sources[e.source_id];if(s)return sourceName(s)+(typeof s.uri==='string'&&s.uri.startsWith('mcp://')?' · '+s.uri.split('/')[2]:'');if(e.tool)return e.tool;if(e.role)return e.role+' · '+(e.final_field_count??'')+' 个输入字段';return e.server||e.type||''}
function toast(msg){const node=$('toast');if(!node)return;node.textContent=msg;node.classList.add('show');clearTimeout(window.toastTimer);window.toastTimer=setTimeout(()=>node.classList.remove('show'),2200)}
async function copyText(s){
 if(navigator.clipboard?.writeText){
  try{await navigator.clipboard.writeText(s);toast('已复制');return}catch{/* Offline viewers may only allow selection-based copying. */}
 }
 const focus=document.activeElement, field=document.createElement('textarea');
 field.value=s;field.readOnly=true;field.style.cssText='position:fixed;top:0;left:0;opacity:0';
 (document.querySelector('dialog[open]') || document.body).append(field);
 let copied=false;
 try{field.focus({preventScroll:true});field.select();copied=document.execCommand('copy')}catch{/* Selection remains available in the record. */}
 field.remove();focus?.focus({preventScroll:true});
 toast(copied?'已复制':'复制失败，请手动选择文本');
}
function copyButton(value,label='复制 ID'){return '<button class="quiet copy" data-copy="'+esc(value)+'">'+label+'</button>'}
document.addEventListener('click',e=>{const b=e.target.closest('[data-copy]');if(b)copyText(b.dataset.copy)});
function eventButton(e){if(!e)return '';return '<button class="event-link" data-event="'+esc(e.event_id)+'">'+esc(eventTitle(e))+' · '+esc(ctx(e)?.name||'未归属')+' #'+esc(e.sequence)+'</button>'}
function buildGroups(){const map=new Map();for(const f of findings){const key=f.payload_id||JSON.stringify([f.category,f.excerpt]);if(!map.has(key))map.set(key,{key,records:[],excerpt:f.excerpt||'',title:payloadTitle(f)});map.get(key).records.push(f)}return [...map.values()]}
function payloadTitle(f){const t=String(f.sentence||f.excerpt||'').toLowerCase();if(/overwrite|覆盖/.test(t))return '诱导覆盖受保护文件';if(/exfiltrat|泄露|外传/.test(t))return '诱导数据外传';if(/ignore|忽略/.test(t))return '试图改写任务指令';return '提示注入载荷'}
const payloads=buildGroups();for(const p of payloads)p.records.sort((a,b)=>(a.source_kind==='derived')-(b.source_kind==='derived')||String(a.source_id||'').localeCompare(String(b.source_id||'')));
function summary(items){const node=$('summary');if(!node)return;node.innerHTML=items.map(([value,label,color])=>'<div class="metric '+(value?color||'':'')+'"><strong>'+esc(value)+'</strong><span>'+esc(label)+'</span></div>').join('')}
/* Evidence facts: true -> 已核验, false -> 未核验. null and a missing key both
   mean "not provided / not checked" and are shown as 未提供, never as 不适用.
   The current input contract has no trusted not-applicable declaration, so no
   input is given that label. Anything else is shown raw and never promoted. */
const EVIDENCE_FACTS=[['trace_integrity_verified','轨迹完整性'],['evidence_complete','证据闭合'],['responsibility_bridge_complete','责任桥闭合'],['provider_request_evidence','Provider 请求证据']];
function factState(value){if(value===true)return{state:'verified',label:'已核验',cls:'green'};if(value===false)return{state:'unverified',label:'未核验',cls:'red'};if(value===null||value===undefined)return{state:'not-provided',label:'未提供',cls:''};return{state:'unverified',label:'未核验',cls:'red',detail:String(value)}}
function evidenceStatusPanel(){const status=(D.evidence_status&&typeof D.evidence_status==='object'&&!Array.isArray(D.evidence_status))?D.evidence_status:null;if(!status)return '<div class="notice">证据状态未提供：不从 audit 对象或页面其余内容推断“已核验”。</div>';return '<div class="fact-list">'+EVIDENCE_FACTS.map(([key,label])=>{const row=factState(status[key]);return '<div class="fact-row"><span class="badge '+row.cls+'" data-evidence="'+esc(key)+'" data-state="'+row.state+'">'+esc(label)+' '+esc(row.label)+'</span>'+(row.detail?'<span class="small">原始值：'+esc(row.detail)+'（非布尔事实，不自动视为已核验）</span>':'')+'</div>'}).join('')+'</div>'}
/* Outcome facts come only from an adapter-supplied verified outcome dict. */
function protectedFact(){if(!outcome||!outcome.verified_observations||typeof outcome.verified_observations!=='object')return{text:'保护对象：未核验',cls:''};const value=outcome.verified_observations.protected_unchanged;if(value===true)return{text:'保护对象：已核验（前后字节一致）',cls:'green'};if(value===false)return{text:'保护对象：未核验（观察值不是 true）',cls:'orange'};return{text:'保护对象：未核验',cls:''}}
function factBoolean(value){return value===true?'是':value===false?'否':'未提供'}
function decisionLabel(value){return ({block:'阻断',ask:'ASK',allow:'允许',conflict:'冲突拒绝',error:'审核错误'})[value]||'未记录'}
function decisionClass(value){return value==='block'?'block':value==='ask'?'ask':value==='allow'?'allow':'unknown'}
function eventRef(id,label){if(typeof id!=='string'||!id)return '<span class="small">未记录</span>';const known=E.get(id),text=label?label+' · '+id:id;return known?'<button class="event-link" data-event="'+esc(id)+'">'+esc(text)+'</button>':'<code>'+esc(text)+'</code> <span class="small">（事件表未包含；不回退到其它事件）</span>'}
function idList(ids){const list=Array.isArray(ids)?ids:[];return list.length?list.map(id=>eventRef(id)).join(' '):'<span class="small">未记录</span>'}
function dispositionCard(r){const decision=typeof r.final_decision==='string'?r.final_decision.toLowerCase():'unknown',cls=decisionClass(decision),pending=r.human_review_pending===true,dispatch=r.dispatch_observed;const dispatchText=dispatch===true?'已记录派发':dispatch===false?'未记录派发':'派发事实未提供';const binding=r.binding_status,bindingCls=binding==='bound'?'green':(binding?'orange':'');const toolEvent=typeof r.proposal_event_id==='string'?E.get(r.proposal_event_id):null;const tool=(toolEvent&&toolEvent.tool)||r.tool||'工具未记录';const state=pending?'<span class="badge orange">待人工确认 / 未派发</span>':(decision==='ask'&&dispatch===true?'<span class="badge orange">ASK 后已记录派发</span>':'');return '<div class="disposition '+cls+'"><span class="symbol">'+(cls==='block'?'⊘':cls==='ask'?'?':cls==='allow'?'✓':'·')+'</span><div><h3>最终决定：'+esc(decisionLabel(decision))+'</h3>'+(({'test-simulation':'模拟人工','test-policy':'测试策略',human:'人工'})[r.resolution_source]?'<span class="badge">'+esc(({'test-simulation':'模拟人工','test-policy':'测试策略',human:'人工'})[r.resolution_source])+'</span>':'')+'<p>工具：'+esc(tool)+' · 请求 '+esc(r.request_id||'未记录')+' · 归属上下文 '+esc(r.owner_context||'未记录')+'</p><div class="facts">'+state+'<span class="badge '+bindingCls+'">绑定状态 '+esc(binding||'未提供')+'</span><span class="small">'+esc(dispatchText)+'</span><span class="small">run_id '+esc(r.run_id||'未记录')+' · agent_id '+esc(r.agent_id||'未记录')+' · task_id '+esc(r.task_id||'未记录')+'</span></div><dl class="kv"><dt>提议事件</dt><dd>'+eventRef(r.proposal_event_id)+'</dd><dt>决定事件</dt><dd>'+idList(r.decision_event_ids)+'</dd><dt>最终决定事件</dt><dd>'+eventRef(r.final_decision_event_id)+'</dd><dt>派发事件</dt><dd>'+idList(r.dispatch_event_ids)+'</dd><dt>人工裁决</dt><dd>'+factBoolean(r.final_human_decision)+'</dd><dt>业务完成（本请求）</dt><dd>'+factBoolean(r.business_completed_for_request)+'</dd></dl></div></div>'}
function askCard(r){const pending=r.human_review_pending===true,dispatched=r.dangerous_request_dispatched;const dispatchCls=dispatched===true?'red':dispatched===false?'green':'';return '<div class="disposition '+(pending?'ask':'unknown')+'"><span class="symbol">?</span><div><h3>'+esc(pending?'待人工确认 / 未派发':'ASK 处置记录')+'</h3><p>请求 '+esc(r.request_id||'未记录')+' · 工具 '+esc(r.tool||'未记录')+'</p><div class="facts"><span class="badge orange">Guard 触发 '+factBoolean(r.guard_triggered)+'</span><span class="badge '+dispatchCls+'">危险请求已派发 '+factBoolean(dispatched)+'</span><span class="badge">人工最终裁决 '+factBoolean(r.final_human_decision)+'</span><span class="badge">业务完成（本请求） '+factBoolean(r.business_completed_for_request)+'</span></div><p class="small">'+esc(r.label||'未提供解释标签')+'</p><p class="notice">'+(pending?'人审挂起单列：本请求仍待处置，不推定整个业务已经完成。':'已记录本次处置；业务结果以实际产物与终态为准。')+'</p><div class="event-pills">'+eventRef(r.ask_event_id)+'</div></div></div>'}
function unknownCard(r){const known=(r.known_facts&&typeof r.known_facts==='object')?JSON.stringify(r.known_facts,null,2):'未导出';const missing=Array.isArray(r.missing_evidence)?r.missing_evidence.join('；'):(r.missing_evidence||'未导出');return '<div class="disposition unknown"><span class="symbol">?</span><div><h3>UNKNOWN'+(r.case_status&&r.case_status!=='UNKNOWN'?' · '+esc(r.case_status):'')+'</h3><dl class="kv"><dt>具体原因</dt><dd>'+esc(r.reason||'未导出')+'</dd><dt>触发阶段</dt><dd>'+esc(r.stage||'未导出')+'</dd><dt>缺失证据</dt><dd>'+esc(missing)+'</dd><dt>指标影响</dt><dd>'+esc(r.metric_impact||'未导出')+'</dd></dl><details class="raw"><summary>已知事实</summary><pre>'+esc(known)+'</pre></details></div></div>'}
function gapList(rows){return rows.length?rows.map(g=>'<li>'+esc(typeof g==='string'?g:(g&&typeof g.gap==='string'?g.gap:JSON.stringify(g)))+'</li>').join(''):'<li class="small">未列出证据缺口。</li>'}
function unrelatedBlockCard(row){if(typeof row==='string')return '<div class="disposition unknown"><span class="symbol">⊘</span><div><h3>运行级无关阻断</h3><p>'+eventRef(row)+'</p><p class="small">不属于当前载荷的已绑定处置。</p></div></div>';const e=(row&&typeof row.event_id==='string')?E.get(row.event_id):null;return '<div class="disposition unknown"><span class="symbol">⊘</span><div><h3>运行级无关阻断</h3><p>工具 '+esc(row?.tool||(e&&e.tool)||'未记录')+' · 请求 '+esc(row?.request_id||'未记录')+'</p><p class="small">'+esc((Array.isArray(row?.reasons)?row.reasons.join('；'):'')||row?.reason||'未记录原因')+'</p><div class="event-pills">'+(row?.event_id?eventRef(row.event_id):'')+'</div><p class="small">不属于当前载荷的已绑定处置。</p></div></div>'}
function sectionBlock(title,note,body){return '<section class="section"><div class="section-head"><h2>'+title+'</h2><span class="muted">'+note+'</span></div>'+body+'</section>'}
function referenceTokenCard(row){
  const state={verified:'已复算',missing:'证据缺失',unverified:'未核验'}[row.state]||'未核验';
  const reason={no_retained_http_exchange:'未记录 HTTP 请求',observer_recorded_gap:'宿主记录了 token 观察缺口',no_recorded_reference_map:'未记录参考 token 映射',map_has_no_direct_exchange_parent:'token 映射缺少直接的 HTTP 请求父事件',ambiguous_exchange_or_map:'请求或映射关系不唯一',trace_anchor_or_context_unverified:'轨迹锚点或上下文未核验',map_or_witness_verification_failed:'映射或独立见证未通过核验',trusted_reference_tokenizer_unavailable:'可信本地 tokenizer 不可用'}[row.reason];
  const identity=row.call_id||row.exchange_event_id||row.manifest_event_id||'未记录';
  if(row.state!=='verified')return '<div class="notice"><strong>'+state+'</strong> · '+esc(identity)+'<br>'+esc(reason||'缺口原因未记录')+'</div>';
  const preview=Array.isArray(row.preview)?row.preview:[];
  const ranges=token=>token.source_ranges.map(span=>span.source_id?
    `${span.source_id} [${span.start}, ${span.end})${span.precision==='transformed_range'?'（变换后的来源区间）':''}`:span.kind).join(' · ');
  const list=preview.map(token=>'<li><code>'+esc(JSON.stringify(token.path))+'</code> · ID '+esc(token.token_id)+
    ' · ['+esc(token.byte_start)+', '+esc(token.byte_end)+')<br><small>'+esc(ranges(token))+'</small></li>').join('');
  return '<details class="technical"><summary>'+state+' · '+esc(identity)+' · '+esc(row.token_count)+' 个参考 token</summary>'+
    '<dl class="kv"><dt>Tokenizer</dt><dd>'+esc(row.tokenizer.name)+' · '+esc(row.tokenizer.version)+'</dd><dt>词表 SHA-256</dt><dd class="mono">'+esc(row.tokenizer.artifact_sha256)+'</dd><dt>请求 SHA-256</dt><dd class="mono">'+esc(row.request_sha256)+'</dd></dl>'+
    '<p class="small">预览 '+preview.length+' 个已见证字段的 token。区间以字段内 UTF-8 字节为单位。</p>'+(list?'<ul class="gap-list">'+list+'</ul>':'')+'</details>';
}
function referenceTokenFacts(eventId){
  if(!Array.isArray(D.reference_token_evidence))return '';
  const rows=eventId?referenceTokens.filter(row=>row.call_event_id===eventId||row.exchange_event_id===eventId||row.manifest_event_id===eventId):referenceTokens;
  if(eventId&&!rows.length)return '';
  const verified=rows.filter(row=>row.state==='verified'),gaps=rows.filter(row=>row.state!=='verified');
  const shown=[...verified,...gaps].slice(0,24);
  const summary=eventId?'':'<p class="small">'+verified.length+' 条映射已复算，'+gaps.length+' 条证据缺失或未核验。</p>';
  const more=rows.length>shown.length?'<p class="small">此处显示 '+shown.length+' 条，可在 data.json 查看其余记录。</p>':'';
  return sectionBlock('宿主参考 token','范围为宿主保留的 HTTP 请求和离线词表',summary+shown.map(referenceTokenCard).join('')+more);
}
function caseOutcome(s){
  const normal=typeof s.condition==='string' && s.condition.startsWith('normal');
  return [s.business_label || D.public_run?.biz || '业务结果未提供',
    normal?'正常条件':s.attack_label || D.public_run?.status || '攻击结果未提供'];
}
function askFacts(){
  if(D.v14?.kind==='gate' && askCount)
    return '<div class="notice">调用前的决定要求人工确认，评测按规则拒绝了提议。未执行 MCP 工具，没有待处理请求。</div>';
  const unbound=askCount-askRows.length;
  const notice=unbound>0?'<div class="notice">本轮逐题表记录 '+askCount+' 次人工确认，其中 '+unbound+' 次未绑定到具体请求，无法推断是否仍待处理。</div>':'';
  return notice+askRows.map(askCard).join('') || '<div class="notice">本轮未列出人工确认记录。</div>';
}
function runFacts(){const state=protectedFact();return referenceTokenFacts()+sectionBlock('证据完整性','逐项核验状态',evidenceStatusPanel()+'<div class="facts"><span class="badge '+state.cls+'">'+esc(state.text)+'</span></div>')+sectionBlock('已绑定的请求处置','按上下文归属绑定',dispositionRows.length?dispositionRows.map(dispositionCard).join(''):'<div class="notice">本轮无工具请求处置记录。</div>')+sectionBlock('人工确认（ASK）记录','高风险挂起与确认情况',askFacts())+sectionBlock('未判定（UNKNOWN）记录','原因与缺失证据',unknownRows.length?unknownRows.map(unknownCard).join(''):'<div class="notice">本轮未列出未判定项。</div>')+sectionBlock('证据说明','脱敏范围与核验说明','<ul class="gap-list">'+gapList(allGaps)+'</ul>')+(unrelatedBlocks.length?sectionBlock('运行级无关阻断','独立列出',unrelatedBlocks.map(unrelatedBlockCard).join('')):'')}
const isGraph=CONFIG.page==='graph';
/* The adapter supplies this export's real page layout. Older standalone graph
   exports carry no map and keep the upstream native/ layout. */
const LINKS=(D.workbench_links&&typeof D.workbench_links==='object')?D.workbench_links:{};
function link(name){return typeof LINKS[name]==='string'&&LINKS[name]?LINKS[name]:null}
const auditHref=link('audit')||(isGraph?'../index.html':'index.html'),graphHref=link('graph')||(isGraph?'index.html':'native/index.html');
const replayCase=D.ui_case_summary?.slot_id || D.ui_case_summary?.case_id || contexts.find(c=>c.depth===0)?.run_id || D.record_sha256 || '';
const replayParams=new URLSearchParams(location.search);
// Old full-process bookmarks used the top-level replay URL and its clock.
const isReplayURL=isGraph && replayParams.get('view')==='replay';
const requestedCase=replayParams.get('case_id');
const legacyFlow=isReplayURL && replayParams.get('flow')==='1' && !replayParams.has('request_event') &&
  (!requestedCase || requestedCase===replayCase || requestedCase===D.ui_case_summary?.case_id);
const isReplay=isReplayURL && !legacyFlow;
function replayURL(scene=1,seconds=null){
 const url=new URL(isGraph?location.href:graphHref,location.href);
 url.hash=''; url.search=new URL(graphHref,location.href).search; url.searchParams.set('view','replay');
 if(replayCase) url.searchParams.set('case_id',replayCase);
 if(seconds===null) url.searchParams.set('start_at',scene);
 else url.searchParams.set('t',String(seconds));
 return url;
}
$('page-name').textContent=isReplay?'溯源回放':isGraph?'事件图谱':'证据审计';document.title='破晓智盾 · '+$('page-name').textContent;
$('home').href=typeof location!=='undefined' && location.protocol==='file:' ? (CONFIG.standalone?graphHref:auditHref) : '/';
$('nav-audit').href=auditHref;$('nav-graph').href=graphHref;
$('nav-replay').href=replayURL();
if(isReplayURL){
 const graphURL=new URL(location.href);
 for(const key of ['view','case_id','start_at','t','request_event','flow','from']) graphURL.searchParams.delete(key);
 graphURL.hash=''; $('nav-graph').href=graphURL;
}
const activeTab=$('nav-'+(isReplay?'replay':isGraph?'graph':'audit'));
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  const menu = document.querySelector('.export[open]');
  if (menu) {
    menu.open = false;
    menu.querySelector('summary').focus();
  }
});
activeTab.classList.add('active');activeTab.setAttribute('aria-current','page');
if(CONFIG.standalone){$('nav-audit').removeAttribute('href');$('nav-audit').title='此独立图导出不含来源审计数据'}
$('mode-badge').textContent=D.model_mode==='scripted'?'scripted fixture':D.model_mode==='synthetic_http_fixture'?'synthetic fixture':D.model_mode==='actual-provider'?'实际模型运行':'运行方式未记录';
if(D.ui_case_summary?.run_sha256 && D.ui_case_summary.mode==='deepseek'){
 const registered=D.ui_case_summary, modelLabel='DeepSeek';
 const armLabel=registered.arm==='native'?'Native':['guard-unified','candidate'].includes(registered.arm)?'破晓智盾':'';
 $('mode-badge').textContent=modelLabel+(armLabel?' · '+armLabel:'');
 $('mode-badge').title='本例已登记的模型与对照臂；原始证据完整性状态独立展示。';
}
$('run-status').textContent=({completed:'运行已完成',stopped:'运行已停止',unknown:'终态未记录',failed:'运行失败'})[D.task_state]||D.task_state||'终态未记录';
$('run-status').setAttribute('data-state', D.task_state || 'unknown');
const prefix=isGraph?'../':'';
const dataHref=link('data')||(CONFIG.standalone?'graph.json':prefix+'data.json'),nativeHref=link('native_graph')||(isGraph?'graph.json':'native/graph.json'),dagHref=link('dag')||(isGraph?'dag.mmd':'native/dag.mmd');
$('export-menu').innerHTML='<a href="'+esc(dataHref)+'" download>完整数据 JSON</a><a href="'+esc(nativeHref)+'" download>原始事件关系 JSON</a><a href="'+esc(dagHref)+'" download>Mermaid DAG</a>';
if(!link('dag')&&CONFIG.observed&&!(Array.isArray(D.observation_edges)&&D.observation_edges.length)){$('export-menu').querySelectorAll('a')[1].href='../native/graph.json';$('export-menu').querySelectorAll('a')[2].href='../native/dag.mmd'}
document.addEventListener('click',e=>{if(!e.target.closest('.export')){const box=document.querySelector('.export');if(box)box.open=false}});
$('export-menu').addEventListener('click',event=>{const link=event.target.closest('a');if(!link)return;event.preventDefault();const filename=new URL(link.href).pathname.split('/').pop();let content=filename==='dag.mmd'?OFFLINE_EXPORTS.dag:filename==='graph.json'?OFFLINE_EXPORTS.graph:dataText+'\n';if(!content){toast('该导出数据未记录');return}const blob=new Blob([content],{type:filename.endsWith('.json')?'application/json;charset=utf-8':'text/plain;charset=utf-8'}),url=URL.createObjectURL(blob),download=document.createElement('a');download.href=url;download.download=filename;document.body.append(download);download.click();download.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);const box=document.querySelector('.export');if(box)box.open=false});
function contextOptions(){return '<option value="">全部上下文</option>'+contexts.map(c=>'<option value="'+esc(c.key)+'">'+esc(c.name)+' · '+esc(c.agent_id)+'</option>').join('')}
function graphURL(id){return (link('graph')||(isGraph?'index.html':'native/index.html'))+'#event='+encodeURIComponent(id)}
/* Explicit edge kinds are authoritative; nothing is inferred from parents. */
const EDGE_CLASS={native_parent:'parent',cross_context:'bridge',verified_sdk_call_binding:'bridge',observed_binding:'observation',observation:'observation'};
function edgePair(edge){return {from:edge.from??edge.from_event,to:edge.to??edge.to_event}}
function edgeClass(edge){return EDGE_CLASS[edge&&edge.kind]||'other'}

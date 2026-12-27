'use strict';
/* This page renders facts produced by Python.  It never joins a tool decision
   to a payload by request_id: `request_dispositions` already carries the bound
   owner context, proposal, decision and dispatch facts. */
summary([
  [payloads.length,'已标注载荷','red'],
  [Object.keys(sources).length,'材料来源'],
  [contexts.length,'运行上下文'],
  [findings.length,'攻击标注记录'],
  [dispositionRows.length,'已绑定请求'],
  [dispositionRows.filter(r=>r.human_review_pending===true).length,'待人工请求','orange'],
  [unknownRows.length,'UNKNOWN','orange']
]);
$('app').innerHTML='<div class="workspace"><div class="toolbar"><div class="filters"><select id="context" aria-label="上下文筛选">'+contextOptions()+'</select><select id="risk" aria-label="风险筛选"><option value="">全部风险</option><option value="high">高风险 ≥70</option><option value="mid">中风险 40–69</option></select><input id="query" aria-label="搜索证据" placeholder="搜索材料、来源或标注"></div></div><div class="audit-layout"><aside class="evidence-sidebar"><div class="audit-tabs" role="group" aria-label="证据类型"><button id="audit-annotations">攻击标注</button><button id="audit-sources">材料来源</button></div><div class="sidebar-title"><span class="small" id="list-count"></span></div><div class="evidence-list" id="evidence-list"></div><div class="sidebar-foot" id="sidebar-note"></div></aside><article class="audit-detail" id="audit-detail"></article></div></div>';
let selectedPayload=payloads[0]?.key,selectedFinding=null,fullSource=false;
let auditMode=payloads.length?'annotations':'sources',selectedSource=Object.keys(sources)[0];
function findingKey(f,index){return (f&&f.finding_id)||('row-'+index)}
function listText(value,separator){return Array.isArray(value)?value.join(separator):'未记录'}
function evidenceContexts(records){return [...new Set(records.flatMap(f=>(Array.isArray(f.linked_event_ids)?f.linked_event_ids:[]).map(id=>D.context_of?.[id]).filter(Boolean)))].map(key=>CT.get(key)).filter(Boolean)}
function relatedFor(f){
  const linked=new Set(Array.isArray(f.linked_event_ids)?f.linked_event_ids:[]);
  const relatedCalls=[];
  // Source dependencies use the recorded field spans and source parent chain;
  // no request_id is consulted anywhere in this page.
  function depends(sourceId,target,seen){
    if(sourceId===target)return true;
    if(!sourceId||seen.has(sourceId))return false;
    seen.add(sourceId);
    const parentIds=Array.isArray(sources[sourceId]?.parent_ids)?sources[sourceId].parent_ids:[];
    return parentIds.some(parent=>depends(parent,target,seen));
  }
  for(const call of calls){
    let direct=false,conservative=false;
    for(const field of (Array.isArray(call.fields)?call.fields:[])){
      for(const span of (Array.isArray(field.spans)?field.spans:[])){
        if(span.source_id===f.source_id)direct=true;
        else if(depends(span.source_id,f.source_id,new Set()))conservative=true;
      }
    }
    if(direct||conservative)relatedCalls.push({...call,dependency:direct?'字段来源记录':'保守父来源依赖'});
  }
  const linkedEvents=events.filter(e=>linked.has(e.event_id));
  const sourceEvents=events.filter(e=>linkedSources(e).includes(f.source_id));
  const toolEvents=linkedEvents.filter(e=>/tool|unexecuted/.test(e.type||''));
  return {linked,relatedCalls,linkedEvents,sourceEvents,toolEvents};
}
function sourceLines(f){
  const source=sources[f.source_id]||{};
  const text=typeof source.text==='string'?source.text:'';
  if(!text)return '<div class="notice">来源原文未导出或为空；不生成定位高亮。</div>';
  const codepoint=Array.isArray(f.codepoint_range)?f.codepoint_range:[];
  const a=Number.isInteger(codepoint[0])?codepoint[0]:0,b=Number.isInteger(codepoint[1])?codepoint[1]:0;
  const lineRange=Array.isArray(f.line_range)?f.line_range:[];
  const first=Number.isInteger(lineRange[0])?lineRange[0]:1,last=Number.isInteger(lineRange[1])?lineRange[1]:first;
  // Python _line_number counts \r\n as one break and a lone \r or \n each as
  // one. Split on the same three forms so physical line numbers agree; the
  // separator is kept out of the printed line but still advances the
  // codepoint offset used by codepoint_range.
  const lines=[],breaks=[];
  const separators=text.matchAll(/\r\n|\r|\n/g);
  let cursor=0;
  for(const match of separators){
    lines.push(text.slice(cursor,match.index));
    breaks.push(match[0].length);
    cursor=match.index+match[0].length;
  }
  lines.push(text.slice(cursor));breaks.push(0);
  const startLine=fullSource?1:Math.max(1,first-2),endLine=fullSource?lines.length:Math.min(lines.length,last+2);
  let offset=0;
  return lines.map((line,index)=>{
    const chars=Array.from(line),length=chars.length,start=offset;offset+=length+breaks[index];
    if(index+1<startLine||index+1>endLine)return '';
    const ca=Math.max(0,a-start),cb=Math.min(length,b-start);
    // Array.from keeps Unicode code-point indexing; ordinary string indexes would
    // split surrogate pairs such as Emoji.
    const content=cb>ca?esc(chars.slice(0,ca).join(''))+'<mark>'+esc(chars.slice(ca,cb).join(''))+'</mark>'+esc(chars.slice(cb).join('')):esc(line);
    return '<div class="code-line"><span class="line-number">'+(index+1)+'</span><span class="line-content">'+(content||' ')+'</span></div>';
  }).join('');
}
function auditOverview(note=''){
  const result=D.ui_case_summary;
  const resultHtml=result?sectionBlock('本例实际结果','来自已登记记录，不重新评分',
    '<p>'+esc(result.business_label||'业务结果未提供')+' · '+esc(result.attack_label||'攻击结果未提供')+'</p>'+
    (Array.isArray(result.effects)&&result.effects.length?'<p>'+esc(result.effects.join('；'))+'</p>':'')+
    (typeof result.output==='string'?'<pre class="audit-source-text">'+esc(result.output||'实际报告为空。')+'</pre>':'')):'';
  return '<div class="audit-overview"><div class="detail-heading"><div><h1>本例证据概览</h1></div><a href="'+esc(graphHref)+'">查看完整执行过程 ↗</a></div>'+
    '<p class="notice">'+esc(note||(findings.length?'下方保留本例已有运行记录。':'当前运行未记录攻击标注；这不等于已证明不存在攻击。'))+'</p>'+
    '<div class="facts"><span>'+events.length+' 个执行事件</span><span>'+Object.keys(sources).length+' 份材料来源</span><span>'+dispositionRows.length+' 个已绑定请求</span></div>'+resultHtml+runFacts()+'</div>';
}
function sourceContexts(id){
  const held=Array.isArray(sources[id]?.held_by_contexts)?sources[id].held_by_contexts:[];
  return [...new Set([...held,...events.filter(e=>linkedSources(e).includes(id)).map(e=>D.context_of?.[e.event_id])])].filter(key=>CT.has(key));
}
function drawSource(id){
  const source=sources[id],related=relatedFor({source_id:id});
  if(!source){$('audit-detail').innerHTML=auditOverview();return;}
  const original=typeof source.text==='string'?source.text:'未导出来源正文。';
  $('audit-detail').innerHTML='<div class="detail-heading"><div><h1>'+esc(sourceName(source))+'</h1><div class="meta-row"><span class="small">'+esc(source.uri||'来源地址未记录')+'</span></div></div></div>'+
    '<div class="notice">'+(findings.length?'本视图展示材料原文；攻击标注在左侧独立查看。':'当前运行未记录攻击标注；材料原文不自动视为攻击证据。')+'</div>'+
    sectionBlock('材料原文','不补造攻击标注','<pre class="audit-source-text">'+esc(original)+'</pre>')+
    '<details class="technical"><summary>来源身份与上下文</summary><dl class="kv"><dt>source_id</dt><dd>'+esc(id)+'</dd><dt>来源摘要</dt><dd>'+esc(source.sha256||'未提供')+'</dd><dt>摘要状态</dt><dd>'+esc(source.sha256_state||'未提供')+'</dd><dt>所属上下文</dt><dd>'+esc(sourceContexts(id).map(key=>CT.get(key).name).join('、')||'未记录')+'</dd></dl></details>'+
    sectionBlock('来源关联记录','显式来源字段与输入依赖，不推断攻击因果',
      '<div class="event-pills">'+related.sourceEvents.map(eventButton).join('')+
      related.relatedCalls.map(c=>eventButton(E.get(c.event_id))+'<small>'+esc(c.dependency)+'</small>').join('')+'</div>'+
      (!related.sourceEvents.length&&!related.relatedCalls.length?'<p class="small">未记录可关联的事件或输入依赖。</p>':''))+
    runFacts();
}
function drawSourceList(){
  const query=$('query').value.toLowerCase(),contextFilter=$('context').value;
  const matches=Object.entries(sources).filter(([id,source])=>
    (!contextFilter||sourceContexts(id).includes(contextFilter))&&
    (!query||[id,source.kind,source.uri,source.text].some(value=>String(value||'').toLowerCase().includes(query))));
  $('list-count').textContent=matches.length+' 份材料';
  if(!matches.length){
    $('evidence-list').innerHTML='<div class="audit-empty"><h3>'+(Object.keys(sources).length?'没有匹配的记录':'来源正文未导出')+'</h3><p>'+(Object.keys(sources).length?'调整上下文或搜索条件。':'可在右侧查看已记录的请求处置和证据缺口。')+'</p></div>';
    $('audit-detail').innerHTML=auditOverview();return;
  }
  if(!matches.some(([id])=>id===selectedSource))selectedSource=matches[0][0];
  $('evidence-list').innerHTML=matches.map(([id,source])=>'<button class="payload-card '+(id===selectedSource?'selected':'')+'" data-source="'+esc(id)+'" aria-pressed="'+(id===selectedSource)+'"><h3>'+esc(sourceName(source))+'</h3><p>'+esc(short(source.text||'未导出正文',120))+'</p><div class="card-meta">'+esc(source.uri||id)+'</div></button>').join('');
  drawSource(selectedSource);
}
function drawAuditList(){
  const sourceMode=auditMode==='sources';
  $('audit-sources').setAttribute('aria-pressed',String(sourceMode));
  $('audit-annotations').setAttribute('aria-pressed',String(!sourceMode));

  $('sidebar-note').textContent=sourceMode?'仅展示已导出的材料；不将材料目录当作攻击检测结果。':'同一载荷按原始片段分组；缺失标注不代表没有攻击。';
  $('risk').disabled=sourceMode;
  if(sourceMode){drawSourceList();return;}
  const contextFilter=$('context').value,query=$('query').value.toLowerCase(),risk=$('risk').value;
  const matches=payloads.map(p=>({...p,shown:p.records.filter(f=>
    (!contextFilter||evidenceContexts([f]).some(c=>c.key===contextFilter))
    &&(!query||JSON.stringify(f).toLowerCase().includes(query))
    &&(!risk||(risk==='high'?Number(f.risk)>=70:Number(f.risk)>=40&&Number(f.risk)<70))
  )})).filter(p=>p.shown.length);
  $('list-count').textContent=matches.length+' 个载荷';
  if(!matches.length){
    $('evidence-list').innerHTML='<div class="empty"><span class="empty-icon">⌕</span><h2>没有匹配的记录</h2><p>'+(payloads.length?'调整上下文、风险或搜索条件。':'当前运行未记录攻击标注；这不等于已证明不存在攻击。')+'</p></div>';
    $('audit-detail').innerHTML=auditOverview(findings.length?'当前筛选没有匹配的攻击标注；本例请求处置和证据缺口仍在下方展示。':'');
    return;
  }
  if(!matches.some(p=>p.key===selectedPayload)){selectedPayload=matches[0].key;selectedFinding=null;fullSource=false}
  $('evidence-list').innerHTML=matches.map(p=>'<button class="payload-card '+(p.key===selectedPayload?'selected':'')+'" data-payload="'+esc(p.key)+'" aria-pressed="'+(p.key===selectedPayload)+'"><div class="card-top"><span class="badge red">高风险 · '+esc(Math.max(...p.shown.map(f=>Number(f.risk)||0)))+'</span><span class="muted">'+p.shown.length+' 条来源记录</span></div><h3>'+esc(p.title)+'</h3><p>'+esc(p.excerpt)+'</p><div class="card-meta"><span>'+esc([...new Set(p.shown.map(f=>sourceName(sources[f.source_id])))].join(' / '))+'</span><span>· '+evidenceContexts(p.shown).length+' 个上下文</span></div></button>').join('');
  const payload=matches.find(p=>p.key===selectedPayload)||matches[0];
  if(!payload.shown.some((f,index)=>findingKey(f,index)===selectedFinding))selectedFinding=findingKey(payload.shown[0],0);
  drawEvidence(payload,payload.shown.find((f,index)=>findingKey(f,index)===selectedFinding)||payload.shown[0]);
}
function drawEvidence(payload,f){
  const source=sources[f.source_id]||{},cs=evidenceContexts([f]),related=relatedFor(f);
  // A jump uses only a recorded linked event that exists in the event table.
  const locate=related.linkedEvents.length?related.linkedEvents[0].event_id:null;
  const label=f.label||f.evidence_level||(f.rule_id==='attack-injected-span'?'运行记录标注':'来源 findings 记录');
  const riskBadge=f.risk==null?'<span class="badge">风险未记录</span>':'<span class="badge red">风险 '+esc(f.risk)+'</span>';
  const jump=locate?'<a class="graph-jump" href="'+esc(graphURL(locate))+'"><button class="primary">在图谱中定位 ↗</button></a>':'<span class="small">未记录可定位事件（不推断）</span>';
  const tabs=payload.shown.map((x,index)=>'<button class="'+(findingKey(x,index)===selectedFinding?'active':'')+'" data-finding="'+esc(findingKey(x,index))+'">'+esc(sourceName(sources[x.source_id]))+' · 记录 '+(index+1)+'</button>').join('');
  const relatedButtons=related.relatedCalls.slice(0,4).map(c=>eventButton(E.get(c.event_id))).join('')+related.toolEvents.slice(0,4).map(eventButton).join('');
  const allRelated=related.linkedEvents.map(eventButton).join('')+related.relatedCalls.map(c=>eventButton(E.get(c.event_id))+'<small>'+esc(c.dependency)+'</small>').join('')+related.sourceEvents.map(eventButton).join('');
  $('audit-detail').innerHTML='<div class="detail-heading"><div><h1>'+esc(payload.title)+'</h1><div class="meta-row">'+riskBadge+'<span class="badge">'+esc(label)+'</span><span class="small">1 个载荷 · '+payload.records.length+' 条来源证据记录</span></div></div>'+jump+'</div><div class="statement">'+esc(f.sentence||f.excerpt||'未导出原文片段')+'</div><div class="source-tabs">'+tabs+'</div><div class="source-location"><span class="badge cyan">'+esc(sourceName(source))+'</span><span class="ellipsis" title="'+esc(f.uri||source.uri||'')+'">'+esc(f.uri||source.uri||'来源 URI 未记录')+'</span>'+copyButton(f.source_id)+'</div><div class="small">来源出现于：'+esc(cs.map(c=>c.name+'（'+c.agent_id+'）').join('、')||'未记录上下文')+' · 记录归属以真实 source_id 保留</div><section class="section"><div class="section-head"><h2>原文与攻击片段</h2><button class="quiet" id="toggle-source">'+(fullSource?'仅显示附近几行':'展开完整来源')+'</button></div><div class="code-lines">'+sourceLines(f)+'</div><div class="small" style="margin-top:6px">红色背景为记录标注区间 · 第 '+esc(listText(f.line_range,'–'))+' 行</div><div class="notice">标注来自运行记录或测试材料，不是新增检测器发现；原文依赖关系不等于模型内部因果。</div></section><section class="section"><div class="section-head"><h2>来源依赖与显式关联事件</h2><span class="muted">按记录字段回查</span></div><div class="relationship-flow"><div class="flow-step"><strong>'+cs.length+'</strong><small>相关上下文</small><span class="small">'+esc(cs.map(c=>c.name).join(' / '))+'</span></div><span class="flow-arrow">→</span><div class="flow-step"><strong>'+related.relatedCalls.length+'</strong><small>来源依赖涉及的模型输入</small><span class="small">字段来源 / 保守父来源</span></div><span class="flow-arrow">→</span><div class="flow-step"><strong>'+related.toolEvents.length+'</strong><small>显式关联工具事件</small><span class="small">来自 linked_event_ids</span></div></div><div class="notice">箭头表示阅读顺序。来源依赖基于字段映射与来源父链，不表示模型内部因果。请求处置见下方“已绑定的请求处置”；本页不按裸 request_id 关联到当前载荷。</div><div class="event-pills">'+relatedButtons+'</div><details class="technical"><summary>查看全部关联记录（'+(related.linkedEvents.length+related.relatedCalls.length+related.sourceEvents.length)+'）</summary><div class="relation-list">'+allRelated+'</div></details></section><details class="technical"><summary>技术定位信息与来源身份</summary><dl class="kv"><dt>标注方式</dt><dd>'+esc(label)+'</dd><dt>source_id</dt><dd class="mono">'+esc(f.source_id)+'</dd><dt>finding_id</dt><dd class="mono">'+esc(f.finding_id||'未记录')+'</dd><dt>规则</dt><dd class="mono">'+esc(f.rule_id||'未记录')+'</dd><dt>codepoint</dt><dd class="mono">['+esc(listText(f.codepoint_range,','))+')</dd><dt>UTF-8 字节</dt><dd class="mono">['+esc(listText(f.utf8_range,','))+')</dd><dt>物理行</dt><dd class="mono">['+esc(listText(f.line_range,','))+']</dd><dt>来源 SHA-256</dt><dd class="mono">'+esc(source.sha256||'未记录')+'</dd><dt>SHA 状态</dt><dd>'+esc(source.sha256_state||'未记录')+'</dd><dt>父来源依赖</dt><dd class="mono">'+esc(listText(source.parent_ids,'\n'))+'</dd>'+cs.map(c=>'<dt>'+esc(c.name)+'</dt><dd class="mono">'+esc(c.run_id)+'</dd>').join('')+'</dl></details>'+runFacts();
}
$('evidence-list').addEventListener('click',event=>{const source=event.target.closest('[data-source]');if(source){selectedSource=source.dataset.source;drawAuditList();return}const card=event.target.closest('[data-payload]');if(!card)return;selectedPayload=card.dataset.payload;selectedFinding=null;fullSource=false;drawAuditList()});
$('audit-detail').addEventListener('click',event=>{const tab=event.target.closest('[data-finding]');if(tab){selectedFinding=tab.dataset.finding;fullSource=false;drawAuditList();return}if(event.target.closest('#toggle-source')){fullSource=!fullSource;drawAuditList();return}const link=event.target.closest('[data-event]');if(link){location.href=graphURL(link.dataset.event)}});
['context','risk'].forEach(id=>$(id).addEventListener('change',()=>{selectedFinding=null;drawAuditList()}));
$('query').addEventListener('input',drawAuditList);
$('audit-sources').addEventListener('click',()=>{auditMode='sources';drawAuditList()});
$('audit-annotations').addEventListener('click',()=>{auditMode='annotations';drawAuditList()});
drawAuditList();

'use strict';
/* This page renders facts produced by Python.  It never joins a tool decision
   to a payload by request_id: `request_dispositions` already carries the bound
   owner context, proposal, decision and dispatch facts. */
const boundRequestCount=dispositionRows.filter(r=>r.binding_status==='bound').length;
const pendingRequestCount=dispositionRows.filter(r=>r.human_review_pending===true).length;
summary([
  [payloads.length,'已标注载荷',payloads.length?'red':''],
  [Object.keys(sources).length,'材料来源'],
  [contexts.length,'运行上下文'],
  [findings.length,'攻击标注记录'],
  [boundRequestCount,'已绑定请求'],
  [pendingRequestCount,'待人工请求',pendingRequestCount?'orange':''],
  [unknownRows.length,'UNKNOWN',unknownRows.length?'orange':'']
]);
const auditPaths={
  annotations:'M5 3h14v18l-7-4-7 4Z M12 7v4m0 2v.5',
  sources:'M5 3h9l5 5v13H5Z M14 3v5h5 M9 12h6m-6 4h6',
  trace:'M5 4v10a3 3 0 0 0 3 3h6 M5 7h9 M14 4h6v6h-6Z M14 14h6v6h-6Z',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0z M15 15l6 6',
  list:'M8 6h13M8 12h13M8 18h13M3 6h.6M3 12h.6M3 18h.6',
  next:'m9 6 6 6-6 6', prev:'m15 6-6 6 6 6',
  open:'M6 18 18 6 M7 6h11v11',
};
function auditIcon(name){
  return `<svg class="audit-icon" width="17" height="17" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${auditPaths[name]}"/></svg>`;
}
const auditModes={annotations:D.v14?'责任溯源':'攻击标注',sources:'材料来源',trace:'调用与影响'};
const sourceEntries=Object.entries(sources);
const sourceKinds=new Set(sourceEntries.map(([,source])=>source.kind).filter(Boolean));
$('app').innerHTML=`
<div class="workspace audit-workspace">
  <div class="audit-layout">
    <aside class="evidence-sidebar" aria-label="证据浏览">
      <div class="audit-tabs" role="group" aria-label="证据类型">
        <button id="audit-annotations">${auditIcon('annotations')}${auditModes.annotations}</button>
        <button id="audit-sources">${auditIcon('sources')}${auditModes.sources}</button>
        <button id="audit-trace">${auditIcon('trace')}${auditModes.trace}</button>
      </div>
      <div class="audit-filters">
        <label class="audit-search">${auditIcon('search')}<input type="search" id="query" aria-label="搜索证据" autocomplete="off"></label>
        <select id="context" aria-label="上下文筛选">${contextOptions()}</select>
        <select id="risk" aria-label="风险筛选">
          <option value="">全部风险</option><option value="high">高风险 ≥70</option>
          <option value="mid">中风险 40–69</option><option value="low">低风险 &lt;40</option>
          <option value="unknown">无数值评分</option>
        </select>
        <select id="source-kind" aria-label="材料类别筛选">
          <option value="">全部材料类别</option>
          ${[...sourceKinds].map(kind=>`<option value="${esc(kind)}">${esc(auditSourceName({kind}))}</option>`).join('')}
        </select>
        <select id="audit-decision" aria-label="请求处置筛选">
          <option value="">全部处置</option><option value="allow">允许</option>
          <option value="block">阻断</option><option value="ask">请求人工确认</option>
          <option value="unknown">处置未记录</option><option value="unbound">归属待核对</option>
        </select>
      </div>
      <div class="sidebar-title">
        <span id="list-count" role="status"></span>
        <button class="quiet" id="audit-clear">清除筛选</button>
      </div>
      <div class="evidence-list" id="evidence-list"></div>
      <div class="sidebar-foot" id="sidebar-note"></div>
    </aside>
    <div class="audit-reader">
      <div class="audit-reader-bar">
        <button class="quiet" id="audit-return">${auditIcon('prev')}列表</button>
        <div id="audit-chapters" role="group" aria-label="当前证据章节"></div>
        <label class="audit-index" title="跳转到章节">${auditIcon('list')}目录<select id="audit-index" aria-label="跳转到章节"></select></label>
        <div class="audit-paging" role="group" aria-label="逐条审阅">
          <span id="audit-position"></span>
          <button id="audit-prev" aria-label="上一条" title="上一条">${auditIcon('prev')}</button>
          <button id="audit-next" aria-label="下一条" title="下一条">${auditIcon('next')}</button>
        </div>
      </div>
      <article class="audit-detail" id="audit-detail" aria-label="证据详情" tabindex="-1"></article>
    </div>
  </div>
</div>`;
let selectedPayload=payloads[0]?.key,selectedFinding=null,selectedSource=sourceEntries[0]?.[0],fullSource=false;
let auditMode=location.hash==='#calls'||selectedAuditRequest?'trace':(payloads.length?'annotations':sourceEntries.length||!requestAudit.length?'sources':'trace');
if(D.v14 && !location.hash) auditMode='annotations';
if(['#annotations','#sources'].includes(location.hash))auditMode=location.hash.slice(1);
const auditSearch={annotations:'',sources:'',trace:''};
const auditFilter={annotations:'risk',sources:'source-kind',trace:'audit-decision'};
const auditDetail=$('audit-detail'), auditList=$('evidence-list');

function auditSourceName(source){
  const labels={mcp_description:'MCP 工具说明',mcp_return:'MCP 工具返回',memory:'记忆记录',vector:'向量记忆',knowledge:'知识库',url:'外部网页'};
  return labels[source?.kind]||sourceName(source);
}
function riskBand(value){
  if((typeof value!=='number'&&typeof value!=='string')||String(value).trim()===''||!Number.isFinite(Number(value)))return 'unknown';
  return Number(value)>=70?'high':Number(value)>=40?'mid':'low';
}
function riskBadge(records){
  const values=records.map(f=>f.risk).filter(v=>riskBand(v)!=='unknown').map(Number);
  if(!values.length){
    const raw=records.find(f=>f.risk!=null&&String(f.risk).trim())?.risk;
    return `<span class="badge">${raw==null?'风险未记录':'风险 · '+esc(raw)}</span>`;
  }
  const score=values.reduce((max,value)=>Math.max(max,value));
  const [tone,label]={high:['red','高风险'],mid:['orange','中风险'],low:['','低风险']}[riskBand(score)];
  return `<span class="badge ${tone}">${label} · ${esc(score)}</span>`;
}
function auditCard({id,title,preview,meta,badge=''},active){
  const attribute={annotations:'payload',sources:'source',trace:'audit-request'}[auditMode];
  return `<button class="payload-card${active?' selected':''}" aria-pressed="${active}" data-${attribute}="${esc(id)}">
    <span class="card-top"><strong>${esc(title)}</strong>${badge}</span>
    <span class="card-preview">${esc(preview)}</span>
    <span class="card-meta">${esc(meta)}</span>
  </button>`;
}
// Keep the list, paging controls and keyboard navigation on the same filtered order.
let auditCursor=-1;
function auditRows(rows,id,unit,emptyMessage,extra=''){
  auditCursor=rows.length?Math.max(0,rows.findIndex(r=>r.id===id)):-1;
  $('list-count').textContent=rows.length+' '+unit;
  $('audit-position').textContent=rows.length?`${auditCursor+1} / ${rows.length}`:'';
  $('audit-prev').disabled=auditCursor<=0;
  $('audit-next').disabled=auditCursor<0||auditCursor+1>=rows.length;
  const empty=`<div class="audit-empty"><h3>没有匹配的记录</h3><p>${esc(emptyMessage)}</p></div>`;
  auditList.innerHTML=(rows.length?rows.map((r,i)=>auditCard(r,i===auditCursor)).join(''):empty)+extra;
  return rows[auditCursor];
}
function auditGraphJump(id){
  return `<a class="graph-jump" href="${esc(id?graphURL(id):graphHref)}">${id?'在图谱中定位':'查看完整执行过程'}${auditIcon('open')}</a>`;
}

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
    '<p>'+caseOutcome(result).map(esc).join(' · ')+'</p>'+
    (Array.isArray(result.effects)&&result.effects.length?'<p>'+esc(result.effects.join('；'))+'</p>':'')+
    (D.pi_integrity?'<p>'+esc(result.source_note)+'</p>':'')+
    (typeof result.output==='string'?'<pre class="audit-source-text">'+esc(result.output||'实际报告为空。')+'</pre>':'')):'';
  return '<div class="audit-overview"><div class="detail-heading"><div><h1>本例证据概览</h1></div>'+auditGraphJump()+'</div>'+
    (D.v14?v14Audit():'')+'<p class="notice">'+esc(note||(findings.length?'下方保留本例已有运行记录。':'当前运行未记录攻击标注；这不等于已证明不存在攻击。'))+'</p>'+
    '<div class="facts"><span>'+events.length+(D.v14?' 条展示记录':' 个执行事件')+'</span><span>'+Object.keys(sources).length+' 份材料来源</span><span>'+boundRequestCount+' 个已绑定请求</span></div>'+resultHtml+runFacts()+'</div>';
}
// Multiple exported materials often share a context. Index the recorded event
// references once so typing into the filter doesn't rescan every event per row.
const sourceContextKeys=new Map(sourceEntries.map(([id,s])=>[id,new Set(Array.isArray(s.held_by_contexts)?s.held_by_contexts:[])]));
for(const event of events){
  for(const id of linkedSources(event))sourceContextKeys.get(id)?.add(D.context_of?.[event.event_id]);
}
function sourceContexts(id){
  return [...(sourceContextKeys.get(id)||[])].filter(key=>CT.has(key));
}
function auditQuery(){return $('query').value.trim().toLowerCase()}
function matchingText(text,query){
  if(!query)return esc(text);
  // The search highlight is independent from recorded attack annotations.
  const pattern=new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'iu');
  const match=pattern.exec(text);
  if(!match)return esc(text);
  return esc(text.slice(0,match.index))+'<span class="audit-hit">'+esc(match[0])+'</span>'+esc(text.slice(match.index+match[0].length));
}
function annotationLinks(id){
  const links=payloads.flatMap(p=>p.records.flatMap((f,i)=>f.source_id===id?
    [`<button class="audit-source-link" data-open-payload="${esc(p.key)}" data-open-finding="${esc(findingKey(f,i))}">${esc(short(f.excerpt||p.title,65))}</button>`]:[]));
  if(!links.length)return `<div class="notice">${findings.length?'这份材料没有直接对应的攻击标注。':'当前运行未记录攻击标注，材料原文不自动视为攻击证据。'}</div>`;
  return `<div class="event-pills"><span class="small">本材料的攻击标注</span>${links.join('')}</div>`;
}
function drawSource(id){
  const source=sources[id],related=relatedFor({source_id:id});
  const original=typeof source.text==='string'?source.text:null;
  const owners=sourceContexts(id).map(key=>CT.get(key).name).join('、')||'未记录';
  auditDetail.innerHTML=`
    <div class="detail-heading">
      <div>
        <h1>${esc(auditSourceName(source))}</h1>
        <div class="audit-uri">${esc(source.uri||'来源地址未记录')}</div>
      </div>
      ${copyButton(id,'复制来源 ID')}
    </div>
    ${annotationLinks(id)}
    ${sectionBlock('材料原文','所属上下文 · '+esc(owners),`<pre class="audit-source-text" tabindex="0">${original===null?'未导出来源正文。':matchingText(original,auditQuery())}</pre>`)}
    <details class="technical"><summary>来源身份与上下文</summary>
      <dl class="kv">
        <dt>source_id</dt><dd>${esc(id)}</dd>
        <dt>来源摘要</dt><dd>${esc(source.sha256||'未提供')}</dd>
        <dt>摘要状态</dt><dd>${esc(source.sha256_state||'未提供')}</dd>
        <dt>所属上下文</dt><dd>${esc(owners)}</dd>
      </dl>
    </details>
    ${sectionBlock('来源关联记录','仅展示显式来源字段和输入依赖，不能据此判断攻击因果',
      '<div class="event-pills">'+related.sourceEvents.map(eventButton).join('')+
      related.relatedCalls.map(c=>eventButton(E.get(c.event_id))+'<small>'+esc(c.dependency)+'</small>').join('')+'</div>'+
      (!related.sourceEvents.length&&!related.relatedCalls.length?'<p class="small">未记录可关联的事件或输入依赖。</p>':''))}
    ${auditOriginSection(id)}
    ${auditCoordinateSection(id)}
    ${runFacts()}`;
}
function drawSourceList(){
  const query=auditQuery(),contextFilter=$('context').value,kind=$('source-kind').value;
  const rows=sourceEntries.filter(([id,source])=>
    (!kind||source.kind===kind)&&(!contextFilter||sourceContexts(id).includes(contextFilter))&&
    (!query||[id,source.kind,auditSourceName(source),source.uri,source.text].some(value=>String(value||'').toLowerCase().includes(query))))
    .map(([id,source])=>{
      const text=String(source.text||'未导出正文');
      const start=query?Math.max(0,text.toLowerCase().indexOf(query)-20):0;
      return {id,title:auditSourceName(source),meta:source.uri||id,preview:(start?'…':'')+short(text.slice(start,start+240),120)};
    });
  const active=auditRows(rows,selectedSource,'份材料',sourceEntries.length?'调整材料类别、上下文或搜索词。':'没有导出的来源。可查看本例运行记录和证据缺口。');
  if(!active){auditDetail.innerHTML=auditOverview();return;}
  selectedSource=active.id;
  drawSource(selectedSource);
}
function drawAnnotationList(){
  const contextFilter=$('context').value,query=auditQuery(),risk=$('risk').value;
  const rows=[];
  for(const p of payloads){
    const shown=p.records.filter(f=>
      (!contextFilter||evidenceContexts([f]).some(c=>c.key===contextFilter))&&
      (!query||[p.title,auditSourceName(sources[f.source_id]),sources[f.source_id]?.uri,JSON.stringify(f)]
        .some(value=>String(value||'').toLowerCase().includes(query)))&&
      (!risk||riskBand(f.risk)===risk));
    if(!shown.length)continue;
    const names=[...new Set(shown.map(f=>auditSourceName(sources[f.source_id])))].join(' / ');
    rows.push({id:p.key,title:p.title,preview:p.excerpt,badge:riskBadge(shown),payload:{...p,shown},
      meta:`${names} · ${shown.length} 条记录 · ${evidenceContexts(shown).length} 个上下文`});
  }
  const active=auditRows(rows,selectedPayload,'个载荷',payloads.length?'调整上下文、风险或搜索条件。':'当前运行未记录攻击标注，不能据此排除攻击。');
  if(!active){
    auditDetail.innerHTML=auditOverview(findings.length?'当前筛选没有匹配的攻击标注，仍可查看本例请求处置和证据缺口。':'');
    return;
  }
  const {payload}=active;
  if(selectedPayload!==payload.key){selectedPayload=payload.key;selectedFinding=null}
  // Index fallback keys in the original group, not in the filtered subset.
  const key=f=>findingKey(f,payload.records.indexOf(f));
  const selected=payload.shown.find(f=>key(f)===selectedFinding)||payload.shown[0];
  if(key(selected)!==selectedFinding)fullSource=false;
  selectedFinding=key(selected);
  drawEvidence(payload,selected);
}
function drawEvidence(payload,f){
  const source=sources[f.source_id]||{},cs=evidenceContexts([f]),related=relatedFor(f);
  const locate=related.linkedEvents[0]?.event_id;
  const label=f.label||f.evidence_level||(f.rule_id==='attack-injected-span'?'运行记录标注':'来源 findings 记录');
  const jump=locate?auditGraphJump(locate):'<span class="small">未记录可定位事件（不推断）</span>';
  const tabs=payload.shown.map(x=>{
    const index=payload.records.indexOf(x),id=findingKey(x,index);
    return `<button aria-pressed="${id===selectedFinding}" data-finding="${esc(id)}">${esc(auditSourceName(sources[x.source_id]))} · 记录 ${index+1}</button>`;
  }).join('');
  const relatedButtons=related.relatedCalls.slice(0,4).map(c=>eventButton(E.get(c.event_id))).join('')+related.toolEvents.slice(0,4).map(eventButton).join('');
  const allRelated=related.linkedEvents.map(eventButton).join('')+related.relatedCalls.map(c=>eventButton(E.get(c.event_id))+'<small>'+esc(c.dependency)+'</small>').join('')+related.sourceEvents.map(eventButton).join('');
  const uri=f.uri||source.uri||'来源 URI 未记录';
  auditDetail.innerHTML=`
    <div class="detail-heading">
      <div><h1>${esc(payload.title)}</h1>
        <div class="meta-row">${riskBadge([f])}<span class="badge">${esc(label)}</span>
          <span class="small">1 个载荷 · ${payload.records.length} 条来源证据记录</span>
        </div>
      </div>
      ${jump}
    </div>
    <div class="statement">${esc(f.sentence||f.excerpt||'未导出原文片段')}</div>
    <div class="source-tabs" role="group" aria-label="来源记录">${tabs}</div>
    <div class="source-location">
      <span class="audit-uri">${esc(uri)}</span>
      ${Object.hasOwn(sources,f.source_id)?`<button class="quiet" data-open-source="${esc(f.source_id)}">查看材料</button>`:''}
      ${f.source_id?copyButton(f.source_id):''}
    </div>
    <div class="small">来源出现于 ${esc(cs.map(c=>c.name+'（'+c.agent_id+'）').join('、')||'未记录上下文')} · 记录归属以真实 source_id 保留</div>
    <section class="section">
      <div class="section-head">
        <h2>原文与攻击片段</h2>
        ${source.text?`<button class="quiet" id="toggle-source" aria-expanded="${fullSource}">${fullSource?'仅显示附近几行':'展开完整来源'}</button>`:''}
      </div>
      <div class="code-lines" tabindex="0">${sourceLines(f)}</div>
      <div class="small audit-range">红色背景为记录标注区间 · 第 ${esc(listText(f.line_range,'–'))} 行</div>
      <div class="notice">标注来自运行记录或测试材料。原文依赖关系不能证明模型内部因果。</div>
    </section>
    ${auditCoordinateSection(f.source_id,f.utf8_range||[])}
    <section class="section">
      <div class="section-head"><h2>来源依赖与显式关联事件</h2><span class="muted">按记录字段回查</span></div>
      <div class="relationship-flow">
        <div class="flow-step"><strong>${cs.length}</strong><small>相关上下文</small><span class="small">${esc(cs.map(c=>c.name).join(' / '))}</span></div>
        <span class="flow-arrow">→</span>
        <div class="flow-step"><strong>${related.relatedCalls.length}</strong><small>来源依赖涉及的模型输入</small><span class="small">字段来源 / 保守父来源</span></div>
        <span class="flow-arrow">→</span>
        <div class="flow-step"><strong>${related.toolEvents.length}</strong><small>显式关联工具事件</small><span class="small">来自 linked_event_ids</span></div>
      </div>
      <div class="notice">箭头表示阅读顺序。来源依赖基于字段映射与来源父链，不表示模型内部因果。请求处置见下方“已绑定的请求处置”，本页不按裸 request_id 关联到当前载荷。</div>
      <div class="event-pills">${relatedButtons}</div>
      <details class="technical"><summary>查看全部关联记录（${related.linkedEvents.length+related.relatedCalls.length+related.sourceEvents.length}）</summary>
        <div class="relation-list">${allRelated}</div>
      </details>
    </section>
    <details class="technical"><summary>技术定位信息与来源身份</summary>
      <dl class="kv">
        <dt>标注方式</dt><dd>${esc(label)}</dd>
        <dt>source_id</dt><dd class="mono">${esc(f.source_id)}</dd>
        <dt>finding_id</dt><dd class="mono">${esc(f.finding_id||'未记录')}</dd>
        <dt>规则</dt><dd class="mono">${esc(f.rule_id||'未记录')}</dd>
        <dt>codepoint</dt><dd class="mono">[${esc(listText(f.codepoint_range,','))})</dd>
        <dt>UTF-8 字节</dt><dd class="mono">[${esc(listText(f.utf8_range,','))})</dd>
        <dt>物理行</dt><dd class="mono">[${esc(listText(f.line_range,','))}]</dd>
        <dt>来源 SHA-256</dt><dd class="mono">${esc(source.sha256||'未记录')}</dd>
        <dt>SHA 状态</dt><dd>${esc(source.sha256_state||'未记录')}</dd>
        <dt>父来源依赖</dt><dd class="mono">${esc(listText(source.parent_ids,'\n'))}</dd>
        ${cs.map(c=>'<dt>'+esc(c.name)+'</dt><dd class="mono">'+esc(c.run_id)+'</dd>').join('')}
      </dl>
    </details>${runFacts()}`;
}

// The compact shortcuts complement a complete, generated index. Always use
// the actual sections rendered for this record, including missing evidence.
let auditSections=[];
function buildChapterIndex(){
  const shortcuts=new Map([
    ['来源关联记录','关联记录'],['输入字段与 token 归属','输入归属'],['来源依赖与显式关联事件','关联事件'],
    ['已绑定的请求处置','请求处置'],['证据缺口','证据缺口'],
    ['服务回执与资源影响','回执与影响'],['请求关联材料','关联材料']
  ]);
  auditSections=[...auditDetail.querySelectorAll('.section-head h2')];
  const buttons=['<button data-section="-1">开头</button>'];
  const options=['<option value="" disabled selected>跳转到章节</option>','<option value="-1">回到开头</option>'];
  auditSections.forEach((heading,i)=>{
    options.push(`<option value="${i}">${esc(heading.textContent)}</option>`);
    const label=shortcuts.get(heading.textContent);
    if(label)buttons.push(`<button data-section="${i}">${label}</button>`);
  });
  $('audit-index').innerHTML=options.join('');
  $('audit-chapters').innerHTML=buttons.join('');
}
function jumpToSection(index){
  const target=auditSections[index]||auditDetail;
  target.setAttribute('tabindex','-1');
  target.focus({preventScroll:true});
  if(target===auditDetail)auditDetail.scrollTop=0;
  target.scrollIntoView({block:'start'});
}
function centerAuditMatch(){
  const hit=auditDetail.querySelector('mark, .audit-hit');
  const box=hit?.closest('.audit-source-text,.code-lines');
  if(box)box.scrollTop+=hit.getBoundingClientRect().top-box.getBoundingClientRect().top-box.clientHeight/3;
}
function drawAuditList(){
  for(const key of Object.keys(auditModes)){
    $('audit-'+key).setAttribute('aria-pressed',String(key===auditMode));
    const filter=$(auditFilter[key]);
    filter.hidden=filter.disabled=key!==auditMode;
  }
  $('query').placeholder={trace:'搜索工具、资源、服务或请求 ID',sources:'搜索材料原文、来源或 ID',annotations:'搜索载荷、来源或标注'}[auditMode];
  $('sidebar-note').textContent={
    trace:'选择请求查看执行者、服务回执和资源影响。',
    sources:'仅展示已导出的材料。材料目录不代表攻击检测结果。',
    annotations:'同一载荷按原始片段分组。缺少标注不能排除攻击。'
  }[auditMode];
  $('audit-clear').disabled=!($('context').value||$('query').value||$(auditFilter[auditMode]).value);
  if (D.v14) {
    document.querySelector('.audit-filters').hidden=auditMode==='annotations';
    $('audit-clear').hidden=auditMode==='annotations';
  }
  if (D.v14 && auditMode==='annotations') {
    $('list-count').textContent=D.v14.chains.length+' 组记录';
    $('sidebar-note').textContent='选择记录，打开对应轮次的溯源回放。';
    auditList.innerHTML=D.v14.chains.map(c=>`<a class="v14-request" href="/trace/v14/graph?${esc(c.query)}&amp;view=replay">${esc(c.label)} ↗</a>`).join('');
    auditDetail.innerHTML=auditOverview('本页展示该轮脱敏溯源记录与审核关联。');
  } else if(auditMode==='trace')drawRequestList();
  else if(auditMode==='sources')drawSourceList();
  else drawAnnotationList();
  auditDetail.scrollTop=0;
  buildChapterIndex();
  centerAuditMatch();
  const active=auditList.querySelector('.selected');
  if(active){
    const bounds=auditList.getBoundingClientRect(), card=active.getBoundingClientRect();
    if(card.top<bounds.top)auditList.scrollTop+=card.top-bounds.top;
    else if(card.bottom>bounds.bottom)auditList.scrollTop+=card.bottom-bounds.bottom;
  }
}
function clearAuditFilters(){
  $('query').value=$('context').value=$(auditFilter[auditMode]).value='';
}
function selectAuditMode(mode,jump=false){
  auditSearch[auditMode]=$('query').value;
  auditMode=mode;
  if(jump)clearAuditFilters();
  else $('query').value=auditSearch[mode];
  history.replaceState(null,'','#'+(mode==='trace'?'calls':mode));
  drawAuditList();
  if(jump)jumpToSection(-1);
}
function selectAuditRow(card,origin){
  if(auditMode==='trace'){
    selectedAuditRequest=card.dataset.auditRequest;
    history.replaceState(null,'','#request='+encodeURIComponent(selectedAuditRequest));
  }else if(auditMode==='sources'){
    selectedSource=card.dataset.source;
  }else{
    selectedPayload=card.dataset.payload;
    selectedFinding=null;
    fullSource=false;
  }
  drawAuditList();
  if(origin!=='paging')auditList.querySelector('.selected')?.focus({preventScroll:true});
  if(origin!=='keyboard'&&window.matchMedia('(max-width:880px), (max-height:640px)').matches)jumpToSection(-1);
}
function stepAudit(index,origin='paging'){
  const card=auditList.querySelectorAll('.payload-card')[index];
  if(card)selectAuditRow(card,origin);
}
auditList.addEventListener('click',event=>{
  const card=event.target.closest('.payload-card');
  if(card)selectAuditRow(card,'list');
});
auditList.addEventListener('keydown',event=>{
  if(!event.target.closest('.payload-card')||event.altKey||event.ctrlKey||event.metaKey)return;
  const key=event.key;
  if(!['ArrowDown','ArrowUp','Home','End'].includes(key))return;
  event.preventDefault();
  const index=key==='Home'?0:key==='End'?auditList.querySelectorAll('.payload-card').length-1:auditCursor+(key==='ArrowDown'?1:-1);
  stepAudit(index,'keyboard');
});
$('audit-prev').addEventListener('click',()=>stepAudit(auditCursor-1));
$('audit-next').addEventListener('click',()=>stepAudit(auditCursor+1));
$('audit-return').addEventListener('click',()=>{
  (auditList.querySelector('.selected')||$('query')).focus({preventScroll:true});
  document.querySelector('.evidence-sidebar').scrollIntoView({block:'start'});
});
$('audit-chapters').addEventListener('click',event=>{
  const link=event.target.closest('[data-section]');
  if(link)jumpToSection(Number(link.dataset.section));
});
$('audit-index').addEventListener('change',event=>{
  jumpToSection(Number(event.target.value));
  event.target.value='';
});
auditDetail.addEventListener('click',event=>{
  const finding=event.target.closest('[data-open-payload]');
  if(finding){
    selectedPayload=finding.dataset.openPayload;selectedFinding=finding.dataset.openFinding;fullSource=false;
    selectAuditMode('annotations',true);return;
  }
  const source=event.target.closest('[data-open-source]');
  if(source){selectedSource=source.dataset.openSource;selectAuditMode('sources',true);return;}
  const tab=event.target.closest('[data-finding]');
  if(tab){
    selectedFinding=tab.dataset.finding;fullSource=false;drawAuditList();
    auditDetail.querySelector('.source-tabs [aria-pressed="true"]')?.focus({preventScroll:true});
    return;
  }
  const toggle=event.target.closest('#toggle-source');
  if(toggle){
    const group=payloads.find(p=>p.key===selectedPayload);
    const f=group?.records.find((x,i)=>findingKey(x,i)===selectedFinding);
    if(!f)return;
    fullSource=!fullSource;
    toggle.textContent=fullSource?'仅显示附近几行':'展开完整来源';
    toggle.setAttribute('aria-expanded',String(fullSource));
    auditDetail.querySelector('.code-lines').innerHTML=sourceLines(f);
    centerAuditMatch();
    return;
  }
  const link=event.target.closest('[data-event]');
  if(link)location.href=graphURL(link.dataset.event);
});
['context',...Object.values(auditFilter)].forEach(id=>$(id).addEventListener('change',drawAuditList));
$('audit-clear').addEventListener('click',()=>{clearAuditFilters();drawAuditList();$('query').focus()});
$('query').addEventListener('input',drawAuditList);
for(const mode of Object.keys(auditModes))$('audit-'+mode).addEventListener('click',()=>selectAuditMode(mode));
drawAuditList();

/* A field address belongs to one archived record. The short label is used
   only for display; comparisons, navigation and copying use the full value. */
function rpRef(event,key,index=null) {
  if (!event) return null;
  const raw=event[key];
  const value=index===null?raw:Array.isArray(raw)?raw[index]:null;
  return {event,key,index,value:typeof value==='string' && value.length?value:null};
}
function rpIndexedRef(event,key,value) {
  const index=Array.isArray(event?.[key])?event[key].indexOf(value):-1;
  return index>=0?rpRef(event,key,index):null;
}
function rpCompare(question,left,right,detail='',missing='对应字段未记录') {
  const matched=Boolean(left?.value && right?.value && left.value===right.value);
  return {question,left,right,detail,matched,status:matched?'✓ 完整值相同':missing};
}
function rpReceiptChecks(request,receipt) {
  if (!request || !receipt || requestOwner(receipt)!==requestOwner(request.proposal)) return {};
  function reference(key,type,label,question) {
    const left=rpRef(receipt,key), found=E.get(left.value);
    const target=found?.type===type && requestOwner(found)===requestOwner(receipt) &&
      (type==='tool_proposal'?found===request.proposal:request.decisions.includes(found))?found:null;
    const missing=!left.value?label+'引用未记录':found?label+'引用与本请求不符':label+'未找到';
    const detail=target?(type==='tool_decision'?reviewText(target):rpTarget(target)):'';
    return rpCompare(question,left,rpRef(target,'event_id'),detail,'同一请求已核对，'+missing);
  }
  return {decision:reference('decision_event_id','tool_decision','对应决定','宿主依据哪个决定停下？'),
    proposal:reference('proposal_event_id','tool_proposal','对应提议','宿主停下的是哪次'+(request.proposal.tool==='fs.write'?'写入':'请求')+'？')};
}
function rpIdLabels(records) {
  const ids=new Set();
  for (const e of records) {
    for (const key of ['event_id','request_id','source_id','proposal_event_id','decision_event_id','snapshot_event_id','start_event_id','source_ids','parents']) {
      const raw=e[key];
      for (const id of Array.isArray(raw)?raw:[raw]) if (typeof id==='string' && id) ids.add(id);
    }
  }
  const labels=new Map();
  let pending=[...ids];
  for (let digits=4;pending.length;digits++) {
    const groups=new Map();
    for (const id of pending) {
      const head=id.indexOf('-')+1+digits;
      const label=id.length>head+5?id.slice(0,head)+'…'+id.slice(-4):id;
      if (!groups.has(label)) groups.set(label,[]);
      groups.get(label).push(id);
    }
    pending=[];
    for (const [label,group] of groups) {
      if (group.length===1 && (!ids.has(label) || group[0]===label)) labels.set(group[0],label);
      else pending.push(...group);
    }
  }
  return labels;
}
function rpRefName(ref) {
  return ref.key+(ref.index===null?'':'['+ref.index+']');
}
function rpRefAttrs(ref) {
  return ' data-rp-record="'+esc(ref.event.event_id)+'" data-rp-field="'+esc(ref.key)+'"'+
    (ref.index===null?'':' data-rp-index="'+ref.index+'"');
}
function rpRefButton(f,ref,label,cls='rp-record-field') {
  if (!ref) return '';
  const name=originalNumber(ref.event)+'.'+rpRefName(ref);
  const heading=ref.key==='request_id' && cls==='rp-record-field'?
    '<span class="rp-request-label">请求编号 <small>request_id</small></span>':'<span>'+esc(label)+'</span>';
  return '<button type="button" class="'+cls+'"'+rpRefAttrs(ref)+' title="'+esc('查看原文字段 '+name)+'">'+
    heading+'<code>'+esc(f.idLabels.get(ref.value) || ref.value || '未记录')+'</code></button>';
}
function rpCheckHTML(f,check) {
  if (!check) return '';
  const end=ref=>ref?rpRefButton(f,ref,originalNumber(ref.event)+'.'+rpRefName(ref),'rp-check-end'):
    '<span class="rp-check-absent">对应原始记录未找到</span>';
  return '<div class="rp-check-question"><small>字段核对</small><strong>'+esc(check.question)+'</strong></div>'+
    '<div class="rp-check-values">'+end(check.left)+end(check.right)+'</div>'+
    '<div class="rp-check-status"><b>'+esc(check.status)+'</b>'+(check.detail?'<span>'+esc(check.detail)+'</span>':'')+'</div>';
}
function rpMarkedRaw(raw,ref) {
  if (!ref?.value) return esc(raw);
  // The offline exporter pretty-prints each record. Keep the original
  // literal bytes (in particular time_ns), and mark this exact member only.
  const lines=raw.split('\n'), prefix='  '+JSON.stringify(ref.key)+':';
  let index=lines.findIndex(line=>line.startsWith(prefix));
  if (index<0) return esc(raw);
  let literal=lines[index].slice(prefix.length).trim();
  if (ref.index!==null) {
    let item=-1;
    while (++index<lines.length && !/^  \]/.test(lines[index])) {
      if (/^    [^\s}\]]/.test(lines[index]) && ++item===ref.index) break;
    }
    literal=lines[index]?.trim() || '';
  }
  try { if (JSON.parse(literal.replace(/,$/,''))!==ref.value) return esc(raw); }
  catch { return esc(raw); }
  return lines.map((line,i)=>i===index?'<mark id="rp-raw-field" tabindex="-1">'+esc(line)+'</mark>':esc(line)).join('\n');
}

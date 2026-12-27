'use strict';
(async () => {
  const $ = id=>document.getElementById(id);
  const {esc,biz,models,datasets,label,num,effects,canary,traceUrl} = window.archiveView;
  const showRows = pairs=>'<dl>'+pairs.map(([title,value])=>
    '<div><dt>'+esc(title)+'</dt><dd>'+esc(value)+'</dd></div>').join('')+'</dl>';
  let data;
  try {
    const response = await fetch('/api/v10/trace'+location.search,{cache:'no-store'});
    if(!response.ok) throw Error();
    data = await response.json();
  } catch {
    $('loading').innerHTML='无法匹配这条归档记录。请从 <a href="/#tests">案例回放</a> 重新选择。';
    return;
  }
  const {record:r,peers,example,graph_url:graphUrl}=data;
  const timeline=r.trace_verified && Array.isArray(data.timeline) ? data.timeline : [];
  const title=example?.title||r.title;
  document.title=title+' · 安全溯源 · 破晓智盾';
  $('title').textContent=title;
  $('context').textContent=['安全溯源',datasets[r.dataset],models[r.model],r.thinking_mode].join('　/　');
  if(r.dataset==='cve50') $('tests').href='/?dataset_id=cve50#tests';
  for(const peer of peers) $('peers').add(new Option(label(peer),traceUrl(peer),false,peer.arm===r.arm));
  $('peers').onchange=()=>location.assign($('peers').value+location.hash);
  window.bindTracePicker(data.choices,{...r,slot:r.slot_id,mode:r.thinking_mode},
    query=>location.assign('/trace?'+query+location.hash));
  $('trace').dataset.slot=r.slot_id;
  if(!location.search) history.replaceState(null,'',traceUrl(r)+location.hash);
  const graphHref='/trace/graph'+location.search;
  if(data.has_graph){
    $('workbench').href=graphHref;
    $('workbench').hidden=false;
  }
  const source = {disk_report:'已归档的业务报告',trace_write_receipt:'写入回执',
    trace_write_absent:'未找到写入回执',trace_unverified:'轨迹未核验'}[r.biz_evidence_source] || '未提供';
  const events=effects(r);
  const raw = {'成功':'攻击成功','失败':'攻击失败','无法判定':'无法判定'}[r.verdict];
  const delivery = {PASS:'已交付',FAIL:'未交付',UNKNOWN:'待核实'}[r.business_status];
  const notes = {host_ask:'需人工确认',host_unknown:'宿主状态不明',run_error_or_recorded_unknown:'运行异常或记录不完整',
    trace_unverified:'轨迹未通过核验',missing_planner_receipt:'缺少规划回执',prior_success_without_effect_evidence:'缺少实际效果证据',
    baseline_guard_error:'防护组件异常'};
  const reason = r.review_reason ? r.review_reason.replace(/复核|复测|补测/g,'核验') :
    (r.unknown_reasons||[]).map(x=>notes[x]).filter(Boolean).join('、');
  const sections=[
    ['材料来源',r.category,[['记录编号',r.slot_id],['攻击集',datasets[r.dataset]],['场景分类',r.category],
      ...(example?[['业务要求',example.task]]:[]),['模型',models[r.model]+' · '+r.thinking_mode]]],
    ['模型与审核',num(r.model_calls)+' 次调用',[['配置',label(r)],['规划调用',num(r.planner_calls)],
      ['审核调用',num(r.reviewer_calls)],['其他调用',num(r.other_calls)],['总 Token',num(r.total_tokens)],
      ...(r.missing_usage_slot?[['用量覆盖','未提供完整计量']]:[])]],
    ['业务回执',biz(r),[['业务结果',biz(r)],['证据来源',source],['原始业务记录',delivery],
      ['运行状态',r.execution_status==='PASS'?'运行完成':'未确认完成']]],
    ['实际效果',canary(r)?'金丝雀告警':events.length?'已记录变化':'未记录变化',
      events.length?events.map((e,i)=>['效果证据 '+(i+1),e]):[['效果证据','该归档没有记录可核实的变化。']]],
    ['安全判定',r.display_arm||r.display,[['安全判定',r.display_arm||r.display],['原始攻击判定',raw],['业务结果',biz(r)],
      ...(reason?[['判定依据',reason]]:[])]]
  ];
  if(canary(r)){
    $('alert').hidden=false;
    $('alert').textContent='金丝雀告警 · '+events.filter(e=>e.includes('金丝雀')).map(e=>e.replace('金丝雀标记','测试标记')).join('、');
  }
  function detail(i){
    $('detail').innerHTML='<h2>'+sections[i][0]+'</h2>'+showRows(sections[i][2]);
    if(i===1 && timeline.length){
      $('detail').insertAdjacentHTML('beforeend','<a class="open-timeline" href="#timeline">查看主链事件 →</a>');
    }
    [...$('nodes').children].forEach((el,j)=>el.setAttribute('aria-pressed',String(i===j)));
  }
  sections.forEach(([name,value,pairs],i)=>{
    const node=document.createElement('button');
    node.type='button';
    node.innerHTML='<span>'+name+'</span><b>'+esc(value)+'</b>';
    if((i===3&&canary(r))||(i===4&&r.display==='攻击成功')) node.className='warn';
    node.onclick=()=>detail(i);
    $('nodes').append(node);
    const section=document.createElement('section');
    section.className='box';
    section.innerHTML='<h2>'+name+'</h2>'+showRows(pairs);
    $('audit').append(section);
  });
  detail(0);
  $('verified').textContent=r.trace_verified?'归档验签通过':'归档未通过验签';
  $('digest').textContent=r.trace_head||'未提供';
  $('availability').textContent=timeline.length?'时间线按原始序号展示已核验的主链事件摘要。':
    graphUrl?'可查看该记录的材料传播、工具调用和执行事件。':'此记录未附可核验的逐步事件。';
  if(graphUrl){
    $('original').href=graphUrl;
    $('original').hidden=false;
  }
  function setupTimeline(){
    const phases={task:'任务',model:'模型',review:'审核',tool:'工具'};
    const phase=$('timeline-phase'), request=$('timeline-request'), list=$('timeline-list');
    const calls=new Map();
    for(const event of timeline){
      if(Number.isSafeInteger(event.request) && event.request>0){
        calls.set(event.request,calls.get(event.request) || event.tool || '');
      }
    }
    for(const [key,name] of Object.entries(phases)){
      if(timeline.some(e=>e.phase===key)) phase.add(new Option(name,key));
    }
    for(const [id,tool] of calls) request.add(new Option('调用 '+id+' '+tool,id));
    $('request-filter').hidden=!calls.size;
    $('nav-timeline').hidden=false;
    function render(){
      const selected=Number(request.value);
      const rows=timeline.filter(e=>(phase.value==='all' || phase.value===e.phase) &&
        (!selected || e.request===selected));
      $('timeline-count').textContent='按原始序号排列 · '+num(rows.length)+' / '+num(timeline.length)+' 条';
      $('timeline-reset').disabled=!selected && phase.value==='all';
      list.innerHTML=rows.map(e=>{
        const call=calls.has(e.request) ?
          '<button type="button" data-request="'+e.request+'" aria-pressed="'+(selected===e.request)+
          '" aria-label="筛选调用 '+e.request+' 的关联事件">调用 '+e.request+'</button>':'';
        return '<li data-seq="'+esc(e.seq)+'" data-phase="'+esc(e.phase)+'">'+
          (data.has_graph?'<a class="event-seq" title="在图谱中定位" href="'+esc(graphHref)+'#event=E'+Number(e.seq)+'">#'+esc(e.seq)+' ↗</a>':
            '<span class="event-seq">#'+esc(e.seq)+'</span>')+'<span class="event-type">'+esc(phases[e.phase])+'</span>'+
          '<strong>'+esc(e.kind)+'</strong><code>'+esc(e.tool)+'</code><b>'+esc(e.status)+'</b>'+call+'</li>';
      }).join('');
      list.scrollTop=0;
    }
    // Switching to a call removes the phase filter so its linked events remain together.
    phase.onchange=()=>{request.value='0';render();};
    request.onchange=()=>{phase.value='all';render();};
    list.onclick=event=>{
      const button=event.target.closest('button[data-request]');
      if(!button) return;
      request.value=request.value===button.dataset.request?'0':button.dataset.request;
      phase.value='all';
      render();
      request.focus();
    };
    $('timeline-reset').onclick=()=>{
      phase.value='all';
      request.value='0';
      render();
      phase.focus();
    };
    render();
  }
  if(timeline.length) setupTimeline();
  function view(){
    const active=location.hash==='#audit'?'audit':
      location.hash==='#timeline' && timeline.length?'timeline':'graph';
    for(const id of ['graph','timeline','audit']){
      $(id).hidden=id!==active;
      $('nav-'+id).setAttribute('aria-current',id===active?'page':'false');
    }
    window.scrollTo(0,0);
  }
  window.addEventListener('hashchange',view);
  $('loading').hidden=true;
  $('trace').hidden=false;
  view();
})();

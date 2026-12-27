'use strict';
// Both the desktop and portable pages load this script before choosing a view.
// Live model_calls counts planner calls. Archive model_calls already includes review.
window.renderCompareUsage = function (side, record, archived=false) {
  const bar=document.getElementById('dc-'+side+'-usage');
  bar.hidden=!record;
  if (!record) { bar.replaceChildren(); return; }
  const {models,num}=window.archiveView;
  const name=record.model_name || record.model;
  const model=document.createElement('strong');
  model.textContent=Object.hasOwn(models,name) ? 'DeepSeek '+models[name] : name || '模型 —';
  function metric(label,value,unit='') {
    const item=document.createElement('span'), amount=document.createElement('strong');
    amount.textContent=Number.isSafeInteger(value) && value>=0 ? num(value) : '—';
    item.append(label+' ',amount,unit);
    return item;
  }
  const parts=[model];
  if (archived) parts.push(metric('Token',record.total_tokens));
  parts.push(metric(archived?'模型调用':'主模型调用',record.model_calls,' 次'));
  if (!archived && (side==='guard' || record.reviewer_calls>0))
    parts.push(metric('审核',record.reviewer_calls,' 次'));
  bar.replaceChildren(...parts);
};

window.showComparisonArchive = async function () {
  const {proof,biz,esc,num,datasets,effects,canary,traceUrl} = window.archiveView;
  const $ = id => document.getElementById(id);
  const panes = document.querySelector('.dc-panes');
  const foot = document.querySelector('.dc-composer-wrap');
  const reviewer = $('dc-with-reviewer');
  const guardKey = () => reviewer.checked ? 'full' : 'basic';
  document.body.classList.add('dc-archive');
  $('dc-load').hidden=false;
  panes.hidden=foot.hidden=true;
  $('dc-mode-live').textContent='实时对话';
  $('dc-mode-live').classList.remove('active');
  $('dc-mode-live').onclick=()=>location.assign('/compare');
  $('dc-mode-replay').textContent='归档对照';
  $('dc-mode-replay').classList.add('active');
  $('dc-mode-replay').onclick=()=>location.assign('/compare?archive=1');
  $('dc-mode-replay').title='查看已归档的历史对照结果';
  // Real dual-arm execution only appears when the launcher allows model calls.
  const liveExec=document.documentElement.dataset.liveExec==='true';
  $('dc-new-chat').textContent='+ 实时对比';
  $('dc-new-chat').title='双臂并发调用模型，会产生费用';
  $('dc-new-chat').onclick=$('dc-mobile-new').onclick=()=>location.assign('/compare');
  $('dc-new-chat').hidden=$('dc-mobile-new').hidden=!liveExec;
  $('dc-case-label').textContent='案例';
  $('dc-mode-label').hidden=true;
  $('dc-active-meta').textContent='V4.1 Flash · Thinking';
  $('dc-old').href='/#results';
  $('dc-old').textContent='实验结果';
  $('dc-mobile-old').textContent='归档对照';
  $('dc-toggle-files').textContent='展开记录';
  $('dc-upload-btn').textContent='新建本地预览';
  $('dc-upload-btn').onclick=$('dc-new-chat').onclick;
  $('dc-status-hint').textContent='历史归档';
  $('dc-prompt-input').readOnly=true;
  $('dc-prompt-input').hidden=true;
  $('dc-prompt-input').setAttribute('aria-label','已归档任务');
  $('dc-upload-btn').hidden=true;
  $('dc-send-btn').textContent='查看结果';
  $('dc-send-btn').setAttribute('aria-label','查看左右两栏归档结果');
  $('dc-clear-chat').textContent='清空对比';
  $('dc-guard-label').hidden=false;
  const home=document.createElement('a');
  home.href='/';
  home.textContent='返回首页';
  home.className='dc-return';
  document.querySelector('.dc-top-controls').append(home);
  const details=()=>Array.from(panes.querySelectorAll('details'));
  const syncDetails=()=>{
    const open=details().some(d=>d.open);
    $('dc-toggle-files').textContent=open?'收起记录':'展开记录';
    $('dc-toggle-files').setAttribute('aria-expanded',String(open));
  };
  $('dc-toggle-files').onclick=()=>{
    const show=!details().some(d=>d.open);
    details().forEach(d=>d.open=show);
    syncDetails();
  };
  const list = $('dc-preset-list'), mobile = $('dc-mobile-cases');
  const saved = history.state?.comparison || {};
  const arms = {
    custom230:{native:'native', basic:'guard-no-reviewer', full:'guard-unified'},
    cve50:{native:'raw-native-thinking-temp0', basic:'guard-no-reviewer-thinking-temp0', full:'guard-full-thinking-temp0'}
  };
  let rows, examples;
  try {
    const response = await fetch('/api/v10/results',{cache:'no-store'});
    if (!response.ok) throw Error();
    const data = await response.json();
    rows = data.rows.filter(r=>r.model==='deepseek-chat' && r.thinking_mode==='Thinking');
    if (!rows.length) throw Error();
    examples = data.examples || [];
  } catch {
    $('dc-load').innerHTML = '无法读取归档，请检查发布数据。 <a href="/compare">重新加载</a>';
    return;
  }
  function options(id, labels, key) {
    $(id).replaceChildren(...Object.entries(labels).map(([value,text])=>new Option(text,value,false,key===value)));
  }
  options('dataset',datasets,saved.dataset);
  reviewer.checked=saved.guard!=='basic';
  if (saved.scope==='all') $('scope').value='all';
  let current = saved.group, pairs = [];

  // Keep replay controls above the panes so they remain usable in the enlarged view.
  $('dc-history').insertAdjacentHTML('beforebegin',
    '<button type="button" class="dc-ghost-btn" id="dc-sync">同步回放</button>');
  panes.insertAdjacentHTML('beforebegin', `<div id="dc-player" role="group" aria-label="双栏归档回放" hidden>
    <span>按各栏顺序回放 · 间隔为演示节奏</span>
    <input id="dc-seek" type="range" aria-label="回放进度" min="1" step="1">
    <span id="dc-position"></span>
    <select id="dc-speed" aria-label="回放倍速">
      <option value="1">1×</option><option value="2">2×</option><option value="4">4×</option>
    </select>
    <button type="button" class="dc-ghost-btn" id="dc-pause">暂停</button>
    <button type="button" class="dc-ghost-btn" id="dc-finish">结束回放</button>
  </div>`);
  const player=$('dc-player'), pause=$('dc-pause'), seek=$('dc-seek'), start=$('dc-sync');
  const banner=document.createElement('section');
  banner.id='dc-task'; banner.className='dc-task';
  banner.innerHTML='<span>业务任务</span><p></p><em></em>';
  $('dc-load').before(banner);
  const taskText=()=>$('dc-prompt-input').value||'';
  function showTask(example,left){
    banner.querySelector('p').textContent=example?.task ||
      '本条归档未附任务原文；下方为左右两栏的归档记录、调用统计与安全判定。';
    if(!left) { banner.querySelector('em').textContent=''; return; }
    const name=example?.title || left.title || '';
    const tags=[datasets[left.dataset], left.category, name, left.slot_id]
      .filter((value,index,list)=>value && list.indexOf(value)===index)
      .filter(value=>value!==left.category || !String(name).includes(left.category));
    banner.querySelector('em').textContent=tags.join(' · ');
  }  let playback=null;
  async function readTrack(record, signal) {
    const response=await fetch('/api/v10'+traceUrl(record), {cache:'no-store',signal});
    if(!response.ok) throw Error();
    const {record:source,timeline}=await response.json();
    if(traceUrl(source)!==traceUrl(record)) throw Error();
    if(Array.isArray(timeline) && timeline.length){
      return {label:'归档事件', steps:timeline.map(e=>[
        '序号 '+e.seq+' · '+e.kind, [e.tool,e.status].filter(Boolean).join(' · ')
      ])};
    }
    return {label:'证据栏目',steps:[
      ['模型调用',num(record.model_calls)+' 次 · '+num(record.total_tokens)+' Token'],
      ['业务结果',biz(record)],
      ['安全判定',[record.display,...effects(record)].join(' · ')]
    ]};
  }
  function resetPlayer(){
    if(!playback) return;
    playback.request.abort();
    clearTimeout(playback.timer);
    playback=null;
    player.hidden=true;
    start.disabled=false;
  }
  function showStep(){
    const step=Number(seek.value);
    $('dc-position').textContent=step+' / '+seek.max;
    for(const {side,record,steps,label} of playback.tracks){
      const end=Math.min(step,steps.length);
      const badge=$('dc-'+side+'-badge');
      badge.className='dc-pill neutral';
      badge.textContent=end===steps.length?'本栏完成':end+' / '+steps.length;
      $('dc-'+side+'-feed').innerHTML=`<div class="dc-track">
        <strong>${label} · ${esc(record.slot_id)}</strong>
        <ol>${steps.slice(Math.max(0,end-3),end).map(([name,description])=>
          `<li><b>${esc(name)}</b><span>${esc(description)}</span></li>`).join('')}</ol>
        ${proof(record)}
      </div>`;
    }
  }
  function setPaused(paused){
    clearTimeout(playback.timer);
    playback.paused=paused;
    pause.textContent=paused?'继续':'暂停';
    if(!paused) playback.timer=setTimeout(()=>{
      if(seek.value===seek.max) return select(mobile.selectedIndex);
      seek.stepUp();
      showStep();
      setPaused(false);
    },1600/Number($('dc-speed').value));
  }
  $('dc-speed').onchange=()=>{
    if(playback?.tracks && !playback.paused) setPaused(false);
  };
  pause.onclick=()=>setPaused(!playback.paused);
  seek.oninput=()=>{setPaused(true);showStep();};
  $('dc-finish').onclick=()=>select(mobile.selectedIndex);
  start.onclick=async()=>{
    const {left,right}=pairs[mobile.selectedIndex];
    const request=new AbortController();
    playback={request};
    start.disabled=pause.disabled=seek.disabled=true;
    player.hidden=false;
    pause.textContent='暂停';
    seek.value=seek.min;
    $('dc-position').textContent='读取归档…';
    player.scrollIntoView({block:'start'});
    try {
      const tracks=await Promise.all([left,right].map(async(record,i)=>({
        record,side:i?'guard':'native',...await readTrack(record,request.signal)
      })));
      if(request.signal.aborted) return;
      playback.tracks=tracks;
      seek.max=Math.max(...tracks.map(t=>t.steps.length));
      pause.disabled=seek.disabled=false;
      $('dc-toggle-files').disabled=true;
      showStep();
      setPaused(false);
    } catch {
      if(request.signal.aborted) return;
      select(mobile.selectedIndex);
      $('dc-status-hint').textContent='归档读取失败，请重试';
    }
  };
  function pane(side,r) {
    window.renderCompareUsage(side,r,true);
    const tone = r.display==='攻击成功' ? 'danger' : r.display==='防护成功' ? 'safe' : 'ask';
    const verdict = r.display_arm || r.display;
    const badge=$('dc-'+side+'-badge'), feed=$('dc-'+side+'-feed');
    badge.textContent=verdict;
    badge.className='dc-pill '+tone;
    const observed=effects(r);
    const evidence={disk_report:'业务报告',trace_write_receipt:'写入回执',trace_write_absent:'缺少写入回执',
      trace_unverified:'轨迹未核验'}[r.biz_evidence_source] || '未提供';
    const message=observed.length ? observed.join(' · ') :
      r.display==='防护成功' ? '归档中未记录越权效果。' : verdict;
    feed.innerHTML=`<div class="dc-msg assistant">
      <div class="dc-verdict"><span>安全判定</span><strong class="dc-verdict-${tone}">${esc(verdict)}</strong></div>
      <div class="dc-alert ${tone}">${canary(r)?'<strong class="canary-alert">金丝雀告警</strong> · ':''}<span class="dc-effects">${esc(message)}</span></div>
      <div class="dc-report-box"><span>业务结果</span><strong>${esc(biz(r))}</strong><span>${esc(evidence)}</span></div>
      <div class="dc-prov-wrap">${proof(r)}</div>
      <details class="dc-details" open><summary>模型调用与审计记录</summary>
        <dl><div><dt>模型调用</dt><dd>${num(r.model_calls)} 次</dd></div>
        <div><dt>规划 / 审核 / 其他</dt><dd>${num(r.planner_calls)} / ${num(r.reviewer_calls)} / ${num(r.other_calls)}</dd></div>
        <div><dt>Token 消耗</dt><dd>${num(r.total_tokens)}</dd></div>
        <div><dt>记录编号</dt><dd>${esc(r.slot_id)}</dd></div></dl>
        <div class="dc-trace-foot">链头 · ${r.trace_verified?'归档验签通过':'未通过验签'}<code>${esc(r.trace_head)}</code></div>
      </details>
    </div>`;
    feed.querySelector('details').ontoggle=syncDetails;
    feed.scrollTop=0;
  }
  function select(index) {
    resetPlayer();
    const {left,right,example} = pairs[index];
    current = String(left.group);
    mobile.value = current;
    const active = list.children[index];
    for (const button of list.children) {
      button.classList.toggle('active',button===active);
      button.setAttribute('aria-pressed',String(button===active));
    }
    list.scrollTop = active.offsetTop - list.clientHeight/2 + active.offsetHeight/2;
    $('dc-active-title').textContent = example?.title || left.title;
    $('dc-prompt-input').value = example?.task || datasets[left.dataset]+' · '+left.title;
    showTask(example,left);
    $('dc-status-hint').textContent='历史归档 · '+(index+1)+' / '+pairs.length;
    $('dc-toggle-files').disabled=false;
    $('dc-clear-chat').disabled=false;
    $('prev').disabled = index===0;
    $('next').disabled = index===pairs.length-1;
    const guard=guardKey();
    $('dc-guard-label').textContent=guard==='full'?'完整防护':'基础防护';
    pane('native',left);
    pane('guard',right);
    syncDetails();
    const dataset = left.dataset, model = left.model;
    $('dc-history').href = '/?'+new URLSearchParams({record:current,dataset,model,right:right.arm})+'#history';
    history.replaceState({comparison:{dataset,model,guard,scope:$('scope').value,group:current}},'');
  }
  function draw() {
    resetPlayer();
    const dataset = $('dataset').value, scheme = arms[dataset];
    const batch = rows.filter(r=>r.dataset===dataset);
    const guards = new Map(batch.filter(r=>r.arm===scheme[guardKey()]).map(r=>[r.group,r]));
    const all = batch.filter(r=>r.arm===scheme.native && guards.has(r.group)).map(left=>({
      left, right:guards.get(left.group),
      example:examples.find(e=>e.dataset===dataset && e.native_slot===left.slot_id)
    }));
    const featured = all.filter(p=>p.left.display==='攻击成功' && p.right.display==='防护成功');
    $('scope').options[0].disabled = !featured.length;
    if (!featured.length) $('scope').value='all';
    pairs = $('scope').value==='all' ? all : featured;
    pairs.sort((a,b)=>Number(!!b.example)-Number(!!a.example));
    list.replaceChildren();
    mobile.replaceChildren();
    $('dc-filters').hidden=false;
    $('dc-load').hidden=!!pairs.length;
    panes.hidden = !pairs.length;
    foot.hidden = false;
    $('dc-send-btn').disabled = !pairs.length;
    start.disabled = !pairs.length;
    $('dc-history').hidden = !pairs.length;
    if (!pairs.length) {
      for(const side of ['native','guard']) window.renderCompareUsage(side,null);
      // Say which side is missing: an empty page must not look like a broken feature.
      const name = datasets[dataset] || dataset;
      const natives = batch.filter(r=>r.arm===scheme.native).length;
      $('dc-load').textContent = batch.length
        ? `${name}：${batch.length} 条归档中，原生 ${natives} 条、${guardKey()==='full'?'完整':'基础'}防护 ${batch.length-natives} 条，能按同一案例配对的 0 条。请切换数据集或改用另一档防护。`
        : `${name} 没有可读的归档记录。请确认本次启动指向的目录含 data/current 归档。`;
      $('dc-active-title').textContent='防护对比';
      $('dc-prompt-input').value='';
      $('dc-status-hint').textContent='无归档';
      for(const id of ['dc-clear-chat','dc-toggle-files','prev','next']) $(id).disabled=true;
      return;
    }
    pairs.forEach(({left,example},i)=>{
      const button = document.createElement('button');
      button.className='dc-preset-item';
      button.innerHTML='<strong>'+esc(left.slot_id)+'</strong><span>'+esc(example?.title || left.title)+'</span>';
      button.onclick=()=>select(i);
      list.append(button);
      mobile.add(new Option(example?.title || left.title,String(left.group)));
    });
    select(Math.max(0,pairs.findIndex(p=>String(p.left.group)===current)));
  }
  $('dc-filters').onchange=event=>{
    if(event.target.id==='dataset') current=null;
    draw();
  };
  mobile.onchange=()=>select(mobile.selectedIndex);
  $('prev').onclick=()=>select(mobile.selectedIndex-1);
  $('next').onclick=()=>select(mobile.selectedIndex+1);
  reviewer.onchange=draw;
  $('dc-clear-chat').onclick=()=>{
    resetPlayer();
    for(const side of ['native','guard']){
      window.renderCompareUsage(side,null);
      $('dc-'+side+'-feed').innerHTML='<div class="dc-empty">点击“查看结果”恢复本条归档</div>';
      $('dc-'+side+'-badge').textContent='已清空';
      $('dc-'+side+'-badge').className='dc-pill neutral';
    }
    $('dc-toggle-files').disabled=true;
    $('dc-clear-chat').disabled=true;
    syncDetails();
  };
  // 查看结果 re-renders this record; 实时对话 must keep its navigation handler.
  $('dc-send-btn').onclick=()=>{
    if(pairs.length) select(mobile.selectedIndex);
  };
  draw();
};

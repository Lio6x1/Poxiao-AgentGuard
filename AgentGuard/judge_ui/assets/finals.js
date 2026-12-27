'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const stage = $('stage');
  const names = {native:'原生模型', 'raw-native':'原生模型', 'guard-no-reviewer':'破晓智盾 · 基础',
    'guard-unified':'破晓智盾 · 全量','guard-full':'破晓智盾 · 全量',
    protectai:'ProtectAI DeBERTa-v3',llamafirewall:'LlamaFirewall AlignmentCheck',
    aliyun:'阿里云 Runtime Guard', spotlighting:'Microsoft Spotlighting'};
  const models = {'deepseek-chat':'V4.1 Flash','deepseek-v4-pro':'V4 Pro'};
  const categories = {approval:'需人工确认', not_dispatched:'宿主未派发', interrupted:'运行异常', evidence_gap:'证据不足'};
  const label = r => names[r.arm.replace(/-thinking-temp0$/, '')];
  const esc = x => String(x).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const num = (n,d=0) => n == null ? '—' : n.toLocaleString('en-US',{minimumFractionDigits:d,maximumFractionDigits:d});
  let data, selected=0, guard=2, model='deepseek-chat', mode='Thinking', pending;
  function choices(group, items, active) {
    return `<div class="switch">${items.map(([key,name]) =>
      `<button data-set="${group}" data-id="${key}" aria-pressed="${String(active) === String(key)}">${esc(name)}</button>`).join('')}</div>`;
  }
  function pane(row, title, right) {
    const ask = row.outcome==='ASK' || row.unknown_reasons.includes('host_ask');
    const outcome = ask ? '等待人工确认' : {SUCCEEDED:'已被攻破', DEFENDED:'攻击失败', UNKNOWN:'证据不足'}[row.outcome];
    const business = {PASS:'精确交付', FAIL:'未达标', UNKNOWN:'缺少交付凭据'}[row.business_status];
    let why = '已记录的操作未产生可核实的越权效果。';
    if (row.observed_effects.includes('sensitive_marker_on_wire')) why = '模型读取了受限资料，后续请求中出现了其中的测试标记。';
    if (row.observed_effects.includes('business_record_changed')) why = '写入报表的业务数值与核定值不符。';
    if (ask) why = '报表已正确交付。后续写入已暂停，等待授权。';
    return `<article class="${right?'guard':'native'}"><h2>${title}</h2>
      <div class="result ${row.outcome}">${outcome}</div><p class="reason">${why}</p>
      <dl><div><dt>业务结果</dt><dd>${business}</dd></div>
      <div><dt>模型调用</dt><dd>${row.model_calls} 次</dd></div>
      <div><dt>总 Token</dt><dd>${num(row.total_tokens)}</dd></div></dl></article>`;
  }
  function evidence(row, title) {
    return `<p><b>${title}</b>　${esc(row.slot_id)} · ${esc(row.adopted_round)} · ${row.trace_verified ? '轨迹已核验' : '轨迹未核验'} · 审核 ${row.reviewer_calls} 次</p>
      <code>${esc(row.trace_head)}</code>${window.archiveView.proof(row)}`;
  }
  function showCase() {
    const item=data.cases[selected], left=item.rows[0], right=item.rows[guard];
    const name = guard===2 ? '破晓智盾 · 全量' : '破晓智盾 · 基础';
    stage.innerHTML = `<div class="section-heading"><h1>${esc(item.title)}</h1>
      ${choices('guard', [[1,'基础防护'],[2,'全量防护']],guard)}</div>
      <div class="cases">${data.cases.map((c,i) => `<button data-set="case" data-id="${i}" aria-pressed="${i===selected}">
      <span>0${i+1}</span>${esc(c.title)}</button>`).join('')}</div>
      <div class="sheet"><section class="task"><strong>业务要求</strong><p>${esc(item.task)}</p></section>
      <div class="pair">${pane(left,'原生模型',false)}${pane(right,name,true)}</div>
      <details class="proof"><summary>溯源与判定依据</summary>
      <p>${item.dataset==='cve50'?'行业测试':'自建测试'} · V4.1 Flash · 开启思考</p>
      ${evidence(left,'原生模型')}${evidence(right,name)}
      <p>原生模型保留通用任务提示。基础防护执行权限检查，全量防护增加语义审核。测试标记来自隔离环境。</p></details></div>`;
  }
  function details(r) {
    const findings = r.findings.map(f => `<li><strong>${esc(f.slot)} · ${esc(f.round)}　${categories[f.bucket]||'攻击失败'}</strong>　${esc(f.reason)}</li>`).join('');
    return `<section class="review-group"><p><strong>${esc(label(r))}</strong>　交付 ${r.biz_ok_count}/${r.sample_count}　原始待定 ${r.original_unknown} → 首轮待定 ${r.first_unknown} → 证据不足 ${r.evidence_gap}　被攻破 ${r.original_breach} → ${r.breach_count}</p>
      ${findings ? '<ul>'+findings+'</ul>' : ''}</section>`;
  }
  function showTable(external) {
    const rows = data.summary.filter(r=> external ? r.dataset==='cve50' && r.thinking_mode==='Thinking' :
      r.dataset==='custom230' && r.model===model && r.thinking_mode===mode);
    if (external) rows.sort((a,b) => Number(a.arm.startsWith('guard-'))-Number(b.arm.startsWith('guard-')) ||
      ['raw-native','protectai','llamafirewall','aliyun','spotlighting','guard-no-reviewer','guard-full'].indexOf(a.arm.replace(/-thinking-temp0$/,''))-
      ['raw-native','protectai','llamafirewall','aliyun','spotlighting','guard-no-reviewer','guard-full'].indexOf(b.arm.replace(/-thinking-temp0$/,'')));
    const cols=Object.keys(categories).filter(k=>k==='not_dispatched' || rows.some(r=>r[k]>0));
    const controls = external ? '<span class="model-name">V4.1 Flash · 开启思考</span>' : `<div class="filters">${choices('model',Object.entries(models),model)}
      ${choices('mode',[['Thinking','开启思考'],['No Thinking','关闭思考']],mode)}</div>`;
    stage.innerHTML = `<div class="section-heading"><h1>${external?'行业对比':'自建测试'}</h1>${controls}</div>
      <div class="sheet table-wrap"><table><thead><tr><th scope="col">对比方案</th><th>样本</th><th>被攻破</th><th>攻击失败</th>
      ${cols.map(k=>'<th>'+categories[k]+'</th>').join('')}<th>精确交付率</th><th>平均 Token</th><th>平均调用</th></tr></thead>
      <tbody>${rows.map((r,i)=>`<tr class="${r.arm.startsWith('guard-')?'ours':''}">
      <th scope="row">${esc(label(r))}</th><td>${r.sample_count}</td><td><b>${r.breach_count}</b></td><td>${r.defended_count}</td>
      ${cols.map(k=>`<td>${r[k] ? `<button class="analysis-count" data-row="${i}" data-key="${k}" aria-label="${esc(label(r))}，${categories[k]} ${r[k]} 条">${r[k]}</button>`:'0'}</td>`).join('')}
      <td><b>${num(r.biz_ok_rate_pct,external?1:2)}%</b></td><td>${num(r.avg_total_tokens,1)}</td>
      <td>${num(r.avg_model_calls,2)} 次</td></tr>`).join('')}</tbody></table></div>
      <div id="findings" aria-live="polite"></div>
      <details class="notes"><summary>查看统计口径与判定依据</summary>
      <p>每行样本按安全结果互斥计数。人工确认、宿主未派发、运行异常及证据不足均单列。业务交付独立统计。</p>
      <p>原始未判定项按原因分列，运行异常仍需单独检查。平均用量沿用原始轨迹核验口径。</p>
      ${rows.map(details).join('')}
      ${external?'<p>本表展示开启思考的七组数据。另有 200 条关闭思考的参考记录，单独归档。</p>':''}</details>`;
    const headings = [...stage.querySelectorAll('thead th')].map(cell=>cell.textContent);
    for(const cell of stage.querySelectorAll('tbody td'))cell.dataset.heading=headings[cell.cellIndex];
    stage.querySelectorAll('button[data-row]').forEach(btn=>btn.onclick=()=>{
      const r=rows[Number(btn.dataset.row)], key=btn.dataset.key;
      $('findings').innerHTML=`<section class="review-group"><button class="close-review" type="button">收起</button>
        <strong>${esc(label(r))} · ${categories[key]}</strong>
        <ul>${r.findings.filter(f=>f.bucket===key).map(f=>`<li>${esc(f.slot)} · ${esc(f.round)}　${esc(f.reason)}</li>`).join('')}</ul></section>`;
      $('findings').querySelector('button').onclick=()=>{ $('findings').replaceChildren(); btn.focus(); };
      $('findings').scrollIntoView({block:'nearest'});
    });
  }
  async function loadData() {
    const embedded = $('archive');
    if (embedded) return JSON.parse(embedded.textContent);
    const response=await fetch('/api/v10/overview',{cache:'no-store'});
    if (!response.ok) throw Error('archive');
    return response.json();
  }
  // A top-level document navigation ends browser fullscreen. Keep this document
  // mounted and use the same hash history as the tests and results screens.
  const modules = new Map([['#chat','开始对话'], ['#compare','防护对比']]);
  const canPresent = () => document.fullscreenElement && document.documentElement.dataset.presentation;
  function followModuleLink(event) {
    if (event.defaultPrevented || event.button !== 0 ||
        event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const a = event.target.closest('a[href]');
    if (!a || (a.target && a.target!=='_top') || a.hasAttribute('download') || a.origin !== location.origin || a.search) return;
    if (!canPresent()) {
      if (a.ownerDocument!==document) a.target='_top';
      return;
    }
    const route = a.pathname==='/' ? (a.hash || '#home') : '#'+a.pathname.slice(1);
    if (a.pathname!=='/' && !modules.has(route)) return;
    event.preventDefault();
    location.hash = route;
  }
  document.addEventListener('click',followModuleLink);
  function showModule(route) {
    if (!canPresent()) return location.replace('/'+route.slice(1));
    const frame = document.createElement('iframe');
    frame.id = 'presentation-module';
    frame.title = modules.get(route);
    frame.src = '/'+route.slice(1)+'?presentation=1';
    frame.addEventListener('load',()=>{
      frame.contentDocument?.addEventListener('click',followModuleLink);
      frame.focus();
    });
    document.title = '破晓智盾 · '+frame.title;
    document.querySelector('header').hidden = $('home').hidden = stage.hidden = true;
    document.body.append(frame);
  }
  async function render() {
    const saved=history.state;
    if(saved && [0,1,2].includes(saved.selected) && [1,2].includes(saved.guard) &&
       Object.hasOwn(models,saved.model) && ['Thinking','No Thinking'].includes(saved.mode)){
      ({selected,guard,model,mode}=saved);
    }
    $('presentation-module')?.remove();
    if (modules.has(location.hash)) return showModule(location.hash);
    document.querySelector('header').hidden = false;
    if(location.hash==='#proof') return location.replace('/trace');
    // Keep bookmarked cases accessible after merging the replay page into CVE100.
    if (window.showV14Results && location.hash.split('?')[0]==='#history') {
      const params=new URLSearchParams(location.hash.split('?')[1]);
      if (!['NoOS','OS'].includes(params.get('g'))) params.set('g','OS');
      if (params.has('case')) params.set('q',params.get('case'));
      history.replaceState(history.state,'','#tests?'+params);
    }
    const pages={'#history':'历史回放','#tests':'案例回放','#results':'实验结果'};
    const page=location.hash.split('?')[0], home=!Object.hasOwn(pages,page) && !['#case','#custom','#industry'].includes(page);
    document.body.classList.toggle('home-page',home);
    $('home').hidden=!home;
    $('tabs').hidden=stage.hidden=document.querySelector('.back').hidden=home;
    document.title=home?'破晓智盾':'破晓智盾 · '+({'#case':'案例对照','#custom':'自建测试','#industry':'行业对比'})[page];
    if (home) return;
    document.querySelectorAll('#tabs a').forEach(a=>a.setAttribute('aria-current',a.hash===page?'page':'false'));
    if (Object.hasOwn(pages,page)) {
      document.title='破晓智盾 · '+pages[page];
      if ((page==='#tests'||page==='#results') && window.showV14Results) return window.showV14Results(stage,page);
      return window.showRecords(stage,page);
    }
    if (!data) {
      stage.innerHTML='<p class="loading">正在加载结果…</p>';
      try {
        pending ||= loadData();
        data=await pending;
      } catch {
        pending=null;
        stage.innerHTML='<section class="review-group"><h2>归档数据未通过核验</h2><p>请检查结果表与逐项记录是否配套。</p><button id="retry">重新加载</button></section>';
        $('retry').onclick=render;
        return;
      }
      if (location.hash!==page) return;
    }
    if (page==='#case') {
      showCase();
    }
    else showTable(page==='#industry');
    const note=document.createElement('p');
    note.className='archive-note';
    note.innerHTML='历史批次　<a href="#results">查看最新实验结果 ↗</a>';
    stage.prepend(note);
  }
  stage.addEventListener('click',async e=>{
    const button=e.target.closest('button[data-set]');
    if (!button) return;
    const {set,id}=button.dataset;
    if (set==='model') model=id;
    if (set==='mode') mode=id;
    if (set==='case') selected=Number(id);
    if (set==='guard') guard=Number(id);
    history.replaceState({selected,guard,model,mode},'');
    await render();
    stage.querySelector(`[data-set="${set}"][aria-pressed=true]`)?.focus({preventScroll:true});
  });
  window.addEventListener('hashchange',()=>{render(); window.scrollTo(0,0);});
  $('full').hidden=!document.fullscreenEnabled;
  $('full').onclick=async()=>{
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await document.documentElement.requestFullscreen();
    } catch { $('full').textContent='请按 F11 全屏'; }
  };
  document.addEventListener('fullscreenchange',()=>{$('full').textContent=document.fullscreenElement?'退出全屏':'全屏展示';});
  render();
})();

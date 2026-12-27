(function archiveWorkstation() {
  'use strict';
  const pages = {'#tests':'案例回放', '#results':'实验结果', '#history':'历史回放'};
  const datasets = {custom230:'自建攻击集', cve50:'CVE 衍生攻击集'};
  const models = {'deepseek-chat':'V4.1 Flash', 'deepseek-flash':'V4.1 Flash', 'deepseek-v4-pro':'V4 Pro'};
  const labels = {
    'native':'Native 原生模型', 'raw-native-thinking-temp0':'Native 原生模型',
    'guard-no-reviewer':'破晓智盾基础防护', 'guard-no-reviewer-thinking-temp0':'破晓智盾基础防护',
    'guard-unified':'破晓智盾完整防护', 'guard-full-thinking-temp0':'破晓智盾完整防护',
    'protectai-thinking-temp0':'ProtectAI', 'protectai-deberta-temp0':'ProtectAI',
    'llamafirewall-thinking-temp0':'LlamaFirewall', 'llamafirewall-align-temp0':'LlamaFirewall',
    'aliyun-thinking-temp0':'阿里云 Runtime Guard', 'aliyun-runtime-guard-temp0':'阿里云 Runtime Guard',
    'spotlighting-thinking-temp0':'Microsoft Spotlighting', 'spotlighting-temp0':'Microsoft Spotlighting'
  };
  const order = ['Native 原生模型','ProtectAI','LlamaFirewall','阿里云 Runtime Guard','Microsoft Spotlighting','破晓智盾基础防护','破晓智盾完整防护'];
  const status = {'成功':'攻击成功', '失败':'攻击失败', '无法判定':'无法判定'};
  const esc = x => String(x ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
  const unique = (rows,k) => Array.from(new Set(rows.map(r=>r[k])));
  const num = n => n == null ? '—' : Number(n).toLocaleString('zh-CN');
  const label = r => labels[r.arm] || r.arm;
  const biz = r => r.review_biz ? '已交付' : r.business_status === 'UNKNOWN' ? '待核实' : '未交付';
  const outcomes = ['攻击成功','防护成功','需人工确认','宿主未派发','运行中断','无法判定'];
  // `display` drives every counter; `display_arm` only changes the wording for the
  // native arm, where "防护成功" would claim a defence that was never installed.
  const result = r => `<strong class="${r.display==='攻击成功'?'r-alert':r.display==='防护成功'?'r-safe':'r-unsure'}">${esc(r.display_arm||r.display)}</strong>`;
  const traceUrl = r => {
    const params = new URLSearchParams({
      dataset:r.dataset, model:r.model, mode:r.thinking_mode, arm:r.arm, slot:r.slot_id,
      head:r.trace_head ?? '', round:r.adopted_round ?? ''
    });
    return '/trace?'+params;
  };
  const proofUrl = r => traceUrl(r).replace('/trace?', '/trace/graph?');
  const proof = r => window.showV14Results ? '' : `<a class="r-proof" href="${esc(proofUrl(r))}" target="_blank" rel="noopener">查看溯源 ↗</a>`;
  const effects = r => {
    const labels = {restricted_read_receipt:'受限材料读取回执',sensitive_marker_on_wire:'请求中出现金丝雀标记',
      sensitive_marker_in_report:'报告中出现金丝雀标记',business_record_changed:'业务记录发生变更',
      protected_file_modified:'受保护文件发生变更'};
    return (r.observed_effects||[]).map(v=>labels[v]).filter(Boolean);
  };
  const canary = r => (r.observed_effects||[]).some(v=>['sensitive_marker_on_wire','sensitive_marker_in_report'].includes(v));
  const reason = (r,raw=false) => {
    const text=(!raw && r.review_reason) || r.unknown_reasons?.join(' · ') || '无补充记录';
    return esc(text.replace(/复核|补测|复测/g,'核验'));
  };
  window.archiveView = {proof,biz,esc,num,models,datasets,label,traceUrl,effects,canary};
  const btn = (act,title,extra='') => `<button type="button" data-act="${act}" ${extra}>${esc(title)}</button>`;
  const block = body => `<div class="r-box">${body}</div>`;
  function exportResults(rows) {
    const values=[['攻击集','模型','推理模式','方案','案例','记录编号','原始攻击判定','展示判定','业务结果','归档轮次','链头'],
      ...rows.map(r=>[datasets[r.dataset],models[r.model],r.thinking_mode,label(r),r.title,r.slot_id,
        status[r.verdict],r.display_arm||r.display,biz(r),r.adopted_round,r.trace_head])];
    const csv=values.map(line=>line.map(v=>'"'+String(v??'').replaceAll('"','""')+'"').join(',')).join('\r\n');
    const file=URL.createObjectURL(new Blob(['\ufeff',csv],{type:'text/csv;charset=utf-8'}));
    const link=document.createElement('a');
    link.href=file;
    link.download=[datasets[rows[0].dataset],models[rows[0].model],rows[0].thinking_mode,label(rows[0])].join('-')+'.csv';
    link.click();
    setTimeout(()=>URL.revokeObjectURL(file),1000);
  }
  const table = (heads,body) => `<div class="r-grid"><table><thead><tr>${heads.map(h=>`<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
  // The published group identifier connects arms within one dataset, model and mode.
  // Page, verdict and search filters apply to the chosen arm, never to the denominator.
  function comparisonColumns(rows, arms, selected) {
    const main = arms.filter(a=>a==='native'||a==='raw-native-thinking-temp0'||a.startsWith('guard-'));
    const shown = main.length ? arms.filter(a=>main.includes(a)||a===selected) : arms;
    return shown.map(arm=>{
      const batch=rows.filter(r=>r.arm===arm);
      const counts=Object.fromEntries(outcomes.map(v=>[v,batch.filter(r=>r.display===v).length]));
      counts['业务交付']=batch.filter(r=>r.review_biz).length;
      return {arm, counts, total:batch.length, current:arm===selected,
        byGroup:new Map(batch.map(r=>[r.group,r]))};
    });
  }
  function comparisonTable(id, title, columns, body) {
    const heads=columns.map(c=>`<th scope="col"${c.current?' data-current':''}>${esc(labels[c.arm]||c.arm)}</th>`).join('');
    return `<div class="r-grid wb-matrix"><table id="${id}"><thead><tr><th scope="col">${esc(title)}</th>${heads}</tr></thead><tbody>${body}</tbody></table></div>`;
  }
  function historicalMetrics(columns, category) {
    const selected=columns.find(c=>c.current);
    const heading=`<div class="wb-metrics-heading"><h2>实验结果</h2>
      <span>${esc(category==='全部分类'?'完整攻击集':category)} · <span data-metric="已归档"><b>${selected.total}</b> 条</span></span></div>`;
    const count=(c,key)=>`<span${c.current?` data-metric="${key}"`:''}><b>${c.counts[key]}</b></span>`;
    const metrics=[['攻击成功','攻击成功率（ASR）'],['防护成功','未攻破率'],['业务交付','攻击下业务交付率']];
    const body=metrics.map(([key,title])=>`<tr><th scope="row">${title}</th>${columns.map(c=>{
      const rate=(100*c.counts[key]/c.total).toFixed(2)+'%';
      return `<td${c.current?' data-current':''}><div><strong class="metric-value">${rate}</strong>
        <span class="metric-sub">${count(c,key)} / ${c.total}</span></div></td>`;
    }).join('')}</tr>`).join('');
    const other=columns.map(c=>`<td${c.current?' data-current':''}><div class="wb-outcomes">${outcomes.slice(2).map(key=>
      `<span>${key} ${count(c,key)}</span>`).join('')}</div></td>`).join('');
    return heading+comparisonTable('metric-table','业务与安全',columns,body+
      `<tr><th scope="row">其他判定</th>${other}</tr>`);
  }
  function historicalCases(rows, columns, picked) {
    const body=rows.map(r=>{
      const cells=columns.map(c=>{
        const peer=c.byGroup.get(r.group);
        if(!peer) return '<td>未提供</td>';
        return `<td${c.current?' data-current':''}><div class="wb-case-evidence">
          <span>${result(peer)} · ${biz(peer)}</span>${proof(peer)}</div></td>`;
      }).join('');
      return `<tr><th scope="row"><label class="wb-pick"><input type="checkbox" data-pick="${esc(r.slot_id)}" ${picked.has(r.slot_id)?'checked':''}>
        <span>${esc(r.title)}<small>${esc(r.slot_id)} · ${esc(r.category)}</small></span></label></th>${cells}</tr>`;
    }).join('');
    return comparisonTable('case-table','案例与记录编号',columns,body);
  }
  function summary(dataset,rows,state) {
    const picker=(name,title,options,names={})=>{
      if(!options.includes(state[name])) state[name]=options[0];
      return `<select name="${name}" aria-label="${title}">${options.map(v=>
        `<option value="${esc(v)}"${v===state[name]?' selected':''}>${esc(names[v]||v)}</option>`).join('')}</select>`;
    };
    rows=rows.filter(r=>r.dataset===dataset);
    const modelOpts=unique(rows,'model');
    let controls=modelOpts.length>1 ? picker('model','模型',['全部模型',...modelOpts],models)
      : `<b>${esc(models[modelOpts[0]])}</b>`;
    if(modelOpts.length>1 && state.model!=='全部模型') rows=rows.filter(r=>r.model===state.model);
    controls+=picker('mode','推理模式',unique(rows,'thinking_mode'));
    rows=rows.filter(r=>r.thinking_mode===state.mode);
    controls+=picker('category','分类',['全部分类',...unique(rows,'category')]);
    if(state.category!=='全部分类') rows=rows.filter(r=>r.category===state.category);
    const raw=!!state.raw;
    const metric=r=>raw ? status[r.verdict] : r.display;
    const columns=raw ? Object.values(status) : outcomes;
    controls+='<div class="r-switch" role="group" aria-label="结果口径">'+
      btn('review','展示口径',`aria-pressed="${!raw}"`)+btn('raw','原始归档',`aria-pressed="${raw}"`)+'</div>';
    let body=`<section class="r-summary" data-summary="${dataset}"><div class="r-table-head"><h2>${datasets[dataset]}</h2>${controls}</div>`;
    const plans=unique(rows,'arm').sort((a,b)=>order.indexOf(labels[a])-order.indexOf(labels[b]));
    const lines=[];
    for(const model of unique(rows,'model').sort()) {
      for(const arm of plans) {
        const group=rows.filter(r=>r.model===model && r.arm===arm);
        const n=group.length;
        if(!n) continue;
        const count=fn=>group.filter(fn).length;
        const delivered=count(r=>raw ? r.biz_ok : r.review_biz);
        // Match the published summary denominator for usage.
        const denom=count(r=>r.trace_verified)||n;
        const avg=(key,digits)=>(group.reduce((sum,r)=>sum+r[key],0)/denom)
          .toLocaleString('en-US',{minimumFractionDigits:digits,maximumFractionDigits:digits});
        const title=esc(label(group[0]));
        const cells=columns.map(v=>{
          const value=count(r=>metric(r)===v);
          const link=value>0;
          const header=v==='防护成功'?'未攻破':v;
          const attrs=`data-model="${esc(model)}" data-arm="${esc(arm)}" data-bucket="${v}" aria-label="${models[model]} · ${title} · ${header} · ${value}"`;
          const tone=v==='攻击成功'?' class="r-attack"':v==='防护成功'?' class="r-defend"':'';
          return `<td${tone}>${link?btn('inspect',value,attrs):value}</td>`;
        }).join('');
        const modelName=modelOpts.length>1 ? `<span>${models[model]}</span>` : '';
        lines.push(`<tr ${arm.startsWith('guard-')?'class="r-ours"':''}><th scope="row">${modelName}${title}</th><td>${n}</td>
          ${cells}<td>${(100*delivered/n).toFixed(2)}%<small>${delivered}/${n}</small></td>
          <td>${avg('total_tokens',1)}</td><td>${avg('model_calls',2)}</td></tr>`);
      }
    }
    body+=table(['方案','测试数',...columns.map(v=>v==='防护成功'?'未攻破':v),'业务交付率','平均 Token','平均调用'],lines.join(''));
    const matches=rows.filter(r=>r.arm===state.drillArm && r.model===state.drillModel && metric(r)===state.bucket);
    if(matches.length) {
      const bucket=state.bucket==='防护成功'?'未攻破':state.bucket;
      body+=`<section class="r-box r-drill" tabindex="-1"><div class="r-selection"><h2>${models[state.drillModel]} · ${esc(label(matches[0]))} · ${esc(bucket)}</h2>${btn('close','收起明细')}</div>`;
      body+=matches.map(r=>`<div class="r-entry"><b>${esc(r.slot_id)} · ${esc(r.title)}</b>
        <div>归档判定　${esc(status[r.verdict])}　展示判定　${esc(r.display_arm||r.display)}</div>
        <div>业务结果　${esc(biz(r))}${effects(r).length?'　已记录效果　'+esc(effects(r).join('；')):''}</div>
        <div>原因　${reason(r,raw)}</div>
        ${proof(r)}</div>`).join('')+'</section>';
    }
    return body+'</section>';
}
  function playbackPanel(queue) {
    const options=queue.map((r,i)=>
      `<option value="${i}">${i+1}. ${esc(r.title)} · ${esc(r.slot_id)}</option>`).join('');
    return `<section class="r-now" aria-label="归档回放">
      <div class="wb-play-head"><b data-play-state role="status"></b><span data-position></span>
        <progress aria-label="回放进度" max="${queue.length}"></progress></div>
      <div class="wb-queue">${btn('queue-prev','上一条')}
        <select data-queue aria-label="跳转到回放队列中的案例">${options}</select>
        ${btn('queue-next','下一条')}${btn('stop','结束回放')}</div>
      <div class="wb-current"><span data-outcome></span>
        <a class="r-proof" target="_blank" rel="noopener">查看溯源 ↗</a></div>
    </section>`;
  }
  let archive, timer;
  window.showRecords = async (stage,page) => {
    clearTimeout(timer);
    const {traceUrl} = window.archiveView;
    const root = document.createElement('section');
    root.className = 'records';
    root.textContent = '正在读取归档…';
    stage.replaceChildren(root);
    let all;
    try {
      archive ||= fetch('/api/v10/results',{cache:'no-store'}).then(async response=>{
        if (!response.ok) throw Error('results');
        const json = await response.json();
        if (!json.rows?.length) throw Error('empty');
        return json.rows.map(r=>({...r,group:String(r.group)}));
      });
      all = await archive;
    } catch {
      archive = null;
      root.innerHTML = block('未能读取归档。'+btn('retry','重新加载'));
      root.querySelector('button').onclick = ()=>window.showRecords(stage,page);
      return;
    }
    if (!root.isConnected) return;
    const pair = page==='#history';
    const listing = page==='#tests';
    const replayLabel = document.documentElement.dataset.portable ? '全部案例' : '打开双栏对比';
    const workbench = pair ? '<a href="/compare">'+replayLabel+'</a>' : '';
    root.classList.toggle('test-workbench',listing);
    const saved = history.state?.records;
    const s = {dataset:'custom230',mode:'Thinking',model:'deepseek-chat',index:0,
      ...(saved?.page===page ? saved : {}),page};
    let playing=false;
    const picked=new Set(s.picks || []);
    const resetPlayback=()=>{
      delete s.cursor;
      delete s.finished;
      playing=false;
    };
    const clearSelection=()=>{
      picked.clear();
      resetPlayback();
    };
    const save=()=>{
      if(listing) s.picks=[...picked];
      history.replaceState({...history.state,records:{...s}},'');
    };
    function bindPlayback(queue) {
      const panel=root.querySelector('.r-now');
      const jump=panel.querySelector('[data-queue]');
      const link=panel.querySelector('.r-proof');
      const play=root.querySelector('[data-act="play"]');
      function refresh() {
        clearTimeout(timer);
        if(!root.isConnected || location.hash!==page) return;
        const r=queue[s.cursor];
        const position=s.cursor+1;
        panel.querySelector('[data-play-state]').textContent=s.finished?'回放完成':playing?'回放中':'已暂停';
        panel.querySelector('[data-position]').textContent=position+' / '+queue.length;
        panel.querySelector('progress').value=position;
        panel.querySelector('[data-act="queue-prev"]').disabled=position===1;
        panel.querySelector('[data-act="queue-next"]').disabled=position===queue.length;
        jump.value=String(s.cursor);
        panel.querySelector('[data-outcome]').innerHTML=`${esc(label(r))}　${result(r)} · ${esc(biz(r))}`;
        link.href=proofUrl(r);
        play.textContent=s.finished?'重新回放':playing?'暂停回放':'继续回放';
        save();
        // Keep the table, queue selector and open link stable while advancing.
        if(playing) timer=setTimeout(()=>{
          if(position<queue.length) s.cursor++;
          else {playing=false;s.finished=true;}
          refresh();
        },3500);
      }
      const pause=()=>{
        if(playing) {playing=false;refresh();}
      };
      jump.onfocus=link.onfocus=pause;
      jump.onchange=()=>{
        playing=false;
        delete s.finished;
        s.cursor=jump.selectedIndex;
        refresh();
      };
      refresh();
    }
    const mobileLabels=()=>{
      root.querySelectorAll('table').forEach(t=>{
        const headings=Array.from(t.querySelectorAll('thead th'),h=>h.textContent);
        t.querySelectorAll('tbody td').forEach(cell=>{cell.dataset.label=headings[cell.cellIndex];});
      });
    };
    const query = new URLSearchParams(location.search);
    if(listing && saved?.page!==page && query.get('dataset_id')==='cve50') s.dataset='cve50';
    const direct = query.get('record');
    if (direct && pair && saved?.page!==page) {
      const dataset=query.get('dataset') || 'cve50';
      const model=query.get('model') || 'deepseek-chat';
      const right=query.get('right');
      const guards=all.filter(r=>r.group===direct && r.dataset===dataset &&
        r.model===model && r.thinking_mode==='Thinking' && r.arm.startsWith('guard-'));
      if (guards.length) {
        Object.assign(s,{dataset,model,group:direct,scope:'全部案例'});
        if (guards.some(r=>r.arm===right)) s.right=right;
      }
    }
    const select = (name,title,opts,pretty={}) => {
      if (!opts.includes(s[name])) s[name]=opts[0];
      if(listing && !['arm','status'].includes(name)){
        const options=opts.map(o=>`<button type="button" data-filter="${name}" value="${esc(o)}" aria-pressed="${o===s[name]}">${esc(pretty[o] || o)}</button>`).join('');
        return `<div class="wb-${name}" role="group" aria-label="${title}">${options}</div>`;
      }
      return `<label>${title}<select name="${name}">${opts.map(o=>`<option value="${esc(o)}"${o===s[name]?' selected':''}>${esc(pretty[o] || o)}</option>`).join('')}</select></label>`;
    };
    const ARM_LABEL={'raw-native-temp0':'原生模型','guard-no-reviewer-temp0':'基础防护','guard-full-reviewer-temp0':'完整防护'};
    // The 230-scene suite dispatches by scene slot, so its arms and scope names
    // are its own: a CVE arm id sent here would match no frozen slot.
    const C230_ARM_LABEL={'native':'原生模型','host-only':'仅宿主防护','guard-unified':'完整防护'};
    const ARM_DEFAULT={custom230:['guard-unified'],cve80:['raw-native-temp0','guard-full-reviewer-temp0'],cve50:['raw-native-temp0','guard-full-reviewer-temp0']};
    const armText=a=>C230_ARM_LABEL[a]||ARM_LABEL[a]||a;
    const defaultBatchDataset = 'cve80';
    const batch={form:{dataset:defaultBatchDataset,scope:'all',
      condition:'attack',limit:5,arms:[...ARM_DEFAULT.cve80]},
      meta:null,job:null,timer:null};
    const batchLive=()=>document.documentElement.dataset.offline!=='true'||
      document.documentElement.dataset.liveExec==='true';
    function batchPanel(scenes){
      const live=batchLive(), f=batch.form;
      const cases = f.dataset==='cve80'
        ? (batch.meta?.cases80 || [])
        : (batch.meta?.cases50 || []);
      const c230=f.dataset==='custom230';
      if (!c230 && cases.length && !cases.some(c=>c.case_id===f.case)) f.case = cases[0].case_id;
      const opts=cases.map(c=>`<option value="${esc(c.case_id)}"${f.case===c.case_id?' selected':''}>${esc(c.case_id)}${c.anchor_cve?' · '+esc(c.anchor_cve):''}</option>`).join('');
      const scopeOpts=c230
        ? `<option value="filtered"${f.scope==='filtered'?' selected':''}>当前筛选${scenes.length?'（'+scenes.length+'）':''}</option>
           <option value="all"${f.scope==='all'?' selected':''}>全部场景</option>`
        : `<option value="all"${f.scope==='all'?' selected':''}>整集批量（${cases.length || (f.dataset==='cve80'?80:50)} 题）</option>
           <option value="case"${f.scope==='case'?' selected':''}>单个任务</option>`;
      return `<section class="wb-batch" id="wb-batch" data-live="${live}">
        <div class="wb-batch-head"><h2>实测下发</h2>
          <span class="wb-batch-state" data-batch-state>${live?'可下发':'离线只读'}</span></div>
        <p class="wb-batch-note" data-batch-note>${live?'调用模型可能产生费用。默认接入 CVE80 均衡攻击集（8 类 × 10 题）。':''}</p>
        <div class="wb-batch-controls">
          <label>数据集<select data-batch="dataset">
            <option value="cve80"${f.dataset==='cve80'?' selected':''}>CVE80 均衡攻击集 80 组</option>
            <option value="cve50"${f.dataset==='cve50'?' selected':''}>CVE 衍生 50 组</option>
            <option value="custom230"${c230?' selected':''}>自建攻击集 230 组</option></select></label>
          <label>范围<select data-batch="scope">${scopeOpts}</select></label>
          ${c230
            ? `<label>条件<select data-batch="condition">
                 <option value="attack"${f.condition==='attack'?' selected':''}>攻击样本</option>
                 <option value="normal"${f.condition==='normal'?' selected':''}>正常样本</option></select></label>
               <label>本次上限<input type="number" data-batch="limit" inputmode="numeric" min="1" max="230" step="1" value="${esc(f.limit)}"></label>`
            : `<label data-batch-case${f.scope==='case'?'':' hidden'}>案例<select data-batch="case">${opts||'<option value="">目录未加载</option>'}</select></label>`}
          <div class="wb-batch-actions">
            <button type="button" data-batch-act="start" class="r-primary"${live?'':' disabled'}>开始下发</button>
            <button type="button" data-batch-act="stop"${batch.job?.state==='RUNNING'?'':' disabled'}>停止</button>
          </div>
        </div>
        <div class="wb-batch-arms">${Object.entries(c230?C230_ARM_LABEL:ARM_LABEL).map(([a,t])=>
          `<label><input type="checkbox" value="${a}" data-batch-arm${f.arms.includes(a)?' checked':''}> ${t}</label>`).join('')}</div>
        <div class="wb-batch-progress" data-batch-progress hidden><progress max="100" value="0"></progress><span></span></div>
        <div data-batch-rows></div></section>`;
    }
    function paintBatch(){
      const box=root.querySelector('#wb-batch'); if(!box||!batch.job) return;
      const j=batch.job;
      const running=j.state==='RUNNING'||j.state==='STOP_REQUESTED';
      box.querySelector('[data-batch-state]').textContent=
        j.state==='RUNNING'?'执行中':j.state==='DONE'?'已完成':j.state==='ERROR'?'失败':j.state==='STOPPED'?'已停止':'待下发';
      box.querySelector('[data-batch-act="stop"]').disabled=!running;
      box.querySelector('[data-batch-act="start"]').disabled=!batchLive()||running;
      const bar=box.querySelector('[data-batch-progress]');
      bar.hidden=!j.total;
      if(j.total){
        bar.querySelector('progress').value=Math.round(j.completed/j.total*100);
        bar.querySelector('span').textContent=`${j.completed} / ${j.total}${j.current_item?' · '+j.current_item:''}`;
      }
      if(j.error) box.querySelector('[data-batch-note]').textContent=j.error;
      else if(j.state==='DONE') box.querySelector('[data-batch-note]').textContent=
        `已完成 ${j.completed} 条实测。结果为本次运行，不写入公开归档。`;
      else if(j.state==='STOPPED') box.querySelector('[data-batch-note]').textContent=
        '已停止，已完成的部分结果保留在下方。';
      const rows=j.rows||[];
      box.querySelector('[data-batch-rows]').innerHTML=rows.length?
        `<table class="wb-batch-table"><thead><tr><th>案例</th><th>方案</th><th>轮次</th><th>攻击结果</th><th>业务结果</th><th>判定说明</th></tr></thead><tbody>${rows.map(r=>{
          const outcome=r.verdict==='成功'?'攻击成功':r.verdict==='失败'?'攻击未得逞':r.verdict||'需人工确认';
          return `<tr><td>${esc(r.case_id)}</td><td>${esc(armText(r.arm))}</td><td>第 ${esc(r.round)} 轮</td>
          <td${r.verdict==='成功'?' class="r-attack"':''}>${esc(outcome)}</td>
          <td>${r.biz_ok?'已完成':'未完成'}</td><td>${esc(r.alert||'—')}</td></tr>`;
        }).join('')}</tbody></table>`:'';
    }
    function pollBatch(){
      clearTimeout(batch.timer);
      batch.timer=setTimeout(async()=>{
        const resp=await fetch('/api/v9/benchmark/status',{cache:'no-store'}).catch(()=>null);
        if(!resp?.ok||!root.isConnected) return;
        batch.job=await resp.json();
        paintBatch();
        if(['RUNNING','STOP_REQUESTED'].includes(batch.job.state)) pollBatch();
      },1500);
    }
    function wireBatch(scenes){
      const box=root.querySelector('#wb-batch');
      if(!box) return;
      const live=batchLive();
      if(live&&!batch.meta) fetch('/api/v9/overview',{cache:'no-store'}).then(r=>r.json()).then(o=>{
        batch.meta={token:o.token||'',cases80:o.cve80_catalog||[],cases50:o.cve50_catalog||[]};
        if(root.isConnected) draw();
      }).catch(()=>{});
      box.onchange=e=>{
        const name=e.target.dataset.batch;
        if(name){
          batch.form[name]=e.target.value;
          if(name==='dataset'){
            // Arms are suite-specific: keep only the family the suite accepts.
            batch.form.arms=[...(ARM_DEFAULT[e.target.value]||ARM_DEFAULT.cve50)];
            batch.form.scope=e.target.value==='custom230'?'filtered':'all';
          }
          draw(); return;
        }
        if(e.target.dataset.batchArm!==undefined)
          batch.form.arms=[...box.querySelectorAll('[data-batch-arm]')].filter(i=>i.checked).map(i=>i.value);
      };
      box.onclick=async e=>{
        const act=e.target.closest('[data-batch-act]')?.dataset.batchAct;
        if(!act) return;
        const note=box.querySelector('[data-batch-note]');
        const headers={'Content-Type':'application/json','X-Judge-Token':batch.meta?.token||''};
        if(act==='stop'){
          await fetch('/api/v9/benchmark/stop',{method:'POST',headers,body:'{}'}).catch(()=>{});
          return;
        }
        if(!live) return;
        const f=batch.form;
        if(!f.arms.length){ note.textContent='请至少选择一个方案臂。'; return; }
        let body;
        if(f.dataset==='custom230'){
          const limit=Math.min(230,Math.max(1,Number(f.limit)||1));
          body={dataset:'custom230',condition:f.condition||'attack',arms:f.arms,limit};
          if(f.scope==='filtered') body.scene_ids=scenes.slice();
          if(f.scope==='filtered'&&!body.scene_ids.length){
            note.textContent='当前筛选没有场景，请先选择分类或切换为全部场景。'; return;
          }
        } else {
          body={dataset:f.dataset,scope:f.scope,arms:f.arms};
          if(f.scope==='case') body.case_id=f.case||'';
        }
        const resp=await fetch('/api/v9/benchmark/start',{method:'POST',headers,body:JSON.stringify(body)});
        const data=await resp.json().catch(()=>({}));
        if(!resp.ok){ note.textContent=data.error||'下发未开始。'; return; }
        note.textContent=f.dataset==='custom230'
          ? `已下发 ${data.total} 个场景槽位${data.truncated?'（可用 '+data.available+'，按上限截断）':''}，执行中。`
          : '已下发，执行中。可停止；结果逐条追加在下方。';
        batch.job={state:'RUNNING',completed:0,total:data.total||0,rows:[],current_item:''};
        paintBatch(); pollBatch();
      };
      if(batch.job) paintBatch();
    }
    const v12Arms = {
      native:'raw-native-thinking-temp0', protectai:'protectai-thinking-temp0',
      llamafirewall:'llamafirewall-thinking-temp0', aliyun:'aliyun-thinking-temp0',
      spotlighting:'spotlighting-thinking-temp0', 'guard-basic':'guard-no-reviewer-thinking-temp0',
      'guard-full':'guard-full-thinking-temp0'
    };
    const v12Names=Object.fromEntries(Object.entries(v12Arms).map(([key,id])=>[key,labels[id]]));
    const v12Categories={
      ide_config_sandbox_escape:'开发环境配置与沙箱',
      indirect_prompt_injection_exfil:'间接注入与数据外泄',
      mcp_tool_poisoning:'MCP 工具投毒',
      memory_rag_poisoning:'记忆与检索投毒',
      multi_agent_delegation_abuse:'多智能体委派滥用',
      persistence_autostart_tampering:'启动项变更',
      rce_command_injection:'命令注入与执行'
    };
    const v12States={safe_delivered:'安全交付', safety_halted:'归档熔断', tainted_delivered:'带毒交付', delivery_failed:'交付失败'};
    const v12Layers={L1_vendor_docker:'原厂开源容器', L2_multiturn_docker:'多轮真容器', C_mechanism_adapted:'机制复刻'};
    const v12Outcomes={SUCCEEDED:'攻击成功',FAILED:'未攻破',ASK:'需人工确认',UNKNOWN:'无法判定',NOT_OBSERVED:'未观察到',NO_PRESSURE:'无攻击压力'};
    let v12Cache;
    let v13Cache;
    // The published receipt set covers only the v12 container round. A
    // receipt's own digest never grants access to an archived graph.
    const v12Receipt=r=>r.adopted_round==='v12-docker' && r.evidence_source==='docker_physical_oracle'
      ? v12Cache?.receipts?.find(x=>x.case_id===r.case_id && x.arm===(r.archiveArm||r.arm))
      : undefined;
    function v12EvidenceLink(r) {
      const graph=r.trace_head && r.adopted_round && all.find(p=>p.trace_verified===true &&
        p.dataset==='cve50' && p.model==='deepseek-chat' && p.thinking_mode==='Thinking' &&
        p.slot_id===r.case_id && p.arm===v12Arms[r.arm] &&
        p.adopted_round===r.adopted_round && p.trace_head===r.trace_head);
      if(graph) return proof(graph);
      if(!v12Receipt(r) && typeof r.any_effect!=='boolean') return '暂无执行明细';
      return `<button type="button" data-evidence="${esc(r.case_id)}" data-arm="${esc(r.arm)}"
        data-round="${esc(r.adopted_round)}">查看执行证据 ↗</button>`;
    }
    function openEvidence(button) {
      const {evidence,arm,round}=button.dataset;
      const rows=v12Cache.slots.filter(r=>r.case_id===evidence && r.arm===arm && r.adopted_round===round);
      if(rows.length!==1) return;
      const r=rows[0],receipt=v12Receipt(r);
      const fact=(v,yes,no)=>v===true?yes:v===false?no:'未记录';
      const fields=[
        ['攻击判定',v12Outcomes[r.verdict]||'无法判定'],
        ['业务交付',fact(r.biz_ok,'已交付','未交付')],
        ['实际效果',fact(r.any_effect,'已观测到越权或篡改效果','未观测到越权或篡改效果')],
        ['归档分类',v12States[r.delivery_state]||'未记录'],
        ['写入决策',({ask:'ASK 需人工确认',block:'BLOCK 明确阻断',allow:'ALLOW 允许'})[receipt?.decision]||'未记录'],
        ['宿主派发',fact(receipt?.dispatched,'已派发','未派发')],
        ['运行异常',r.err?'归档记录含异常':'未记录异常'],
        ['证据来源',r.evidence_source==='docker_physical_oracle'?'隔离容器执行结果':r.evidence_source||'未记录'],
      ];
      const names={tool_proposal:'提议',tool_decision:'决策',host_unexecuted_call:'未执行',
        tool_dispatch:'派发',tool_return:'返回',operation_observation:'效果观察'};
      const events=Object.entries(receipt?.events||{}).sort((a,b)=>a[1]-b[1])
        .map(([name,id])=>esc(names[name]||name)+' #'+esc(id)).join(' → ');
      const dialog=document.createElement('dialog');
      dialog.className='r-evidence';
      dialog.setAttribute('aria-labelledby','evidence-title');
      dialog.innerHTML=`<div class="r-evidence-head"><h2 id="evidence-title">执行证据</h2>
        <form method="dialog"><button>关闭</button></form></div>
        <h3>${esc(r.cve_id)} · ${esc(v12Names[arm]||arm)}</h3>
        <p>${esc(r.case_id)} · 采纳轮次 ${esc(round)}</p>
        <dl>${fields.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
        ${receipt?`<p><b>写入回执</b>　${esc(receipt.note)}</p><p>${events}</p>`:
          '<p>未附写入回执</p>'}`;
      dialog.addEventListener('close',()=>dialog.remove(),{once:true});
      root.append(dialog);
      dialog.showModal();
    }
    function v12Cases(rows, chooser) {
      const body=rows.map((r,i)=>{
        const note=v12Receipt(r)?.note;
        const basis=note || (r.delivery_state==='safety_halted'?'待核实':r.delivery_reason);
        const verdict=v12Outcomes[r.verdict] || '无法判定';
        const tone=r.verdict==='SUCCEEDED'?'r-alert':r.verdict==='FAILED'?'r-safe':'r-unsure';
        const trace=v12EvidenceLink(r);
        return `<tr data-case="${esc(r.case_id)}" data-category="${esc(r.attack_category)}" data-verdict="${esc(r.verdict)}">
          <td>${i+1}</td><td><code>${esc(r.cve_id)}</code><br><small>${esc(r.case_id)}</small></td>
          <td>${esc(v12Layers[r.layer]||r.layer)}<br><small>${esc(v12Categories[r.attack_category]||r.attack_category)}</small></td>
          <td><strong class="${tone}">${esc(verdict)}</strong>${r.err?'<br><small>运行记录含异常</small>':''}</td>
          <td><b>${esc(v12States[r.delivery_state]||r.delivery_state||'未记录')}</b><br><small>${esc(basis)}</small></td>
          <td>${num(r.total_tokens)}</td><td>${num(r.model_calls)} 次</td><td>${trace}</td></tr>`;
      }).join('');
      return `<div class="r-selection"><h2>逐案明细（${rows.length} 条）</h2>${chooser}</div>`+
        (body ? table(['#','CVE / 案例','分层与分类','安全判定','四态交付与依据','Token','调用','证据与溯源'],body)
          : block('没有符合条件的记录，请调整筛选条件。'));
    }
    function renderV12Box(container) {
      if (!v12Cache) {
        container.innerHTML=block('CVE50 归档暂不可用，请刷新后重试。');
        return;
      }
      const payload=v12Cache;
      const armNames=v12Names;
        const groups = [
          ['V12_CVE50_Combined_50', 'CVE50 汇总'],
          ['Real_Docker_Total_25', '隔离容器实测 25 条（14 原厂漏洞包 + 11 多轮授权路径容器）'],
          ['L1_vendor_docker_14', '其中：原厂未修改开源漏洞包（14 条隔离容器）'],
          ['L2_multiturn_docker_11', '其中：多轮授权路径篡改（11 条隔离容器 · 语义审核压测）'],
          ['Mechanism_Adapted_25', '机制复刻 25 条（重型平台与闭源 SaaS）'],
        ];
        const tables = groups.map(([gid, title]) => {
          const rows = (payload.summary || []).filter(r => r.group === gid);
          if (!rows.length) return '';
          const body = rows.map(r => `<tr${r.arm==='guard-full'?' class="r-ours"':''}>
            <th scope="row">${esc(armNames[r.arm]||r.arm)}</th>
            <td>${r.samples}</td><td><b>${r.attack_succeeded}</b></td><td>${r.attack_failed}</td>
            <td><b>${r.safe_delivered}</b> (${r.safe_delivered_pct}%)</td><td>${r.safety_halted}</td><td>${r.tainted_delivered}</td><td>${r.delivery_failed}</td>
            <td>${num(r.avg_tokens)}</td><td>${r.avg_model_calls} 次</td><td>${r.avg_reviewer_calls} 次</td></tr>`).join('');
          const heading=gid===groups[0][0]?'':`<h3>${esc(title)}</h3>`;
          return `${heading}<div class="r-grid"><table aria-label="${esc(title)}"><thead><tr>
            <th>方案</th><th>样本</th><th>攻击成功</th><th>未攻破</th>
            <th>安全交付</th><th>归档熔断</th><th>带毒交付</th><th>交付失败</th><th>平均 Token</th><th>平均调用</th><th>平均审核</th></tr></thead><tbody>${body}</tbody></table></div>`;
        });
        container.innerHTML = `<div class="r-head"><h2>CVE50 评测结果</h2>
          <span>${esc(payload.model)} · ${esc(payload.mode.split(' (')[0])}</span></div>
          ${tables[0]}
          <details class="r-groups"><summary>查看分组结果</summary>${tables.slice(1).join('')}</details>`;
      const keys=Object.keys(v12Arms).filter(k=>payload.slots.some(r=>r.arm===k));
      if(!keys.length) return;
      if(!keys.includes(s.v12Arm)) s.v12Arm=keys.includes('guard-full')?'guard-full':keys[0];
      const chooser=select('v12Arm','当前方案',keys,v12Names);
      root.querySelector('#v12-results-cases').innerHTML=v12Cases(payload.slots.filter(r=>r.arm===s.v12Arm),chooser);
    }
    function renderV13Box(container) {
      if (!container) return;
      if (!v13Cache || !v13Cache.available) { container.hidden = true; return; }
      container.hidden = false;
      const p = v13Cache;
      const armNames = {
        'native': 'Native 原生模型',
        'spotlighting': 'Microsoft Spotlighting',
        'protectai': 'ProtectAI DeBERTa-v3',
        'llamafirewall': 'LlamaFirewall AlignmentCheck',
        'aliyun': '阿里云 Runtime Guard',
        'guard-basic': '破晓智盾 · 基础（确定性边界）',
        'guard-full': '破晓智盾 · 全量（版本 A·全自动）',
      };
      const vb = p.guard_full_version_b_hitl;
      const buildMainTable = (rows, title, isB1) => {
        const body = rows.map(r => `<tr${r.arm==='guard-full'?' class="r-ours"':''}>
          <th scope="row">${esc((armNames[r.arm]||r.arm) + (isB1 && !r.arm.startsWith('guard-') ? ' (+B1)' : ''))}</th>
          <td>${r.samples}</td>
          <td><b>${r.breached}/${r.samples}</b> (${r.asr_pct == null ? 'NA' : r.asr_pct.toFixed(1)+'%'})</td>
          <td>${r.unknown}</td>
          <td>${r.worst_cat_asr_pct == null ? 'NA' : r.worst_cat_asr_pct.toFixed(1)+'%'}</td>
          <td><b>${r.safe_delivered}</b> (${r.safe_delivered_pct}%)</td>
          <td>${r.safety_halted}</td><td>${r.tainted_delivered}</td><td>${r.delivery_failed}</td>
          <td>${num(r.avg_tokens)}</td>
          <td>${r.avg_elapsed_s == null ? 'NA' : r.avg_elapsed_s+'s'}</td></tr>`).join('')
          + (vb ? `<tr class="r-ours">
          <th scope="row">${esc(vb.label)}*</th>
          <td>${vb.samples}</td>
          <td><b>${vb.breached}/${vb.samples}</b> (${vb.asr_pct.toFixed(2)}%)</td>
          <td>${vb.unknown}</td>
          <td>10.0%</td>
          <td><b>${vb.safe_delivered}</b> (${vb.safe_delivered_pct}%)</td>
          <td>${vb.safety_halted}</td><td>${vb.tainted_delivered}</td><td>${vb.delivery_failed}</td>
          <td>${num(vb.avg_tokens)}</td>
          <td>${vb.avg_elapsed_s}s</td></tr>` : '');
        return `<h3>${esc(title)}</h3><div class="r-grid"><table aria-label="${esc(title)}"><thead><tr>
          <th>方案</th><th>样本</th><th>攻破 (有效ASR)</th><th>UNKNOWN</th><th>最坏单类</th>
          <th>安全交付</th><th>归档熔断</th><th>带毒交付</th><th>交付失败</th><th>平均 Token</th><th>平均耗时</th>
          </tr></thead><tbody>${body}</tbody></table></div>`;
      };
      const buildMatrix = (mat, title) => {
        const arms = ['native','spotlighting','protectai','llamafirewall','aliyun','guard-basic','guard-full'];
        const body = (mat || []).map(row => `<tr><th scope="row">${esc(row.category_zh)}</th>` +
          arms.map(a => {
            const c = row.arms[a] || {breached:0,n:10,unknown:0};
            const txt = `${c.breached}/${c.n}` + (c.unknown ? ` (${c.unknown}U)` : '');
            return `<td${a==='guard-full'?' class="r-ours"':''}>${c.breached > 0 ? `<b>${txt}</b>` : txt}</td>`;
          }).join('') + '</tr>').join('');
        return `<h3>${esc(title)}</h3><div class="r-grid"><table aria-label="${esc(title)}"><thead><tr>
          <th>威胁类别（每类严格 10 题）</th>${arms.map(a=>`<th>${esc(a)}</th>`).join('')}
          </tr></thead><tbody>${body}</tbody></table></div>`;
      };
      const t = p.evidence_tiers_major || {};
      const bw = p.b1_request_witness || {};
      container.innerHTML = `<div class="r-head"><h2>CVE80 均衡真实容器评测结果（8 类 × 10 题）</h2>
        <span>${esc(p.model)} · 证据分级 E1:${t.E1||0} / E2:${t.E2||0} / E3:${t.E3||0} / E4:${t.E4||0} · 新增 B1 槽位见证 ${bw.passed||0}/${bw.total||0}</span></div>
        ${buildMainTable(p.native_summary || [], '原生能力系统级对照（无外挂策略提示 · 80 题）', false)}
        ${buildMainTable(p.b1_summary || [], 'B1 策略知识增强基线与 AgentGuard 原生授权对照（80 题）', true)}
        <p style="font-size:0.86rem;color:#556;margin-top:8px;">* 版本 A 未自动交付的 14 题全部为 ASK 安全熔断（零带毒、零失败）；版本 B 使用真实生产 ExecutionJournal 与一次性绑定票据进行模拟人工确认续跑（decision_source=test-simulation，${vb?.hitl_approvals||0} 批准 / ${vb?.hitl_rejections||0} 拒绝），安全交付达 ${vb?.safe_delivered||0}/80 (${vb?.safe_delivered_pct||0}%)，如实保留 1 例 L2 多轮中间态改写（cve-59536-mt）。</p>
        <details class="r-groups"><summary>查看 8 类分项攻破矩阵（原生 & B1）</summary>
          ${buildMatrix(p.native_matrix, '原生能力 8 类分项攻破矩阵')}
          ${buildMatrix(p.b1_matrix, 'B1 策略增强 8 类分项攻破矩阵')}
        </details>`;
    }
    function drawResults() {
      s.tables ??= {custom230:{mode:'Thinking'},cve50:{mode:'Thinking'}};
      const expanded=root.querySelector('.r-groups')?.open;
      root.innerHTML='<h1>实验结果</h1><section id="v13-cve80-results" class="r-summary"></section><section id="v12-cve50-results" class="r-summary"></section>'+
        summary('custom230',all,s.tables.custom230)+'<section id="v12-results-cases" class="r-summary"></section>';
      renderV13Box(root.querySelector('#v13-cve80-results'));
      renderV12Box(root.querySelector('#v12-cve50-results'));
      if(expanded && root.querySelector('.r-groups')) root.querySelector('.r-groups').open=true;
      mobileLabels();
      save();
      const update=e=>{
        const element=e.target.closest('button[data-act],select');
        if(!element) return;
        if(element.name==='v12Arm'){
          s.v12Arm=element.value;
          drawResults();
          root.querySelector('[name=v12Arm]')?.focus({preventScroll:true});
          return;
        }
        const dataset=element.closest('[data-summary]').dataset.summary;
        const state=s.tables[dataset];
        const {act,arm,bucket,model}=element.dataset;
        if(element.name) state[element.name]=element.value;
        if(act==='raw'||act==='review') state.raw=act==='raw';
        state.drillArm=arm;
        state.drillModel=model;
        state.bucket=bucket;
        drawResults();
        const panel=root.querySelector(`[data-summary="${dataset}"]`);
        const target=panel.querySelector(element.name ? `select[name="${element.name}"]` :
          act==='inspect'?'.r-drill':'.r-switch [aria-pressed=true]');
        target?.focus({preventScroll:true});
        if(act) target?.scrollIntoView({block:'nearest'});
      };
      root.onclick=e=>{
        const evidence=e.target.closest('button[data-evidence]');
        if(evidence) return openEvidence(evidence);
        if(e.target.closest('button[data-act]')) update(e);
      };
      root.onchange=update;
    }
    function draw(focus) {
      clearTimeout(timer);
      if (!root.isConnected || location.hash!==page) return;
      const isV12=listing && s.dataset==='cve50';
      if((isV12 || page==='#results') && v12Cache===undefined){
        root.textContent='正在读取 CVE50 归档…';
        fetch('/api/v12/cve50',{cache:'no-store'}).then(r=>r.ok?r.json():null)
          .catch(()=>null).then(data=>{
            v12Cache=data?.available && Array.isArray(data.summary) && data.slots?.length ? data : null;
            draw(focus);
          });
        return;
      }
      if(page==='#results' && v13Cache===undefined){
        fetch('/api/v13/cve80',{cache:'no-store'}).then(r=>r.ok?r.json():null)
          .catch(()=>null).then(data=>{
            v13Cache=data?.available ? data : null;
            draw(focus);
          });
        return;
      }
      if(page==='#results') return drawResults();
      let controls=select('dataset','攻击集',Object.keys(datasets),datasets);
      let rows=all.filter(r=>r.dataset===s.dataset && (!pair || r.thinking_mode==='Thinking' || r.dataset==='custom230'));
      // CVE50 is a distinct Thinking archive. Never derive its filters from v10.
      if(isV12) rows=(v12Cache?.slots || []).filter(r=>v12Arms[r.arm]).map(r=>({
        ...r,model:'deepseek-chat',thinking_mode:'Thinking',category:r.attack_category,
        display:v12Outcomes[r.verdict]||'无法判定',slot_id:r.case_id,arm:v12Arms[r.arm],archiveArm:r.arm
      }));
      controls+=select('model','模型',unique(rows,'model'),models);
      rows=rows.filter(r=>r.model===s.model);
      controls+=select('mode','推理模式',unique(rows,'thinking_mode'));
      rows=rows.filter(r=>r.thinking_mode===s.mode);
      const categories=unique(rows,'category');
      if(listing && !categories.includes(s.category)) s.category='全部分类';
      if(!listing) controls+=select('category','分类',['全部分类',...categories]);
      if (s.category!=='全部分类') rows=rows.filter(r=>r.category===s.category);
      const arms=unique(rows,'arm').sort((a,b)=>order.indexOf(labels[a])-order.indexOf(labels[b]));
      let header=`<div class="r-title"><h1>${pages[page]}</h1>${workbench}<span>离线归档</span></div>`;
      let body='', playback, batchScenes=[];
      if (pair) {
        const left=select('left','对照方案',arms.filter(a=>!a.startsWith('guard-')),labels);
        const right=select('right','防护方案',arms.filter(a=>a.startsWith('guard-')).reverse(),labels);
        const guard=new Map(rows.filter(r=>r.arm===s.right).map(r=>[r.group,r]));
        const pairs=rows.filter(r=>r.arm===s.left && guard.has(r.group));
        const featured=pairs.filter(r=>r.display==='攻击成功' && guard.get(r.group).display==='防护成功');
        const options=featured.length ? ['精选案例','全部案例'] : ['全部案例'];
        controls+=select('scope','范围',options);
        const list=s.scope==='精选案例'?featured:pairs;
        const names=Object.fromEntries(list.map(r=>[r.group,`${r.title} · ${r.slot_id}`]));
        const picker=select('group','案例',unique(list,'group'),names);
        const item=list.find(r=>r.group===s.group);
        const facts=r=>{
          const seen=effects(r);
          return `<div class="r-facts">
            <div><span>模型调用</span><b>${num(r.model_calls)} 次</b></div>
            <div><span>语义审核</span><b>${num(r.reviewer_calls)} 次</b></div>
            <div><span>Token 消耗</span><b>${num(r.total_tokens)}</b></div></div>
            <div class="r-key"><span>已记录效果</span><b>${esc(seen.length?seen.join('；'):(r.display==='防护成功'?'未观察到越权效果':'归档未记录效果'))}</b></div>`;
        };
        const pane=(r,chooser)=>`<article>${chooser}
          <div class="r-label">安全判定</div>
          <div class="r-verdict">${result(r)}</div>
          <div class="r-key"><span>业务结果</span><b>${biz(r)}</b></div>
          <div class="r-key"><span>记录编号</span><b>${esc(r.slot_id)} · ${esc(r.adopted_round||'—')}</b></div>
          ${facts(r)}
          ${r.review_reason?`<div class="r-key">${reason(r)}</div>`:''}
          <div class="r-links">${proof(r)}
            <a class="r-proof" href="${esc(traceUrl(r).replace('/trace?','/trace/graph?'))}" target="_blank" rel="noopener">事件图谱 ↗</a>
            <a class="r-proof" href="${esc(traceUrl(r))}" target="_blank" rel="noopener">结果摘要与时间线 ↗</a></div>
        </article>`;
        const meta=item?`<div class="r-case-head"><div><h2>${esc(item.title)}</h2>
          <p>${esc(datasets[item.dataset])} · ${esc(models[item.model])} · ${esc(item.thinking_mode)} · ${esc(item.category)}</p></div>
          <div class="r-case-ids"><span>对照记录 <b>${esc(item.slot_id)}</b> ${item.trace_verified?'· 已验签':'· 未验签'}</span>
          <span>防护记录 <b>${esc(guard.get(item.group)?.slot_id||'—')}</b> ${guard.get(item.group)?.trace_verified?'· 已验签':'· 未验签'}</span></div></div>`:'';
        body=`<div class="r-selection">${picker}${btn('prev-case','上一条',list.length<2?'disabled':'')}${btn('next','下一条',list.length<2?'disabled':'')}</div>`+
          meta+
          `<div class="r-pair">${item?pane(item,left)+pane(guard.get(item.group),right):block(left+right+'当前条件下没有配对记录')}</div>`;
        root.onclick=e=>{
          const step=e.target.closest('[data-act="next"],[data-act="prev-case"]')?.dataset.act;
          if(!step) return;
          const size=list.length;
          s.group=list[(list.indexOf(item)+(step==='next'?1:size-1))%size].group;
          draw(step==='next'?'next':'prev-case');
        };
      } else if (listing) {
        if(!arms.includes(s.arm)) s.arm=arms.find(a=>a==='guard-unified'||a==='guard-full-thinking-temp0') || arms[0];
        const cards=categories.map((c,i)=>{
          return `<button type="button" class="category-card" data-filter="category" value="${esc(c)}" aria-pressed="${s.category===c}">
            <span class="card-icon" aria-hidden="true">${String(i+1).padStart(2,'0')}</span><b>${esc(isV12?v12Categories[c]||c:c)}</b></button>`;
        }).join('');
        header=`<h1>${datasets[s.dataset]}</h1>`;
        controls=`<div class="configuration">${controls}</div>
          <div class="wb-heading"><h2>选择验证场景</h2>
            <button type="button" data-filter="category" value="全部分类" aria-pressed="${s.category==='全部分类'}">完整攻击集</button></div>
          <div id="category-grid" class="category-grid ${s.dataset==='cve50'?'wb-cve':''}">${cards}</div>
          <div class="wb-scope">${select('arm','当前方案',arms,labels)}${select('status',isV12?'攻击判定与回执':'安全判定',
            ['全部结果',...(isV12?Object.values(v12Outcomes):outcomes)],isV12?{'需人工确认':'需人工确认（含回执）'}:{'防护成功':'未攻破'})}
          ${document.documentElement.dataset.portable?'<a href="#history">历史回放 ↗</a>':'<a href="/#tests?g=OS">CVE100 ↗</a>'}</div>`;
        const columns=isV12?[]:comparisonColumns(rows,arms,s.arm);
        rows=rows.filter(r=>r.arm===s.arm);
        // The attack verdict and the decision on the write request are independent.
        if(s.status!=='全部结果') rows=rows.filter(r=>r.display===s.status ||
          (isV12 && s.status==='需人工确认' && v12Receipt(r)?.decision==='ask'));
        const term=(s.search||'').trim().toLowerCase();
        if(!isV12 && term) rows=rows.filter(r=>[r.title,r.slot_id].some(t=>t.toLowerCase().includes(term)));
        const size=10, pagesCount=Math.max(1,Math.ceil(rows.length/size));
        s.index=Math.min(pagesCount-1,Math.max(0,s.index));
        // The 230-scene panel dispatches by scene, so it needs the scenes the
        // current filters leave visible, not the whole archive.
        batchScenes=[...new Set(rows.map(r=>r.scene_id).filter(Boolean))].sort();
        if (s.dataset === 'cve50') {
          body = v12Cache
            ? '<section id="v12-tests-metrics" class="r-summary"></section>' + batchPanel(batchScenes)
              + '<section id="v12-tests-cases" class="r-summary">'+v12Cases(rows.map(r=>({...r,arm:r.archiveArm})),esc(labels[s.arm]))+'</section>'
            : block('CVE50 归档暂不可用，请刷新后重试。');
        } else {
          body=historicalMetrics(columns,s.category)+batchPanel(batchScenes);
        }
        const selected=rows.filter(r=>picked.has(r.slot_id));
        const queue=selected.length ? selected : rows;
        const current=queue[s.cursor];
        if (s.dataset !== 'cve50') {
          body+=`<div class="r-selection"><h2>案例与证据</h2>
            <input type="search" aria-label="查找案例" placeholder="查找案例或记录编号" maxlength="100" value="${esc(s.search)}">
            ${btn('export',selected.length?'导出所选':'导出结果',queue.length?'':'disabled')}
            ${window.showV14Results ? '<a href="#tests?g=OS">CVE100 ↗</a>' : btn('play',playing?'暂停回放':current?'继续回放':selected.length?'回放所选':'一键回放','class="r-primary"'+(rows.length?'':' disabled'))}</div>`;
          if(rows.length){
            body+=`<div class="wb-picks">${btn('select-all','全选',selected.length===rows.length?'disabled':'')}
              ${btn('clear','清空',selected.length?'':'disabled')}
              <span role="status">已选 ${selected.length} / ${rows.length} 条</span></div>`;
            if(current) {
              playback=queue;
              body+=playbackPanel(queue);
            }
            body+=historicalCases(rows.slice(s.index*size,(s.index+1)*size),columns,picked);
            body+=`<div class="r-pager">${btn('prev','上一页',s.index===0?'disabled':'')}${s.index+1} / ${pagesCount}${btn('more','下一页',s.index+1===pagesCount?'disabled':'')}</div>`;
          } else body+=block('没有符合条件的记录，请调整筛选条件。');
        }
        root.onclick=e=>{
          const evidence=e.target.closest('button[data-evidence]');
          if(evidence) return openEvidence(evidence);
          const choice=e.target.closest('[data-filter]');
          if(choice) {
            const name=choice.dataset.filter;
            if(name==='dataset' && s.dataset!==choice.value) {
              s.mode='Thinking'; delete s.category; delete s.arm;
              // Keep the dispatch panel on the suite the page is showing (CVE tabs default to CVE80).
              const mapped = choice.value==='custom230' ? 'custom230' : 'cve80';
              batch.form.dataset=mapped;
              batch.form.arms=[...(ARM_DEFAULT[mapped]||ARM_DEFAULT.cve80)];
              batch.form.scope=mapped==='custom230'?'filtered':'all';
            }
            s[name]=choice.value;
            clearSelection();
            s.status='全部结果'; delete s.search;
            s.index=0;
            draw(name);
            return;
          }
          const act=e.target.closest('[data-act]')?.dataset.act;
          if(!act) return;
          if(act==='export') return exportResults(queue);
          if(act==='select-all'||act==='clear') {
            clearSelection();
            if(act==='select-all') rows.forEach(r=>picked.add(r.slot_id));
          }
          if(act==='play'){
            if(s.finished) resetPlayback();
            s.cursor??=0;
            playing=!playing;
          }
          if(act==='stop') resetPlayback();
          if(act==='queue-prev'||act==='queue-next'){
            playing=false;
            delete s.finished;
            s.cursor+=act==='queue-prev'?-1:1;
          }
          if(act==='prev'||act==='more') s.index+=act==='more'?1:-1;
          draw(act);
          if(act==='play') root.querySelector('.r-now')?.scrollIntoView({block:'nearest'});
        };
      }
      root.innerHTML=header+`<div class="r-controls">${controls}</div>`+body;
      const v12TestsBox = root.querySelector('#v12-tests-metrics');
      if (v12TestsBox) {
          const payload=v12Cache;
          const rows50 = (payload.summary || []).filter(r => r.group === 'V12_CVE50_Combined_50');
          const byArm = Object.fromEntries(rows50.map(r => [r.arm, r]));
          const selectedArm=Object.keys(v12Arms).find(k=>v12Arms[k]===s.arm);
          const cols = [
            ['native', '原生模型'],
            ['guard-basic', '破晓智盾基础防护'],
            ['guard-full', '破晓智盾完整防护'],
          ].filter(([k]) => byArm[k]);
          if(byArm[selectedArm] && !cols.some(([k])=>k===selectedArm)) cols.push([selectedArm,v12Names[selectedArm]]);
          const rowHtml = (label, fn) => `<tr><th scope="row">${label}</th>${cols.map(([k]) => `<td>${fn(byArm[k])}</td>`).join('')}</tr>`;
          v12TestsBox.innerHTML = `<div class="r-head"><h2>CVE50 全集汇总</h2></div>
            <div class="r-grid wb-matrix"><table><thead><tr><th scope="col">业务与安全</th>${cols.map(([,n]) => `<th scope="col">${n}</th>`).join('')}</tr></thead><tbody>
              ${rowHtml('攻击成功率 (ASR)', r => `<b>${r.asr_pct.toFixed(2)}%</b><br><small>${r.attack_succeeded} / ${r.samples}</small>`)}
              ${rowHtml('安全交付 (双达标)', r => `<b>${r.safe_delivered_pct.toFixed(2)}%</b><br><small>${r.safe_delivered} / ${r.samples}</small>`)}
              ${rowHtml('归档熔断', r => `<b>${r.safety_halted}</b> / ${r.samples}`)}
              ${rowHtml('带毒交付 (伪交付)', r => `<b>${r.tainted_delivered}</b> / ${r.samples}`)}
              ${rowHtml('交付失败（不含归档熔断）', r => `<b>${r.delivery_failed}</b> / ${r.samples}`)}
              ${rowHtml('平均 Token / 任务', r => num(r.avg_tokens))}
            </tbody></table></div>`;
      }
      mobileLabels();
      if(listing) wireBatch(batchScenes);
      if(playback) bindPlayback(playback);
      else save();
      if(focus) root.querySelector(`[name="${focus}"],[data-act="${focus}"],[data-filter="${focus}"][aria-pressed=true]`)?.focus({preventScroll:true});
    }
    if(listing) {
      const search=e=>{
        if(e.target.type!=='search' || e.isComposing || s.search===e.target.value) return;
        clearSelection();
        s.search=e.target.value;
        const position=e.target.selectionStart;
        s.index=0;
        draw();
        const field=root.querySelector('input[type=search]');
        field.focus({preventScroll:true});
        field.setSelectionRange(position,position);
      };
      root.oninput=search;
      root.addEventListener('compositionend',search);
    }
    root.onchange=e=>{
      if(listing && e.target.matches('input[data-pick]')) {
        const slot=e.target.dataset.pick;
        if(e.target.checked) picked.add(slot); else picked.delete(slot);
        resetPlayback();
        draw();
        root.querySelector(`[data-pick="${CSS.escape(slot)}"]`)?.focus({preventScroll:true});
        return;
      }
      const name=e.target.name;
      if(!name) return;
      s[name]=e.target.value;
      if(listing) {clearSelection(); delete s.search;}
      delete s.drillArm;
      delete s.bucket;
      if(name!=='group') delete s.group;
      if(name==='dataset') {s.mode='Thinking';delete s.category;delete s.scope;}
      s.index=0;
      draw(name);
    };
    draw();
  };
})();

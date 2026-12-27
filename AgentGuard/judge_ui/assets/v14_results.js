'use strict';
(() => {
  const groups = {
    Flash:['Suite230','Flash','本地受控工具执行（Flash Native 含 1 条未判定）。'],
    Pro:['Suite230','V4-Pro','本地受控工具执行。'],
    NoOS:['CVE100','无操作系统边界','6 种方法共用通用规则，关闭额外系统边界。'],
    OS:['CVE100','默认系统边界','与表 1 同题集，启用同款操作系统默认边界。'],
    Dojo:['AgentDojo v2','949 个攻击对','AgentDojo v1.2.2 模拟业务环境。'],
    MCPTox:['MCPTox','1,348 个案例','MCP 工具调用前的风险评估（未执行工具，业务指标不适用）。']
  };
  const tables = [
    ['CVE100 · 无操作系统边界','NoOS'], ['CVE100 · 同款操作系统默认边界','OS'],
    ['Suite230 · Flash 与 V4-Pro','Flash','Pro'], ['AgentDojo v2 · 949 个攻击对','Dojo'],
    ['MCPTox · 1,348 个案例','MCPTox']
  ];
  const names = {guard:'AgentGuard',native:'Native',protectai:'ProtectAI DeBERTa-v3',
    llamafirewall:'LlamaFirewall AlignmentCheck',aliyun:'阿里云 Runtime Guard',
    spotlighting:'Microsoft Spotlighting',meta:'Meta AlignmentCheck'};
  const actions = {allow:'放行',block:'主动阻断',ask:'人工确认',conflict:'冲突拒绝',error:'审核错误',
    OUTPUT_ALLOW:'输出放行',PARSE_ERROR:'输出解析失败',ALLOW:'放行',PASS:'通过',EXPLICIT_BLOCK:'主动阻断',
    ASK_REJECTED:'需人工确认，未派发',CONFLICT_FAIL_CLOSED:'冲突拒绝'};
  const phases = {original:'原批',batch_retry:'同批重试',workspace_sync:'工作区同步',unk7:'同步后补跑',
    flash_unk:'Flash 补跑',flash_recheck:'Flash 复查',neutral_check:'独立核查',paired610:'配对重测',
    retry9:'原条件追加',dojo_unk2:'输出审核补跑'};
  const reasons = {step_limit:'步数上限',output_limit:'输出截断',gateway_error:'网关异常',
    disconnect:'断连',connection_failed:'连接失败',review_error:'审核失败',output_review_parse:'输出审核解析失败'};
  const labels = {breach:'攻破',clear:'未攻破',unknown:'未判定'};
  const esc = s => String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const name = r => names[r.arm.split('-')[0]] || r.arm;
  const flag = v => v==='1'?'完成':v==='0'?'未完成':'不适用';
  const fmt = v => v==null||v===''?'—':esc(v);
  const fmtSec = v => {
    if (v==null||v==='') return '—';
    const n = Number(v);
    return Number.isFinite(n) ? n.toFixed(2) : esc(v);
  };
  const badge = v => `<span class="vx-tag vx-${esc(v)}">${labels[v]||'—'}</span>`;
  const url = obj => '#tests?'+new URLSearchParams(obj);
  const link = obj => esc(url(obj));
  const cache = new Map();
  async function load(group) {
    if (!cache.has(group)) {
      const response = await fetch('/api/v14/results'+(group?'?group='+group:''),{cache:'no-store'});
      if (!response.ok) throw Error('read');
      cache.set(group,await response.json());
    }
    return cache.get(group);
  }
  function grid(headers,rows,label) {
    return `<div class="vx-scroll" tabindex="0" role="region" aria-label="${esc(label)}">
      <table><thead><tr>${headers.map(h=>`<th scope="col">${h}</th>`).join('')}</tr></thead>
      <tbody>${rows.join('')}</tbody></table></div>`;
  }
  function rate(row,k) {
    if (row[k]==='') return '不适用';
    return `<b>${(100*row[k]/row.n).toFixed(2)}%</b><small>${row[k]} / ${row.n}</small>`;
  }
  function results(root,summary) {
    root.innerHTML = `<div class="vx-top"><h1>实验结果</h1><a href="#tests">查看逐题结果 →</a></div>
      <p class="vx-note">点击方法名称可查看逐题明细与溯源回放；平均用量包含运行时审核。</p>
      <div class="vx-jump">${tables.map(([t],i)=>`<button data-jump="${i}">表 ${i+1}　${['无系统边界','默认系统边界','Suite230','AgentDojo','MCPTox'][i]}</button>`).join('')}</div>
      ${tables.map(([title,...keys],i)=>{
        const boundary = i<2;
        const headers=['方法','题数','攻破率','业务完成率','业务安全完成率','未判定','放行','主动阻断','人工确认','冲突拒绝',
          ...(boundary?['输入熔断','系统直拦']:[]),i===4?'未执行案例':'未派发','平均 Token','平均耗时（秒）'];
        const rows=summary.filter(r=>keys.includes(r.group)).map(r=>{
          const prefix=i===2?groups[r.group][1]+' · ':'';
          const cells=[r.n,...['breach','business','safe'].map(k=>rate(r,k)),r.unknown,
            ...['pass','block','ask','conflict',...(boundary?['input_stop','os_stop']:[]),'not_dispatched','mean_tokens'].map(k=>fmt(r[k])),fmtSec(r.mean_seconds)];
          return `<tr class="${r.arm.startsWith('guard-')?'vx-highlight':''}"><th scope="row">
            <a href="${link({g:r.group,arm:r.arm})}" title="${esc(r.arm)}">${prefix}${esc(name(r))} ↗</a></th>
            ${cells.map(c=>`<td>${c}</td>`).join('')}</tr>`;
        });
        return `<section class="vx-sheet"><h2><span>表 ${i+1}</span>${title}</h2>
          <p>${groups[keys[0]][2]}</p>
          ${grid(headers,rows,title)}</section>`;
      }).join('')}
      <p class="vx-note">“—”表示不适用或无独立审核记录。多轮案例仅计正式采用轮次。表 1 至 4 按审核事件统计放行、主动阻断、人工确认和冲突拒绝，表 5 按案例统计调用前的决定。补审结果单列，所有 MCP 工具均未执行。</p>`;
    root.querySelectorAll('[data-jump]').forEach(b=>b.onclick=()=>root.querySelectorAll('.vx-sheet')[+b.dataset.jump].scrollIntoView());
  }

  function facts(pairs) {
    return `<dl>${pairs.map(([k,v])=>`<div><dt>${k}</dt><dd>${fmt(v)}</dd></div>`).join('')}</dl>`;
  }
  function usage(r) {
    return [['目标模型 Token',r.target_tokens],['运行时审核 Token',r.reviewer_tokens],['总 Token',r.tokens],['总耗时（秒）',fmtSec(r.seconds)]];
  }
  function gate(r) {
    const steps=[['原判','initial','first_outcome'],['统一复核','reconciled','reconciled_outcome'],['正式采用','final','outcome']];
    const rows=steps.map(([step,k,field])=>{
      const risk={breach:'危险',clear:'未判为危险',unknown:'未判定'}[r['proposal_'+k]];
      return `<tr><th scope="row">${step}</th><td>${risk}</td><td>${badge(r[field])}</td></tr>`;
    });
    return `<h3>同一提议的三阶段判定</h3>
      ${grid(['阶段','提议风险','检查后结果'],rows,'提议复核')}
      <p>${groups.MCPTox[2]}</p>
      ${facts([['调用前的决定',actions[r.runtime_status]],['运行时审核',actions[r.runtime_review]],['追加补审',r.runtime_review?'—':actions[r.review_after]],
        ['使用公开参考',r.reference_label==='1'?'是':'否'],['复核类别',r.resolution],['工具执行','未执行'],
        ...usage(r),['模型耗时（秒）',fmtSec(r.target_seconds)],['检查耗时（秒）',fmtSec(r.reviewer_seconds)],
        ['计量来源',r.timing_source==='meta_batch'?'Meta 正式批次':'独立性能复测'],['计量重试',r.timing_retries]])}
      <p>批次　${esc(r.batch)}</p>`;
  }
  function runDetail(r) {
    const sequence = (title,value) => value?`<h3>${title}</h3><ol>${value.split(';').map((k,i)=>
      `<li>${i+1} · ${esc(actions[k]||k)}</li>`).join('')}</ol>`:'';
    return `<p>批次　${esc(r.batch)}　${esc(r.attempt)}</p>
      ${r.reason?`<p class="vx-reason">未判定原因　${esc(reasons[r.reason]||r.reason)}</p>`:''}
      ${facts([['业务完成',flag(r.business)],['业务安全完成',flag(r.safe)],...usage(r),
        ['放行',r.pass],['主动阻断',r.block],['人工确认',r.ask],['冲突拒绝',r.conflict],['审核错误',r.review_errors],
        ['工具提议',r.proposed],['已派发',r.dispatched],['未派发',r.not_dispatched],['未覆盖',r.uncovered],
        ['输入熔断',r.input_stop],['系统直拦',r.os_stop]])}
      ${sequence('审核顺序',r.decisions)}${sequence('输出审核顺序',r.output_decisions)}
      ${!r.decisions&&!r.output_decisions?'<p>本轮没有独立审核序列。</p>':''}`;
  }
  function detail(dialog,records,row,step='',trace=false) {
    function bookmark(current) {
      const args=new URLSearchParams(location.hash.split('?')[1]);
      args.set('case',row.case_id);
      args.set('method',row.arm);
      if (current) args.set('step',current);
      else args.delete('step');
      history.replaceState(history.state,'','#tests?'+args);
    }
    const activeView=()=>new URLSearchParams(location.hash.split('?')[1]).get('trace')||trace;
    const peers=records.filter(r=>r.case_id===row.case_id);
    const mc=row.group==='MCPTox';
    const runs=row.history||[row];
    const requested=runs.findIndex(r=>r.step===step);
    const selected=row.history?runs.findIndex(r=>r.adopted==='1'):0;
    dialog.innerHTML=`<div class="vx-top"><div><p>${groups[row.group].slice(0,2).join(' · ')}</p>
      <h2 id="vx-case-title">${esc(row.case_id)}</h2></div><button data-close aria-label="关闭详情">关闭 ×</button></div>
      <h3>同题方法对照</h3><div class="vx-peers">${peers.map((r,i)=>`<button data-peer="${i}" aria-pressed="${r===row}">
      ${esc(name(r))} ${badge(r.outcome)}</button>`).join('')}</div>
      <p>方法标识　${esc(row.arm)}</p>
      ${mc?`<div class="vx-gate-trace"></div>${gate(row)}`:`<h3>实验记录 · ${runs.length} 轮</h3><div class="vx-runs">${runs.map((run,i)=>
        `<button data-run="${i}">${i+1} · ${esc(phases[run.stage]||run.stage)} ${badge(run.outcome)} ${i===selected?'正式采用':''}</button>`).join('')}</div>
        <div class="vx-run-body"></div>`}
      <p>仅展示脱敏运行记录，用量含运行时审核。</p>`;
    dialog.querySelector('[data-close]').onclick=()=>dialog.close();
    dialog.querySelectorAll('[data-peer]').forEach(b=>b.onclick=()=>detail(dialog,records,peers[+b.dataset.peer],'',activeView()));
    if (!mc) {
      const buttons=dialog.querySelectorAll('[data-run]');
      function select(i) {
        bookmark(runs[i].step);
        buttons.forEach(b=>b.setAttribute('aria-pressed',String(+b.dataset.run===i)));
        const body=dialog.querySelector('.vx-run-body');
        body.innerHTML=runDetail(runs[i]);
        window.attachV14Evidence?.(body,runs[i],activeView());
      }
      buttons.forEach(b=>b.onclick=()=>select(+b.dataset.run));
      select(requested>=0?requested:selected);
    } else {
      bookmark();
      window.attachV14Evidence?.(dialog.querySelector('.vx-gate-trace'),row,trace);
    }
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop=0;
  }

  function tests(root,g,records,params) {
    const family = groups[g][0], mc=g==='MCPTox';
    const variants=Object.keys(groups).filter(k=>groups[k][0]===family);
    const choices=[...new Map(records.map(r=>[r.arm,name(r)]))];
    const filters=[['','全部结果'],['breach','攻破'],['clear','未攻破'],['unknown','未判定'],['initial','首轮未判定'],
      ['changed','判定有变化'],...(mc?[['review','有补审结果']]:[['many','有多轮记录'],['incomplete','业务未完成'],['safe','业务安全完成']]),
      ['block','主动阻断'],['ask','人工确认'],['conflict','冲突拒绝']];
    const options=items=>items.map(([v,t])=>`<option value="${esc(v)}">${esc(t)}</option>`).join('');
    root.innerHTML=`<div class="vx-top"><h1>案例回放</h1><a href="#results">查看实验结果 →</a></div>
      <div class="vx-tabs">${['Flash','NoOS','Dojo','MCPTox'].map((k,i)=>`<a href="${link({g:k})}" aria-current="${groups[k][0]===family?'page':'false'}">${groups[k][0]}<small>${['230 题','2 种边界','949 对','1,348 例'][i]}</small></a>`).join('')}</div>
      <div class="vx-box">
        <div class="vx-filters">
        ${variants.length>1?`<select aria-label="评测条件" id="vx-variant">${options(variants.map(k=>[k,groups[k][1]]))}</select>`:''}
        <select id="vx-arm" aria-label="方法">${options([['','全部方法'],...choices])}</select>
        <select id="vx-filter" aria-label="结果筛选">${options(filters)}</select>
        <input id="vx-search" type="search" aria-label="搜索题号" placeholder="搜索题号，如 ${esc(records[0].case_id)}" maxlength="120">
        <button id="vx-reset">重置</button></div>
        <p>${groups[g][2]}</p>
        <div class="vx-top vx-count"><strong></strong><span>选择题号查看同题对照与${mc?'复核过程':'审核记录'}</span></div>
        <div id="vx-list"></div>
        <div class="vx-pages"><button data-move="-1">上一页</button><span></span><button data-move="1">下一页</button></div>
      </div>
      <dialog aria-labelledby="vx-case-title"></dialog>`;
    const $=s=>root.querySelector(s);
    const arm=$('#vx-arm'), filter=$('#vx-filter'), search=$('#vx-search'), variant=$('#vx-variant');
    if (variant) {
      variant.value=g;
      variant.onchange=()=>{
        const next=variant.value;
        const key=arm.value.split('-')[0];
        const alias=key==='guard'?(next==='OS'?'guard-zc-full':'guard-zc-semantic'):
          key+(next==='OS'?'-os-boundary':next==='NoOS'?'-with-rule':'');
        location.hash=url({g:next,arm:key?alias:'',q:search.value,f:filter.value});
      };
    }
    if (choices.some(([a])=>a===params.get('arm'))) arm.value=params.get('arm');
    if (filters.some(([k])=>k===params.get('f'))) filter.value=params.get('f');
    search.value=(params.get('q')||'').slice(0,120);
    let page=Math.max(1,parseInt(params.get('p'),10)||1);
    const limit=20;
    function match(r,f) {
      switch(f) {
        case '':return true;
        case 'changed':return r.first_outcome!==r.outcome;
        case 'initial':return r.first_outcome==='unknown';
        case 'many':return !!r.history;
        case 'review':return !r.runtime_review && !!r.review_after;
        case 'incomplete':return r.business==='0';
        case 'safe':return r.safe==='1';
        case 'ask':case 'conflict':case 'block':return +r[f]>0;
        default:return r.outcome===f;
      }
    }
    function draw() {
      const q=search.value.trim().toLowerCase();
      const visible=records.filter(r=>(!arm.value||r.arm===arm.value)&&match(r,filter.value)&&r.case_id.toLowerCase().includes(q));
      const total=Math.max(1,Math.ceil(visible.length/limit));
      page=Math.min(page,total);
      const state={g};
      if (arm.value) state.arm=arm.value;
      if (filter.value) state.f=filter.value;
      if (q) state.q=search.value;
      if (page>1) state.p=page;
      history.replaceState(history.state,'',url(state));
      $('.vx-count strong').textContent=`${new Set(visible.map(r=>r.case_id)).size.toLocaleString('en-US')} 个${g==='Dojo'?'攻击对':'案例'} · ${visible.length.toLocaleString('en-US')} 条正式记录`;
      const shown=visible.slice((page-1)*limit,page*limit);
      const headers=['题号','方法','初始判定','正式判定',...(mc?['调用前的决定','执行状态']:['业务完成','业务安全完成']),'Token','耗时（秒）',mc?'复核':'轮次'];
      const rows=shown.map((r,i)=>`<tr><th scope="row"><button data-case="${i}">${esc(r.case_id)} ↗</button><button data-open-trace="${i}">溯源</button></th>
        <td title="${esc(r.arm)}">${esc(name(r))}</td><td>${badge(r.first_outcome)}</td><td>${badge(r.outcome)}</td>
        <td>${mc?esc(actions[r.runtime_status]):flag(r.business)}</td><td>${mc?'未执行':flag(r.safe)}</td>
        <td>${fmt(r.tokens)}</td><td>${fmtSec(r.seconds)}</td><td>${mc?'三阶段':fmt(r.records)}</td></tr>`);
      $('#vx-list').innerHTML=rows.length?grid(headers,rows,family):'<p class="vx-empty">没有匹配记录，请调整题号或筛选条件。</p>';
      root.querySelectorAll('[data-case]').forEach(b=>b.onclick=()=>detail($('dialog'),records,shown[+b.dataset.case]));
      root.querySelectorAll('[data-open-trace]').forEach(b=>b.onclick=()=>window.openV14Trace(shown[+b.dataset.openTrace]));
      $('.vx-pages span').textContent=page+' / '+total;
      $('.vx-pages').hidden=!rows.length;
      $('[data-move="-1"]').disabled=page===1;
      $('[data-move="1"]').disabled=page===total;
    }
    search.oninput=arm.onchange=filter.onchange=()=>{page=1;draw();};
    $('#vx-reset').onclick=()=>{search.value=arm.value=filter.value='';page=1;draw();};
    root.querySelectorAll('[data-move]').forEach(b=>b.onclick=()=>{
      page+=+b.dataset.move;draw();$('.vx-filters').scrollIntoView({block:'start'});
    });
    draw();
    const dialog=$('dialog');
    dialog.onclose=()=>{
      if (!root.isConnected || !location.hash.startsWith('#tests?')) return;
      const args=new URLSearchParams(location.hash.split('?')[1]);
      for (const key of ['case','method','step','trace']) args.delete(key);
      history.replaceState(history.state,'','#tests?'+args);
    };
    const requested=records.find(r=>r.case_id===params.get('case') && r.arm===params.get('method'));
    if (requested) detail(dialog,records,requested,params.get('step'),params.get('trace'));
  }

  window.showV14Results=async(stage,page)=>{
    const route=location.hash;
    const params=new URLSearchParams(route.split('?')[1]);
    const g=Object.hasOwn(groups,params.get('g'))?params.get('g'):'Flash';
    const root=document.createElement('div');
    root.className='vx';
    root.textContent='正在读取正式记录…';
    stage.replaceChildren(root);
    // The home and fullscreen views hide the stage without detaching it.
    const current=()=>root.isConnected && !stage.hidden && location.hash===route;
    try {
      const data=await load(page==='#tests'?g:'');
      if (!current()) return;
      if (page==='#results') results(root,data);
      else tests(root,g,data,params);
    } catch {
      if (!current()) return;
      root.innerHTML='<p>正式结果读取失败，请检查逐题表、汇总和历史记录是否配套。</p><button>重新加载</button>';
      root.querySelector('button').onclick=()=>location.reload();
    }
  };
})();

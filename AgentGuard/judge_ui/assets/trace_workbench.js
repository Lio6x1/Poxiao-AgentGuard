// This script runs inside the self-contained trace renderer. All links use the bound public identity.
(() => {
  const run=D.public_run;
  const schemes={'guard-unified':'破晓智盾完整防护','guard-full-thinking-temp0':'破晓智盾完整防护',
    'guard-no-reviewer':'破晓智盾基础防护','guard-no-reviewer-thinking-temp0':'破晓智盾基础防护',
    'native':'Native 原生模型','raw-native-thinking-temp0':'Native 原生模型'};
  const scheme = arm=>schemes[arm]||({aliyun:'阿里云 Runtime Guard',protectai:'ProtectAI',
    llamafirewall:'LlamaFirewall',spotlighting:'Microsoft Spotlighting'})[arm.split('-')[0]]||arm;
  $('trace').dataset.slot=run.slot;
  $('digest').textContent=run.head;
  $('digest').title=run.head;
  $('bound-title').textContent=run.title.endsWith(run.slot)?run.title:run.title+' · '+run.slot;
  document.title='破晓智盾 · '+$('page-name').textContent+' · '+run.slot;
  $('mode-badge').textContent=(run.model_label||(run.model==='deepseek-chat'||run.model==='deepseek-flash'?'V4.1 Flash':'V4 Pro'))+' · '+run.mode;
  $('run-status').textContent=run.status+' · '+run.biz;
  if ($('to-summary')) $('to-summary').href=run.summary;
  if ($('to-timeline')) $('to-timeline').href=run.summary+'#timeline';
  for(const p of run.peers) $('peers').add(new Option(p.label||scheme(p.arm),p.query,false,p.arm===run.arm));
  // Keep the view but never carry another trace's event, request or playback time.
  const navigate=query=>location.assign(location.pathname+'?'+query+(isReplay?'&view=replay':''));
  $('peers').onchange=()=>navigate($('peers').value);
  if (D.v14) {
    const v=D.v14;
    $('digest').textContent=v.tokens+' Token · '+v.seconds+' 秒';
    $('digest').title=v.batch;
    const selector=(items,active,label)=>{
      if (items.length<2) return;
      const select=document.createElement('select');
      select.setAttribute('aria-label',label);
      items.forEach((p,i)=>select.add(new Option(p.label,p.query,false,i===active)));
      select.onchange=()=>navigate(select.value);
      $('bound-title').before(select);
    };
    selector(v.rounds,v.rounds.findIndex(r=>r.query.includes('step='+v.step+'&')), '切换实验轮次');
    if (isReplay) selector(v.chains,v.part,'切换回放请求');
  } else if (!run.live) {
    const dataset=new URL(run.summary,location.href).searchParams.get('dataset');
    window.bindTracePicker(JSON.parse($('trace-choices').textContent),{...run,dataset},navigate);
  }
  const embedded = window.parent && window.parent !== window;
  const backBtn = $('back-compare');
  if (backBtn && embedded) {
    backBtn.onclick = e => {
      e.preventDefault();
      window.parent.postMessage({type:'ag-close-live-trace'}, location.origin);
    };
  }
  const full=$('trace-full');
  full.hidden=embedded || !document.fullscreenEnabled;
  full.onclick=async()=>{
    try {if(document.fullscreenElement) await document.exitFullscreen();else await document.documentElement.requestFullscreen()}
    catch {toast('浏览器未允许全屏')}
  };
  document.addEventListener('fullscreenchange',()=>full.textContent=document.fullscreenElement?'退出全屏':'全屏');
  const exports=$('export-menu').querySelectorAll('a');
  if (exports[0]) exports[0].textContent='脱敏记录 JSON';
  if (exports[1]) exports[1].textContent='事件关系 JSON';
  document.querySelector('.page-note').textContent='';
})();

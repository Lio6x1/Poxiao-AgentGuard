'use strict';
(() => {
  const header=document.querySelector('.header-actions,.dc-top-controls,.topbar,.settings-header');
  if (!header) return;
  if(document.documentElement.dataset.offline==='true' && document.querySelector('.settings-header')) {
    const section=document.createElement('section');
    section.className='offline-health';
    section.id='local-status';
    section.innerHTML='<div><h2>本机环境检查</h2><button type="button">重新检测</button></div><dl aria-live="polite"></dl>';
    document.querySelector('.setup-page h1').after(section);
    const list=section.querySelector('dl'), button=section.querySelector('button');
    const labels={ok:'已核对',attention:'请检查',pending:'加载中',unchecked:'未检测'};
    let timer;
    async function check(){
      clearTimeout(timer);
      button.disabled=true;
      button.textContent='检测中…';
      const controller=new AbortController();
      const deadline=setTimeout(()=>controller.abort(),15000);
      try {
        const response=await fetch('/api/local-status',{signal:controller.signal,cache:'no-store'});
        if(!response.ok) throw Error();
        const report=await response.json();
        const rows=report.items.map(item=>{
          const row=document.createElement('div');
          row.dataset.state=item.state;
          const key=document.createElement('dt'), value=document.createElement('dd');
          key.textContent=item.label;
          value.textContent=labels[item.state]+' · '+item.detail;
          row.append(key,value);
          return row;
        });
        list.replaceChildren(...rows);
        if(report.items.some(item=>item.state==='pending')) timer=setTimeout(check,5000);
      } catch {
        list.textContent='无法读取本机服务状态。请确认启动窗口仍在运行，再点击重新检测。';
      } finally {
        clearTimeout(deadline);
        button.disabled=false;
        button.textContent='重新检测';
      }
    }
    button.onclick=check;
    check();
  }
  if (document.querySelector('.settings-header,[data-demo-brand]')) {
    const home=document.createElement('a');
    home.href='/';
    home.textContent='返回首页';
    header.append(home);
  }
  const embedded = window.frameElement?.id==='presentation-module';
  const owner = embedded ? parent.document : document;
  if (!owner.fullscreenEnabled) return;
  const toggle=document.createElement('button');
  toggle.id='page-full';
  toggle.type='button';
  const syncFull=()=>{toggle.textContent=owner.fullscreenElement?'退出全屏':'全屏';};
  syncFull();
  header.append(toggle);
  toggle.onclick=async()=>{
    try {
      if(owner.fullscreenElement) await owner.exitFullscreen();
      else await owner.documentElement.requestFullscreen();
    }catch{toggle.textContent='请按 F11';}
  };
  owner.addEventListener('fullscreenchange',syncFull);
  if (embedded) window.addEventListener('pagehide',()=>owner.removeEventListener('fullscreenchange',syncFull));
})();

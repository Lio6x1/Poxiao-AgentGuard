'use strict';
document.addEventListener('DOMContentLoaded',async()=>{
  const $=id=>document.getElementById(id);
  $('dc-toggle-side').onclick=()=>{
    const collapsed=document.body.classList.toggle('dc-side-collapsed');
    $('dc-toggle-side').setAttribute('aria-expanded',String(!collapsed));
  };
  $('dc-expand-panes').onclick=()=>{
    const expanded=document.body.classList.toggle('dc-expanded');
    $('dc-expand-panes').textContent=expanded?'退出放大':'放大对比';
    $('dc-expand-panes').setAttribute('aria-pressed',String(expanded));
  };
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape' && document.body.classList.contains('dc-expanded')) $('dc-expand-panes').click();
  });
  const saved=history.state?.comparison?.scope;
  await window.showComparisonArchive();
  if(!$('dc-sync')) return;
  const scope=$('scope');
  const switches=[$('dc-mode-replay'),$('dc-mobile-old')];
  function sync(){
    const all=scope.value==='all';
    const url=new URL(location.href);
    if(all) url.searchParams.set('legacy','1');
    else url.searchParams.delete('legacy');
    history.replaceState(history.state,'',url);
    for(const button of switches){
      button.textContent=all?'返回精选':'全部案例';
      button.hidden=scope.options[0].disabled;
    }
    $('dc-mobile-old').href=all?'/compare':'/compare?legacy=1';
  }
  function choose(value){
    scope.value=value;
    scope.dispatchEvent(new Event('change',{bubbles:true}));
  }
  $('dc-filters').addEventListener('change',sync);
  if(!saved && new URLSearchParams(location.search).get('legacy')==='1') choose('all');
  sync();
  for(const button of switches) button.onclick=e=>{
    e.preventDefault();
    history.pushState(history.state,'');
    choose(scope.value==='all'?'featured':'all');
  };
  window.addEventListener('popstate',()=>location.reload());
  $('dc-new-chat').textContent='+ 新建草稿';
  $('dc-upload-btn').textContent='打开文档';
  $('dc-upload-btn').onclick=()=>location.assign('/chat?example=document-review');
});

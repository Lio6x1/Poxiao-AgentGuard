'use strict';
(() => {
  function traceURL(row, view) {
    const query = new URLSearchParams({
      group:row.group, case:row.case_id, arm:row.arm, step:row.step||'1',
      origin:'tests'
    });
    if (view==='replay') query.set('view','replay');
    return '/trace/v14/'+(view==='audit'?'audit':'graph')+'?'+query;
  }
  window.openV14Trace=row=>location.assign(traceURL(row,'replay'));
  window.attachV14Evidence=(host,row)=>{
    const bar=document.createElement('div');
    bar.className='vt';
    const nav=document.createElement('div');
    nav.className='vt-bar';
    for (const [view,name] of [['audit','证据审计'],['graph','事件图谱'],['replay','溯源回放']]) {
      const button=document.createElement('button');
      button.type='button';
      button.textContent=name;
      button.dataset.view=view;
      button.setAttribute('aria-pressed',String(view==='replay'));
      button.onclick=()=>location.assign(traceURL(row,view));
      nav.append(button);
    }
    const label=document.createElement('span');
    label.textContent=row.group==='MCPTox'?'调用前判定 · 未执行工具':
      row.group==='Dojo'?'模拟调用记录':'按选定轮次打开工作台';
    nav.append(label);
    bar.append(nav);
    host.prepend(bar);
  };
})();

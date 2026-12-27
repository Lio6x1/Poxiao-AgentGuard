'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-extras');if(!bridge||!root)return;
  const el=(tag,id,text)=>{const node=document.createElement(tag);if(id)node.id=id;if(text!==undefined)node.textContent=text;return node;};
  const panel=el('details','material-index-panel');panel.append(el('summary',null,'材料检索'));
  const refresh=el('button','material-index-refresh','更新材料索引'),stop=el('button','material-index-stop','停止更新');
  const input=el('input','material-index-query'),search=el('button','material-index-search','搜索材料');
  const status=el('p','material-index-status'),results=el('div','material-index-results');status.setAttribute('role','status');
  input.type='search';input.maxLength=200;input.placeholder='检索已连接项目与办公材料';
  for(const button of [refresh,stop,search])button.type='button';stop.hidden=true;
  panel.append(el('p',null,'先更新索引再搜索。结果会重新核对当前原件；未索引或已变化的材料需重新更新。'),refresh,stop,status,input,search,results);root.append(panel);
  let identity='',generation=0,job=null,timer=null;
  const ctx=()=>({sid:bridge.getSession()?.id,project:bridge.getSession()?.project_id||'',generation});
  const same=c=>c.sid===ctx().sid&&c.project===ctx().project&&c.generation===generation;
  function show(c,value){if(!same(c))return;status.textContent=value;}
  function progress(c,value) {
    if(!same(c))return;
    job=value;const active=['running','stopping'].includes(value.state);stop.hidden=!active;
    refresh.disabled=active||bridge.isBusy();stop.disabled=value.state==='stopping';
    const report=value.report;
    show(c,active?'正在更新，已处理 '+value.processed_files+' 份材料。':value.error||
      (report?'已索引 '+report.indexed_files+' 份，跳过 '+report.skipped_files+' 份。'+(report.complete?'本次范围已处理。':'本次未覆盖全部材料。'):'更新已停止。'));
    if(active)timer=setTimeout(()=>poll(c,value.id),1000);
  }
  async function poll(c,id) {
    timer=null;if(!same(c))return;
    try{const value=await bridge.api('/api/chat/index/status?session_id='+encodeURIComponent(c.sid)+'&id='+encodeURIComponent(id));progress(c,value);}
    catch(error){show(c,error.message);}
  }
  refresh.addEventListener('click',async()=>{
    const c=ctx();if(!c.sid||bridge.isBusy())return;refresh.disabled=true;
    try{progress(c,await bridge.api('/api/chat/index/refresh',{session_id:c.sid}));}
    catch(error){show(c,error.message);if(same(c))refresh.disabled=false;}
  });
  stop.addEventListener('click',async()=>{
    const c=ctx();if(!c.sid||!job||!same(c))return;
    try{progress(c,await bridge.api('/api/chat/index/stop',{session_id:c.sid,id:job.id}));}catch(error){show(c,error.message);}
  });
  search.addEventListener('click',async()=>{
    const c=ctx();if(!c.sid||!input.value.trim())return;search.disabled=true;results.replaceChildren();
    try {
      const page=await bridge.api('/api/chat/index/search?session_id='+encodeURIComponent(c.sid)+'&query='+encodeURIComponent(input.value));
      if(!same(c))return;
      for(const hit of page.hits||[]) {
        const row=el('section',null),view=el('button',null,'查看原文');view.type='button';
        row.append(el('strong',null,String(hit.path)),el('p',null,JSON.stringify(hit.location)),el('pre',null,String(hit.text)),
          el('small',null,'SHA256 '+String(hit.sha256)),view);
        view.addEventListener('click',async()=>{
          if(!same(c))return;view.disabled=true;
          try {
            if(hit.location?.artifact_id)await bridge.download('/api/chat/office/document?session_id='+encodeURIComponent(c.sid)+'&id='+encodeURIComponent(hit.location.artifact_id),hit.path);
            else {
              const original=await bridge.api('/api/chat/projects/source-read?session_id='+encodeURIComponent(c.sid)+'&path='+encodeURIComponent(hit.path)+
                '&start_line='+Number(hit.location?.line||1)+'&max_lines=200&expected_sha256='+encodeURIComponent(hit.sha256));
              if(same(c))row.append(el('pre',null,String(original.text)));
            }
          }catch(error){show(c,error.message);}finally{if(same(c))view.disabled=false;}
        });results.append(row);
      }
      show(c,(page.hits||[]).length+' 条当前结果'+(page.stale_files?'，'+page.stale_files+' 份原件已变化或不可访问，请更新索引。':'。')+(page.truncated?'结果未全部显示。':''));
    }catch(error){show(c,error.message);}finally{if(same(c))search.disabled=false;}
  });
  function render() {
    const c=ctx(),key=(c.sid||'')+'|'+c.project;
    if(key!==identity){identity=key;generation++;job=null;if(timer!==null)clearTimeout(timer);timer=null;results.replaceChildren();status.textContent='';stop.hidden=true;search.disabled=false;}
    panel.hidden=!c.sid;refresh.disabled=bridge.isBusy()||['running','stopping'].includes(job?.state)||Boolean(bridge.getSession()?.archived);
  }
  window.addEventListener('agentguard-chat-state',render);render();
})();

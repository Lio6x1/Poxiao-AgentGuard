'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-extras');if(!bridge||!root)return;
  const el=(tag,id,text)=>{const node=document.createElement(tag);if(id)node.id=id;if(text!==undefined)node.textContent=text;return node;};
  const panel=el('details','mcp-panel');panel.append(el('summary',null,'MCP 原件连接'));
  const load=el('button','mcp-load','读取连接与原件'),material=el('select','mcp-material'),prepare=el('button','mcp-preview','预览连接');
  const connect=el('button','mcp-connect','开始发现工具'),stop=el('button','mcp-stop','停止本次连接');
  const selected=el('select','mcp-selected'),list=el('div','mcp-list'),body=el('div','mcp-preview-body'),catalog=el('div','mcp-catalog');
  const status=el('p','mcp-status');status.setAttribute('role','status');
  const materialLabel=el('label',null,'选择已上传原件 '),selectedLabel=el('label',null,'本轮使用的 MCP 连接 ');materialLabel.append(material);selectedLabel.append(selected);
  for(const button of [load,prepare,connect,stop])button.type='button';connect.hidden=stop.hidden=true;
  const help=el('a',null,'查看组件准备说明');help.href='/assets/setup.html';help.target='_blank';help.rel='noopener noreferrer';
  panel.append(el('p',null,'每个连接读取一份本会话上传的 UTF-8 原件，最多 64KiB。先发现并接受工具目录，再为本轮任务选择一个连接。'),
    load,selectedLabel,list,materialLabel,prepare,body,connect,stop,status,catalog,
    el('p',null,'发现工具会启动固定的本地 Docker 组件。实际读取仍经过 破晓智盾 审查与确认；请先启动 Docker 并准备组件。'),help);
  root.append(panel);
  let identity='',generation=0,listVersion=0,proposalVersion=0,jobVersion=0,catalogVersion=0;
  let action='',materials=[],connections=[],proposal=null,job=null,currentCatalog=null,timer=null;
  const disabling=new Set(),digest=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
  const ctx=()=>({sid:bridge.getSession()?.id,project:bridge.getSession()?.project_id||'',generation});
  const same=c=>c.generation===generation&&c.sid===ctx().sid&&c.project===ctx().project;
  const available=()=>Boolean(ctx().sid&&!bridge.getSession()?.archived);
  const active=()=>['discovering','stopping','awaiting_catalog'].includes(job?.state);
  const allowed=()=>available()&&!bridge.isBusy();
  const query=c=>'?session_id='+encodeURIComponent(c.sid);
  const show=(c,message)=>{if(same(c))status.textContent=String(message||'');};
  const cancelTimer=()=>{if(timer!==null)clearTimeout(timer);timer=null;};
  function clearPreview(){proposalVersion++;proposal=null;body.replaceChildren();connect.hidden=true;}
  function clearCatalog(){catalogVersion++;currentCatalog=null;catalog.replaceChildren();}
  function controls() {
    const ready=allowed(),working=Boolean(action)||active();
    load.disabled=!ready||working;prepare.disabled=!ready||working||!materials.some(item=>item.id===material.value);
    material.disabled=!ready||working;selected.disabled=!ready||working;
    connect.disabled=!ready||Boolean(action)||active()||!proposal;stop.hidden=!active();stop.disabled=!available()||Boolean(action)||job?.state==='stopping';
    for(let i=0;i<connections.length;i++) {
      const button=document.getElementById('mcp-disable-'+i);
      if(button)button.disabled=!ready||Boolean(action)||!connections[i].enabled||disabling.has(connections[i].id);
    }
    const accept=document.getElementById('mcp-accept');if(accept)accept.disabled=!ready||Boolean(action)||job?.state!=='awaiting_catalog'||!currentCatalog;
  }
  function invalidate() {
    generation++;listVersion++;jobVersion++;cancelTimer();action='';materials=[];connections=[];job=null;disabling.clear();
    clearPreview();clearCatalog();material.replaceChildren();selected.replaceChildren();selected.value='';list.replaceChildren();status.textContent='';controls();
  }
  bridge.mcpConfig=()=>{
    const c=ctx();return available()&&identity===(c.sid||'')+'|'+c.project&&connections.some(row=>row.id===selected.value&&row.enabled&&!disabling.has(row.id))?selected.value:null;
  };
  function paintConnections(c) {
    if(!same(c))return;const keep=selected.value;list.replaceChildren();selected.replaceChildren();
    const none=el('option',null,'不使用 MCP 连接');none.value='';selected.append(none);
    connections.forEach((item,index)=>{
      const row=el('section',null),button=el('button','mcp-disable-'+index,item.enabled?'禁用此连接':'已禁用');button.type='button';
      row.append(el('strong',null,String(item.name||item.material_name||item.id)),el('p',null,String(item.material_name||'')),
        el('small',null,'SHA256 '+String(item.sha256||'')),el('p',null,(item.capabilities||[]).map(String).join('、')),button);list.append(row);
      if(item.enabled){const option=el('option',null,String(item.name||item.material_name||item.id));option.value=item.id;selected.append(option);}
      const version=listVersion;
      button.addEventListener('click',async()=>{
        if(!same(c)||version!==listVersion||!allowed()||action||!item.enabled||disabling.has(item.id))return;
        disabling.add(item.id);if(selected.value===item.id)selected.value='';controls();
        try {
          const value=await bridge.api('/api/chat/extensions/disable',{session_id:c.sid,config_id:item.id});
          if(!same(c)||version!==listVersion)return;
          if(value?.connection?.id!==item.id||value.connection.enabled!==false)throw new Error('禁用结果尚未完整确认，请重新读取连接。');
          connections=connections.map(other=>other.id===item.id?value.connection:other);listVersion++;paintConnections(c);show(c,'连接已禁用。历史记录继续保留。');
        } catch(error){show(c,error.message+' 请重新读取连接核对；本轮已取消选择此连接。');}
        finally{if(same(c)){disabling.delete(item.id);controls();}}
      });
    });
    selected.value=connections.some(item=>item.enabled&&item.id===keep&&!disabling.has(item.id))?keep:'';controls();
  }
  async function readList() {
    const c=ctx();if(!allowed()||action||active())return;
    const version=++listVersion;action='load';clearPreview();controls();show(c,'正在读取本会话的连接与原件。');
    try {
      const value=await bridge.api('/api/chat/extensions'+query(c));if(!same(c)||version!==listVersion)return;
      if(!Array.isArray(value?.materials)||!Array.isArray(value?.connections))throw new Error('连接列表格式无效，请重新读取。');
      materials=value.materials;connections=value.connections;material.replaceChildren();
      const none=el('option',null,'请选择一份原件');none.value='';material.append(none);
      for(const item of materials){const option=el('option',null,String(item.name)+' · '+Number(item.size)+' 字节');option.value=item.id;material.append(option);}
      material.value='';paintConnections(c);show(c,materials.length?'已读取。接受目录后，请为本轮任务明确选择连接。':'暂无可连接原件。请先上传 UTF-8 文本文件，再读取列表。');
    } catch(error){show(c,error.message);}
    finally{if(same(c)&&version===listVersion){action='';controls();}}
  }
  prepare.addEventListener('click',async()=>{
    const c=ctx(),id=material.value;if(!allowed()||action||active()||!materials.some(item=>item.id===id))return;
    clearPreview();const version=proposalVersion;action='preview';controls();
    try {
      const value=await bridge.api('/api/chat/extensions/preview',{session_id:c.sid,artifact_id:id});
      if(!same(c)||version!==proposalVersion||material.value!==id)return;
      if(!value?.id||!digest(value.digest)||!digest(value.sha256))throw new Error('预览缺少完整摘要，请重新预览。');
      proposal=value;body.append(el('h3',null,'请核对本次连接'),el('strong',null,String(value.material_name||'')),
        el('p',null,String(value.description||'')),el('p',null,Number(value.size)+' 字节'),el('small',null,'SHA256 '+value.sha256));
      connect.hidden=false;show(c,'预览尚未启动组件。点击“开始发现工具”后再审阅实际工具目录。');
    } catch(error){show(c,error.message);}
    finally{if(same(c)){action='';controls();}}
  });
  connect.addEventListener('click',async()=>{
    const c=ctx(),value=proposal;if(!allowed()||action||active()||!value)return;
    clearPreview();action='connect';jobVersion++;controls();show(c,'正在启动组件并发现工具，请等待清理结果。');
    try {
      const result=await bridge.api('/api/chat/extensions/connect',{session_id:c.sid,proposal_id:value.id,digest:value.digest});
      if(!same(c))return;if(typeof result?.id!=='string')throw new Error('连接操作身份缺失，请重新读取。');paintJob(c,result);
    } catch(error){show(c,error.message+' 请检查 Docker 和组件准备情况。');}
    finally{if(same(c)){action='';controls();}}
  });
  function queue(c,id) {
    cancelTimer();if(!same(c)||job?.id!==id||!active()||action==='accept'||action==='stop')return;
    const version=jobVersion;timer=setTimeout(()=>{timer=null;return poll(c,id,version);},1000);
  }
  async function poll(c,id,version) {
    if(!same(c)||job?.id!==id||version!==jobVersion)return;
    try {
      const value=await bridge.api('/api/chat/extensions/job'+query(c)+'&id='+encodeURIComponent(id));
      if(!same(c)||job?.id!==id||version!==jobVersion)return;
      if(value?.id!==id){clearCatalog();cancelTimer();job={id,state:'unknown'};throw new Error('连接操作身份变化，请重新读取核对。');}
      paintJob(c,value);
    } catch(error){show(c,error.message);if(same(c)&&version===jobVersion)queue(c,id);controls();}
  }
  function paintCatalog(c,value) {
    const item=value.catalog;clearCatalog();
    if(!item||!digest(item.digest)||!Array.isArray(item.tools)||item.tools.length>32){show(c,'工具目录缺少完整摘要，请停止后重新发现。');return;}
    currentCatalog=JSON.stringify(item);const version=catalogVersion;
    catalog.append(el('h3',null,'请审阅实际工具目录'),el('p',null,'接受目录只保存连接配置。实际任务的每次读取仍需审查与确认。'));
    for(const tool of item.tools)catalog.append(el('strong',null,String(tool.name||'')),el('pre',null,String(tool.description||'')));
    catalog.append(el('small',null,'目录摘要 '+item.digest));
    const accept=el('button','mcp-accept','接受此工具目录');accept.type='button';catalog.append(accept);
    accept.addEventListener('click',async()=>{
      if(!same(c)||!allowed()||action||job?.id!==value.id||job?.state!=='awaiting_catalog'||version!==catalogVersion||currentCatalog!==JSON.stringify(item))return;
      catalogVersion++;jobVersion++;cancelTimer();action='accept';accept.disabled=true;controls();
      try {
        const result=await bridge.api('/api/chat/extensions/accept',{session_id:c.sid,id:value.id,digest:item.digest});
        if(!same(c))return;
        if(typeof result?.connection?.id!=='string'||result.connection.enabled!==true)throw new Error('连接接受结果尚未确认，请重新读取。');
        connections=connections.filter(row=>row.id!==result.connection.id).concat([result.connection]);listVersion++;
        job={id:value.id,state:'accepted'};clearCatalog();paintConnections(c);show(c,'连接已保存。请在“本轮使用的 MCP 连接”中选择，随后发送任务。');
      } catch(error){if(same(c)){job={id:value.id,state:'unknown'};clearCatalog();show(c,error.message+' 请先重新读取连接核对，不要重复接受。');}}
      finally{if(same(c)){action='';controls();}}
    });
  }
  function paintJob(c,value) {
    if(!same(c))return;cancelTimer();job=value;
    const messages={discovering:'正在发现工具，尚未保存连接。',stopping:'正在停止并核对组件清理。',awaiting_catalog:'组件已收尾，请审阅工具目录后明确接受。',
      accepted:'连接已保存，请为本轮任务明确选择连接。',cancelled:'本次连接操作已停止。',failed:'连接未完成，请检查 Docker、固定镜像与组件准备说明后重试。',
      unknown:'本次组件状态尚未完整确认，请先核对清理结果，不要重复启动。'};
    show(c,value.error||messages[value.state]||'连接状态尚未确认，请重新读取。');
    if(value.state==='awaiting_catalog') {
      if(currentCatalog!==JSON.stringify(value.catalog))paintCatalog(c,value);
    } else clearCatalog();
    controls();if(active())queue(c,value.id);
  }
  stop.addEventListener('click',async()=>{
    const c=ctx(),id=job?.id;if(!available()||action||!active()||job.state==='stopping')return;
    jobVersion++;cancelTimer();clearCatalog();job={id,state:'stopping'};action='stop';controls();
    try {
      const value=await bridge.api('/api/chat/extensions/stop',{session_id:c.sid,id});
      if(!same(c)||job?.id!==id)return;
      if(value?.id!==id||!['stopping','cancelled','failed','unknown','accepted'].includes(value.state)) {
        job={id,state:'unknown'};throw new Error('停止操作尚未完整确认，请重新读取核对。');
      }
      paintJob(c,value);
    } catch(error){show(c,error.message);}
    finally{if(same(c)){action='';controls();if(active())queue(c,id);}}
  });
  material.addEventListener('change',()=>{clearPreview();controls();});selected.addEventListener('change',()=>{
    if(!connections.some(item=>item.enabled&&item.id===selected.value&&!disabling.has(item.id)))selected.value='';controls();
  });load.addEventListener('click',readList);
  function render(){const c=ctx(),next=(c.sid||'')+'|'+c.project;if(next!==identity){identity=next;invalidate();}panel.hidden=!c.sid;controls();}
  window.addEventListener('agentguard-chat-state',render);window.addEventListener('pagehide',cancelTimer);render();
})();

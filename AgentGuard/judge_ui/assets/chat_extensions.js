'use strict';
(() => {
  const bridge = window.AgentGuardChat, root = document.getElementById('chat-extras');
  if (!bridge || !root) return;
  const nodes = {}, controls = [], running = state => ['running','stopping','awaiting_approval'].includes(state);
  let generation = 0, identity = '', previousState = '', pending = 0, detail = {}, hostsDirty = false;
  let devices = [], lastJob = null, proposal = null;
  const requests = {general:0,documents:0,tasks:0,remote:0};
  const taskStates={running:'正在执行',paused:'已暂停',interrupted:'已中断',complete:'已完成',unknown:'效果待核查',failed:'未完成',cancelled:'已停止'};
  const taskReasons={restart:'服务曾重启',deadline:'已到本次任务时限',model_budget:'模型请求预算已用完',
    tool_budget:'工具调用预算已用完',journal_capacity:'进度记录容量已满',reconciliation:'请先核对实际效果',
    ASK:'等待人工确认',cancelled:'用户已停止',failed:'上次执行未完成',reconciled:'已核对实际效果'};
  const session = () => bridge.getSession();
  const context = () => ({sid:session()?.id, generation});
  const same = value => value.sid === session()?.id && value.generation === generation;
  const el = (tag, id, text) => {
    const node = document.createElement(tag);
    if (id) { node.id=id; nodes[id]=node; }
    if (text !== undefined) node.textContent=text;
    return node;
  };
  function button(id,text,action,kind='general') {
    const node=el('button',id,text); node.type='button'; controls.push({node,kind});
    node.addEventListener('click', () => {
      if (node.disabled) return;
      return act(action);
    });
    return node;
  }
  function input(id,label,tag='input',kind='general') {
    const box=el('label',null,label), node=el(tag,id);
    if (tag==='input') node.type='text';
    box.append(node); controls.push({node,kind}); return box;
  }
  function panel(id,title) {
    const node=el('details',id), summary=el('summary',null,title);
    node.className='chat-extra-panel'; node.append(summary); root.append(node); return node;
  }
  const note=el('p','extras-note','网页、文档、任务与配对设备按本会话权限使用。');
  note.setAttribute('role','status');
  note.className='chat-extra-note'; root.append(note);
  const general=panel('extras-general-panel','网页与文档');
  general.append(el('p',null,'允许的网页主机逐行填写，例如 example.org。只读取公开 HTTPS 文本。'));
  general.append(input('extras-web-hosts','允许访问的主机','textarea','upload'));
  nodes['extras-web-hosts'].rows=2;
  nodes['extras-web-hosts'].addEventListener('input',()=>{hostsDirty=true;});
  general.append(button('extras-web-save','保存网页权限',async ctx=>{
    const allowed_hosts=nodes['extras-web-hosts'].value.split(/[\s,，]+/).filter(Boolean);
    await ensure(ctx);
    const owned=context();
    const result=await bridge.api('/api/chat/general',{session_id:owned.sid,allowed_hosts});
    if (!same(owned)) return;
    hostsDirty=false; nodes['extras-web-hosts'].value=result.allowed_hosts.join('\n');
    note.textContent='已保存本会话的网页访问权限。发送消息前勾选文件工具即可使用。';
    bridge.enableFiles?.();
  },'upload'));
  const upload=input('extras-document-file','Word / PDF 文档（最多64KiB）','input','upload');
  nodes['extras-document-file'].type='file'; nodes['extras-document-file'].accept='.docx,.pdf';
  general.append(upload,button('extras-document-upload','上传文档',async ctx=>{
    const file=nodes['extras-document-file'].files?.[0];
    if (!file) throw new Error('请先选择 DOCX 或 PDF 文档。');
    if (!/\.(docx|pdf)$/i.test(file.name) || file.size<1 || file.size>65536) throw new Error('DOCX/PDF 单文档最多64KiB。表格可使用 CSV 文本上传。');
    await ensure(ctx); const owned=context(), bytes=new Uint8Array(await file.arrayBuffer());
    if (!same(owned)) return;
    let binary=''; for (const byte of bytes) binary+=String.fromCharCode(byte);
    const document=await bridge.api('/api/chat/documents/upload',{session_id:owned.sid,name:file.name,content_base64:btoa(binary)});
    if (!same(owned)) return;
    nodes['extras-document-file'].value='';
    bridge.chooseMaterial?.('document',document);
    bridge.enableFiles?.(); await bridge.refreshFiles();
    if (!same(owned)) return;
    await loadDocuments(); note.textContent='文档已上传并完成隔离文本解析。可让 AI 阅读文档并生成 Markdown、CSV 或 JSON 报告。';
  },'upload'),el('p',null,'提取文本不包含OCR或完整视觉排版；原件可下载。聊天导出支持Markdown、TXT、CSV、JSON。'));
  general.append(el('div','extras-documents'),button('extras-documents-refresh','刷新文档',loadDocuments,'session'));
  const tasksPanel=panel('extras-task-panel','任务记录与恢复');
  tasksPanel.append(el('p',null,'查看实际请求和工具预算。恢复会继续原目标，并可能调用已配置的模型；结果不确定的任务需先核对实际效果。'),
    el('div','extras-tasks'),button('extras-tasks-refresh','刷新任务',loadTasks,'session'));
  const remote=panel('extras-remote-panel','远程项目');
  remote.append(el('p','extras-remote-status','点击刷新查看连接器监听与设备状态。'),
    button('extras-remote-refresh','刷新设备',loadRemote,'remote'),
    input('extras-remote-label','电脑名称','input','remote'),
    button('extras-remote-pair','创建短时配对码',async ctx=>{
      const value=await bridge.api('/api/chat/remote/pair',{label:nodes['extras-remote-label'].value.trim()||'我的电脑'});
      if (!same(ctx)) return;
      nodes['extras-remote-pair-code'].textContent='配对码：'+value.code+'\n到期：'+new Date(value.expires_at*1000).toLocaleString();
      note.textContent='在需要授权的电脑上使用本次配对码连接。配对码仅用于一次配对，请妥善保管。';
    },'remote'),el('pre','extras-remote-pair-code'),el('div','extras-remote-devices'));
  const selectors=el('div',null); selectors.className='chat-extra-row';
  selectors.append(input('extras-remote-device','配对设备','select','remote'),input('extras-remote-project','设备已授权项目','select','remote'));
  nodes['extras-remote-device'].addEventListener('change',renderProjects);
  nodes['extras-remote-project'].addEventListener('change',()=>{proposal=null;renderCapabilities();sync();});
  remote.append(selectors,el('p','extras-remote-capabilities'),button('extras-remote-bind','在聊天中使用此项目',async ctx=>{
    await ensure(ctx); const owned=context();
    const device=devices.find(d=>d.id===nodes['extras-remote-device'].value);
    if(!device?.product||!device.capabilities?.includes('tool')) throw new Error('此连接器仅支持下方手动操作，请升级并启用聊天项目工具。');
    const result=await bridge.api('/api/chat/targets/select',{session_id:owned.sid,device_id:device.id,project_id:nodes['extras-remote-project'].value});
    if(same(owned)){bridge.accept(result);note.textContent='已连接远程项目。现在可直接在聊天中发出读取或修改任务。';}
  },'remote'),button('extras-remote-detach','断开此会话的远程项目',async ctx=>{
    await ensure(ctx);const owned=context();const result=await bridge.api('/api/chat/targets/clear',{session_id:owned.sid});
    if(same(owned)){bridge.accept(result);note.textContent='已断开此会话的远程项目。';}
  },'session'));
  const manual=el('details','extras-remote-manual'); manual.append(el('summary',null,'手动项目操作'));
  manual.append(button('extras-remote-legacy-bind','连接旧式手动操作',async ctx=>{
    await ensure(ctx);const owned=context();
    await bridge.api('/api/chat/remote/bind',{session_id:owned.sid,device_id:nodes['extras-remote-device'].value,project_id:nodes['extras-remote-project'].value});
    if(same(owned))note.textContent='已连接旧式手动操作；聊天项目工具需使用新版连接器。';
  },'remote'));
  manual.append(el('p',null,'先连接会话到设备项目，再选择操作。修改先预览，核对完整差异后再确认应用；设备端仍会再次请求本机批准。'));
  manual.append(input('extras-remote-action','操作','select','remote'));
  for (const [value,label] of [['list','列出文件'],['read','读取文件'],['propose','预览修改']]) {
    const option=el('option',null,label); option.value=value; nodes['extras-remote-action'].append(option);
  }
  nodes['extras-remote-action'].value='list';
  manual.append(input('extras-remote-args','操作参数（JSON）','textarea','remote'));
  nodes['extras-remote-args'].rows=4; nodes['extras-remote-args'].value='{"path":"","cursor":0}';
  nodes['extras-remote-action'].addEventListener('change',()=>{
    const examples={list:{path:'',cursor:0},read:{path:'README.md',start_line:1,max_lines:100},propose:{edits:[{path:'notes.txt',expected_sha256:null,new_content:'新文件内容'}]}};
    nodes['extras-remote-args'].value=JSON.stringify(examples[nodes['extras-remote-action'].value],null,2);
    proposal=null; sync();
  });
  manual.append(button('extras-remote-submit','派发所选操作',async ctx=>{
    await ensure(ctx); const owned=context(), action=nodes['extras-remote-action'].value;
    if (!['list','read','propose'].includes(action)) throw new Error('请选择列文件、读取或预览修改。');
    const raw=nodes['extras-remote-args'].value;
    if (raw.length>65536) throw new Error('操作参数过长。');
    const args=JSON.parse(raw);
    if (!args || Array.isArray(args) || typeof args!=='object') throw new Error('操作参数须为 JSON 对象。');
    proposal=null;
    const result=await submit(owned,action,args);
    if (same(owned)) showJob(result);
  },'remote'),button('extras-remote-job-refresh','刷新操作结果',async ctx=>{
    if (!lastJob) throw new Error('还没有已派发的操作。');
    const result=await bridge.api('/api/chat/remote/job?job_id='+encodeURIComponent(lastJob));
    if (same(ctx)) showJob(result);
  },'remote'),button('extras-remote-cancel','取消当前操作',async ctx=>{
    if (!lastJob) throw new Error('还没有已派发的操作。');
    const result=await bridge.api('/api/chat/remote/cancel',{job_id:lastJob});
    if (same(ctx)) showJob(result);
  },'remote'),el('pre','extras-remote-result'));
  manual.append(button('extras-remote-apply','确认应用以上差异',async ctx=>{
    if (!proposal) throw new Error('请先取得当前项目的实际修改预览。');
    const exact=proposal; proposal=null;
    const result=await submit(ctx,'apply',{change_id:exact.change_id,digest:exact.digest});
    if (same(ctx)) showJob(result);
  },'apply'));
  remote.append(manual);
  remote.addEventListener('toggle',()=>{if(remote.open) return act(loadRemote);});

  async function ensure(ctx) {
    if (ctx.sid) { if (!same(ctx)) throw new Error('已切换会话，请重新操作。'); return; }
    await bridge.ensureSession();
    if (!session()?.id) throw new Error('请先创建会话。');
    render();
  }
  async function act(action) {
    const ctx=context(); pending++; sync();
    try { return await action(ctx); }
    catch(error) { if (same(ctx) || !ctx.sid) note.textContent=error.message||'操作未完成，请刷新核对。'; }
    finally { pending--; sync(); }
  }
  function sync() {
    const row=session(), busy=Boolean(pending || bridge.isBusy() || detail.busy || running(row?.state));
    const images=Boolean(detail.imagesSelected || row?.turns?.some(turn=>turn.images?.length));
    for (const {node,kind} of controls) {
      node.disabled=detail.enabled===false || busy || Boolean(row?.archived)
        || (kind==='session' && !row?.id) || (kind==='apply' && (!proposal || proposal.sid!==row?.id));
    }
    tasksPanel.hidden=!row?.id;
    nodes['extras-remote-apply'].hidden=!proposal;
    for (const node of [...dynamicControls.tasks,...dynamicControls.remote]) node.disabled=busy || Boolean(row?.archived) || node.dataset.fenced==='true';
  }
  const dynamicControls={tasks:[],remote:[]};
  function scopedLoad(kind,route,apply) {
    const ctx=context(), request=++requests[kind];
    if (!ctx.sid && kind!=='remote') return Promise.resolve();
    return bridge.api(route).then(value=>{if(same(ctx)&&requests[kind]===request) apply(value);})
      .catch(error=>{if(same(ctx)&&requests[kind]===request) note.textContent=error.message||'读取状态失败。';});
  }
  function loadGeneral() {
    return scopedLoad('general','/api/chat/general?session_id='+encodeURIComponent(session()?.id||''),value=>{
      if(!hostsDirty) nodes['extras-web-hosts'].value=value.allowed_hosts.join('\n');
    });
  }
  function loadDocuments() {
    return scopedLoad('documents','/api/chat/documents?session_id='+encodeURIComponent(session()?.id||''),value=>{
      const list=nodes['extras-documents']; list.replaceChildren();
      for (const doc of value.documents||[]) {
        const row=el('div',null); row.className='chat-extra-item';
        const label=el('span',null,doc.name+' · '+doc.size+' 字节 · 已提取文本');
        const download=el('button',null,'下载原件'); download.type='button';
        const owned=context(); download.addEventListener('click',()=>act(async()=>{
          if (!same(owned)) return;
          if (!bridge.download) throw new Error('文档下载入口不可用。');
          await bridge.download('/api/chat/document?session_id='+encodeURIComponent(owned.sid)+'&id='+encodeURIComponent(doc.id),doc.name);
        }));
        row.append(label,download);
        if(bridge.chooseMaterial){const choose=el('button',null,'用于本轮');choose.type='button';choose.className='material-select';choose.disabled=bridge.isBusy()||Boolean(session()?.archived);
          choose.addEventListener('click',()=>{if(!same(owned)||bridge.isBusy())return;try{bridge.chooseMaterial('document',doc);choose.textContent='已选择';}catch(error){note.textContent=error.message;}});row.append(choose);}
        list.append(row);
      }
      if (!value.documents?.length) list.append(el('p',null,'还没有上传的 Word/PDF 文档。'));
    });
  }
  function loadTasks() {
    if (!session()?.id) { nodes['extras-tasks'].replaceChildren(); return Promise.resolve(); }
    return scopedLoad('tasks','/api/chat/tasks?session_id='+encodeURIComponent(session().id),value=>{
      const list=nodes['extras-tasks']; list.replaceChildren();
      dynamicControls.tasks=[];
      for (const task of value.tasks||[]) {
        const row=el('div',null); row.className='chat-extra-item';
        const info=el('div',null), budget=task.budget||{}, used=task.used||{};
        info.append(el('strong',null,String(task.goal||'任务').slice(0,2000)),el('p',null,
          '状态：'+(taskStates[task.state]||'待核对')+' · 模型请求 '+(used.model_requests||0)+'/'+(budget.model_requests??'—')+
          ' · 工具 '+(used.tool_calls||0)+'/'+(budget.tool_calls??'—')+(task.reason?' · '+(taskReasons[task.reason]||'请核对上次执行记录'):'')));
        row.append(info);
        if (['interrupted','paused','unknown'].includes(task.state)) {
          const resume=el('button',null,'继续任务'); resume.type='button'; resume.dataset.taskId=task.id;
          resume.dataset.fenced=String(Boolean(task.requires_reconciliation || task.state==='unknown' || ['model_budget','tool_budget','journal_capacity','deadline'].includes(task.reason)));
          const owned=context(); resume.addEventListener('click',()=>act(async()=>{
            if (!same(owned) || resume.dataset.fenced==='true') return;
            const record=await bridge.api('/api/chat/tasks/resume',{session_id:owned.sid,task_id:task.id});
            if(same(owned)) bridge.accept(record);
          }));
          dynamicControls.tasks.push(resume); row.append(resume);
          if(resume.dataset.fenced==='true') info.append(el('p',null,'先核对实际效果或建立新预算；此任务不会自动恢复。'));
        }
        list.append(row);
      }
      if(!value.tasks?.length) list.append(el('p',null,'尚无任务；发送消息后会记录预算与状态。'));
      sync();
    });
  }
  function renderProjects() {
    const chosen=devices.find(device=>device.id===nodes['extras-remote-device'].value);
    nodes['extras-remote-project'].replaceChildren();
    const projects=chosen?.product?.projects||chosen?.projects?.map(id=>({id,label:id}))||[];
    for(const project of projects) { const option=el('option',null,project.label); option.value=project.id; nodes['extras-remote-project'].append(option); }
    nodes['extras-remote-project'].value=projects[0]?.id||'';
    renderCapabilities();
    proposal=null; sync();
  }
  function loadRemote() {
    return scopedLoad('remote','/api/chat/remote',value=>{
      const listener=value.listener||{};
      nodes['extras-remote-status'].textContent=listener.enabled ? '连接器监听已启用：'+listener.url : '连接器监听未启用。请先在服务启动配置中提供 WSS 证书；本页不会自动开放网络服务。';
      devices=value.devices||[]; const list=nodes['extras-remote-devices']; list.replaceChildren();
      dynamicControls.remote=[];
      const previous=nodes['extras-remote-device'].value; nodes['extras-remote-device'].replaceChildren();
      for(const device of devices) {
        const row=el('div',null); row.className='chat-extra-item';
        row.append(el('span',null,(device.label||device.id)+' · '+(device.revoked?'已撤销':device.online?'在线':'离线')));
        const revoke=el('button',null,'撤销授权'); revoke.type='button'; revoke.dataset.fenced=String(Boolean(device.revoked));
        const owned=context(); revoke.addEventListener('click',()=>act(async()=>{
          if(!same(owned)||revoke.dataset.fenced==='true') return;
          await bridge.api('/api/chat/remote/revoke',{device_id:device.id});
          if(same(owned)) {proposal=null;await loadRemote();}
        })); dynamicControls.remote.push(revoke); row.append(revoke); list.append(row);
        if(!device.revoked) {const option=el('option',null,device.label||device.id);option.value=device.id;nodes['extras-remote-device'].append(option);}
      }
      nodes['extras-remote-device'].value=devices.some(d=>d.id===previous&&!d.revoked)?previous:devices.find(d=>!d.revoked)?.id||'';
      renderProjects();
      if(!devices.length) list.append(el('p',null,'尚无配对设备。配对后，只能访问设备本机明确授权的项目。'));
      sync();
    });
  }
  function renderCapabilities(){
    const device=devices.find(d=>d.id===nodes['extras-remote-device'].value);
    const project=device?.product?.projects?.find(p=>p.id===nodes['extras-remote-project'].value);
    const labels={list:'文件列表',read:'代码读取与检索',apply:'修改前确认',run:'已登记命令',artifacts:'产物下载'};
    nodes['extras-remote-capabilities'].textContent=project?'可用能力：'+(project.capabilities||[]).filter(c=>labels[c]).map(c=>labels[c]).join('、'):
      device?'旧式连接器可使用手动操作；聊天项目工具需要升级连接器。':'先配对并选择设备。';
  }
  async function submit(ctx,action,args) {
    if(!same(ctx)) throw new Error('会话已切换，请重新操作。');
    const task_id='remote-task-'+crypto.randomUUID();
    return bridge.api('/api/chat/remote/submit',{session_id:ctx.sid,task_id,action,args,job_id:'job-'+crypto.randomUUID()});
  }
  function showJob(result) {
    lastJob=result.id||result.job_id||lastJob;
    const display=JSON.stringify(result,null,2);
    nodes['extras-remote-result'].textContent=display.length>65536 ? display.slice(0,65536)+'\n[结果过长，当前预览已截断；不能从截断预览应用修改。]' : display;
    const candidate=result.result;
    proposal=display.length<=65536&&result.state==='completed'&&result.action==='propose'&&candidate?.change_id&&candidate?.digest&&Array.isArray(candidate.diffs)
      ? {sid:session()?.id,change_id:candidate.change_id,digest:candidate.digest}:null;
    sync();
  }
  function render(event) {
    detail=event?.detail||detail;
    const row=session(), key=(row?.id||'')+'|'+(row?.project_id||'');
    if(key!==identity) {
      identity=key;generation++;hostsDirty=false;proposal=null;lastJob=null;
      nodes['extras-web-hosts'].value=(row?.web_allowed_hosts||[]).join('\n');
      nodes['extras-documents'].replaceChildren();nodes['extras-tasks'].replaceChildren();
      dynamicControls.tasks=[];dynamicControls.remote=[];
      devices=[];nodes['extras-remote-device'].replaceChildren();nodes['extras-remote-project'].replaceChildren();
      nodes['extras-remote-capabilities'].textContent='';
      nodes['extras-remote-result'].textContent='';nodes['extras-remote-pair-code'].textContent='';
      loadGeneral();loadDocuments();loadTasks();
    } else if(row?.state!==previousState && row?.id) loadTasks();
    previousState=row?.state;sync();
  }
  window.addEventListener('agentguard-chat-state',render);
  render();
})();

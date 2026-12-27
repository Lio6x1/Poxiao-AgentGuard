'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-extras');if(!bridge||!root)return;
  const el=(tag,id,text)=>{const node=document.createElement(tag);if(id)node.id=id;if(text!==undefined)node.textContent=text;return node;};
  const panel=el('details','memory-panel');panel.append(el('summary',null,'长期记忆'));
  const scope=el('select','memory-scope'),userOption=el('option',null,'当前用户'),projectOption=el('option','memory-project-option','当前项目');
  userOption.value='user';projectOption.value='project';scope.append(userOption,projectOption);scope.value='user';
  const scopeLabel=el('label',null,'管理范围 ');scopeLabel.append(scope);
  const use=el('input','memory-use');use.type='checkbox';use.checked=false;
  const useLabel=el('label',null,'本轮使用所选范围的记忆（默认关闭）');useLabel.append(use);
  const load=el('button','memory-load','读取记忆'),create=el('button','memory-new','新建记忆');
  const key=el('input','memory-key'),content=el('textarea','memory-content');key.type='text';key.maxLength=256;key.placeholder='记忆名称';
  content.maxLength=8192;content.rows=5;content.placeholder='填写希望保留的内容';
  const keyLabel=el('label',null,'名称 '),contentLabel=el('label',null,'内容 ');keyLabel.append(key);contentLabel.append(content);
  const prepare=el('button','memory-prepare','预览保存'),stop=el('button','memory-stop','停止本次记忆操作');stop.hidden=true;
  for(const button of [load,create,prepare,stop])button.type='button';
  const status=el('p','memory-status'),list=el('div','memory-list'),preview=el('div','memory-preview');status.setAttribute('role','status');
  panel.append(scopeLabel,useLabel,el('p',null,'记忆只作为参考资料，不改变工具权限。'),load,list,create,keyLabel,contentLabel,
    el('p',null,'预览会使用 DeepSeek 审查，可能产生 API 费用；确认后才保存或删除。'),prepare,stop,status,preview);root.append(panel);

  let identity='',generation=0,listVersion=0,proposalVersion=0,timer=null,job=null,currentProposal=null,editing=null,preparing=false,loading=false;
  const active=state=>['reviewing','awaiting_approval','running','stopping'].includes(state);
  const context=()=>({sid:bridge.getSession()?.id,project:bridge.getSession()?.project_id||'',scope:scope.value,generation});
  const same=c=>c.generation===generation&&c.sid===context().sid&&c.project===context().project&&c.scope===scope.value;
  const available=()=>Boolean(context().sid&&['user','project'].includes(scope.value)&&(scope.value!=='project'||context().project)&&!bridge.getSession()?.archived);
  const busy=()=>preparing||active(job?.state);
  const canWrite=()=>available()&&!bridge.isBusy()&&!busy();
  const show=(c,message)=>{if(same(c))status.textContent=String(message||'');};
  const query=c=>'?session_id='+encodeURIComponent(c.sid);
  const cancelTimer=()=>{if(timer!==null)clearTimeout(timer);timer=null;};
  function clearEditor(){editing=null;key.value='';content.value='';key.disabled=false;}
  function clearPreview(){proposalVersion++;currentProposal=null;preview.replaceChildren();}
  function controls() {
    const allowed=available();projectOption.disabled=!context().project;
    load.disabled=!allowed||loading;create.disabled=!allowed||bridge.isBusy()||busy();prepare.disabled=!canWrite();
    key.disabled=Boolean(editing)||!allowed||busy();content.disabled=!allowed||busy();
    use.disabled=!allowed||bridge.isBusy();stop.hidden=!active(job?.state);stop.disabled=!allowed||!active(job?.state)||job?.state==='stopping';
  }
  function invalidate() {
    generation++;listVersion++;cancelTimer();job=null;preparing=false;loading=false;use.checked=false;
    clearEditor();clearPreview();list.replaceChildren();status.textContent='';controls();
  }
  bridge.memoryMode=()=>use.checked&&available()&&identity===(context().sid||'')+'|'+context().project?scope.value:'off';

  async function prepareChange(c,action,entryKey,body,expectedRevision) {
    if(!same(c)||!canWrite()||!entryKey.trim())return;
    preparing=true;clearPreview();controls();show(c,'正在审查记忆操作，尚未保存。');
    try {
      const value=await bridge.api('/api/chat/memory/prepare',{session_id:c.sid,scope:c.scope,action,key:entryKey,content:body,expected_revision:expectedRevision});
      if(!same(c))return;
      if(!value?.id||value.scope!==undefined&&value.scope!==c.scope)throw new Error('记忆操作返回的范围不一致，请重新预览。');
      job=value;paintJob(c,value);
    } catch(error){show(c,error.message);}
    finally{if(same(c)){preparing=false;controls();}}
  }

  async function readList() {
    const c=context();if(!available()||loading)return;
    loading=true;const version=++listVersion;controls();list.replaceChildren();
    try {
      const value=await bridge.api('/api/chat/memory'+query(c)+'&scope='+encodeURIComponent(c.scope));
      if(!same(c)||version!==listVersion)return;
      if(value.scope!==c.scope)throw new Error('记忆列表的范围已变化，请重新读取。');
      list.append(el('p',null,String(value.label||'')));
      for(const [index,entry] of (value.entries||[]).entries()) {
        const row=el('section',null),edit=el('button','memory-edit-'+index,'编辑'),remove=el('button','memory-delete-'+index,'预览删除');
        edit.type=remove.type='button';
        row.append(el('strong',null,String(entry.key)),el('pre',null,String(entry.content)),
          el('small',null,'版本 '+String(entry.revision)),el('p',null,'来源 '+(entry.source_refs||[]).map(String).join('、')),edit,remove);
        const current=()=>same(c)&&version===listVersion&&canWrite();
        edit.addEventListener('click',()=>{
          if(!current())return;clearPreview();editing={key:entry.key,revision:entry.revision};key.value=entry.key;content.value=entry.content;controls();
          show(c,'正在编辑现有版本；如果内容已变化，保存会提示版本冲突，请重新读取。');
        });
        remove.addEventListener('click',()=>{
          if(!current())return;
          return prepareChange(c,'delete',entry.key,'',entry.revision);
        });list.append(row);
      }
      show(c,(value.entries||[]).length?'已读取当前范围的记忆。':'当前范围暂无记忆。');
    } catch(error){show(c,error.message);}
    finally{if(same(c)&&version===listVersion){loading=false;controls();}}
  }

  function paintProposal(c,value) {
    const proposal=value.proposal;clearPreview();
    if(!proposal||typeof proposal.digest!=='string'||!/^[0-9a-f]{64}$/.test(proposal.digest)) {
      show(c,'预览缺少完整确认摘要，请停止后重新预览。');return;
    }
    currentProposal=proposal;const version=proposalVersion;
    preview.append(el('h3',null,'请确认本次记忆操作'),el('p',null,String(proposal.scope_label||'')+' · '+String(proposal.tool||'')),
      el('strong',null,String(proposal.key||'')),el('p',null,'原内容'),el('pre',null,String(proposal.previous_content||'')),
      el('p',null,proposal.tool==='memory.delete'?'确认后将删除此条当前记忆。':'确认后将保存以下内容。'),el('pre',null,String(proposal.content||'')),
      el('p',null,'原版本 '+String(proposal.expected_revision||'')),
      el('p',null,'审查说明 '+(proposal.guard_reasons||[]).map(String).join('；')),
      el('p',null,'删除仅移除当前记忆；历史对话和审计记录继续保留。'));
    const approve=el('button','memory-approve','确认本次操作'),reject=el('button','memory-reject','拒绝本次操作');approve.type=reject.type='button';
    async function decide(approved) {
      if(!same(c)||bridge.isBusy()||currentProposal!==proposal||version!==proposalVersion||job?.id!==value.id||job?.state!=='awaiting_approval')return;
      // Invalidate both buttons before the request, including retained DOM
      // references, so a second click cannot send another confirmation.
      proposalVersion++;cancelTimer();approve.disabled=reject.disabled=true;
      try {
        const updated=await bridge.api('/api/chat/memory/approve',{session_id:c.sid,id:value.id,digest:proposal.digest,approved});
        if(!same(c))return;
        if(updated.id!==value.id)throw new Error('记忆确认返回的操作身份不一致，请重新读取。');
        paintJob(c,updated);
      } catch(error){if(same(c)){show(c,error.message);clearPreview();if(job)queue(c,job.id);}}
    }
    approve.addEventListener('click',()=>decide(true));reject.addEventListener('click',()=>decide(false));preview.append(approve,reject);
  }
  function queue(c,id) {
    cancelTimer();if(!same(c)||job?.id!==id||!active(job.state))return;
    timer=setTimeout(()=>{timer=null;return poll(c,id);},1000);
  }
  async function poll(c,id) {
    if(!same(c)||job?.id!==id)return;
    try {
      const value=await bridge.api('/api/chat/memory/job'+query(c)+'&id='+encodeURIComponent(id));
      if(!same(c)||job?.id!==id)return;
      if(value.id!==id)throw new Error('记忆操作身份不一致，请重新读取。');
      paintJob(c,value);
    } catch(error){if(same(c)&&job?.id===id){show(c,error.message);queue(c,id);}}
  }
  function paintJob(c,value) {
    if(!same(c))return;cancelTimer();job=value;
    const names={reviewing:'正在审查，尚未保存。',awaiting_approval:'请核对下方预览，再确认或拒绝。',running:'正在处理已确认的操作。',
      stopping:'正在停止，请等待当前操作收尾。',completed:'操作完成。请点击“读取记忆”查看当前内容。',rejected:'本次操作已拒绝。',failed:'本次操作未完成，请重新读取当前记忆。',
      unknown:'本次效果尚未确认，请重新读取核对；不要重复提交。',cancelled:'本次操作已停止，已产生的效果请重新读取核对。'};
    show(c,value.error||names[value.state]||'状态尚未确认，请重新读取核对。');
    if(value.state==='awaiting_approval') {
      if(!currentProposal||currentProposal.digest!==value.proposal?.digest)paintProposal(c,value);
    } else clearPreview();
    if(['completed','unknown','cancelled'].includes(value.state)) {
      listVersion++;loading=false;list.replaceChildren();clearEditor();
    }
    controls();if(active(value.state))queue(c,value.id);
  }

  load.addEventListener('click',readList);
  create.addEventListener('click',()=>{if(!canWrite())return;clearEditor();clearPreview();controls();});
  prepare.addEventListener('click',()=>{
    const c=context();if(!canWrite())return;
    if(editing&&key.value!==editing.key){show(c,'记忆名称已变化，请点击“新建记忆”后重新填写。');return;}
    return prepareChange(c,'set',key.value,content.value,editing?editing.revision:'absent');
  });
  stop.addEventListener('click',async()=>{
    const c=context(),id=job?.id;if(!available()||!id||!active(job.state)||stop.disabled)return;
    stop.disabled=true;
    try{
      const value=await bridge.api('/api/chat/memory/stop',{session_id:c.sid,id});
      if(!same(c)||job?.id!==id)return;
      if(value.id!==id)throw new Error('记忆停止返回的操作身份不一致，请重新读取。');
      paintJob(c,value);
    }
    catch(error){show(c,error.message);if(same(c))controls();}
  });
  scope.addEventListener('change',()=>invalidate());
  function render() {
    const c=context(),next=(c.sid||'')+'|'+c.project;
    if(next!==identity){identity=next;invalidate();}
    panel.hidden=!c.sid;controls();
  }
  window.addEventListener('agentguard-chat-state',render);render();
})();

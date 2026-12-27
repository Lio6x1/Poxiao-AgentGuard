'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-extras');if(!bridge||!root)return;
  const el=(tag,id,text)=>{const node=document.createElement(tag);if(id)node.id=id;if(text!==undefined)node.textContent=text;return node;};
  const panel=el('details','skills-panel');panel.append(el('summary',null,'可复用流程'));
  const load=el('button','skills-load','读取流程'),available=el('select','skills-available'),prepare=el('button','skills-preview','预览流程');
  const selected=el('select','skills-selected'),inputs=el('textarea','skills-inputs'),list=el('div','skills-installed'),body=el('div','skills-preview-body'),status=el('p','skills-status');
  inputs.rows=4;inputs.maxLength=16384;inputs.placeholder='填写所选流程的 JSON 输入，例如 {"topic":"需要整理的主题"}';status.setAttribute('role','status');
  for(const button of [load,prepare])button.type='button';
  const selectedLabel=el('label',null,'本轮使用的流程 ');selectedLabel.append(selected);
  const availableLabel=el('label',null,'可接受的公开流程 ');availableLabel.append(available);
  const inputLabel=el('label',null,'本轮流程输入（JSON） ');inputLabel.append(inputs);
  panel.append(el('p',null,'流程提供参考步骤，不增加工具权限。资料报告需开启文件工具；代码检查还需连接项目。'),
    load,selectedLabel,inputLabel,list,availableLabel,prepare,body,status);root.append(panel);
  let identity='',generation=0,version=0,action='',installed=[],builtins=[],proposal=null;
  const ctx=()=>({sid:bridge.getSession()?.id,project:bridge.getSession()?.project_id||'',generation});
  const same=c=>c.generation===generation&&c.sid===ctx().sid&&c.project===ctx().project;
  const allowed=()=>Boolean(ctx().sid&&!bridge.getSession()?.archived&&!bridge.isBusy());
  const show=(c,message)=>{if(same(c))status.textContent=String(message||'');};
  const clearPreview=()=>{version++;proposal=null;body.replaceChildren();};
  const controls=()=>{
    const ready=allowed()&&!action;load.disabled=!ready;prepare.disabled=!ready||!builtins.some(r=>r.id===available.value);
    available.disabled=selected.disabled=inputs.disabled=!ready;
    const accept=document.getElementById('skills-accept');if(accept)accept.disabled=!ready||!proposal;
    installed.forEach((item,index)=>{const node=document.getElementById('skills-disable-'+index);if(node)node.disabled=!ready||!item.enabled;});
  };
  function blankInputs(){
    const row=installed.find(r=>r.id===selected.value&&r.enabled),schema=row?.input_schema;
    inputs.value=row?JSON.stringify(Object.fromEntries((schema?.required||[]).map(key=>[key,''])),null,2):'';
  }
  bridge.skillConfig=()=>{
    if(!ctx().sid||bridge.getSession()?.archived||identity!==(ctx().sid||'')+'|'+ctx().project)return null;
    if(!installed.some(r=>r.enabled&&r.id===selected.value))return null;
    let value;try{value=JSON.parse(inputs.value);}catch(error){throw new Error('流程输入必须为有效的 JSON 对象。');}
    if(!value||Array.isArray(value)||typeof value!=='object'||new TextEncoder().encode(JSON.stringify(value)).length>16384)throw new Error('流程输入必须为16KiB以内的 JSON 对象。');
    return {config_id:selected.value,inputs:value};
  };
  function paint(c){
    if(!same(c))return;const keep=selected.value;selected.replaceChildren();list.replaceChildren();
    const none=el('option',null,'不使用流程');none.value='';selected.append(none);
    installed.forEach((item,index)=>{
      if(item.enabled){const option=el('option',null,String(item.name));option.value=item.id;selected.append(option);}
      const row=el('section',null),button=el('button','skills-disable-'+index,item.enabled?'停用此流程':'已停用');button.type='button';
      row.append(el('strong',null,String(item.name)),el('p',null,String(item.description||'')),
        el('small',null,'摘要 '+String(item.sha256)),el('p',null,'所需工具：'+(item.required_tool_ids||[]).map(String).join('、')),button);list.append(row);
      const stamp=generation;
      button.addEventListener('click',async()=>{
        if(!same(c)||stamp!==generation||!allowed()||action||!item.enabled)return;
        action='disable';if(selected.value===item.id){selected.value='';inputs.value='';}clearPreview();controls();
        try{
          const value=await bridge.api('/api/chat/skills/disable',{session_id:c.sid,id:item.id});if(!same(c))return;
          if(value?.skill?.id!==item.id||value.skill.enabled!==false)throw new Error('停用尚未确认，请重新读取流程。');
          installed=installed.map(r=>r.id===item.id?value.skill:r);paint(c);show(c,'流程已停用，历史任务与产物保留。');
        }catch(error){show(c,error.message+' 本轮已取消选择此流程，请重新读取核对。');}
        finally{if(same(c)){action='';controls();}}
      });
    });
    selected.value=installed.some(r=>r.id===keep&&r.enabled)?keep:'';if(!selected.value)inputs.value='';controls();
  }
  load.addEventListener('click',async()=>{
    const c=ctx();if(!allowed()||action)return;clearPreview();const stamp=version;action='load';controls();
    try{
      const value=await bridge.api('/api/chat/skills?session_id='+encodeURIComponent(c.sid));if(!same(c)||stamp!==version)return;
      if(!Array.isArray(value?.available)||!Array.isArray(value.installed))throw new Error('流程列表格式无效。');
      builtins=value.available;installed=value.installed;available.replaceChildren();
      const none=el('option',null,'请选择公开流程');none.value='';available.append(none);
      for(const item of builtins){const option=el('option',null,String(item.name));option.value=item.id;available.append(option);}available.value='';
      paint(c);show(c,'请预览并接受流程，再在本轮明确选择；不会自动打开工具。');
    }catch(error){show(c,error.message);}
    finally{if(same(c)){action='';controls();}}
  });
  prepare.addEventListener('click',async()=>{
    const c=ctx(),id=available.value;if(!allowed()||action||!builtins.some(r=>r.id===id))return;
    clearPreview();const stamp=version;action='preview';controls();
    try{
      const value=await bridge.api('/api/chat/skills/prepare',{session_id:c.sid,builtin_id:id});if(!same(c)||stamp!==version||available.value!==id)return;
      const manifest=value?.manifest;
      if(!value?.id||typeof value.digest!=='string'||!/^[0-9a-f]{64}$/.test(value.digest)||!manifest||manifest.id!==id)throw new Error('需要重新预览完整流程。');
      proposal=value;body.append(el('h3',null,String(manifest.name)),el('p',null,String(manifest.description)),
        el('p',null,'所需工具：'+manifest.required_tool_ids.map(String).join('、')),el('pre',null,JSON.stringify(manifest,null,2)),el('small',null,'接受摘要 '+value.digest));
      const accept=el('button','skills-accept','接受此流程');accept.type='button';body.append(accept);
      accept.addEventListener('click',async()=>{
        if(!same(c)||!allowed()||action||stamp!==version||proposal!==value)return;
        action='accept';version++;proposal=null;controls();
        try{
          const result=await bridge.api('/api/chat/skills/accept',{session_id:c.sid,id:value.id,digest:value.digest});if(!same(c))return;
          if(!result?.skill?.id||result.skill.enabled!==true)throw new Error('接受尚未确认，请重新读取流程。');
          installed=installed.filter(r=>r.id!==result.skill.id).concat([result.skill]);clearPreview();paint(c);
          show(c,'流程已接受。请为本轮选择并填写输入，再发送任务。');
        }catch(error){if(same(c)){clearPreview();show(c,error.message+' 请重新读取核对，不要重复接受。');}}
        finally{if(same(c)){action='';controls();}}
      });
    }catch(error){show(c,error.message);}
    finally{if(same(c)){action='';controls();}}
  });
  selected.addEventListener('change',()=>{blankInputs();controls();});available.addEventListener('change',()=>{clearPreview();controls();});
  function render(){
    const next=(ctx().sid||'')+'|'+ctx().project;
    if(next!==identity){identity=next;generation++;action='';builtins=[];installed=[];clearPreview();selected.replaceChildren();available.replaceChildren();list.replaceChildren();inputs.value='';status.textContent='';}
    panel.hidden=!ctx().sid;controls();
  }
  window.addEventListener('agentguard-chat-state',render);render();
})();

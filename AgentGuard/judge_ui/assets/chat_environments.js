'use strict';
(() => {
  function create({api,getContext,sameContext,allowed,onRun}) {
    const $=id=>document.getElementById(id);
    let profiles=[],request=0,busy=false;
    const note=text=>{$('environment-note').textContent=text;};
    const el=(tag,text)=>{const node=document.createElement(tag);node.textContent=text;return node;};
    const selected=()=>profiles.find(row=>row.id===$('environment-profile').value);
    const defaults=kind=>kind==='node' ? {
      test:['node','--single-threaded','--v8-pool-size=1','--test','--experimental-test-isolation=none'],
      build:['node','--single-threaded','--v8-pool-size=1','scripts/build.mjs']
    } : {test:['python3','-B','-m','unittest','discover','-s','tests'],build:['python3','-B','scripts/build.py']};
    function controls() {
      const context=getContext(),can=Boolean(context.id)&&allowed()&&!busy;
      $('environment-panel').hidden=!context.id;
      for(const id of ['environment-profile','environment-action','environment-configure','environment-save','environment-kind','environment-image','environment-commands','environment-timeout'])$(id).disabled=!can;
      $('environment-run').disabled=!can||!selected();
      const profile=selected(),argv=profile?.commands?.[$('environment-action').value];
      $('environment-preview').textContent=argv ? JSON.stringify(argv)+'\n'+profile.image+' · '+profile.cwd+' · 最长 '+profile.timeout_seconds+' 秒' : '';
    }
    function renderProfiles(identifier) {
      const previous=identifier||$('environment-profile').value;
      $('environment-profile').replaceChildren();
      for(const profile of profiles){const option=el('option',profile.kind+' · '+profile.image);option.value=profile.id;$('environment-profile').append(option);}
      $('environment-profile').value=profiles.some(row=>row.id===previous)?previous:profiles[0]?.id||'';
      actions();
    }
    function actions() {
      const previous=$('environment-action').value,commands=Object.keys(selected()?.commands||{});
      const names={test:'测试',build:'构建',lint:'检查',script:'已登记脚本'};
      $('environment-action').replaceChildren();
      for(const action of commands){const option=el('option',names[action]||action);option.value=action;$('environment-action').append(option);}
      $('environment-action').value=commands.includes(previous)?previous:commands[0]||'';
      controls();
    }
    async function load() {
      const context=getContext();if(!context.sid||!context.id)return;
      const generation=++request;busy=true;controls();
      try {
        const value=await api('/api/chat/projects/environments?session_id='+encodeURIComponent(context.sid));
        if(generation!==request||!sameContext(context))return;
        profiles=value.environments||[];renderProfiles();
        note(profiles.length?'运行前会展示精确命令，请确认后执行。':'先登记本机已有镜像和命令。缺少镜像时请按配置指引准备。');
      } catch(error){if(generation===request&&sameContext(context))note(error.message||'环境列表未加载，请重试。');}
      finally{if(generation===request){busy=false;controls();}}
    }
    function reset() {
      request++;busy=false;profiles=[];$('environment-form').hidden=true;$('environment-panel').open=false;
      $('environment-profile').replaceChildren();$('environment-profile').value='';$('environment-action').replaceChildren();$('environment-action').value='';
      $('environment-kind').value='python';$('environment-image').value='python:3.11-slim-bookworm';$('environment-timeout').value='60';
      $('environment-commands').value=JSON.stringify(defaults('python'),null,2);$('environment-preview').textContent='';
      note('先登记环境，再选择测试或构建命令。');
    }
    $('environment-panel').addEventListener('toggle',()=>{if($('environment-panel').open)return load();});
    $('environment-profile').addEventListener('change',actions);$('environment-action').addEventListener('change',controls);
    $('environment-configure').addEventListener('click',()=>{
      if(!allowed()||busy)return;
      if(!$('environment-kind').value)$('environment-kind').value='python';
      if(!$('environment-commands').value)$('environment-commands').value=JSON.stringify(defaults($('environment-kind').value),null,2);
      if(!$('environment-image').value)$('environment-image').value='python:3.11-slim-bookworm';
      if(!$('environment-timeout').value)$('environment-timeout').value='60';
      $('environment-form').hidden=false;controls();
    });
    $('environment-kind').addEventListener('change',()=>{
      $('environment-image').value=$('environment-kind').value==='node'?'node:24.19.0-bookworm-slim':'python:3.11-slim-bookworm';
      $('environment-commands').value=JSON.stringify(defaults($('environment-kind').value),null,2);
    });
    $('environment-cancel').addEventListener('click',()=>{$('environment-form').hidden=true;});
    $('environment-form').addEventListener('submit',async event=>{
      event.preventDefault();if(!allowed()||busy)return;
      const context=getContext();if(!context.sid||!context.id)return;
      let commands;try{commands=JSON.parse($('environment-commands').value);if(!commands||Array.isArray(commands)||typeof commands!=='object')throw Error();}
      catch(_){note('命令格式有误，请填写JSON对象，每个操作使用参数数组。');return;}
      busy=true;const generation=++request;controls();
      try {
        const profile=await api('/api/chat/projects/environments',{session_id:context.sid,kind:$('environment-kind').value,
          image:$('environment-image').value.trim(),commands,cwd:'/workspace',timeout_seconds:Number($('environment-timeout').value)});
        if(generation!==request||!sameContext(context))return;
        profiles=[...profiles,profile];renderProfiles(profile.id);$('environment-form').hidden=true;note('环境已登记；运行仍需确认，不会自动安装依赖。');
      } catch(error){if(generation===request&&sameContext(context))note(error.message||'环境未登记，请检查Docker和镜像。');}
      finally{if(generation===request){busy=false;controls();}}
    });
    $('environment-run').addEventListener('click',async()=>{
      const profile=selected();if(!allowed()||busy||!profile)return;
      const context=getContext(),action=$('environment-action').value;busy=true;const generation=++request;controls();
      try {
        const row=await api('/api/chat/projects/command-run',{session_id:context.sid,environment_id:profile.id,action});
        if(generation!==request||!sameContext(context))return;
        if(row.id!==context.sid||row.project_id!==context.id)throw Error('返回的会话或项目不匹配，请刷新查看。');
        await onRun(row,context);
      } catch(error){if(generation===request&&sameContext(context))note(error.message||'未启动命令，请检查环境。');}
      // Starting the new task stream advances the parent's epoch even though
      // the project is unchanged. The generation owns this busy flag; reset()
      // invalidates it on a real project/session change.
      finally{if(generation===request){busy=false;controls();}}
    });
    return {render:controls,reset,load};
  }
  window.AgentGuardEnvironments={create};
})();

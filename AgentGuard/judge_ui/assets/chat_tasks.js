'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-task-panel');
  if(!bridge||!root)return;
  const el=(tag,id,text)=>{const node=document.createElement(tag);if(id)node.id=id;if(text!==undefined)node.textContent=text;return node;};
  const active=state=>['running','awaiting_approval','stopping'].includes(state);
  const states={running:'正在处理',awaiting_approval:'等待确认',stopping:'正在停止',completed:'本轮已结束',complete:'本轮已结束',
    paused:'已暂停',interrupted:'已中断',cancelled:'已停止',failed:'未完成',unknown:'需要核对实际效果'};
  const stepStates={running:'处理中',completed:'已处理',failed:'未完成',unknown:'待核对',waiting_approval:'待确认'};
  let identity='',generation=0,loading=-1,timer=null,stream=null,currentView=null;
  const childRecords=new Map();
  function paintChildRecords(target,result) {
    target.replaceChildren();
    if(!result)return;
    if(result.reason)target.append(el('p',null,String(result.reason)));
    for(const effect of result.effects||[])target.append(el('p',null,String(effect.tool)+' · '+
      ({observed:'当前结果已核对',not_executed:'当前未见执行效果',partial:'证据不完整',unknown:'待核对',recorded:'已有记录'}[effect.state]||'待核对')+' · '+String(effect.reason||'')));
    if(!result.reason&&!result.effects?.length)target.append(el('p',null,'尚无执行效果核查记录。'));
  }
  const settings=el('details','task-settings'),summary=el('summary',null,'本轮运行设置');
  settings.append(summary);
  const fields={};
  for(const [key,title,value,max] of [['api_requests','模型调用上限',32,128],['tool_calls','工具调用上限',32,512],['deadline_seconds','最长运行时间（秒）',900,86400]]) {
    const name={api_requests:'api',tool_calls:'tools',deadline_seconds:'time'}[key];
    const input=el('input','task-budget-'+name);input.type='number';input.min='1';input.max=String(max);input.value=String(value);
    const label=el('label',null,title);label.append(input);settings.append(label);fields[key]={input,max};
  }
  settings.append(el('p',null,'规划与安全审查共用调用上限。设置只对新任务生效，达到上限会暂停。'));
  const detail=el('details','task-progress');
  const progressSummary=el('summary',null,'执行过程');detail.append(progressSummary);
  detail.className='task-timeline';
  const goal=el('p','task-goal'),status=el('p','task-state'),metrics=el('p','task-metrics'),tokens=el('p','task-tokens');
  const steps=el('ol','task-steps'),artifacts=el('div','task-artifacts'),note=el('p','task-note');
  const children=el('div','task-children');
  note.setAttribute('role','status');
  const resume=el('button','task-resume','继续原任务');resume.type='button';resume.hidden=true;
  const inspect=el('button','task-inspect','重新读取实际记录');inspect.type='button';inspect.hidden=true;
  const effectList=el('div','task-effect-list');
  inspect.addEventListener('click',()=>readEffects());
  detail.append(goal,status,metrics,tokens,steps,children,resume,inspect,effectList,note);
  const artifactsHost=document.getElementById('task-artifacts-host');
  (artifactsHost||detail).append(artifacts);
  const settingsHost=document.getElementById('task-settings-host');
  (settingsHost||root).append(settings);root.append(detail);
  bridge.taskBudget=()=>Object.fromEntries(Object.entries(fields).map(([key,{input,max}])=>{
    const value=Number(input.value);
    if(!Number.isInteger(value)||value<1||value>max)throw new Error('请将运行设置填写为范围内的整数。');
    return [key,value];
  }));
  const context=()=>({sid:bridge.getSession()?.id,tid:bridge.getSession()?.turns?.at(-1)?.task_id,generation});
  const same=ctx=>ctx.generation===generation&&ctx.sid===context().sid&&ctx.tid===context().tid;
  const query=ctx=>'?session_id='+encodeURIComponent(ctx.sid)+'&task_id='+encodeURIComponent(ctx.tid);
  async function readEffects() {
    const ctx=context();if(!ctx.sid||!ctx.tid)return;
    inspect.disabled=true;
    try {
      const result=await bridge.api('/api/chat/tasks/effects'+query(ctx));if(!same(ctx))return;
      effectList.replaceChildren();if(result.reason)effectList.append(el('p',null,String(result.reason)));
      for(const effect of result.effects||[]) {
        const row=el('div',null);row.append(el('p',null,String(effect.tool)+' · '+
          ({observed:'当前结果已核对',not_executed:'当前未见执行效果',partial:'证据不完整',unknown:'待核对',recorded:'已有记录'}[effect.state]||'待核对')),
          el('p',null,String(effect.reason||'')));
        if(effect.can_confirm) {
          const preview=el('button','task-effect-'+effect.effect_ref,'预览核查确认');preview.type='button';
          preview.addEventListener('click',async()=>{
            if(!same(ctx)||bridge.isBusy())return;preview.disabled=true;
            try {
              const proposal=await bridge.api('/api/chat/tasks/effects/propose',{session_id:ctx.sid,task_id:ctx.tid,effect_ref:effect.effect_ref});
              if(!same(ctx))return;
              const summary=el('pre',null,JSON.stringify(proposal.observation,null,2));
              const explanation=el('p',null,'确认仅记录当前观察结果，过去的回执仍未确认；不会重新执行。');
              const reason=el('input',null);reason.type='text';reason.maxLength=1024;reason.placeholder='填写已核对的内容';
              const confirm=el('button',null,'确认核查结果');confirm.type='button';
              confirm.addEventListener('click',async()=>{
                if(!same(ctx)||bridge.isBusy()||!reason.value.trim())return;confirm.disabled=true;
                try {
                  await bridge.api('/api/chat/tasks/effects/confirm',{session_id:ctx.sid,task_id:ctx.tid,id:proposal.id,digest:proposal.digest,reason:reason.value});
                  if(same(ctx)){effectList.replaceChildren(el('p',null,'核查已记录。原始不确定回执继续保留，操作不会重跑。'));await refresh();}
                } catch(error){if(same(ctx))note.textContent=error.message;}
                finally{if(same(ctx))confirm.disabled=false;}
              });row.replaceChildren(summary,explanation,reason,confirm);
            } catch(error){if(same(ctx))note.textContent=error.message;}
            finally{if(same(ctx))preview.disabled=false;}
          });row.append(preview);
        }
        effectList.append(row);
      }
    } catch(error){if(same(ctx))note.textContent=error.message;}
    finally{if(same(ctx))inspect.disabled=false;}
  }
  function stopStream(){if(stream){stream.abort();stream=null;}}
  function queueRefresh(delay=700){if(timer!==null)return;timer=setTimeout(()=>{timer=null;refresh();},delay);}
  async function consume(response,ctx,cursor,signal) {
    const reader=response.body.getReader(),decoder=new TextDecoder();let pending='',data=[];
    try {
      while(same(ctx)&&!signal.aborted) {
        const chunk=await reader.read();if(chunk.done)break;
        pending+=decoder.decode(chunk.value,{stream:true});
        if(pending.length>128*1024)throw new Error('进度响应过长。');
        let cut;
        while((cut=pending.indexOf('\n'))>=0) {
          const line=pending.slice(0,cut).replace(/\r$/,'');pending=pending.slice(cut+1);
          if(!line) {
            if(data.length) {
              const item=JSON.parse(data.join('\n'));data=[];
              if(item.task_id!==ctx.tid||!Number.isSafeInteger(item.sequence)||item.sequence<1)throw new Error('任务进度身份不匹配。');
              if(item.sequence>cursor) {cursor=item.sequence;queueRefresh();}
            }
          } else if(line.startsWith('data:'))data.push(line.slice(5).replace(/^ /,''));
          if(data.join('\n').length>64*1024)throw new Error('进度事件过长。');
        }
      }
    } finally {await reader.cancel().catch(()=>{});}
  }
  function watch(ctx,view) {
    if(!active(view.state)||!bridge.stream){if(!active(view.state))stopStream();else queueRefresh(1000);return;}
    if(stream)return;
    const controller=new AbortController();stream=controller;
    (async()=>{
      try {
        const response=await bridge.stream('/api/chat/tasks/events'+query(ctx)+'&after='+Number(view.event_sequence||0),controller.signal);
        if(!response.ok)throw new Error('进度暂时不可用。');
        await consume(response,ctx,Number(view.event_sequence||0),controller.signal);
      } catch(error) {if(same(ctx)&&!controller.signal.aborted)note.textContent='正在恢复进度连接…';}
      finally {if(stream===controller)stream=null;if(same(ctx)&&active(currentView?.state))queueRefresh(700);}
    })();
  }
  function paint(ctx,view,items) {
    const unknownChildren=Boolean(view.delegation_unknown||(view.children||[]).some(child=>child.requires_reconciliation||child.state==='unknown'));
    const modelIncomplete=view.state==='unknown'&&view.pending_kind==='model'&&!unknownChildren;
    const stateTitle=modelIncomplete?'模型回复未完成':states[view.state];
    progressSummary.textContent=(stateTitle||'执行过程')+' · '+(view.steps?.length||0)+' 个步骤';
    goal.textContent=String(view.goal||'');status.textContent=stateTitle||'待核对';
    const budget=view.budget||{},limits=budget.limits||{};
    metrics.textContent='模型调用 '+(budget.api_reserved??'—')+' / '+(limits.api_requests??'—')+
      '　·　工具 '+(budget.tool_used??'—')+' / '+(limits.tool_calls??'—')+
      '　·　'+(view.elapsed_seconds??Math.max(0,Math.floor(Date.now()/1000-Number(view.started||Date.now()/1000))))+' 秒';
    tokens.textContent=budget.input_tokens===undefined?'':'输入 '+budget.input_tokens+' / 输出 '+budget.output_tokens+' tokens'+(budget.usage_complete?'':'（部分请求未提供用量）');
    children.replaceChildren();
    if(view.children?.length)children.append(el('h3',null,'子任务 · 共用本轮预算'));
    for(const child of view.children||[]) {
      if(!childRecords.has(child.id))childRecords.set(child.id,{open:false,result:null,loading:false});
      const state=childRecords.get(child.id),row=el('details',null);row.open=state.open;
      row.addEventListener('toggle',()=>{state.open=row.open;});
      row.append(el('summary',null,String(child.goal||'资料子任务')+' · '+(states[child.state]||'待核对')));
      const operations=el('ol',null);
      for(const step of child.steps||[])operations.append(el('li',null,String(step.title||'步骤')+' · '+(stepStates[step.state]||'待核对')));
      row.append(operations);
      const records=el('div',null),read=el('button','task-child-inspect-'+child.id,'查看执行核查记录');read.type='button';
      state.target=records;state.button=read;read.disabled=state.loading;paintChildRecords(records,state.result);
      read.addEventListener('click',async()=>{
        if(!same(ctx)||state.loading)return;state.loading=true;read.disabled=true;
        try {
          const result=await bridge.api('/api/chat/tasks/effects'+query({...ctx,tid:child.id}));
          if(!same(ctx))return;
          state.result=result;paintChildRecords(state.target,result);
        } catch(error){if(same(ctx)){state.result={reason:error.message||'记录暂时无法读取。'};paintChildRecords(state.target,state.result);}}
        finally{if(same(ctx)){state.loading=false;state.button.disabled=false;}}
      });
      row.append(read,records);children.append(row);
    }
    steps.replaceChildren();for(const item of view.steps||[]) {
      const li=el('li',null,String(item.title||'步骤')+' · '+(stepStates[item.state]||'待核对'));li.dataset.state=item.state;steps.append(li);
    }
    artifacts.replaceChildren();const visible=new Set(view.artifact_ids||[]);
    const owned=items.filter(item=>visible.has(item.id)||item.task_id===ctx.tid);
    if(owned.length)artifacts.append(el('h3',null,'材料与产物'));
    for(const item of owned) {
      const row=el('div',null);row.className='task-artifact';
      const download=el('button','task-artifact-'+item.id,'下载');download.type='button';
      download.addEventListener('click',async()=>{
        if(!same(ctx))return;
        try {await bridge.download('/api/chat/artifact?session_id='+encodeURIComponent(ctx.sid)+'&id='+encodeURIComponent(item.id),item.name);}
        catch(error){if(same(ctx))note.textContent=error.message;}
      });
      const name=el('button',null,String(item.name));name.type='button';name.className='copy-button';
      name.addEventListener('click',()=>{if(same(ctx))window.AgentGuardResults?.previewArtifact?.(item);});
      row.append(name,el('span',null,' · '+item.size+' 字节'),download);artifacts.append(row);
    }
    const uncertain=Boolean(view.requires_reconciliation||view.state==='unknown');
    inspect.hidden=!uncertain;
    inspect.textContent=modelIncomplete?'查看已执行记录':'重新读取实际记录';
    const recoveryActions=view.recovery?.actions;
    resume.hidden=uncertain||!(Array.isArray(recoveryActions)?recoveryActions.includes('resume'):['paused','interrupted'].includes(view.state)&&!view.legacy&&!['model_budget','tool_budget','deadline','journal_capacity'].includes(view.reason));
    resume.disabled=bridge.isBusy()||Boolean(bridge.getSession()?.archived);
    const recoveryReason={deadline:'原任务已超过运行时间，请保留结果并新建任务。',budget:'原任务额度已用尽，请保留结果并新建任务。',scope_changed:'原项目或权限已变化，请核对范围后新建任务。',catalog_unavailable:'原任务的工具记录无法核对，请保留结果并新建任务。',legacy_task:'此历史任务只读保留，请新建任务。',delegation_handles_closed:'原子任务已停止。记录和产物继续保留，请新建任务；旧操作不会重跑。'};
    note.textContent=modelIncomplete?'模型回复未完成，已执行的步骤与结果保留。可以发送新任务；原请求不会自动重发。':uncertain?'请先核对文件、测试或执行记录。结果尚未确认的操作不会自动重跑。':view.pending_approval?'请查看对话中的操作预览，确认或拒绝本次操作。':(view.recovery?.reasons||[]).map(reason=>recoveryReason[reason]).filter(Boolean).join(' ')||(resume.hidden&&view.state==='paused'?'本轮已暂停；已产生的结果保留，可调整设置后新建任务。':'');
  }
  async function refresh() {
    const ctx=context();if(!ctx.sid||!ctx.tid||loading===generation)return;
    loading=generation;
    try {
      const view=await bridge.api('/api/chat/task'+query(ctx));if(!same(ctx)||view.id!==ctx.tid)return;
      let result={artifacts:[]},materialError='';
      try {result=await bridge.api('/api/chat/artifacts?session_id='+encodeURIComponent(ctx.sid));}
      catch(error){materialError=error.message||'部分材料暂时无法读取。';}
      if(!same(ctx))return;
      currentView=view;paint(ctx,view,result.artifacts||[]);if(materialError)note.textContent+=' 部分材料暂时无法读取：'+materialError;watch(ctx,view);
    } catch(error){if(same(ctx))note.textContent=error.message||'进度暂时无法读取，请刷新查看。';}
    finally {if(same(ctx))loading=-1;}
  }
  resume.addEventListener('click',async()=>{
    if(resume.disabled||resume.hidden)return;
    const ctx=context();resume.disabled=true;
    try {const result=await bridge.api('/api/chat/tasks/resume',{session_id:ctx.sid,task_id:ctx.tid});if(same(ctx))bridge.accept(result);}
    catch(error){if(same(ctx))note.textContent=error.message;}
    finally {if(same(ctx))resume.disabled=false;}
  });
  function render(event) {
    const ctx=context(),key=(ctx.sid||'')+'|'+(ctx.tid||'');
    const host=bridge.taskHost?.(ctx.tid)||root;host.append(detail);
    for(const {input} of Object.values(fields))input.disabled=Boolean(event?.detail?.busy||bridge.isBusy());
    if(key!==identity) {
      identity=key;generation++;loading=-1;childRecords.clear();stopStream();if(timer!==null){clearTimeout(timer);timer=null;}
      currentView=null;goal.textContent='';status.textContent='';metrics.textContent='';tokens.textContent='';note.textContent='';steps.replaceChildren();children.replaceChildren();artifacts.replaceChildren();effectList.replaceChildren();resume.hidden=true;inspect.hidden=true;inspect.disabled=false;
      detail.open=active(bridge.getSession()?.state);
    }
    detail.hidden=!ctx.tid;
    if(ctx.tid)refresh();
  }
  window.addEventListener('agentguard-chat-state',render);render();
})();

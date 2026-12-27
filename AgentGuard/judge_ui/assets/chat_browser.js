'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-browser-panel'),mode=document.getElementById('browser-mode');
  if(!bridge||!root||!mode)return;
  const el=(tag,id,text)=>{const n=document.createElement(tag);if(id)n.id=id;if(text!==undefined)n.textContent=text;return n;};
  const panel=el('details'),status=el('p','browser-status','请配置本轮浏览器允许站点。');
  const refresh=el('button','browser-refresh','刷新组件状态');refresh.type='button';
  const hosts=el('textarea','browser-hosts'),post=el('input','browser-allow-post'),save=el('button','browser-save','保存浏览器范围');
  hosts.rows=3;hosts.maxLength=4096;hosts.placeholder='example.com（每行一个公开HTTPS主机）';post.type='checkbox';save.type='button';
  const label=el('label',null,'明确允许本轮提出POST表单请求（每次仍须确认）');label.append(post);
  panel.append(el('summary',null,'受控浏览器'),status,
    el('p',null,'单独勾选本轮浏览器后才会提供浏览器工具，不要求文件写入权限。首次实际调用才启动隔离组件；每次访问、点击、填写、提交和上传先显示确认卡。'),
    el('label',null,'允许的公开HTTPS主机'),hosts,label,save,refresh,
    el('p',null,'组件状态只核对配置；实际调用时才验证本机Docker、固定镜像和隔离条件。缺组件不会禁用普通聊天。'),
    el('pre',null,'$env:AGENTGUARD_BROWSER_IMAGE="sha256:已核验的本机固定镜像ID"'),
    el('p',null,'截图保存为私人产物，像素不会自动交给模型。下载原件仅保存在本机产物库，不会执行。'));
  root.append(panel);
  let identity='',generation=0,serial=0,loading=false,detail={},ready=false;
  const context=()=>({generation,sid:bridge.getSession()?.id});
  const same=c=>c.generation===generation&&c.sid===bridge.getSession()?.id;
  function sync(){const busy=loading||bridge.isBusy()||detail.busy||detail.enabled===false;
    refresh.disabled=busy;save.disabled=busy;hosts.disabled=busy;post.disabled=busy;mode.disabled=Boolean(bridge.isBusy()||detail.busy||detail.enabled===false);}
  function paint(value){
    status.textContent=value.available?'固定镜像已配置，启动时验证：'+String(value.image_id)+'\n允许站点：'+(value.origins||[]).join('、'):
      value.reason==='origins_required'?'请先登记允许的公开HTTPS主机。':'尚未配置有效的固定浏览器镜像。普通聊天仍可使用。';
    hosts.value=(value.origins||[]).map(v=>String(v).replace(/^https:\/\//,'')).join('\n');post.checked=(value.methods||[]).includes('POST');
  }
  async function load(){
    if(refresh.disabled||!bridge.getSession()?.id)return;
    const ctx=context(),request=++serial;loading=true;sync();
    try{const value=await bridge.api('/api/chat/browser?session_id='+encodeURIComponent(ctx.sid));if(same(ctx)&&request===serial)paint(value);}
    catch(error){if(same(ctx)&&request===serial)status.textContent=error.message||'浏览器配置暂不可用。';}
    finally{if(same(ctx)&&request===serial){loading=false;sync();}}
  }
  refresh.addEventListener('click',load);
  save.addEventListener('click',async()=>{
    if(save.disabled)return;
    let ctx=context(),request=++serial;const allowedHosts=hosts.value.split(/[\s,]+/).filter(Boolean),allowPost=post.checked;
    loading=true;sync();
    try{
      await bridge.ensureSession();
      if(ctx.generation!==generation||ctx.sid&&ctx.sid!==bridge.getSession()?.id)return;
      ctx=context();request=++serial;loading=true;sync();
      const value=await bridge.api('/api/chat/browser',{session_id:ctx.sid,allowed_hosts:allowedHosts,allow_post:allowPost});
      if(same(ctx)&&request===serial)paint(value);}
    catch(error){if(same(ctx)&&request===serial)status.textContent=error.message||'范围未保存。';}
    finally{if(same(ctx)&&request===serial){loading=false;sync();}}
  });
  function render(event){
    detail=event?.detail||detail;const row=bridge.getSession(),next=String(row?.id||'')+':'+String(row?.turns?.at(-1)?.task_id||'');
    if(next!==identity){identity=next;generation++;serial++;loading=false;mode.checked=false;status.textContent='点击刷新查看浏览器配置。';}
    sync();if(detail.enabled===true&&!ready){ready=true;serial++;loading=false;sync();load();}
  }
  window.addEventListener('agentguard-chat-state',render);render();load();
})();

'use strict';
(() => {
  const bridge=window.AgentGuardChat,root=document.getElementById('chat-search-panel');
  if(!bridge||!root)return;
  const el=(tag,id,text)=>{const node=document.createElement(tag);if(id)node.id=id;if(text!==undefined)node.textContent=text;return node;};
  const panel=el('details',null),status=el('p','search-status','正在读取搜索配置…');
  panel.className='chat-extra-panel';status.setAttribute('role','status');
  const refresh=el('button','search-refresh','刷新搜索状态');refresh.type='button';
  panel.append(el('summary',null,'公开资料搜索'),status,
    el('p',null,'搜索与文件工具共用本轮预算。勾选“允许本轮使用文件工具”后，可以让 AI 搜索公开资料；每次先核对完整查询和发送地址。搜索结果不增加网页访问权限。'));
  const setup=el('details',null);
  setup.append(el('summary',null,'配置搜索服务'),
    el('p',null,'在启动服务的 PowerShell 中登记一个公开 HTTPS OpenSearch JSON 地址，然后重启服务。地址不能带查询参数或账号密码。此处不填写 API Key。'),
    el('pre',null,'$env:AGENTGUARD_SEARCH_ENDPOINT="https://你的搜索服务/OpenSearch路径"'),
    el('p',null,'服务须返回 [查询, 标题数组, 摘要数组, URL数组]，最多10条。未配置时仍可正常聊天，并使用已授权的网页地址阅读功能。'));
  panel.append(setup,refresh);root.append(panel);
  let identity='',generation=0,request=0,loading=false,detail={},observedReady=false;
  const context=()=>({generation,sid:bridge.getSession()?.id});
  const same=ctx=>ctx.generation===generation&&ctx.sid===bridge.getSession()?.id;
  function sync(){refresh.disabled=loading||bridge.isBusy()||detail.busy||detail.enabled===false;}
  async function load(){
    if(refresh.disabled)return;
    const ctx=context(),serial=++request;loading=true;sync();
    try{
      const value=await bridge.api('/api/chat/search');
      if(!same(ctx)||serial!==request)return;
      status.textContent=value.available?'已配置搜索服务：'+String(value.endpoint):
        value.reason==='invalid_configuration'?'搜索地址配置无效。请按配置说明检查后重启服务。':'搜索服务未配置。可展开配置说明登记服务地址。';
    }catch(error){if(same(ctx)&&serial===request)status.textContent=error.message||'搜索状态暂时不可用。';}
    finally{if(same(ctx)&&serial===request){loading=false;sync();}}
  }
  refresh.addEventListener('click',load);
  function render(event){
    detail=event?.detail||detail;
    const row=bridge.getSession(),next=String(row?.id||'')+':'+String(row?.turns?.at(-1)?.task_id||'');
    if(next!==identity){identity=next;generation++;request++;loading=false;status.textContent='点击刷新查看搜索配置。';}
    sync();
    // chat.js obtains the token asynchronously; refresh once after bootstrap.
    if(detail.enabled===true&&!observedReady){
      observedReady=true;request++;loading=false;sync();load();
    }
  }
  window.addEventListener('agentguard-chat-state',render);
  render();load();
})();

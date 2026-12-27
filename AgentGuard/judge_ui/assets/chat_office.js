'use strict';
(() => {
  const $=id=>document.getElementById(id);
  const el=(tag,text)=>{const node=document.createElement(tag);if(text!==undefined)node.textContent=text;return node;};
  const outputStates={ready:'草稿待确认',expired:'草稿已过期，请重新生成后保存',publishing:'保存结果待核查',published:'已保存，可下载'};
  const qualityNotes={docx_layout_renderer_unavailable:'Word 排版请下载后核对。',xlsx_layout_renderer_unavailable:'Excel 排版请下载后核对。',
    pdf_renderer_unavailable:'PDF 预览组件不可用，请下载后核对。',human_visual_review_required:'请结合预览或下载文件核对排版。'};
  const outputPath=(kind,sid,id,page)=>'/api/chat/office/'+kind+'?session_id='+encodeURIComponent(sid)+'&id='+encodeURIComponent(id)+(page===undefined?'':'&page='+page);
  function quality(container,row){
    const checks=Array.isArray(row.quality?.checks)?row.quality.checks:[];
    if(checks.length)container.append(el('p','文件检查：'+checks.filter(check=>check.passed===true).length+' / '+checks.length+' 项通过。'));
    for(const warning of (row.quality?.warnings||[]).slice(0,32))container.append(el('p',qualityNotes[warning]||String(warning)));
  }
  function appendPreview(container,row,{sid,getSession,stream}){
    const previews=Array.isArray(row.previews)?row.previews:[];
    if(!previews.length||!stream)return;
    const area=el('div'),button=el('button','查看预览'),previous=el('button','上一页'),next=el('button','下一页'),note=el('p'),image=el('img');
    area.className='office-preview';
    image.alt='生成文件的页面预览';image.hidden=true;image.style.maxWidth='100%';image.style.maxHeight='50dvh';image.style.objectFit='contain';
    for(const item of [button,previous,next])item.type='button';
    previous.hidden=true;next.hidden=true;let index=0,request=0;
    async function load(){
      if(getSession()!==sid)return;
      const selected=++request,preview=previews[index];button.disabled=true;previous.disabled=true;next.disabled=true;
      note.textContent='正在核对预览…';image.hidden=true;
      try{
        const response=await stream(outputPath('preview',sid,row.id,preview.page),AbortSignal.timeout(15000));
        if(getSession()!==sid||selected!==request)return;
        if(!response.ok)throw new Error('预览暂不可用，请下载草稿核对。');
        const blob=await response.blob();
        if(getSession()!==sid||selected!==request)return;
        if(blob.size!==preview.size||blob.size>4*1024*1024||blob.type!=='image/png')throw new Error('预览大小或格式与原记录不一致。');
        const bytes=await blob.arrayBuffer(),hash=await crypto.subtle.digest('SHA-256',bytes);
        const sha=Array.from(new Uint8Array(hash),value=>value.toString(16).padStart(2,'0')).join('');
        if(getSession()!==sid||selected!==request)return;
        if(sha!==preview.sha256)throw new Error('预览摘要与原记录不一致。');
        const url=URL.createObjectURL(blob),expiry=setTimeout(()=>URL.revokeObjectURL(url),15000);
        const release=()=>{clearTimeout(expiry);URL.revokeObjectURL(url);};image.onload=release;image.onerror=release;
        image.src=url;image.hidden=false;note.textContent='第 '+(index+1)+' / '+previews.length+' 页 · 预览 SHA-256 '+sha;
        previous.hidden=previews.length<2;next.hidden=previews.length<2;
      }catch(error){if(getSession()===sid&&selected===request)note.textContent=error.message||'预览未完成。';}
      finally{if(getSession()===sid&&selected===request){button.disabled=false;previous.disabled=index===0;next.disabled=index===previews.length-1;}}
    }
    button.addEventListener('click',load);
    previous.addEventListener('click',()=>{if(index>0){index--;return load();}});
    next.addEventListener('click',()=>{if(index<previews.length-1){index++;return load();}});
    area.append(button,previous,next,note,image);container.append(area);
  }
  function outputCard(container,row,context){
    const item=el('div');item.className='office-output-card';item.append(el('strong',String(row.name)),el('p',(outputStates[row.state]||'状态待核对')+' · '+String(row.size)+' bytes'),
      el('p','SHA-256 '+String(row.sha256)));
    const button=el('button',row.state==='published'?'下载产物':'下载草稿');button.type='button';
    button.addEventListener('click',async()=>{
      if(context.getSession()!==context.sid)return;
      try{
        const path=row.state==='published'?'/api/chat/artifact?session_id='+encodeURIComponent(context.sid)+'&id='+encodeURIComponent(row.artifact_id):outputPath('draft',context.sid,row.id);
        await context.download(path,row.name);
      }catch(error){if(context.getSession()===context.sid)item.append(el('p',error.message||'下载未完成。'));}
    });
    item.append(button);quality(item,row);
    if(window.AgentGuardResults?.present&&!context.inResult){
      const preview=el('button','在侧栏查看');preview.type='button';preview.addEventListener('click',()=>{
        if(context.getSession()!==context.sid)return;
        const area=el('div');window.AgentGuardResults.present(row.name,area);outputCard(area,row,{...context,inResult:true});
      });item.append(preview);
    }else appendPreview(item,row,context);
    container.append(item);
  }
  function appendApproval(container,proposal,context){
    container.append(el('p','确认后保存这份已生成文件到当前会话。请先核对草稿、文件摘要与可用预览。'));
    outputCard(container,{...proposal,id:proposal.prepared_id,state:'ready'},context);
  }
  function create({api,getSession,allowed,download,stream}) {
    const list=$('office-documents'),note=$('office-note'),outputs=$('office-outputs'),outputNote=$('office-output-note');let serial=0,outputSerial=0;
    const same=(sid,request)=>sid===getSession()&&request===serial;
    async function refresh(){
      const sid=getSession(),request=++serial;list.replaceChildren();
      if(!sid)return [];
      try{
        const value=await api('/api/chat/office/documents?session_id='+encodeURIComponent(sid));
        if(!same(sid,request))return [];
        const rows=value.documents||[];list.replaceChildren();
        for(const row of rows){
          const item=el('div'),labels={received:'等待解析',parsing:'正在解析',ready:'可分页读取',failed:'解析失败，原件仍可下载'};
          item.append(el('span',String(row.name)+' · '+String(labels[row.state]||'待核对')+' · '+String(row.size)+' bytes'));
          const button=el('button','下载原件');button.type='button';
          button.addEventListener('click',()=>{
            if(getSession()!==sid)return;
            Promise.resolve(download('/api/chat/office/document?session_id='+encodeURIComponent(sid)+'&id='+encodeURIComponent(row.id),row.name))
              .catch(error=>{if(getSession()===sid)note.textContent=error.message||'原件下载未完成。';});
          });item.append(button);
          if(window.AgentGuardChat?.chooseMaterial){
            const choose=el('button','用于本轮');choose.type='button';choose.className='material-select';choose.disabled=!allowed();
            choose.addEventListener('click',()=>{if(getSession()!==sid||!allowed())return;try{window.AgentGuardChat.chooseMaterial('office',row);choose.textContent='已选择';}catch(error){note.textContent=error.message;}});
            item.append(choose);
          }
          list.append(item);
        }
        note.textContent=rows.length?'已保存原件，文档会按需解析和分页读取。':'添加 PDF、DOCX 或 XLSX 后会显示在这里。';
        return rows;
      }catch(error){if(same(sid,request))note.textContent=error.message||'材料列表未完成。';return [];}
    }
    async function refreshOutputs(){
      const sid=getSession(),request=++outputSerial;
      if(!sid){outputs?.replaceChildren();return [];}
      try{
        const value=await api('/api/chat/office/outputs?session_id='+encodeURIComponent(sid));
        if(sid!==getSession()||request!==outputSerial)return [];
        const rows=value.outputs||[];outputs?.replaceChildren();
        for(const row of rows)outputCard(outputs,row,{sid,getSession,download,stream});
        if(outputNote)outputNote.textContent=rows.length?'草稿经确认保存后，才会成为本会话产物。':'尚无生成文件。';
        return rows;
      }catch(error){if(sid===getSession()&&request===outputSerial){outputs?.replaceChildren();if(outputNote)outputNote.textContent=error.message||'产物记录暂时无法核对。';}return [];}
    }
    return {refresh,refreshOutputs,reset(){serial++;outputSerial++;list.replaceChildren();outputs?.replaceChildren();if(outputNote)outputNote.textContent='';note.textContent='切换会话后请重新选择本轮办公材料。';},
      status(text){note.textContent=text;},allowed};
  }
  window.AgentGuardOffice={create,appendApproval};
  const bridge=window.AgentGuardChat,root=$('chat-office-panel'),mode=$('office-mode');
  if(!bridge||!root||!mode)return;
  const panel=create({api:bridge.api,getSession:()=>bridge.getSession()?.id,allowed:()=>!bridge.isBusy()&&!bridge.getSession()?.archived,download:bridge.download,stream:bridge.stream});
  const input=$('office-input'),upload=$('upload-office'),refresh=$('refresh-office');
  let identity='',generation=0,timer=null,outputTimer=null,outputRevision='',enabled=false;
  const allowed=()=>enabled&&!bridge.isBusy()&&!bridge.getSession()?.archived;
  function sync(){upload.disabled=!allowed();refresh.disabled=!enabled;mode.disabled=!allowed();}
  async function load(){
    const sid=bridge.getSession()?.id,epoch=generation;const [rows]=await Promise.all([panel.refresh(),panel.refreshOutputs()]);
    if(epoch!==generation||sid!==bridge.getSession()?.id)return;
    if(rows.some(row=>['received','parsing'].includes(row.state))){clearTimeout(timer);timer=setTimeout(load,1000);}
  }
  refresh.addEventListener('click',load);upload.addEventListener('click',()=>{if(allowed())input.click();});
  window.AgentGuardOffice.refresh=load;
  input.addEventListener('change',async()=>{
    const file=input.files?.[0];input.value='';if(!file||!allowed())return;
    await bridge.uploadAttachments([file]);
  });
  window.addEventListener('agentguard-chat-state',event=>{
    enabled=event.detail?.enabled===true;
    const row=bridge.getSession(),next=String(row?.id||'')+':'+String(row?.turns?.at(-1)?.task_id||'');
    if(next!==identity){identity=next;generation++;mode.checked=false;panel.reset();clearTimeout(timer);load();}
    const revision=String(row?.id||'')+':'+String(row?.sequence||0);
    if(revision!==outputRevision){outputRevision=revision;clearTimeout(outputTimer);outputTimer=setTimeout(()=>panel.refreshOutputs(),350);}
    sync();
  });
  window.addEventListener('pagehide',()=>{clearTimeout(timer);clearTimeout(outputTimer);generation++;panel.reset();});sync();
})();

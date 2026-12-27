'use strict';
// One presentation surface. Existing readers, approval buttons and object checks stay in their owners.
(() => {
  const el=(tag,text)=>{const node=document.createElement(tag);if(text!==undefined)node.textContent=text;return node;};
  function create({bridge,content,title,open,close}){
    let generation=0,mounted=null;
    const context=()=>({sid:bridge.getSession()?.id,generation});
    const same=ctx=>ctx.sid===bridge.getSession()?.id&&ctx.generation===generation;
    function restore(){if(mounted){mounted.home.append(...mounted.children);mounted=null;}}
    function reset(){generation++;restore();content.replaceChildren();title.textContent='预览';}
    function begin(){generation++;const ctx=context();return {valid:()=>same(ctx)};}
    function present(name,node){reset();title.textContent=String(name||'预览');content.append(node);open('preview');return context();}
    function openView(id){
      if(!['project-file-dialog','project-change-dialog','image-preview'].includes(id))return false;
      if(mounted?.id===id){open('preview');return true;}
      const home=document.getElementById(id);if(!home)return false;
      reset();if(home.open)home.close();mounted={id,home,children:Array.from(home.children)};
      title.textContent=id==='project-change-dialog'?'修改差异':id==='image-preview'?'图片预览':'项目文件';
      content.append(...mounted.children);open('preview');return true;
    }
    function closeView(id){if(mounted?.id!==id)return false;reset();close();return true;}
    function originalButton(type,row,ctx){
      const button=el('button','下载原件');button.type='button';button.className='stop-button';
      button.addEventListener('click',async()=>{
        if(!same(ctx))return;
        try{await bridge.download('/api/chat/attachment?session_id='+encodeURIComponent(ctx.sid)+'&kind='+encodeURIComponent(type)+'&key='+encodeURIComponent(type==='text'?row.path:row.id),row.name);}
        catch(error){if(same(ctx))content.append(el('p',error.message||'下载未完成。'));}
      });return button;
    }
    async function previewMaterial(type,row){
      const area=el('div');area.className='material-preview';const ctx=present(row.name,area);
      content.append(originalButton(type,row,ctx));
      if(type!=='text'){
        area.append(el('p',row.name),el('p','原件已保存在本会话。'+(type==='office'?'可从“文件”查看解析状态；生成文件的页面预览也在其中。':'请下载原件查看。')));
        return;
      }
      const code=el('pre'),note=el('p'),previous=el('button','上一段'),next=el('button','下一段');code.className='project-code';
      previous.type='button';next.type='button';area.append(note,code,previous,next);
      let cursor=0,nextCursor=null,loading=false;const cursors=[];
      async function load(position){
        if(!same(ctx)||loading)return;loading=true;previous.disabled=true;next.disabled=true;note.textContent='正在读取…';
        try{
          const value=await bridge.api('/api/chat/files/preview?session_id='+encodeURIComponent(ctx.sid)+'&path='+encodeURIComponent(row.path)+'&sha256='+encodeURIComponent(row.sha256)+'&start_byte='+position);
          if(!same(ctx))return;
          code.textContent=value.content;cursor=position;nextCursor=value.next_byte;
          note.textContent=row.path+' · '+value.start_byte+'–'+value.end_byte+' / '+value.size+' 字节';
        }catch(error){if(same(ctx))note.textContent=error.message||'暂时无法预览，请重新选择当前原件。';}
        finally{loading=false;if(same(ctx)){previous.disabled=!cursors.length;next.disabled=nextCursor===null;}}
      }
      previous.addEventListener('click',()=>{if(!loading&&cursors.length)return load(cursors.pop());});
      next.addEventListener('click',()=>{if(!loading&&nextCursor!==null){cursors.push(cursor);return load(nextCursor);}});
      await load(0);
    }
    function previewArtifact(row){
      const source=(row.source_refs||[]).find(ref=>ref.startsWith('upload:')||ref.startsWith('output:'));
      if(source)return previewMaterial('text',{...row,path:source.startsWith('upload:')?source.slice(7):source.slice(7).split('#')[0]});
      const area=el('div');area.append(el('p',row.name+' · '+row.size+' 字节'));const ctx=present(row.name,area);
      const button=el('button','下载文件');button.type='button';button.className='stop-button';area.append(button);
      button.addEventListener('click',async()=>{if(!same(ctx))return;try{await bridge.download('/api/chat/artifact?session_id='+encodeURIComponent(ctx.sid)+'&id='+encodeURIComponent(row.id),row.name);}catch(error){if(same(ctx))area.append(el('p',error.message));}});
    }
    return {present,openView,closeView,reset,previewMaterial,previewArtifact,begin};
  }
  window.AgentGuardResults={create};
})();

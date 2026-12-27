'use strict';
(() => {
  function create({api,getContext,sameContext,allowed,onRun,canCommit=()=>true}) {
    const $=id=>document.getElementById(id);
    let busy=false,request=0,proposal=null;
    const note=text=>{$('git-note').textContent=text;};
    function render(){
      const can=Boolean(getContext().id)&&allowed()&&!busy;$('git-panel').hidden=!getContext().id;
      for(const id of ['git-query','git-action','git-paths','git-staged','git-message','git-author-name','git-author-email'])$(id).disabled=!can;
      $('git-prepare').disabled=!can||!canCommit();$('git-commit').disabled=!can||!canCommit()||!proposal;
    }
    function invalidate(){proposal=null;$('git-preview').textContent='';render();}
    function reset(){request++;busy=false;invalidate();$('git-panel').open=false;
      for(const id of ['git-paths','git-message','git-author-name','git-author-email'])$(id).value='';
      $('git-action').value='status';$('git-staged').checked=false;note('可查看状态、选定文件差异和历史。差异文件可在任务产物中下载。');}
    const paths=()=>$('git-paths').value.split(/\r?\n/).map(p=>p.trim()).filter(Boolean);
    async function run(kind){
      if(!allowed()||busy||!getContext().id||kind!=='query'&&!canCommit()||kind==='commit'&&!proposal)return;
      const context=getContext(),generation=++request;busy=true;render();
      try{
        let body={session_id:context.sid},route;
        if(kind==='query'){
          const action=$('git-action').value;route='git-query';
          body={...body,action,paths:action==='diff'?paths():[],staged:action==='diff'&&$('git-staged').checked,limit:10};
        } else if(kind==='prepare'){
          route='git-prepare';body={...body,paths:paths(),message:$('git-message').value,
            author:{name:$('git-author-name').value,email:$('git-author-email').value}};
        } else {route='git-commit';body={...body,proposal_id:proposal.id,digest:proposal.digest};}
        const row=await api('/api/chat/projects/'+route,body);
        if(generation!==request||!sameContext(context))return;
        if(kind==='prepare'){
          proposal=row;$('git-preview').textContent=JSON.stringify({branch:row.head_ref,parent:row.head_oid,
            files:row.files.map(f=>({path:f.path,sha256:f.sha256,size:f.size})),message:row.message,author:row.author},null,2)+'\n\n'+row.diff.replace(/\r/g,'␍');
          note('请核对文件、差异、作者及提交说明。继续后还会展示最终确认，不会推送。');
        } else {
          if(row.id!==context.sid||row.project_id!==context.id)throw Error('返回的会话或项目不匹配，请刷新。');
          proposal=null;$('git-preview').textContent='';await onRun(row,context);
        }
      }catch(error){if(generation===request&&sameContext(context)){invalidate();note(error.message||'Git操作未完成，请检查项目状态。');}}
      finally{if(generation===request){busy=false;render();}}
    }
    for(const id of ['git-paths','git-message','git-author-name','git-author-email'])$(id).addEventListener('input',invalidate);
    for(const kind of ['query','prepare','commit'])$('git-'+kind).addEventListener('click',()=>run(kind));
    return {render,reset};
  }
  window.AgentGuardGit={create};
})();

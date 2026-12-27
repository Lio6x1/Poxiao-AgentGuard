'use strict';
(() => {
  const bridge=window.AgentGuardChat;
  if(!bridge?.taskHost)return;

  const nodeKinds={task:'任务',child:'子任务',source:'来源',mcp:'MCP',operation:'操作',effect:'实际效果'};
  const statuses={running:'处理中',completed:'已结束',failed:'未完成',unknown:'待核对',paused:'已暂停',
    interrupted:'已中断',observed:'已观察',selected:'已选定',confirmed:'已确认',closed:'已关闭',
    recorded:'已有记录',allowed:'已允许',blocked:'已阻断',waiting:'等待处理'};
  const panels=new Map();
  const dateFormat=new Intl.DateTimeFormat('zh-CN',{month:'2-digit',day:'2-digit',
    hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
  let activeSession=null;

  function element(tag,className,text){
    const node=document.createElement(tag);
    if(className)node.className=className;
    if(text!==undefined)node.textContent=text;
    return node;
  }
  function button(className,text){
    const control=element('button',className,text);
    control.type='button';
    return control;
  }
  function translated(map,key){
    return typeof key==='string'&&Object.hasOwn(map,key)?map[key]:'';
  }
  function bounded(value,limit){
    if(!Array.isArray(value)||value.length>limit)throw new Error('Invalid provenance projection');
    return value;
  }
  function readProjection(data,sid,tid){
    if(data?.schema!=='agentguard-chat-provenance-v1'||data.session_id!==sid||data.task_id!==tid)
      throw new Error('Wrong provenance projection');
    const nodes=new Map();
    for(const row of bounded(data.nodes,160)){
      if(typeof row?.id==='string'&&typeof row.label==='string'&&translated(nodeKinds,row.kind)&&!nodes.has(row.id)){
        const artifactId=row.kind==='source'&&typeof row.artifact_id==='string'&&
          row.artifact_id.length===33&&/^artifact-[0-9a-f]{24}$/.test(row.artifact_id)
          ?row.artifact_id:null;
        nodes.set(row.id,{id:row.id,kind:row.kind,label:row.label,status:row.status,artifactId});
      }
    }
    const edges=bounded(data.edges,240).filter(row=>nodes.has(row?.from)&&nodes.has(row.to)&&typeof row.label==='string')
      .map(({from,to,label})=>({from,to,label}));
    const events=bounded(data.events,120).filter(row=>typeof row?.id==='string'&&typeof row.label==='string'&&
      Array.isArray(row.node_ids)&&row.node_ids.length<=160).map(row=>({id:row.id,label:row.label,status:row.status,
        at:typeof row.at==='string'?row.at:null,nodeIds:new Set(row.node_ids.filter(id=>nodes.has(id)))}));
    const gaps=bounded(data.gaps,16).filter(row=>typeof row?.label==='string');
    const truncated=data.truncated===true&&!gaps.some(row=>row.code==='projection_truncated');
    return {nodes,edges,events,gaps,truncated};
  }
  function timeLabel(at){
    if(at===null)return null;
    const value=new Date(at);
    if(!Number.isFinite(value.getTime()))return null;
    const time=element('time',null,dateFormat.format(value));
    time.setAttribute('datetime',at);
    return time;
  }

  function paint(panel,projection){
    const {nodes,edges,events,gaps,truncated}=projection;
    const notices=gaps.map(({label})=>element('p','provenance-note',label));
    if(truncated)notices.push(element('p','provenance-note','此处只显示部分记录。'));
    const columns=element('div','provenance-columns'),detail=element('p','provenance-selection');
    detail.setAttribute('aria-live','polite');
    const download=button('provenance-control','下载原件'),downloadNote=element('p','provenance-note');
    download.hidden=true;downloadNote.hidden=true;downloadNote.setAttribute('role','status');
    const graph=element('section','provenance-section'),timeline=element('section','provenance-section');
    const graphList=element('ul','provenance-rows'),timelineList=element('ol','provenance-rows');
    graph.append(element('h3',null,'来源关系'),graphList);
    timeline.append(element('h3',null,'执行时间线'),timelineList);
    columns.append(graph,timeline);
    const nodeButtons=new Map(),eventButtons=[],edgeRows=[];
    const current=()=>panel.current()&&panel.projection===projection;
    let selectedSource=null;

    download.addEventListener('click',async()=>{
      if(!current()||download.hidden||download.disabled||!selectedSource)return;
      const artifactId=selectedSource.artifactId;
      const query=new URLSearchParams({session_id:panel.sid,id:artifactId});
      download.disabled=true;
      downloadNote.hidden=true;
      try{
        await bridge.download('/api/chat/artifact?'+query.toString(),'破晓智盾-原件');
      }catch(_){
        if(current()&&selectedSource?.artifactId===artifactId){
          downloadNote.textContent='原件暂时无法下载，请重试。';
          downloadNote.hidden=false;
        }
      }finally{
        download.disabled=false;
      }
    });

    function mark(selection){
      if(!current())return;
      selectedSource=selection.node?.artifactId?selection.node:null;
      download.hidden=!selectedSource||typeof bridge.download!=='function';
      downloadNote.hidden=true;
      const related=selection.event?.nodeIds||new Set([selection.node.id]);
      for(const [id,controls] of nodeButtons)
        for(const control of controls){
          control.setAttribute('aria-pressed',id===selection.node?.id);
          control.setAttribute('data-related',related.has(id)&&id!==selection.node?.id);
        }
      for(const {event,control} of eventButtons){
        control.setAttribute('aria-pressed',event===selection.event);
        control.setAttribute('data-related',Boolean(selection.node&&event.nodeIds.has(selection.node.id)));
      }
      for(const {edge,row} of edgeRows)
        row.setAttribute('data-related',related.has(edge.from)||related.has(edge.to));

      const selected=selection.node||selection.event,status=translated(statuses,selected.status);
      const count=selection.node?events.filter(event=>event.nodeIds.has(selected.id)).length:related.size;
      detail.textContent=[selected.label,status,count?(selection.node?'关联 '+count+' 条时间线记录':'关联 '+count+' 个来源关系节点'):'']
        .filter(Boolean).join(' · ');
    }
    function nodeButton(id){
      const node=nodes.get(id),control=button('provenance-control provenance-node');
      control.append(element('small','provenance-kind',translated(nodeKinds,node.kind)),element('span',null,node.label));
      control.setAttribute('aria-pressed',false);
      if(!nodeButtons.has(id))nodeButtons.set(id,[]);
      nodeButtons.get(id).push(control);
      control.addEventListener('click',()=>mark({node}));
      return control;
    }
    const connected=new Set(),outgoing=new Map();
    for(const edge of edges){
      connected.add(edge.from);connected.add(edge.to);
      if(!outgoing.has(edge.from))outgoing.set(edge.from,[]);
      outgoing.get(edge.from).push(edge);
    }
    for(const id of nodes.keys()){
      const outgoingEdges=outgoing.get(id);
      if(!outgoingEdges&&connected.has(id))continue;
      const row=element('li','provenance-branch');
      row.append(nodeButton(id));
      if(outgoingEdges){
        const list=element('ul','provenance-links');
        for(const edge of outgoingEdges){
          const relation=element('li','provenance-relation'),direction=element('span','provenance-direction');
          const arrow=element('span','provenance-arrow','→');
          arrow.setAttribute('aria-hidden','true');
          direction.append(element('span',null,edge.label),arrow);
          relation.append(direction,nodeButton(edge.to));list.append(relation);
          edgeRows.push({edge,row:relation});
        }
        row.append(list);
      }
      graphList.append(row);
    }
    for(const event of events){
      const item=element('li','provenance-event'),control=button('provenance-control provenance-event-control');
      const time=timeLabel(event.at);
      if(time)control.append(time);
      control.append(element('span',null,event.label));
      const status=translated(statuses,event.status);
      if(status)control.append(element('small','provenance-kind',status));
      control.setAttribute('aria-pressed',false);
      control.addEventListener('click',()=>mark({event}));
      eventButtons.push({event,control});item.append(control);timelineList.append(item);
    }
    graph.hidden=!nodes.size;timeline.hidden=!events.length;
    if(nodes.size||events.length){
      detail.textContent='选择节点或事件，查看关联记录。';
      panel.content.replaceChildren(...notices,columns,detail,download,downloadNote);
    }else{
      panel.content.replaceChildren(...notices,element('p','provenance-note','本轮暂无可查看的溯源记录。'));
    }
  }

  function createPanel(sid,tid,host){
    const root=element('details','chat-provenance'),summary=element('summary',null,'来源与时间线');
    const controls=element('div','provenance-toolbar'),refresh=button('provenance-control','刷新记录');
    const status=element('p','provenance-note'),content=element('div','provenance-content');
    status.setAttribute('role','status');status.hidden=true;
    controls.append(refresh,status);root.append(summary,controls,content);
    const panel={root,content,sid,projection:null,
      current:()=>activeSession===sid&&bridge.getSession()?.id===sid&&panels.get(tid)===panel};
    let loading=false,loaded=false;
    function message(text){status.textContent=text;status.hidden=!text;}
    async function load(){
      if(!panel.current()||loading)return;
      loading=true;refresh.disabled=true;message('正在读取记录…');
      const query=new URLSearchParams({session_id:sid,task_id:tid});
      try{
        const data=await bridge.api('/api/chat/tasks/provenance?'+query.toString());
        if(!panel.current())return;
        panel.projection=readProjection(data,sid,tid);
        paint(panel,panel.projection);loaded=true;message('');
      }catch(_){
        if(panel.current()){
          loaded=false;panel.projection=null;content.replaceChildren();
          message('记录暂时无法读取，请刷新后重试。');
        }
      }finally{
        loading=false;refresh.disabled=false;
      }
    }
    refresh.addEventListener('click',load);
    root.addEventListener('toggle',()=>{if(root.open&&!loaded)return load();});
    host.append(root);
    return panel;
  }

  function render(){
    const session=bridge.getSession(),sid=session?.id??null;
    if(activeSession!==sid){
      for(const panel of panels.values())panel.root.remove();
      panels.clear();activeSession=sid;
    }
    if(!sid)return;
    const visible=new Set();
    for(const turn of session.turns||[]){
      const tid=turn.task_id,host=tid&&bridge.taskHost(tid);
      if(!host)continue;
      visible.add(tid);
      const panel=panels.get(tid);
      if(!panel)panels.set(tid,createPanel(sid,tid,host));
      else if(panel.root.parentNode!==host)host.append(panel.root);
    }
    for(const [tid,panel] of panels)if(!visible.has(tid)){
      panel.root.remove();panels.delete(tid);
    }
  }
  window.addEventListener('agentguard-chat-state',render);
  render();
})();

'use strict';
// Real task panel script, synthetic DOM and HTTP; no model or network calls.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');

function setup({deferA=false,deferEffects=false,unknown=false,pendingKind=null,delegationUnknown=false,hostile=false,materialFailure=false,streaming=false,recoveryDenied=false,recoveryResume=false,children=false,inline=false}={}) {
  const ids=new Map(),handlers={},requests=[],downloads=[];
  class Element {
    constructor(tag='div',id=''){this.tagName=tag;this.children=[];this.listeners={};this.value='';this.hidden=false;this.disabled=false;this.dataset={};this.textContent='';if(id)this.id=id;}
    set id(value){this._id=value;ids.set(value,this);}get id(){return this._id;}
    set innerHTML(value){throw new Error('Unsafe HTML interpolation: '+value);}
    append(...items){this.children.push(...items);}replaceChildren(...items){this.children=[...items];}
    addEventListener(name,fn){this.listeners[name]=fn;}setAttribute(name,value){this[name]=String(value);}
    click(){if(!this.disabled)return this.listeners.click?.({preventDefault(){}});}
  }
  new Element('section','chat-task-panel');
  if(inline){new Element('section','turn-A');new Element('section','turn-B');}
  let current={id:'A',state:'completed',turns:[{task_id:'task-A'}]},resolveA,resolveEffects;
  const view=id=>({id:'task-'+id,goal:hostile?'<img src=x onerror=alert(1)>':'Task '+id,
    state:unknown?'unknown':streaming?'running':recoveryDenied?'paused':recoveryResume?'cancelled':'completed',requires_reconciliation:unknown,pending_kind:pendingKind,delegation_unknown:delegationUnknown,event_sequence:5,
    ...(recoveryDenied?{recovery:{actions:['new_task'],reasons:['catalog_unavailable']}}:recoveryResume?{recovery:{actions:['resume'],reasons:[]}}:{}),
    steps:[{id:'step-1',title:'模型处理',state:'completed'}],
    budget:{api_reserved:2,tool_used:1,input_tokens:4,output_tokens:3,usage_complete:true,limits:{api_requests:32,tool_calls:32,deadline_seconds:900}},
    artifact_ids:['artifact-'+id],reason:unknown?'reconciliation':'',started:Date.now()/1000-5,
    ...(children?{children:[{id:'child-1',goal:'<img src=child onerror=bad>',state:'unknown',shared_budget:true,reason:'reconciliation',steps:[{title:'read_file · inputs/facts.txt',state:'completed'}]}]}:{})});
  const bridge={getSession:()=>current,isBusy:()=>false,
    async api(url,payload){requests.push({url,payload});const sid=new URL(url,'http://local').searchParams.get('session_id');
      if(payload)return {id:current.id,state:'running',turns:[]};
      if(url.startsWith('/api/chat/task?')) {
        if(deferA&&sid==='A')return new Promise(resolve=>{resolveA=()=>resolve(view('A'));});
        return view(sid);
      }
      if(url.startsWith('/api/chat/tasks/effects')) {
        const effects={effects:[{effect_ref:'effect-123',tool:'<script>write</script>',state:'observed',can_confirm:true,reason:'Actual bytes match.'}]};
        if(deferEffects)return new Promise(resolve=>{resolveEffects=()=>resolve(effects);});
        return effects;
      }
      if(url.startsWith('/api/chat/artifacts?')) {
        if(materialFailure)throw new Error('Fixture original unavailable');
        return {artifacts:[{id:'artifact-'+sid,name:hostile?'<script>bad</script>.txt':'output-'+sid+'.txt',size:12,task_id:'task-'+sid,mime:'text/plain',source_refs:[]}]};
      }
      throw new Error('Unexpected URL '+url);
    },download:async(url,name)=>downloads.push({url,name}),accept(record){current=record;}};
  if(inline)bridge.taskHost=()=>ids.get('turn-'+current.id);
  if(streaming)bridge.stream=async(url,signal)=>{
    requests.push({url,stream:true});let part=0;
    const chunks=['event: task\r\ndata: {"task_id":"task-A",','"sequence":6,"kind":"step"}\r\n\r\n'];
    return {ok:true,body:{getReader:()=>({
      async read(){return part<chunks.length?{done:false,value:Buffer.from(chunks[part++])}:{done:true};},async cancel(){}})}};
  };
  const document={getElementById:id=>ids.get(id),createElement:tag=>new Element(tag)};
  const window={AgentGuardChat:bridge,addEventListener:(name,fn)=>{handlers[name]=fn;}};
  const sandbox={window,document,console,URL,Date,JSON,Math,Number,Array,TextDecoder,AbortController,
    setTimeout:()=>1,clearTimeout(){}};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat_tasks.js'),'utf8'),sandbox);
  return {ids,bridge,requests,downloads,view,resolveA:()=>resolveA?.(),resolveEffects:()=>resolveEffects?.(),
    select(id){current={id,state:'completed',turns:[{task_id:'task-'+id}]};handlers['agentguard-chat-state']?.({detail:current});},
    update(){handlers['agentguard-chat-state']?.({detail:current});}};
}
const flush=async()=>{for(let i=0;i<15;i++)await Promise.resolve();};
const text=node=>String(node.textContent||'')+' '+node.children.map(text).join(' ');
(async()=>{
  {
    const h=setup({unknown:true,pendingKind:'model'});await flush();
    assert.match(text(h.ids.get('task-progress')),/模型回复未完成/);
    assert.doesNotMatch(text(h.ids.get('task-progress')),/需要核对实际效果/);
    assert.match(text(h.ids.get('task-note')),/原请求不会自动重发/);
    assert.equal(h.ids.get('task-resume').hidden,true);
    assert.equal(h.requests.filter(r=>r.payload).length,0);
  }
  for(const childStatus of [{delegationUnknown:true},{children:true}]) {
    const h=setup({unknown:true,pendingKind:'model',...childStatus});await flush();
    assert.match(text(h.ids.get('task-progress')),/需要核对实际效果/);
    assert.doesNotMatch(text(h.ids.get('task-progress')),/模型回复未完成/);
    assert.match(text(h.ids.get('task-note')),/请先核对文件、测试或执行记录/);
    assert.equal(h.ids.get('task-resume').hidden,true);
    assert.equal(h.requests.filter(r=>r.payload).length,0);
  }
  {
    const h=setup({inline:true});await flush();assert.match(text(h.ids.get('turn-A')),/Task A/);
    h.select('B');await flush();assert.match(text(h.ids.get('turn-B')),/Task B/);
  }
  {
    const h=setup();await flush();
    assert.deepEqual(JSON.parse(JSON.stringify(h.bridge.taskBudget())),{api_requests:32,tool_calls:32,deadline_seconds:900});
    assert.match(text(h.ids.get('chat-task-panel')),/2\s*\/\s*32/);
    assert.equal(h.requests.filter(r=>r.payload).length,0,'Rendering must never start or approve a task');
    h.ids.get('task-budget-api').value='129';assert.throws(()=>h.bridge.taskBudget());
    h.ids.get('task-budget-api').value='2';assert.equal(h.bridge.taskBudget().api_requests,2);
  }
  {
    const h=setup({deferA:true});await flush();h.select('B');await flush();h.resolveA();await flush();
    assert.match(text(h.ids.get('chat-task-panel')),/Task B/);
    assert.doesNotMatch(text(h.ids.get('chat-task-panel')),/Task A|output-A/);
  }
  {
    const h=setup({unknown:true});await flush();
    assert.equal(h.ids.get('task-resume').hidden,true);
    assert.match(text(h.ids.get('chat-task-panel')),/核对/);
    assert.equal(h.requests.filter(r=>r.payload).length,0);
    await h.ids.get('task-inspect').click();await flush();
    assert.ok(h.requests.some(r=>r.url.startsWith('/api/chat/tasks/effects?')));
    assert.match(text(h.ids.get('task-effect-list')),/<script>write<\/script>/);
    const propose=h.ids.get('task-effect-effect-123');assert.ok(propose);
    h.select('B');await flush();await propose.click();
    assert.equal(h.requests.filter(r=>r.payload).length,0,'Stale effect preview may not start a confirmation');
  }
  {
    const h=setup({recoveryDenied:true});await flush();
    assert.equal(h.ids.get('task-resume').hidden,true);
    assert.match(text(h.ids.get('task-note')),/工具记录无法核对/);
    await h.ids.get('task-resume').click();assert.equal(h.requests.filter(r=>r.payload).length,0);
  }
  {
    const h=setup({recoveryResume:true});await flush();
    assert.equal(h.ids.get('task-resume').hidden,false);
    await h.ids.get('task-resume').click();
    assert.equal(h.requests.filter(r=>r.payload&&r.url==='/api/chat/tasks/resume').length,1);
  }
  {
    const h=setup({materialFailure:true});await flush();
    assert.match(text(h.ids.get('chat-task-panel')),/Task A/);
    assert.match(text(h.ids.get('chat-task-panel')),/2\s*\/\s*32/);
    assert.match(text(h.ids.get('task-note')),/部分材料暂时无法读取/);
  }
  {
    const h=setup({streaming:true});await flush();
    assert.ok(h.requests.some(r=>r.stream&&r.url.includes('after=5')));
    assert.equal(h.requests.filter(r=>r.payload).length,0);
    assert.doesNotMatch(text(h.ids.get('task-note')),/恢复进度/);
  }
  {
    const h=setup({hostile:true});await flush();
    assert.match(text(h.ids.get('chat-task-panel')),/<img src=x onerror/);
    assert.match(text(h.ids.get('chat-task-panel')),/<script>bad/);
    const download=h.ids.get('task-artifact-artifact-A');assert.ok(download);
    h.select('B');await flush();await download.click();assert.equal(h.downloads.length,0);
    await h.ids.get('task-artifact-artifact-B').click();
    assert.equal(h.downloads.length,1);assert.match(h.downloads[0].url,/session_id=B/);
  }
  {
    const h=setup({children:true});await flush();
    assert.match(text(h.ids.get('task-children')),/子任务/);
    assert.match(text(h.ids.get('task-children')),/<img src=child onerror=bad>/);
    assert.match(text(h.ids.get('task-children')),/核对/);
    assert.match(text(h.ids.get('task-children')),/read_file/);
    await h.ids.get('task-child-inspect-child-1').click();await flush();
    assert.ok(h.requests.some(r=>r.url.includes('tasks/effects?session_id=A&task_id=child-1')));
    assert.match(text(h.ids.get('task-children')),/Actual bytes match/);
    const expanded=h.ids.get('task-children').children[1];expanded.open=true;expanded.listeners.toggle();
    h.update();await flush();
    assert.equal(h.ids.get('task-children').children[1].open,true,'Progress refresh must preserve expanded child records');
    assert.match(text(h.ids.get('task-children')),/Actual bytes match/);
    assert.equal(h.requests.filter(r=>r.payload).length,0,'Child inspection must never approve or execute');
  }
  {
    const h=setup({children:true,deferEffects:true});await flush();
    const inspect=h.ids.get('task-child-inspect-child-1');assert.ok(inspect);
    const pending=inspect.click();h.select('B');await flush();h.resolveEffects();await pending;await flush();
    assert.doesNotMatch(text(h.ids.get('task-children')),/Actual bytes match/);
    assert.equal(h.requests.filter(r=>r.payload).length,0);
  }
  console.log('task panel: defaults/bounds, read-only render, stale-session isolation, UNKNOWN fence, literal text and scoped download passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

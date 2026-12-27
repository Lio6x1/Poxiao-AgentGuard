// Real extension, fake DOM/HTTP. No browser, model, network or product writes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const sourcePath = path.resolve(__dirname, '../judge_ui/assets/chat_extensions.js');

function setup(customApi, options={}) {
  const ids = new Map(), events = new Map(), requests = [];
  class Element {
    constructor() { this.children=[]; this.listeners={}; this.value=''; this.textContent=''; this.dataset={}; this.disabled=false; }
    set id(value) { this._id=value; ids.set(value,this); }
    get id() { return this._id; }
    set innerHTML(value) { throw new Error('Untrusted HTML insertion is forbidden'); }
    addEventListener(name, callback) { this.listeners[name]=callback; }
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) { this.children=[...nodes]; }
    click() { if (!this.disabled) return this.listeners.click?.({preventDefault(){}}); }
    setAttribute(key,value) { this[key]=value; }
  }
  const extras = new Element(); extras.id='chat-extras';
  let current = options.empty ? null : {id:'chat-a',state:'completed',turns:[],web_allowed_hosts:[]};
  let busy = false;
  const api = async (route,payload) => {
    requests.push({route,payload});
    if (customApi) { const result=customApi(route,payload); if (result!==undefined) return result; }
    if (route.startsWith('/api/chat/general')) return {allowed_hosts:[]};
    if (route.startsWith('/api/chat/documents')) return {documents:[]};
    if (route.startsWith('/api/chat/tasks?')) return {tasks:[]};
    if (route==='/api/chat/remote') return {listener:{enabled:false},devices:[]};
    if (route==='/api/chat/remote/submit') return {id:'job-1',state:'queued'};
    return {};
  };
  const ctx = {console,Uint8Array,ArrayBuffer,Date,JSON,Map,Set,encodeURIComponent,URL,
    document:{getElementById:id=>ids.get(id)||null,createElement:tag=>{const node=new Element();node.tagName=tag.toUpperCase();return node;}},
    window:{AgentGuardChat:{api,ensureSession:async()=>{if(!current) current={id:'chat-created',state:'idle',turns:[],web_allowed_hosts:[]};},getSession:()=>current,isBusy:()=>busy,
      accept:record=>{current=record;},refreshFiles:async()=>{}},
      addEventListener:(name,callback)=>events.set(name,callback)},
    crypto:{randomUUID:()=> 'test-job-id'},btoa:value=>Buffer.from(value,'binary').toString('base64')};
  assert.ok(fs.existsSync(sourcePath),'general/remote extension is not implemented');
  vm.runInNewContext(fs.readFileSync(sourcePath,'utf8'),ctx,{filename:'chat_extensions.js'});
  const state = row=>{current=row;events.get('agentguard-chat-state')?.({detail:{...row,busy}});};
  return {ids,requests,state,setBusy:value=>{busy=value;state(current);},el:id=>{assert.ok(ids.has(id),'missing control '+id);return ids.get(id);},current:()=>current};
}
const flush = async()=>{for(let i=0;i<10;i++) await Promise.resolve();};
const texts = element=>[element.textContent,...element.children.flatMap(texts)].join('\n');

async function noUnrequestedMutations() {
  const app=setup(); await flush();
  app.state({id:'chat-a',state:'completed',turns:[],project_id:'p1'}); await flush();
  assert.equal(app.requests.filter(r=>r.payload!==undefined).length,0,'state changes must never pair, run or write');
}
async function humanHostSaveAndBusyControls() {
  const app=setup(); await flush();
  app.el('extras-web-hosts').value='example.org\nnews.example.org';
  await app.el('extras-web-save').click();
  const sent=app.requests.find(r=>r.route==='/api/chat/general'&&r.payload);
  assert.deepEqual(JSON.parse(JSON.stringify(sent.payload)),{session_id:'chat-a',allowed_hosts:['example.org','news.example.org']});
  app.setBusy(true);
  assert.equal(app.el('extras-web-save').disabled,true);
  assert.equal(app.el('extras-document-upload').disabled,true);
}
async function creatingFirstSessionPreservesTypedHostScope() {
  const app=setup(undefined,{empty:true});
  app.el('extras-web-hosts').value='example.org';
  await app.el('extras-web-save').click();
  const request=app.requests.find(r=>r.route==='/api/chat/general'&&r.payload);
  assert.deepEqual(JSON.parse(JSON.stringify(request.payload)),{session_id:'chat-created',allowed_hosts:['example.org']},
    'first-session creation must not clear the scope the user just entered');
}
async function staleSessionLoadsCannotShowAnotherDocuments() {
  let release;
  const app=setup((route)=>route.includes('/api/chat/documents?session_id=chat-a') ? new Promise(resolve=>{release=resolve;}) : undefined);
  await flush();
  app.state({id:'chat-b',state:'completed',turns:[]}); await flush();
  release({documents:[{id:'old',name:'A private document',size:12}]}); await flush();
  assert.ok(!texts(app.el('extras-documents')).includes('A private document'));
}
async function labelsAreLiteralAndRemoteJobRequiresClick() {
  const evil='<img src=x onerror=steal()>', app=setup(route=>{
    if (route==='/api/chat/remote') return {listener:{enabled:true,url:'wss://localhost:123'},devices:[{id:'device1',label:evil,online:true,projects:['project1']}]};
    return undefined;
  });
  await app.el('extras-remote-refresh').click(); await flush();
  assert.ok(texts(app.el('extras-remote-devices')).includes(evil),'device names must appear as literal text');
  assert.equal(app.requests.filter(r=>r.route==='/api/chat/remote/submit').length,0);
  app.el('extras-remote-device').value='device1';
  app.el('extras-remote-project').value='project1';
  app.el('extras-remote-action').value='list';
  app.el('extras-remote-args').value='{"path":"","cursor":0}';
  await app.el('extras-remote-submit').click();
  const request=app.requests.find(r=>r.route==='/api/chat/remote/submit');
  assert.equal(request.payload.action,'list');
  assert.equal(request.payload.session_id,'chat-a');
}
async function taskResumeIsExplicitAndUnknownIsFenced() {
  const app=setup(route=>route.startsWith('/api/chat/tasks?')?{tasks:[
    {id:'task1',goal:'Continue explicit goal',state:'interrupted',reason:'restart',budget:{model_requests:16,tool_calls:32},used:{model_requests:2,tool_calls:3}},
    {id:'task2',goal:'Unknown effect',state:'unknown',requires_reconciliation:true,budget:{},used:{}}]}:undefined);
  app.state({id:'chat-a',state:'completed',turns:[],project_id:'project1'}); await flush();
  assert.equal(app.requests.filter(r=>r.route==='/api/chat/tasks/resume').length,0);
  const buttons=[]; const walk=node=>{if(node.tagName==='BUTTON') buttons.push(node);node.children.forEach(walk);};
  walk(app.el('extras-tasks'));
  const resume=buttons.find(b=>b.textContent.includes('继续任务')&&!b.disabled);
  assert.ok(resume,'interrupted task must expose an explicit resume action');
  await resume.click();
  const request=app.requests.find(r=>r.route==='/api/chat/tasks/resume');
  assert.equal(request.payload.task_id,'task1');
  assert.ok(!buttons.some(b=>b.dataset.taskId==='task2'&&!b.disabled),'UNKNOWN effect cannot be resumed');
}
async function productTargetUsesChatWithoutManualJsonOrOwnerAssertion() {
  const device={id:'device1',label:'My computer',online:true,capabilities:['tool'],projects:['project1'],product:{projects:[
    {id:'project1',label:'Example code',capabilities:['list','read','apply']}]}};
  const app=setup((route,payload)=>{
    if(route==='/api/chat/remote')return {listener:{enabled:true},devices:[device]};
    if(route==='/api/chat/targets/select')return {id:'chat-a',state:'idle',turns:[],remote_target:{kind:'remote_project',device_id:payload.device_id,project_id:payload.project_id}};
    if(route==='/api/chat/targets/clear')return {id:'chat-a',state:'idle',turns:[]};
  });
  await app.el('extras-remote-refresh').click();await flush();
  assert.ok(texts(app.el('extras-remote-project')).includes('Example code'));
  await app.el('extras-remote-bind').click();await flush();
  const chosen=app.requests.find(r=>r.route==='/api/chat/targets/select');
  assert.ok(chosen,'selecting a product target must bind the actual chat execution target');
  assert.deepEqual(JSON.parse(JSON.stringify(chosen.payload)),{session_id:'chat-a',device_id:'device1',project_id:'project1'});
  assert.equal(app.current().remote_target.device_id,'device1');
  assert.equal(app.requests.filter(r=>r.route==='/api/chat/remote/submit').length,0);
  await app.el('extras-remote-detach').click();await flush();
  assert.ok(!app.current().remote_target);
}
async function lateTargetSelectionDoesNotOverwriteAnotherSession() {
  let release;
  const app=setup(route=>{
    if(route==='/api/chat/remote')return {listener:{enabled:true},devices:[{id:'device1',online:true,projects:['p'],capabilities:['tool'],
      product:{projects:[{id:'p',label:'Code',capabilities:['list','read']}]}}]};
    if(route==='/api/chat/targets/select')return new Promise(resolve=>{release=resolve;});
  });
  await app.el('extras-remote-refresh').click();await flush();
  const pending=app.el('extras-remote-bind').click();await flush();
  assert.ok(release);
  app.state({id:'chat-b',state:'idle',turns:[]});await flush();
  release({id:'chat-a',state:'idle',turns:[],remote_target:{device_id:'device1'}});await pending;await flush();
  assert.equal(app.current().id,'chat-b');
}
(async()=>{
  await noUnrequestedMutations(); await humanHostSaveAndBusyControls(); await creatingFirstSessionPreservesTypedHostScope();
  await staleSessionLoadsCannotShowAnotherDocuments(); await labelsAreLiteralAndRemoteJobRequiresClick();
  await taskResumeIsExplicitAndUnknownIsFenced();
  await productTargetUsesChatWithoutManualJsonOrOwnerAssertion();await lateTargetSelectionDoesNotOverwriteAnotherSession();
  console.log('chat_extensions_frontend: 8 behavioral checks passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

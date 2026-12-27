// Literal settings and stale-response behavior; no real browser or service.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const ids=new Map(),events=new Map();
class Element{
  constructor(){this.children=[];this.listeners={};this.textContent='';this.disabled=false;this.checked=false;this.value='';}
  set id(v){this._id=v;ids.set(v,this);}get id(){return this._id;}
  set innerHTML(v){throw Error('HTML injection');}
  append(...v){this.children.push(...v);}replaceChildren(...v){this.children=v;}
  addEventListener(k,v){this.listeners[k]=v;}setAttribute(k,v){this[k]=v;}
}
for(const id of ['chat-browser-panel','browser-mode']){const e=new Element();e.id=id;}
let current={id:'chat-a',state:'completed'},release,calls=0;
const context={console,document:{getElementById:id=>ids.get(id),createElement:()=>new Element()},
  window:{AgentGuardChat:{getSession:()=>current,isBusy:()=>false,
    api:async()=>++calls===1?new Promise(resolve=>release=resolve):
      {available:true,image_id:'sha256:fixture',origins:['https://example.com/<literal>'],methods:['GET','HEAD']}},
    addEventListener:(k,v)=>events.set(k,v)}};
const text=n=>[n.textContent,...n.children.map(text)].join('\n');
const flush=async()=>{for(let i=0;i<20;i++)await Promise.resolve();};
(async()=>{
  vm.runInNewContext(fs.readFileSync('judge_ui/assets/chat_browser.js','utf8'),context);await flush();
  assert.equal(ids.get('browser-mode').checked,false);
  ids.get('browser-mode').checked=true;
  current={id:'chat-b',state:'completed'};events.get('agentguard-chat-state')({detail:{...current,enabled:true,busy:false}});
  assert.equal(ids.get('browser-mode').checked,false,'session switch revokes per-turn browser selection');
  release({available:true,image_id:'OLD_PRIVATE_IMAGE',origins:['https://old.invalid'],methods:['GET','HEAD']});await flush();
  assert.ok(!text(ids.get('chat-browser-panel')).includes('OLD_PRIVATE_IMAGE'));
  const refresh=ids.get('browser-refresh');assert.equal(refresh.disabled,false,'stale request must not leave busy flag');
  await refresh.listeners.click();await flush();
  assert.ok(text(ids.get('chat-browser-panel')).includes('https://example.com/<literal>'));
  current=null;events.get('agentguard-chat-state')({detail:{enabled:true,busy:false}});
  let rejectCreation;
  context.window.AgentGuardChat.ensureSession=()=>new Promise((resolve,reject)=>{rejectCreation=reject;});
  const save=ids.get('browser-save'),saving=save.listeners.click();await flush();
  assert.equal(save.disabled,true,'first-session creation must be part of the disabled save operation');
  rejectCreation(Error('fixture creation failed'));await saving;await flush();
  assert.ok(text(ids.get('browser-status')).includes('fixture creation failed'));
  assert.equal(save.disabled,false,'failed creation must restore controls');
  let posts=0;
  context.window.AgentGuardChat.api=async(route,payload)=>{if(payload)posts++;return {available:true,image_id:'fixture',origins:[],methods:['GET','HEAD']};};
  context.window.AgentGuardChat.ensureSession=async()=>{current={id:'chat-c',state:'completed'};events.get('agentguard-chat-state')({detail:{...current,enabled:true,busy:false}});};
  await save.listeners.click();await flush();
  assert.equal(posts,0,'a save started in a superseded selection must not configure its replacement');
  assert.equal(save.disabled,false,'selection epoch changes must restore save controls');
})().catch(error=>{console.error(error);process.exitCode=1;});

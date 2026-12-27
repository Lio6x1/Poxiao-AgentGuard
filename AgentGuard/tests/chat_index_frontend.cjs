'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const nodes=new Map(),events={},calls=[];let session={id:'chat-A',project_id:'project-A'},resolveRefresh;
class Node {
  constructor(){this.children=[];this.listeners={};this.hidden=false;this.disabled=false;this.value='';this.textContent='';}
  set id(id){this._id=id;nodes.set(id,this);}get id(){return this._id;}
  set innerHTML(value){throw Error('Unsafe HTML '+value);}
  append(...items){this.children.push(...items);}replaceChildren(...items){this.children=[...items];}
  addEventListener(name,fn){this.listeners[name]=fn;}setAttribute(){}
  click(){return this.listeners.click?.({preventDefault(){}});}
}
const root=new Node();root.id='chat-extras';
const bridge={getSession:()=>session,isBusy:()=>false,async api(url,payload){calls.push({url,payload});
  if(url.endsWith('/refresh'))return new Promise(resolve=>resolveRefresh=resolve);
  if(url.includes('/search?'))return {hits:[{ref_id:'project:facts.py',path:'<img onerror=bad>.py',text:'<script>literal</script>',sha256:'a'.repeat(64),location:{line:2},source_refs:['source-1']}]};
  if(url.includes('/status?'))return {id:'job-A',state:'completed',processed_files:2,report:{indexed_files:2,skipped_files:0,complete:true}};
  throw Error('unexpected '+url);},download:async()=>{}};
vm.runInNewContext(fs.readFileSync('judge_ui/assets/chat_index.js','utf8'),{window:{AgentGuardChat:bridge,addEventListener:(n,f)=>events[n]=f},document:{getElementById:id=>nodes.get(id),createElement:()=>new Node()},URL,console,setTimeout:()=>1,clearTimeout(){}});
const flush=async()=>{for(let i=0;i<20;i++)await Promise.resolve();};
const text=n=>String(n.textContent||'')+' '+n.children.map(text).join(' ');
(async()=>{
  assert.equal(calls.length,0,'Rendering must not refresh or scan files');
  nodes.get('material-index-query').value='needle';await nodes.get('material-index-search').click();await flush();
  assert.match(text(nodes.get('material-index-results')),/<script>literal<\/script>/);
  assert.match(text(nodes.get('material-index-results')),/<img onerror=bad>/);
  const pending=nodes.get('material-index-refresh').click();await flush();
  session={id:'chat-B'};events['agentguard-chat-state']?.({detail:session});resolveRefresh({id:'job-A',state:'running'});await pending;await flush();
  assert.doesNotMatch(text(root),/job-A|literal<\/script>/);
  assert.equal(calls.filter(c=>c.payload).length,1);
  console.log('material index UI: explicit refresh, literal hits and stale-session isolation passed');
})().catch(e=>{console.error(e);process.exitCode=1;});

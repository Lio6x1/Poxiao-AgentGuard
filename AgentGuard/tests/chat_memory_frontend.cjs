'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const nodes=new Map(),events={},calls=[],timers=new Map();let clock=0,session={id:'chat-A',project_id:'project-A'};
class Node {
  constructor(tag){this.tag=tag;this.children=[];this.listeners={};this.hidden=false;this.disabled=false;this.checked=false;this.value='';this.textContent='';}
  set id(value){this._id=value;nodes.set(value,this);}get id(){return this._id;}
  set innerHTML(value){throw Error('Unsafe HTML '+value);}
  append(...items){this.children.push(...items);}replaceChildren(...items){this.children=[...items];}
  addEventListener(name,fn){this.listeners[name]=fn;}setAttribute(){}
  click(){return this.listeners.click?.({preventDefault(){}});}
  change(){return this.listeners.change?.({target:this});}
}
const root=new Node('div');root.id='chat-extras';
const text=node=>String(node.textContent||'')+' '+node.children.map(text).join(' ');
const flush=async()=>{for(let i=0;i<30;i++)await Promise.resolve();};
const revision='a'.repeat(64),digestA='b'.repeat(64),digestB='c'.repeat(64);
const malicious='<img src=x onerror=bad()> literal <script>bad()</script>';
let job={id:'memory-job-A',state:'reviewing'},deferList=null,deferPrepare=null;
const proposal=digest=>({request_id:'request-A',digest,tool:'memory.update',scope_label:'当前用户',key:'preference',content:malicious,
  previous_content:'old literal',expected_revision:revision,guard_reasons:['literal review <script>']});
const bridge={getSession:()=>session,isBusy:()=>false,async api(url,payload){
  calls.push({url,payload});
  if(url.startsWith('/api/chat/memory?')) {
    if(deferList)return new Promise(resolve=>deferList=resolve);
    return {scope:'user',label:'当前用户',entries:[{key:'preference',content:malicious,revision,source_refs:['src-<literal>']}]};
  }
  if(url==='/api/chat/memory/prepare') {
    if(deferPrepare)return new Promise(resolve=>deferPrepare=resolve);
    job={id:'memory-job-A',scope:payload.scope,state:'reviewing'};return job;
  }
  if(url.startsWith('/api/chat/memory/job?'))return job;
  if(url==='/api/chat/memory/approve'){job={id:payload.id,state:payload.approved?'running':'rejected'};return job;}
  if(url==='/api/chat/memory/stop'){job={id:payload.id,state:'cancelled'};return job;}
  throw Error('unexpected '+url);
}};
vm.runInNewContext(fs.readFileSync(process.env.AG_MEMORY_UI_SOURCE||'judge_ui/assets/chat_memory.js','utf8'),{
  window:{AgentGuardChat:bridge,addEventListener:(name,fn)=>events[name]=fn},
  document:{getElementById:id=>nodes.get(id),createElement:tag=>new Node(tag)},console,
  setTimeout(fn,delay){assert.equal(delay,1000);const id=++clock;timers.set(id,fn);return id;},clearTimeout(id){timers.delete(id);}
});
async function tick(){const item=timers.entries().next().value;assert.ok(item,'Active jobs must poll');timers.delete(item[0]);await item[1]();await flush();}
const writes=()=>calls.filter(call=>call.payload);
const changeScope=value=>{nodes.get('memory-scope').value=value;nodes.get('memory-scope').change();};
(async()=>{
  assert.equal(calls.length,0,'Rendering must not call a paid review or read list');
  assert.equal(bridge.memoryMode(),'off');
  nodes.get('memory-use').checked=true;assert.equal(bridge.memoryMode(),'user');
  assert.match(text(root),/预览会使用 DeepSeek 审查，可能产生 API 费用；确认后才保存或删除。/);
  await nodes.get('memory-load').click();await flush();
  assert.match(text(nodes.get('memory-list')),/<script>bad\(\)<\/script>/);
  assert.match(text(nodes.get('memory-list')),/src-<literal>/);
  const oldDelete=nodes.get('memory-delete-0');
  await nodes.get('memory-edit-0').click();
  assert.equal(nodes.get('memory-content').value,malicious);
  await nodes.get('memory-prepare').click();await flush();
  const prepare=writes()[0];
  assert.equal(JSON.stringify(prepare.payload),JSON.stringify({session_id:'chat-A',scope:'user',action:'set',key:'preference',content:malicious,expected_revision:revision}));
  assert.equal(writes().filter(call=>call.url.endsWith('/approve')).length,0,'Preparing must never auto-approve');
  job={id:'memory-job-A',state:'awaiting_approval',proposal:proposal(digestA)};await tick();
  assert.match(text(nodes.get('memory-preview')),/old literal/);
  assert.match(text(nodes.get('memory-preview')),/<img src=x onerror=bad\(\)>/);
  const oldApprove=nodes.get('memory-approve');
  await tick();
  assert.equal(nodes.get('memory-approve'),oldApprove,'Unchanged polling must preserve the focused confirmation button');
  job={id:'memory-job-A',state:'awaiting_approval',proposal:proposal(digestB)};await tick();
  await oldApprove.click();await flush();
  assert.equal(writes().filter(call=>call.url.endsWith('/approve')).length,0,'A changed digest invalidates the earlier confirm button');
  await nodes.get('memory-approve').click();await flush();
  const approval=writes().find(call=>call.url.endsWith('/approve'));
  assert.equal(JSON.stringify(approval.payload),JSON.stringify({session_id:'chat-A',id:'memory-job-A',digest:digestB,approved:true}));
  job={id:'memory-job-A',state:'completed',result:{state:'recorded'}};await tick();
  assert.equal(nodes.get('memory-content').value,'');
  assert.doesNotMatch(text(nodes.get('memory-preview'))+text(nodes.get('memory-list')),/old literal|onerror/,'Completion must drop cached old values');

  const before=writes().length;changeScope('project');
  assert.equal(bridge.memoryMode(),'off');await oldDelete.click();await flush();assert.equal(writes().length,before,'Old row buttons cannot target another scope');
  nodes.get('memory-key').value='new-key';nodes.get('memory-content').value='new content';
  await nodes.get('memory-prepare').click();await flush();
  assert.equal(writes().at(-1).payload.expected_revision,'absent');
  job={id:'memory-job-A',state:'awaiting_approval',proposal:proposal(digestA)};await tick();
  const staleApprove=nodes.get('memory-approve');
  session={id:'chat-B',project_id:'project-B'};events['agentguard-chat-state']();
  await staleApprove.click();await flush();
  assert.equal(writes().filter(call=>call.url.endsWith('/approve')).length,1,'Session change invalidates old proposal');
  assert.doesNotMatch(text(nodes.get('memory-preview')),/onerror/);
  assert.equal(timers.size,0,'Session change cancels old polling');

  deferList=true;const waiting=nodes.get('memory-load').click();await flush();
  changeScope('user');deferList({scope:'project',label:'old scope',entries:[{key:'stale-key',content:'stale secret',revision,source_refs:[]}]});
  await waiting;await flush();deferList=null;
  assert.doesNotMatch(text(nodes.get('memory-list')),/stale secret|stale-key/,'Late list results must not cross scope');

  nodes.get('memory-key').value='delete-key';nodes.get('memory-content').value='delete value';
  await nodes.get('memory-prepare').click();await flush();
  job={id:'memory-job-A',state:'awaiting_approval',proposal:proposal(digestA)};await tick();
  await nodes.get('memory-reject').click();await flush();
  assert.equal(writes().at(-1).payload.approved,false,'Reject must submit an explicit refusal');

  await nodes.get('memory-load').click();await flush();await nodes.get('memory-delete-0').click();await flush();
  const deletion=writes().at(-1).payload;
  assert.equal(deletion.action,'delete');assert.equal(deletion.content,'');assert.equal(deletion.expected_revision,revision);
  assert.equal(writes().filter(call=>call.url.endsWith('/approve')).length,2,'Delete still awaits separate confirmation');
  await nodes.get('memory-stop').click();await flush();assert.equal(writes().at(-1).url,'/api/chat/memory/stop');

  session={id:'chat-C'};events['agentguard-chat-state']();
  changeScope('project');nodes.get('memory-use').checked=true;
  assert.equal(bridge.memoryMode(),'off','Project memory cannot be enabled without a project');
  assert.ok(nodes.get('memory-project-option').disabled);
  console.log('memory UI: explicit review/confirmation, literal text, exact revision/digest, stale-scope isolation and cache clearing passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

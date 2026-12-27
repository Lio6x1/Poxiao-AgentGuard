'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const source=process.env.AG_MCP_UI_SOURCE||path.resolve(__dirname,'../judge_ui/assets/chat_mcp.js');
const malicious='<script>bad()</script> <img src=x onerror=bad()>',a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64);
function setup() {
  const nodes=new Map(),events={},calls=[],timers=new Map();let clock=0,current={id:'chat-A',project_id:'project-A'},busy=false;
  class Node {
    constructor(tag){this.tag=tag;this.children=[];this.listeners={};this.value='';this.disabled=false;this.hidden=false;this.textContent='';}
    set id(value){this._id=value;nodes.set(value,this);}get id(){return this._id;}
    set innerHTML(value){throw Error('Unsafe HTML: '+value);}append(...items){this.children.push(...items);}
    replaceChildren(...items){this.children=[...items];if(this.tag==='select')this.value='';}
    addEventListener(name,fn){this.listeners[name]=fn;}setAttribute(){}
    click(){return this.listeners.click?.({preventDefault(){}});}change(){return this.listeners.change?.({target:this});}
  }
  const root=new Node('div');root.id='chat-extras';
  const config={id:'mcp-config-A',name:'Read '+malicious,material_name:malicious,sha256:a,enabled:true,capabilities:['document.read']};
  let listing={materials:[{id:'artifact-A',name:malicious,size:41,sha256:a}],connections:[config]},job={id:'mcp-job-A',state:'discovering'};
  let deferredList=null,deferredPreview=null,deferredConnect=null,deferredAccept=null,deferredStop=null,deferredDisable=null;
  const bridge={getSession:()=>current,isBusy:()=>busy,async api(url,payload){
    calls.push({url,payload});
    if(url.startsWith('/api/chat/extensions?'))return deferredList?new Promise(resolve=>deferredList=resolve):listing;
    if(url==='/api/chat/extensions/preview')return deferredPreview?new Promise(resolve=>deferredPreview=resolve):{id:'mcp-proposal-A',digest:a,material_name:malicious,size:41,sha256:a,description:'Read only '+malicious,expires:2000000000};
    if(url==='/api/chat/extensions/connect')return deferredConnect?new Promise(resolve=>deferredConnect=resolve):job;
    if(url.startsWith('/api/chat/extensions/job?'))return job;
    if(url==='/api/chat/extensions/accept')return deferredAccept?new Promise(resolve=>deferredAccept=resolve):{connection:config};
    if(url==='/api/chat/extensions/stop')return deferredStop?new Promise(resolve=>deferredStop=resolve):{id:job.id,state:'cancelled'};
    if(url==='/api/chat/extensions/disable')return deferredDisable?new Promise(resolve=>deferredDisable=resolve):{connection:{...config,enabled:false}};
    throw Error('Unexpected route '+url);
  }};
  vm.runInNewContext(fs.readFileSync(source,'utf8'),{window:{AgentGuardChat:bridge,addEventListener:(name,fn)=>events[name]=fn},
    document:{getElementById:id=>nodes.get(id),createElement:tag=>new Node(tag)},console,
    setTimeout(fn,delay){assert.equal(delay,1000);const id=++clock;timers.set(id,fn);return id;},clearTimeout(id){timers.delete(id);}});
  const flush=async()=>{for(let i=0;i<30;i++)await Promise.resolve();};
  return {nodes,calls,timers,bridge,config,get listing(){return listing;},set listing(value){listing=value;},
    get job(){return job;},set job(value){job=value;},
    current(value){current=value;events['agentguard-chat-state']();},busy(value){busy=value;events['agentguard-chat-state']();},
    el:id=>{assert.ok(nodes.has(id),'Missing control '+id);return nodes.get(id);},flush,
    async tick(){const item=timers.entries().next().value;assert.ok(item,'Expected active job polling');timers.delete(item[0]);await item[1]();await flush();},
    defer(kind){if(kind==='list')deferredList=true;if(kind==='preview')deferredPreview=true;if(kind==='connect')deferredConnect=true;if(kind==='accept')deferredAccept=true;if(kind==='stop')deferredStop=true;if(kind==='disable')deferredDisable=true;},
    release(kind,value){let fn;if(kind==='list'){fn=deferredList;deferredList=null;}if(kind==='preview'){fn=deferredPreview;deferredPreview=null;}if(kind==='connect'){fn=deferredConnect;deferredConnect=null;}if(kind==='accept'){fn=deferredAccept;deferredAccept=null;}if(kind==='stop'){fn=deferredStop;deferredStop=null;}if(kind==='disable'){fn=deferredDisable;deferredDisable=null;}assert.equal(typeof fn,'function');fn(value);}};
}
const texts=node=>String(node.textContent||'')+' '+node.children.map(texts).join(' ');
const writes=(app,suffix)=>app.calls.filter(row=>row.payload&&(!suffix||row.url.endsWith(suffix)));
async function prepare(app){await app.el('mcp-load').click();app.el('mcp-material').value='artifact-A';app.el('mcp-material').change();await app.el('mcp-preview').click();await app.el('mcp-connect').click();await app.flush();}
const catalog=digest=>({digest,tools:[{name:'read_document',description:malicious}]});
(async()=>{
  {
    const app=setup();assert.equal(app.calls.length,0,'Rendering must not discover/start/read API automatically');assert.equal(app.bridge.mcpConfig(),null);
    await app.el('mcp-load').click();assert.match(texts(app.el('mcp-list')),/<script>bad/);assert.match(texts(app.el('mcp-material')),/onerror/);
    assert.equal(writes(app).length,0);assert.equal(app.bridge.mcpConfig(),null,'Listing an enabled config does not select it');
    app.el('mcp-selected').value=app.config.id;app.el('mcp-selected').change();assert.equal(app.bridge.mcpConfig(),app.config.id);
    app.busy(true);assert.ok(app.el('mcp-preview').disabled);app.busy(false);
    app.defer('disable');const pending=app.el('mcp-disable-0').click();await app.flush();
    assert.equal(app.bridge.mcpConfig(),null,'Disable clears the selected connection before network completion');
    await app.el('mcp-disable-0').click();assert.equal(writes(app,'/disable').length,1,'Duplicate disable cannot write twice');
    app.release('disable',{connection:{...app.config,enabled:false}});await pending;
    app.el('mcp-selected').value=app.config.id;app.el('mcp-selected').change();assert.equal(app.bridge.mcpConfig(),null);
  }
  {
    const app=setup();await prepare(app);
    assert.equal(JSON.stringify(writes(app,'/preview')[0].payload),JSON.stringify({session_id:'chat-A',artifact_id:'artifact-A'}));
    assert.equal(JSON.stringify(writes(app,'/connect')[0].payload),JSON.stringify({session_id:'chat-A',proposal_id:'mcp-proposal-A',digest:a}));
    assert.equal(writes(app,'/accept').length,0,'Discovery never auto-accepts');
    app.job={id:'mcp-job-A',state:'awaiting_catalog',catalog:catalog(b)};await app.tick();
    assert.match(texts(app.el('mcp-catalog')),/onerror/);const old=app.el('mcp-accept');await app.tick();
    assert.equal(app.el('mcp-accept'),old,'Same directory must retain the focused accept button');
    app.job={id:'mcp-job-A',state:'awaiting_catalog',catalog:catalog(c)};await app.tick();await old.click();
    assert.equal(writes(app,'/accept').length,0,'Changed directory invalidates the previous button');
    app.defer('accept');const accepting=app.el('mcp-accept').click();await app.flush();await app.el('mcp-accept').click();
    assert.equal(writes(app,'/accept').length,1,'Double click sends one exact acceptance');
    assert.equal(JSON.stringify(writes(app,'/accept')[0].payload),JSON.stringify({session_id:'chat-A',id:'mcp-job-A',digest:c}));
    app.release('accept',{connection:app.config});await accepting;assert.equal(app.bridge.mcpConfig(),null,'Accepting does not automatically select task capability');
    assert.equal(app.timers.size,0);
  }
  {
    const app=setup();await prepare(app);app.job={id:'mcp-job-A',state:'awaiting_catalog',catalog:catalog(b)};await app.tick();
    const stale=app.el('mcp-accept');app.defer('stop');const stopping=app.el('mcp-stop').click();await app.flush();await stale.click();
    assert.equal(writes(app,'/accept').length,0,'Stopping invalidates existing acceptance immediately');
    await app.el('mcp-stop').click();assert.equal(writes(app,'/stop').length,1);app.release('stop',{id:'mcp-job-A',state:'cancelled'});await stopping;
    assert.equal(app.timers.size,0);assert.equal(app.el('mcp-catalog').children.length,0);
  }
  {
    const app=setup();app.defer('list');const pending=app.el('mcp-load').click();await app.flush();
    app.current({id:'chat-B',project_id:'project-B'});app.release('list',{materials:[{id:'old',name:'private old session',size:4,sha256:a}],connections:[app.config]});await pending;
    assert.doesNotMatch(texts(app.el('mcp-list'))+texts(app.el('mcp-material')),/private old session|onerror/);
    assert.equal(app.bridge.mcpConfig(),null);
  }
  {
    const app=setup();await app.el('mcp-load').click();app.el('mcp-material').value='artifact-A';app.el('mcp-material').change();
    app.defer('preview');const pending=app.el('mcp-preview').click();await app.flush();
    app.current({id:'chat-A',project_id:'project-changed'});app.release('preview',{id:'old',digest:a,description:'old project secret',material_name:'secret'});await pending;
    assert.doesNotMatch(texts(app.el('mcp-preview-body')),/secret/);assert.equal(app.el('mcp-connect').hidden,true);
    assert.equal(app.timers.size,0);
  }
  {
    const app=setup();await prepare(app);app.job={id:'other-job',state:'awaiting_catalog',catalog:catalog(b)};await app.tick();
    assert.equal(app.el('mcp-catalog').children.length,0,'Mismatched job cannot create approval');
    assert.equal(writes(app,'/accept').length,0);
    app.current({id:'chat-C',archived:true});assert.ok(app.el('mcp-load').disabled);assert.equal(app.bridge.mcpConfig(),null);
  }
  {
    const app=setup();await prepare(app);app.job={id:'mcp-job-A',state:'awaiting_catalog',catalog:catalog(b)};await app.tick();
    const old=app.el('mcp-accept');app.defer('stop');const pending=app.el('mcp-stop').click();await app.flush();
    app.release('stop',{id:'mcp-job-A',state:'awaiting_catalog',catalog:catalog(c)});await pending;
    await old.click();assert.equal(app.el('mcp-catalog').children.length,0,'A stop response cannot revive a directory approval');
    assert.equal(writes(app,'/accept').length,0);
  }
  {
    const app=setup();await app.el('mcp-load').click();app.el('mcp-material').value='artifact-A';app.el('mcp-material').change();await app.el('mcp-preview').click();
    app.defer('connect');const pending=app.el('mcp-connect').click();await app.flush();await app.el('mcp-connect').click();
    assert.equal(writes(app,'/connect').length,1,'Duplicate connect never starts a second discovery');
    app.current({id:'chat-A',project_id:'new-project'});app.release('connect',{id:'old',state:'awaiting_catalog',catalog:catalog(b)});await pending;
    assert.equal(app.el('mcp-catalog').children.length,0);assert.equal(app.timers.size,0);
  }
  console.log('MCP UI: literal text, explicit configuration/task selection, exact digest, duplicate/stale/stop fences and polling identity passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

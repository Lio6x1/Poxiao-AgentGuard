'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const file=path.join(__dirname,'../judge_ui/assets/chat_environments.js');
assert.ok(fs.existsSync(file),'Environment controls must use an actual UI module');
const source=fs.readFileSync(file,'utf8');
class Element {
  constructor(tag=''){this.tagName=tag;this.children=[];this.listeners={};this.value='';this.hidden=false;this.disabled=false;this.open=false;this.textContent='';}
  append(...items){this.children.push(...items);}replaceChildren(...items){this.children=[...items];}
  addEventListener(name,fn){this.listeners[name]=fn;}setAttribute(name,value){this[name]=value;}
  click(){return this.listeners.click?.({preventDefault(){}});}submit(){return this.listeners.submit?.({preventDefault(){}});}
  set innerHTML(_){throw Error('Untrusted environment data cannot become HTML');}
}
const profile={id:'environment-one',kind:'node',image:'node:fixture',image_id:'sha256:'+'a'.repeat(64),commands:{test:['node','--test'],build:['node','scripts/build.mjs']},cwd:'/workspace',timeout_seconds:60};
const text=node=>node.textContent+' '+node.children.map(text).join(' ');
const tick=async()=>{for(let i=0;i<20;i++)await Promise.resolve();};
function setup({restartStream=false}={}){
  const elements=new Map(),calls=[],accepted=[];const $=id=>{if(!elements.has(id))elements.set(id,new Element(id));return elements.get(id);};
  let current={sid:'a',id:'project-a',epoch:0},allowed=true,pendingLoad,pendingSave,pendingRun;
  const context={window:{},document:{getElementById:$,createElement:tag=>new Element(tag)},console};
  vm.runInNewContext(source,context);
  const api=async(route,body)=>{
    calls.push({route,body});
    if(!body)return pendingLoad?new Promise(resolve=>pendingLoad.resolve=resolve):{environments:[profile]};
    if(route.endsWith('/command-run'))return pendingRun?new Promise(resolve=>pendingRun.resolve=resolve):{id:current.sid,project_id:current.id,state:'running'};
    return pendingSave?new Promise(resolve=>pendingSave.resolve=resolve):profile;
  };
  const ui=context.window.AgentGuardEnvironments.create({api,getContext:()=>({...current}),sameContext:c=>c.sid===current.sid&&c.id===current.id&&c.epoch===current.epoch,
    allowed:()=>allowed,onRun:record=>{accepted.push(record);if(restartStream)current={...current,epoch:current.epoch+1};}});
  return {$,ui,calls,accepted,switch(){current={sid:'b',id:'project-b',epoch:1};ui.reset();ui.render();},
    deferLoad(){pendingLoad={};return ()=>pendingLoad.resolve({environments:[profile]});},
    deferRun(){pendingRun={};return ()=>pendingRun.resolve({id:'a',project_id:'project-a',state:'running'});},
    setAllowed(v){allowed=v;ui.render();}};
}
async function profilesAndCommandsAreLiteralAndRequireExplicitSave(){
  const h=setup();h.ui.render();await h.ui.load();
  assert.equal(h.$('environment-profile').value,profile.id);assert.ok(text(h.$('environment-preview')).includes('node'));
  await h.$('environment-configure').click();h.$('environment-image').value='node:fixture';h.$('environment-kind').value='node';
  h.$('environment-commands').value=JSON.stringify({test:['node','--test','literal; no shell']});
  assert.equal(h.calls.filter(c=>c.body).length,0);
  await h.$('environment-form').submit();
  assert.deepEqual(JSON.parse(JSON.stringify(h.calls.find(c=>c.body).body.commands)),{test:['node','--test','literal; no shell']});
}
async function invalidJsonDoesNotSubmitOrInstall(){
  const h=setup();h.ui.render();await h.$('environment-configure').click();h.$('environment-commands').value='not json';
  await h.$('environment-form').submit();assert.equal(h.calls.filter(c=>c.body).length,0);assert.ok(h.$('environment-note').textContent);
}
async function staleProfilesCannotEnterAnotherProject(){
  const h=setup();const finish=h.deferLoad();const loading=h.ui.load();await tick();h.switch();finish();await loading;
  assert.equal(h.$('environment-profile').value,'');assert.ok(!text(h.$('environment-preview')).includes('node:fixture'));
}
async function manualRunCannotDoubleSubmitOrAutoApprove(){
  const h=setup();await h.ui.load();const finish=h.deferRun();const a=h.$('environment-run').click(),b=h.$('environment-run').click();await tick();
  assert.equal(h.calls.filter(c=>c.route.endsWith('/command-run')).length,1);assert.ok(!h.calls.some(c=>c.route.includes('/approve')));
  h.switch();finish();await a;await b;assert.equal(h.accepted.length,0);
}
async function activeTaskDisablesEnvironmentChanges(){
  const h=setup();await h.ui.load();h.setAllowed(false);
  assert.equal(h.$('environment-run').disabled,true);assert.equal(h.$('environment-configure').disabled,true);
  await h.$('environment-run').click();assert.equal(h.calls.filter(c=>c.body).length,0);
}
async function streamRestartDoesNotLeaveControlsPermanentlyBusy(){
  const h=setup({restartStream:true});await h.ui.load();await h.$('environment-run').click();
  assert.equal(h.accepted.length,1);h.setAllowed(false);h.setAllowed(true);
  assert.equal(h.$('environment-run').disabled,false);
  assert.equal(h.$('environment-configure').disabled,false);
}
(async()=>{for(const test of [profilesAndCommandsAreLiteralAndRequireExplicitSave,invalidJsonDoesNotSubmitOrInstall,staleProfilesCannotEnterAnotherProject,manualRunCannotDoubleSubmitOrAutoApprove,activeTaskDisablesEnvironmentChanges,streamRestartDoesNotLeaveControlsPermanentlyBusy]){await test();console.log('PASS '+test.name);}})().catch(error=>{console.error(error);process.exitCode=1;});

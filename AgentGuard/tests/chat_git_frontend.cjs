'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const file=path.join(__dirname,'../judge_ui/assets/chat_git.js');
assert.ok(fs.existsSync(file),'Git operations need an actual UI module');
const source=fs.readFileSync(file,'utf8');
class Element{
  constructor(){this.value='';this.hidden=false;this.disabled=false;this.listeners={};this.textContent='';this.open=false;}
  addEventListener(n,f){this.listeners[n]=f;}click(){return this.listeners.click?.({preventDefault(){}});}
  set innerHTML(_){throw Error('Git data must remain literal text');}
}
function setup({restart=false}={}){
  const elements=new Map(),calls=[],accepted=[],$=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
  let current={sid:'a',id:'p',epoch:0},allowed=true,pending;
  const proposal={id:'commit-fixture',digest:'d',head_ref:'refs/heads/main',head_oid:'a'.repeat(40),message:'literal <img>',diff:'<script>not HTML</script>',files:[{path:'a.py'}],author:{name:'Fixture',email:'f@example.invalid'}};
  const context={window:{},document:{getElementById:$},console};vm.runInNewContext(source,context);
  const ui=context.window.AgentGuardGit.create({api:async(route,body)=>{calls.push({route,body});if(pending)return new Promise(resolve=>pending.resolve=resolve);return route.endsWith('git-prepare')?proposal:{id:current.sid,project_id:current.id,state:'running'};},
    getContext:()=>({...current}),sameContext:c=>c.sid===current.sid&&c.id===current.id&&c.epoch===current.epoch,
    allowed:()=>allowed,onRun:row=>{accepted.push(row);if(restart)current.epoch++;}});
  ui.reset();ui.render();$('git-paths').value='a.py';$('git-message').value='selected change';$('git-author-name').value='Fixture';$('git-author-email').value='f@example.invalid';
  return {$,ui,calls,accepted,proposal,switch(){current={sid:'b',id:'q',epoch:1};ui.reset();ui.render();},
    defer(){pending={};return value=>pending.resolve(value);},setAllowed(v){allowed=v;ui.render();}};
}
async function preparationDoesNotCommitAndUsesLiteralPreview(){
  const h=setup();await h.$('git-prepare').click();assert.equal(h.calls.length,1);assert.ok(h.calls[0].route.endsWith('git-prepare'));
  assert.ok(h.$('git-preview').textContent.includes('<script>'));assert.equal(h.$('git-commit').disabled,false);
  assert.ok(!h.calls.some(c=>c.route.includes('approve')));
}
async function editedInputsInvalidateCommitProposal(){
  const h=setup();await h.$('git-prepare').click();h.$('git-message').value='changed';h.$('git-message').listeners.input();
  await h.$('git-commit').click();assert.equal(h.calls.length,1);assert.equal(h.$('git-commit').disabled,true);
}
async function carriageReturnsInApprovedDiffAreVisible(){
  const h=setup();h.proposal.diff='-old\n+new\r\n';await h.$('git-prepare').click();
  assert.ok(h.$('git-preview').textContent.includes('+new␍'));
}
async function switchedProjectCannotAdoptStaleProposal(){
  const h=setup(),finish=h.defer();const operation=h.$('git-prepare').click();h.switch();finish(h.proposal);await operation;
  assert.equal(h.$('git-preview').textContent,'');assert.equal(h.$('git-commit').disabled,true);
}
async function taskStartDoesNotLeaveBusyOrDoubleSubmit(){
  const h=setup({restart:true});await h.$('git-prepare').click();await h.$('git-commit').click();
  assert.equal(h.accepted.length,1);h.setAllowed(false);h.setAllowed(true);assert.equal(h.$('git-query').disabled,false);
  assert.equal(h.$('git-commit').disabled,true);assert.ok(!h.calls.some(c=>c.route.includes('approve')));
}
async function queryCannotDoubleSubmitAndCannotAdoptOtherSession(){
  const h=setup(),finish=h.defer();const a=h.$('git-query').click(),b=h.$('git-query').click();assert.equal(h.calls.length,1);
  h.switch();finish({id:'a',project_id:'p'});await a;await b;assert.equal(h.accepted.length,0);
}
(async()=>{for(const test of [preparationDoesNotCommitAndUsesLiteralPreview,editedInputsInvalidateCommitProposal,carriageReturnsInApprovedDiffAreVisible,switchedProjectCannotAdoptStaleProposal,taskStartDoesNotLeaveBusyOrDoubleSubmit,queryCannotDoubleSubmitAndCannotAdoptOtherSession]){await test();console.log('PASS '+test.name);}})().catch(e=>{console.error(e);process.exitCode=1;});

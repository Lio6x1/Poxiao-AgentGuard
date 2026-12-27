'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
function setup(wide=true){
  const ids=new Map(),events={},globalEvents={},media=new Map(),classes=new Set();let focused='',resets=0;
  class Element{
    constructor(id){this.id=id;this.listeners={};this.attrs={};this.dataset={};this.isConnected=true;this.open=false;ids.set(id,this);}
    addEventListener(k,f){this.listeners[k]=f;}setAttribute(k,v){this.attrs[k]=v;}getAttribute(k){return this.attrs[k];}
    focus(){focused=this.id;}contains(target){return target===this;}closest(){return null;}click(){return this.listeners.click?.({target:this});}
    getClientRects(){return this.hidden?[]:[{}];}
    show(){this.open=true;this.modal=false;}showModal(){this.open=true;this.modal=true;}close(){this.open=false;Promise.resolve().then(()=>this.listeners.close?.());}
    querySelectorAll(){return tabs;}getBoundingClientRect(){return {left:100,right:500,top:0,bottom:900};}
  }
  for(const id of ['workspace-drawer','chat-sidebar','sidebar-toggle','sidebar-dismiss','new-chat','chat-input','conversation-menu','workspace-open','composer-project','composer-tools','workspace-close','reuse-materials','menu-open-folder','add-project','composer-add-menu','attach-files','result-preview','result-preview-title','chat-main'])new Element(id);
  const tabs=['attachments','project','preview','tools'].map(name=>{const tab=new Element('tab-'+name);tab.dataset.workspaceTab=name;tab.attrs['aria-controls']='panel-'+name;new Element('panel-'+name);return tab;});
  const window={matchMedia(query){const row={matches:query.includes('min-width')?wide:false,listeners:{},addEventListener(k,f){this.listeners[k]=f;}};media.set(query,row);return row;},AgentGuardChat:{getSession:()=>({id:'one'})},AgentGuardResults:{create:()=>({reset(){resets++;}})},addEventListener(k,f){globalEvents[k]=f;}};
  let topModal=null;
  const document={getElementById:id=>ids.get(id),querySelector:selector=>selector.includes('dialog:modal')?topModal:ids.get('chat-main'),body:{classList:{toggle(k,v){if(v)classes.add(k);else classes.delete(k);},contains:k=>classes.has(k)}},addEventListener(k,f){events[k]=f;}};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat_shell.js'),'utf8'),{window,document,console});
  return {ids,media,classes,events,globalEvents,drawer:ids.get('workspace-drawer'),focused:()=>focused,resets:()=>resets,setModal:()=>topModal=new Element('project-dialog')};
}
(async()=>{{
  const h=setup();h.ids.get('workspace-open').click();assert.equal(h.drawer.open,true);assert.equal(h.drawer.modal,false);assert.ok(h.classes.has('results-open'));
  h.events.keydown({key:'Escape',preventDefault(){}});await Promise.resolve();assert.equal(h.drawer.open,false);assert.equal(h.focused(),'workspace-open');assert.equal(h.classes.has('results-open'),false);
}
{
  const h=setup(false);h.ids.get('workspace-open').click();assert.equal(h.drawer.modal,true);assert.equal(h.classes.has('results-open'),false);
  const wide=[...h.media.entries()].find(([key])=>key.includes('min-width'))[1];wide.matches=true;wide.listeners.change();assert.equal(h.drawer.open,true);assert.equal(h.drawer.modal,false);
  await Promise.resolve();assert.ok(h.classes.has('results-open'));assert.equal(h.resets(),0,'Breakpoint reflow must retain existing preview content');
  h.globalEvents['agentguard-chat-state']({detail:{id:'two',state:'completed'}});await Promise.resolve();assert.ok(h.resets()>0);assert.equal(h.drawer.open,false);
}
{
  const h=setup();h.ids.get('composer-add-menu').open=true;h.ids.get('reuse-materials').click();assert.equal(h.ids.get('composer-add-menu').open,false);assert.equal(h.ids.get('tab-attachments').attrs['aria-selected'],'true');
  h.globalEvents['agentguard-chat-state']({detail:{id:'one',state:'awaiting_approval'}});assert.equal(h.drawer.open,false);
}
{
  const h=setup();h.ids.get('workspace-open').click();h.setModal();let consumed=false;
  h.events.keydown({key:'Escape',preventDefault(){consumed=true;}});assert.equal(consumed,false);assert.equal(h.drawer.open,true,'Escape must reach the top project dialog first');
}
{
  const h=setup();h.ids.get('reuse-materials').click();h.ids.get('reuse-materials').hidden=true;h.drawer.close();await Promise.resolve();
  assert.equal(h.focused(),'workspace-open','A closed menu cannot receive restored keyboard focus');
}
console.log('chat shell: desktop/nonmodal, narrow/modal, resize, escape/focus, context and approval passed');
})().catch(e=>{console.error(e);process.exitCode=1;});

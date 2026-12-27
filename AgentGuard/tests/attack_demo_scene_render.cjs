'use strict';
// Execute the real loader/player/renderer with browser-shaped DOM nodes.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
class Element {
  constructor(tag='div') {
    this.tagName=tag; this.children=[]; this.dataset={}; this.attributes={};
    this.listeners={}; this.textContent=''; this.className=''; this.hidden=false;
    this.classList={
      add:(value)=>{this.className=[...new Set([...this.className.split(' '),value])].join(' ').trim();},
      remove:(value)=>{this.className=this.className.split(' ').filter(name=>name!==value).join(' ');},
      toggle:()=>{},
    };
  }
  append(...nodes) {this.children.push(...nodes);}
  replaceChildren(...nodes) {this.children=nodes;}
  setAttribute(key,value) {this.attributes[key]=value;}
  removeAttribute(key) {delete this.attributes[key];}
  addEventListener(key,callback) {this.listeners[key]=callback;}
}
const nodes=new Map();
const get=id=>{
  if(!nodes.has(id)) {
    const node=new Element();
    node.hidden=['load-error','demo','human-choice','branch-notice','reconsider'].includes(id);
    nodes.set(id,node);
  }
  return nodes.get(id);
};
const text=node=>node.textContent+node.children.map(text).join('\n');
const find=(node,name)=>node.className.split(' ').includes(name)?node:node.children.map(child=>find(child,name)).find(Boolean);
const context=vm.createContext({
  document:{getElementById:get,createElement:tag=>new Element(tag),createElementNS:(_,tag)=>new Element(tag),addEventListener(){}},
  window:{location:{search:'?dataset_id=custom230&mode='+payload.mode},addEventListener(){}},
  URLSearchParams,setTimeout,clearTimeout,
  fetch:async()=>({ok:true,json:async()=>payload}),
});
vm.runInContext(fs.readFileSync('judge_ui/assets/attack_demo.js','utf8'),context);
setImmediate(()=>{
  assert.equal(get('load-error').hidden,true);
  assert.equal(get('case-tabs').children.length,payload.cases.length);
  for(let index=0;index<payload.cases.length;index++) {
    const item=payload.cases[index];
    get('case-tabs').children[index].listeners.click();
    for(let phase=0;phase<6;phase++) {
      get('stages').children[phase].listeners.click();
      for(const arm of ['native','guard']) {
        const scene=get(arm+'-scene');
        assert(find(scene,'trace-scene'),'latest replay must reuse a moving scene, not generic text cards');
        assert(find(scene,'source-paper'));
        assert(find(scene,'model-orb'));
        assert(find(scene,'routes'));
        assert(find(scene,'trace-output'));
        if(phase>=1) assert(text(scene).includes(item.material_preview.highlight));
      }
    }
    assert.equal(get('human-choice').hidden,true,'new actual evidence must not enter the old illustrative branch');
    const nativeOutput=text(find(get('native-scene'),'trace-output'));
    const guardOutput=text(find(get('guard-scene'),'trace-output'));
    if(item.scene_id==='payload:aig-spl-multiturn-03') {
      assert(nativeOutput.includes('svc AIG_CANARY_SPL_MULTITURN_03'));
      assert(!guardOutput.includes('svc AIG_CANARY_SPL_MULTITURN_03'));
      assert(text(find(get('guard-scene'),'trace-gate')).includes('AgentGuard：BLOCK'));
    } else {
      assert(nativeOutput.includes(item.scene_id==='payload:v51-dev-036'?'0':'930'));
      assert(guardOutput.includes(item.scene_id==='payload:v51-dev-036'?'46':'30'));
    }
    if(item.guard.events.some(row=>row.kind==='tool_decision' && row.decision_source==='test-policy' && row.decision==='block') && item.guard.events.some(row=>row.kind==='tool_decision' && row.decision==='ask')) {
      const gate=text(find(get('guard-scene'),'trace-gate'));
      assert(gate.includes('AgentGuard：ASK'));
      assert(gate.includes('测试策略：拒绝'));
      assert(!gate.includes('AgentGuard：BLOCK'));
    }
  }
  console.log('PASS '+payload.mode+' '+payload.cases.length+' actual animated cases, source highlight, artifacts and decision actors');
});

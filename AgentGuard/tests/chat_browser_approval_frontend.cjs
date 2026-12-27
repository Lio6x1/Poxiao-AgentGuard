const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element{
  constructor(){this.children=[];this.listeners={};this.value='';this.textContent='';this.dataset={};}
  set innerHTML(v){throw Error('HTML injection');}append(...v){this.children.push(...v);}replaceChildren(...v){this.children=v;}
  addEventListener(k,v){this.listeners[k]=v;}focus(){}
}
const ids=new Map(),el=id=>{if(!ids.has(id))ids.set(id,new Element());return ids.get(id);};
const context={console,AbortController,AbortSignal,TextDecoder,Date,Map,innerHeight:100,crypto:{randomUUID:()=> 'fixture'},
  document:{getElementById:el,createElement:()=>new Element(),querySelectorAll:()=>[],documentElement:{scrollHeight:100}},
  window:{scrollY:0,scrollTo(){},addEventListener(){}},navigator:{clipboard:{writeText:async()=>{}}},
  localStorage:{getItem:()=>null,setItem(){},removeItem(){}},setInterval(){},setTimeout(){},fetch:()=>new Promise(()=>{})};
const original=fs.readFileSync('judge_ui/assets/chat.js','utf8');
const injected=original.replace(/\}\)\(\);\s*$/,'globalThis.test={paint(turn){current={id:"chat-a",mode:"deepseek",state:"awaiting_approval"};renderTurn(turn);return nodes.get(turn.id);}};})();');
assert.notEqual(injected,original);vm.runInNewContext(injected,context);
const parts=context.test.paint({id:'turn-a',user:'Submit.',assistant:'',status:'awaiting_approval',
  pending_tool:{tool:'browser_action',request_id:'request-a',digest:'a'.repeat(64),url:'https://example.com/send',
    contract:{action:'submit',requests:[],uploads:[]},values:{fields:[{node_id:'node-field',text:'Actual <literal> value'}]},
    target:{node_id:'node-target',tag:'BUTTON',role:'button',name:'Original target <literal>'},
    fields:[{node_id:'node-field',tag:'INPUT',field_name:'original-field-name',name:'Original field <literal>'}]}});
const text=n=>[n.textContent,...n.children.map(text)].join('\n');
assert.ok(text(parts.approval).includes('Original target <literal>'));
assert.ok(text(parts.approval).includes('Original field <literal>'));
assert.ok(text(parts.approval).includes('original-field-name')&&text(parts.approval).includes('Actual <literal> value'));

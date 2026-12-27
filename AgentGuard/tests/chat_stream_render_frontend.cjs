'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
class Node{
  constructor(doc,tag='',text=''){this.ownerDocument=doc;this.tagName=tag;this._text=text;this.children=[];this.listeners={};this.dataset={};this.value='';}
  get childNodes(){return this.children;}
  get lastChild(){return this.children.at(-1)||null;}
  get textContent(){return this._text+this.children.map(n=>n.textContent).join('');}
  set textContent(value){this._text=String(value);this.children=[];}
  append(...nodes){for(const node of nodes){this.children.push(node);node.parentNode=this;}}
  replaceChildren(...nodes){this._text='';this.children=[];this.append(...nodes);}
  removeChild(node){const i=this.children.indexOf(node);assert.ok(i>=0);this.children.splice(i,1);node.parentNode=null;return node;}
  addEventListener(name,fn){this.listeners[name]=fn;}
  focus(){}
}
function document(){
  const doc={created:0,documentElement:{scrollHeight:100}};
  doc.createElement=tag=>{doc.created++;return new Node(doc,tag);};
  doc.createTextNode=text=>{doc.created++;return new Node(doc,'#text',text);};
  return doc;
}
function renderer(){
  const doc=document(),copied=[];
  const context={URL,WeakMap,document:doc,navigator:{clipboard:{writeText:async value=>copied.push(value)}},setTimeout(){}};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat_render.js'),'utf8'),context);
  return {doc,copied,render:context.renderChatMarkdown};
}
function stableBlocksSurviveStreaming(){
  const h=renderer(),target=h.doc.createElement('div');
  const prefix='## Stable heading\n\nParagraph **one**.\n\n```python\nprint(1)\n```\n\n';
  h.render(target,prefix+'Tail');const stable=target.children.slice(0,3),before=h.doc.created;
  for(let i=1;i<=50;i++)h.render(target,prefix+'Tail '+'.'.repeat(i));
  assert.ok(target.children[0]===stable[0],'Streaming replaced an unchanged heading.');
  assert.ok(target.children[1]===stable[1],'Streaming replaced an unchanged paragraph.');
  assert.ok(target.children[2]===stable[2],'Streaming recreated a completed code block.');
  assert.ok(h.doc.created-before<=250,'Each chunk rebuilt already completed Markdown DOM.');
  h.render(target,'A different answer.');assert.equal(target.children.length,1);assert.equal(target.textContent,'A different answer.');
  console.log('stable Markdown blocks: 50 updates, '+(h.doc.created-before)+' new nodes');
}
async function codeAndLiteralSafety(){
  const h=renderer(),target=h.doc.createElement('div');
  h.render(target,'```py\nold');
  h.render(target,'```py\nnew\n```\n\n<script>literal</script> [bad](javascript:alert(1))');
  const code=target.children[0];await code.children[0].children[1].listeners.click();
  assert.equal(h.copied[0],'new\n');
  assert.ok(target.textContent.includes('<script>literal</script>'));
  const walk=node=>[node,...node.children.flatMap(walk)];
  assert.ok(!walk(target).some(node=>node.tagName==='script'));
  assert.ok(!walk(target).some(node=>node.tagName==='a'&&String(node.href).startsWith('javascript:')));
}
async function snapshotBurstUsesOneFrame({switchSession=false}={}){
  const doc=document(),ids=new Map(),frames=[];let paints=0;
  doc.getElementById=id=>{if(!ids.has(id))ids.set(id,doc.createElement(id));return ids.get(id);};doc.querySelectorAll=()=>[];
  const current={id:'a',mode:'deepseek',title:'a',state:'running',sequence:0,turns:[{id:'t',user:'probe',assistant:'',status:'running'}]};
  const snapshots=Array.from({length:6},(_,index)=>{const sequence=index+1;return {id:'a',title:'a',state:sequence===6?'completed':'running',sequence,
    turn:{id:'t',user:'probe',assistant:'x'.repeat(sequence),status:sequence===6?'completed':'running'}};});
  const raw=Buffer.from(snapshots.map(value=>'data: '+JSON.stringify(value)+'\n\n').join(''));
  const context={document:doc,console,Map,Set,Date,WeakMap,URL,AbortController,AbortSignal,TextDecoder,Uint8Array,innerHeight:100,
    crypto:{randomUUID:()=> 'stream-test'},navigator:{clipboard:{writeText:async()=>{}}},setInterval(){},setTimeout(){},
    localStorage:{getItem:()=>null,setItem(){},removeItem(){}},
    window:{scrollY:0,scrollTo(){},addEventListener(){},requestAnimationFrame:callback=>{frames.push(callback);return frames.length;},
      renderChatMarkdown:(target,text)=>{paints++;target.textContent=text;}},
    fetch:async route=>{
      if(route==='/api/chat/bootstrap')return new Promise(()=>{});
      if(route.startsWith('/api/chat/events?')){let delivered=false;return {ok:true,body:{getReader:()=>({read:async()=>delivered?{done:true}:(delivered=true,{done:false,value:raw})})}};}
      return {ok:true,json:async()=>route.startsWith('/api/chat/sessions')?{sessions:[]}:{files:[]}};
    }};
  const source=fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat.js'),'utf8');
  const injected=source.replace(/\}\)\(\);\s*$/,'globalThis.test={watch,render,stopWatching,setCurrent:v=>{current=v;enabled=true;},current:()=>current};})();');
  vm.runInNewContext(injected,context);context.test.setCurrent(current);context.test.render(true);paints=0;
  await context.test.watch('a',0,0);
  assert.equal(context.test.current().turns[0].assistant,'xxxxxx','Every SSE snapshot must be applied before painting.');
  assert.equal(frames.length,1,'One network chunk burst should schedule one paint.');
  assert.equal(paints,0,'Streaming rendered synchronously for every queued snapshot.');
  if(switchSession){context.test.stopWatching();context.test.setCurrent({...current,id:'b',turns:[]});context.test.render(true);}
  for(const frame of frames)frame();
  if(switchSession){assert.equal(paints,0,'Old frame rendered into the newly selected conversation.');assert.equal(context.test.current().id,'b');}
  else{assert.equal(paints,1);assert.equal(context.test.current().sequence,6);assert.equal(context.test.current().state,'completed');}
}
(async()=>{
  const cases=[stableBlocksSurviveStreaming,codeAndLiteralSafety,()=>snapshotBurstUsesOneFrame(),()=>snapshotBurstUsesOneFrame({switchSession:true})];
  let failed=0;for(const test of cases){try{await test();console.log('PASS',test.name||'snapshot frame');}catch(error){failed++;console.error('FAIL',error.message);}}
  if(failed)process.exitCode=1;
})().catch(error=>{console.error(error);process.exitCode=1;});

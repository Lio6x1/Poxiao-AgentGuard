'use strict';
const assert=require('assert');
const fs=require('fs');
const vm=require('vm');
class Node {
  constructor(){this.children=[];this.textContent='';this.hidden=false;this.disabled=false;this.listeners={};}
  append(...children){this.children.push(...children);} replaceChildren(...children){this.children=children;}
  addEventListener(name,fn){this.listeners[name]=fn;} setAttribute(){}
}
const nodes=new Map();
const document={getElementById:id=>{if(!nodes.has(id))nodes.set(id,new Node());return nodes.get(id);},createElement:()=>new Node()};
const window={};vm.runInNewContext(fs.readFileSync('judge_ui/assets/chat_office.js','utf8'),{window,document,URL,Blob,console,setTimeout,clearTimeout});
let sid='first',resolve;const requests=[];
const panel=window.AgentGuardOffice.create({api:path=>{requests.push(path);return new Promise(r=>resolve=r);},getSession:()=>sid,allowed:()=>true,download:()=>{}});
(async()=>{
  const old=panel.refresh();sid='second';resolve({documents:[{id:'old',name:'<img src=x onerror=alert(1)>',state:'ready',size:10}]});await old;
  assert.strictEqual(document.getElementById('office-documents').children.length,0);
  const fresh=panel.refresh();resolve({documents:[{id:'new',name:'<script>literal</script>',state:'failed',size:20,error_code:'parse_failed'}]});await fresh;
  const strings=[];const walk=n=>{strings.push(n.textContent);n.children?.forEach(walk);};walk(document.getElementById('office-documents'));
  assert(strings.some(v=>v.includes('<script>literal</script>')));assert(strings.some(v=>v.includes('失败')));
  assert(requests.every(v=>v.startsWith('/api/chat/office/documents?session_id=')));
  console.log('office stale session and literal text checks passed');
})().catch(e=>{console.error(e);process.exitCode=1;});

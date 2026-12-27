'use strict';
const assert=require('assert'),fs=require('fs'),vm=require('vm');
class Node {
  constructor(){this.children=[];this.textContent='';this.style={};this.listeners={};this.hidden=false;}
  append(...rows){this.children.push(...rows);} replaceChildren(...rows){this.children=rows;}
  addEventListener(name,fn){this.listeners[name]=fn;} setAttribute(){}
}
const nodes=new Map(),document={getElementById:id=>{if(!nodes.has(id))nodes.set(id,new Node());return nodes.get(id);},createElement:tag=>Object.assign(new Node(),{tag})};
const resources=[];class ResourceURL extends URL {}
ResourceURL.createObjectURL=blob=>{resources.push(blob);return 'blob:preview';};ResourceURL.revokeObjectURL=()=>{};
const window={};vm.runInNewContext(fs.readFileSync('judge_ui/assets/chat_office.js','utf8'),
  {window,document,URL:ResourceURL,Blob,AbortSignal,crypto:require('crypto').webcrypto,console,setTimeout,clearTimeout});
const walk=(node,fn)=>{fn(node);node.children?.forEach(child=>walk(child,fn));};
(async()=>{
  let sid='first',resolve;const downloads=[];
  const panel=window.AgentGuardOffice.create({api:()=>new Promise(r=>resolve=r),getSession:()=>sid,allowed:()=>true,
    download:(path,name)=>downloads.push({path,name})});
  const stale=panel.refreshOutputs();sid='second';resolve({outputs:[{id:'old',name:'old.txt',state:'ready'}]});await stale;
  assert.strictEqual(document.getElementById('office-outputs').children.length,0);
  const fresh=panel.refreshOutputs();resolve({outputs:[{id:'prepared-'+'a'.repeat(24),name:'<script>literal</script>.txt',format:'txt',
    size:4,sha256:'b'.repeat(64),state:'ready',previews:[],quality:{checks:[],warnings:[],visual_verified:false}}]});await fresh;
  const texts=[],buttons=[];walk(document.getElementById('office-outputs'),node=>{texts.push(node.textContent);if(node.tag==='button')buttons.push(node);});
  assert(texts.some(text=>text.includes('<script>literal</script>.txt')));assert(texts.some(text=>text.includes('b'.repeat(64))));
  await buttons.find(button=>button.textContent==='下载草稿').listeners.click();assert(downloads[0].path.startsWith('/api/chat/office/draft?'));
  let finish;const card=new Node();const preview={page:1,name:'preview-1.png',mime:'image/png',size:8,sha256:'a'.repeat(64)};
  window.AgentGuardOffice.appendApproval(card,{prepared_id:'prepared-'+'a'.repeat(24),name:'report.pdf',format:'pdf',size:10,
    sha256:'f'.repeat(64),previews:[preview],quality:{checks:[],warnings:[],visual_verified:false}},
    {sid:'second',getSession:()=>sid,download:()=>{},stream:()=>new Promise(r=>finish=r)});
  const cardButtons=[];walk(card,node=>{if(node.tag==='button')cardButtons.push(node);});
  const loading=cardButtons.find(button=>button.textContent==='查看预览').listeners.click();sid='third';
  finish({ok:true,blob:async()=>new Blob(['anything'],{type:'image/png'}),headers:{get:()=>null}});await loading;
  assert.strictEqual(resources.length,0,'Stale preview must not allocate or show a URL in another session');
  console.log('Office output names, exact SHA and stale preview assertions passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

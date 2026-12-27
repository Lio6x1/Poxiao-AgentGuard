'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
function setup(){
  const ids=new Map(),requests=[],downloads=[];let sid='one',resolve;
  class Element{
    constructor(tag='div'){this.tagName=tag;this.children=[];this.listeners={};this.dataset={};}
    append(...items){for(const item of items){if(item.parent)item.parent.children=item.parent.children.filter(x=>x!==item);item.parent=this;this.children.push(item);}}
    replaceChildren(...items){for(const item of this.children)item.parent=null;this.children=[];this.append(...items);}
    addEventListener(k,f){this.listeners[k]=f;}click(){return this.listeners.click?.();}
    set innerHTML(v){throw new Error('Unsafe HTML '+v);}
  }
  const doc={getElementById:id=>ids.get(id),createElement:tag=>new Element(tag)},content=new Element(),title=new Element();
  let opened=0,closed=0;
  const bridge={getSession:()=>({id:sid}),api:async(url)=>{requests.push(url);if(url.includes('late.txt'))return new Promise(r=>resolve=r);return {content:'<script>untrusted</script>',start_byte:0,end_byte:27,next_byte:null,size:27,sha256:'a'.repeat(64)};},download:async(...args)=>downloads.push(args)};
  const window={};vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat_results.js'),'utf8'),{window,document:doc,console});
  const panel=window.AgentGuardResults.create({bridge,content,title,open(){opened++;},close(){closed++;}});
  return {panel,content,title,requests,downloads,ids,Element,select(v){sid=v;panel.reset();},finish(){resolve({content:'Secret of previous context',next_byte:null});},counts:()=>({opened,closed})};
}
const text=node=>String(node.textContent||'')+(node.children||[]).map(text).join(' ');
(async()=>{
  const h=setup();await h.panel.previewMaterial('text',{path:'inputs/a.html',name:'a.html',sha256:'a'.repeat(64)});
  assert.match(text(h.content),/<script>untrusted<\/script>/);assert.ok(h.requests[0].includes('sha256='));assert.equal(h.downloads.length,0);
  const pending=h.panel.previewMaterial('text',{path:'inputs/late.txt',name:'late.txt',sha256:'a'.repeat(64)});
  h.select('two');h.finish();await pending;assert.doesNotMatch(text(h.content),/Secret/);
  const first=new h.Element(),second=new h.Element(),dialog=new h.Element();dialog.append(first,second);h.ids.set('project-file-dialog',dialog);
  h.panel.openView('project-file-dialog');assert.equal(dialog.children.length,0);assert.ok(h.content.children.includes(first));
  h.panel.present('next',new h.Element());assert.deepEqual(dialog.children,[first,second]);
  await h.panel.previewMaterial('office',{id:'doc-one',name:'report.pdf',sha256:'b'.repeat(64),size:4});
  const download=h.content.children.find(x=>x.tagName==='button');assert.ok(download);h.select('three');await download.click();assert.equal(h.downloads.length,0);
  assert.equal(h.panel.openView('untrusted-id'),false);
  console.log('result workspace: literal text, exact preview, stale reply/download and view restoration passed');
})().catch(e=>{console.error(e);process.exitCode=1;});

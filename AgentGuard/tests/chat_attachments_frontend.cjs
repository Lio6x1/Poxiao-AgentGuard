// Real upload controller, with transport and DOM isolated from private sessions.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element {
  constructor(){this.value='';this.children=[];this.listeners={};this.dataset={};this.files=[];this.checked=false;}
  addEventListener(k,f){this.listeners[k]=f;} append(...v){this.children.push(...v);} replaceChildren(...v){this.children=v;}
  setAttribute(k,v){this[k]=v;} removeAttribute(k){delete this[k];} focus(){} click(){return this.listeners.click?.({preventDefault(){}});}
  showModal(){this.open=true;} close(){this.open=false;}
}
const file=(name,type='',size=4)=>({name,type,size,arrayBuffer:async()=>Uint8Array.from([1,2,3,4]).buffer});
const tick=async()=>{for(let i=0;i<30;i++)await Promise.resolve();};
function setup({failAt=0,loseAt=0,delayAt=0,delaySend=false,mode='deepseek',example=false}={}){
  const els=new Map(),requests=[],accepted=[],storage=new Map(),created=[],replaced=[];let uploads=0;
  if (example) {
    storage.set('agentguard-chat-selection','prior-chat');
    storage.set('agentguard-chat-draft:new:deepseek','保留我的新对话草稿');
  }
  const el=id=>{if(!els.has(id))els.set(id,new Element());return els.get(id);};
  const session={id:'one',mode,title:'one',state:'completed',sequence:1,turns:[]};
  const response=(value,ok=true)=>({ok,json:async()=>value,blob:async()=>({})});let finishUpload,finishSend;
  const context={console,Map,Set,Date,Uint8Array,TextDecoder,AbortController,AbortSignal,
    btoa:s=>Buffer.from(s,'binary').toString('base64'),crypto:{randomUUID:()=> 'test-id'},
    document:{getElementById:el,createElement:()=>{const node=new Element();created.push(node);return node;},querySelectorAll:selector=>created.filter(node=>selector.split(',').some(s=>(node.className||'').split(' ').includes(s.trim().slice(1)))),documentElement:{scrollHeight:100},body:new Element()},
    File:require('node:buffer').File,
    window:{scrollTo(){},scrollY:0,addEventListener(){},
      location:{search:example?'?example=document-review':''},
      history:{replaceState(_state,_unused,path){replaced.push(path);}}},innerHeight:100,
    URL:{createObjectURL:()=> 'blob:test',revokeObjectURL(){}},navigator:{clipboard:{writeText:async()=>{}}},
    localStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},setInterval(){},setTimeout(){},
    fetch:async(route,options={})=>{
      const body=typeof options.body==='string'?JSON.parse(options.body):options.body;requests.push({route,body,options});
      if(route==='/api/chat/bootstrap'&&example)return response({enabled:true,token:'test',models:[{id:'deepseek',configured:true}]});
      if(route==='/api/chat/bootstrap'||route.startsWith('/api/chat/events'))return new Promise(()=>{});
      if(route==='/api/chat/sessions'&&example)return response({...session,id:'example-chat',state:'idle'});
      if(route.includes('/upload')){
        if(++uploads===failAt)return response({error:'upload rejected'},false);
        const params=new URLSearchParams(route.split('?')[1]),sid=params.get('session_id');
        const row={id:'attachment-'+uploads,path:'inputs/'+params.get('name'),name:params.get('name'),sha256:'a'.repeat(64),mime:'image/png',size:body.size,width:1,height:1};
        accepted.push({sid,row,image:/\.(png|jpe?g|bmp|webp)$/.test(row.name)});
        if(uploads===delayAt)await new Promise(resolve=>finishUpload=resolve);
        if(uploads===loseAt)throw new Error('response lost');
        return response(row);
      }
      if(route.startsWith('/api/chat/images?'))return response({images:accepted.filter(x=>x.image).map(x=>x.row)});
      if(route.startsWith('/api/chat/files?'))return response({files:accepted.filter(x=>!x.image&&!/\.(pdf|docx|xlsx)$/.test(x.row.name)).map(x=>({...x.row,kind:'inputs'}))});
      if(route.startsWith('/api/chat/sessions?'))return response({sessions:[]});
      if(route.startsWith('/api/chat/image?'))return response({});
      if(route==='/api/chat/send'){if(delaySend)await new Promise(resolve=>finishSend=resolve);return response({...session,turns:[{id:body.request_id,attachments:body.attachments}],state:'completed'});}
      throw new Error('Unexpected request '+route);
    }};
  let source=fs.readFileSync(require('node:path').join(__dirname,'../judge_ui/assets/chat.js'),'utf8');
  source=source.replace(/\}\)\(\);\s*$/,`globalThis.test={setCurrent:v=>{current=v;enabled=true;token='test';models=[{id:'deepseek',configured:true,images:true}];},current:()=>current,render,send};})();`);
  vm.runInNewContext(source,context);
  if (!example) {context.test.setCurrent(session);context.test.render(true);}
  return {el,requests,accepted,session,replaced,test:context.test,bridge:context.window.AgentGuardChat,storage,upload:files=>context.window.AgentGuardChat.uploadAttachments(files),finishUpload:()=>finishUpload(),finishSend:()=>finishSend()};
}
async function mixedBatchKeepsSessionAndDoesNotSend(){
  const h=setup();await h.upload([file('截图.png','image/png'),file('notes.py'),file('report.pdf')]);
  assert.equal(h.accepted.length,3);assert.deepEqual(h.accepted.map(x=>x.sid),['one','one','one']);
  assert.deepEqual(h.requests.filter(x=>x.route.includes('/upload')).map(x=>x.route.split('?')[0]),Array(3).fill('/api/chat/attachments/upload'));
  assert.equal(h.requests.some(x=>x.route==='/api/chat/send'),false);
  assert.equal(h.el('file-mode').checked,true);assert.equal(h.el('office-mode').checked,true);
  assert.equal(h.el('delegation-mode').checked,false);assert.equal(h.el('child-write').checked,false);
  assert.equal(h.el('pending-images').children.length,1);
}
async function wholeBatchValidatedBeforeAnyUpload(){
  for(const files of [[file('good.py'),file('bad.exe')],[file('empty.py','',0)],Array.from({length:5},()=>file('i.png')),Array.from({length:11},()=>file('a.txt'))]){
    const h=setup();await h.upload(files);assert.equal(h.accepted.length,0);assert.ok(h.el('chat-status').textContent);
  }
  const h=setup({mode:'unsupported'});await h.upload([file('a.txt'),file('i.png')]);assert.equal(h.accepted.length,0);
}
async function partialFailureKeepsEarlierFilesWithoutRetry(){
  const h=setup({failAt:2});await h.upload([file('a.txt'),file('b.pdf'),file('c.png')]);
  assert.equal(h.accepted.length,1);assert.equal(h.requests.filter(x=>x.route.includes('/upload')).length,2);
  assert.equal(h.el('file-mode').checked,true);assert.match(h.el('chat-status').textContent,/1|a.txt/);
}
async function scopeCannotChangeDuringUpload(){
  const h=setup({delayAt:1}),f=file('a.txt');f.arrayBuffer=()=>{throw new Error('Do not materialize upload');};
  const pending=h.upload([f,file('second.txt')]);await tick();assert.equal(h.accepted.length,1);assert.equal(h.el('attach-files').disabled,true);
  await h.el('new-chat').click();assert.equal(h.test.current().id,'one');
  await h.upload([file('other.txt')]);assert.equal(h.accepted.length,1);
  h.test.setCurrent({...h.session,id:'two'});h.el('chat-input').value='other draft';
  h.finishUpload();await pending;
  assert.equal(h.accepted.length,1);assert.equal(h.accepted[0].sid,'one');assert.equal(h.el('chat-input').value,'other draft');assert.equal(h.el('file-mode').checked,false);
}
async function lostImageReceiptIsListedButNotSelectedOrRetried(){
  const h=setup({loseAt:2});await h.upload([file('first.png'),file('second.png')]);
  assert.equal(h.accepted.length,2);assert.equal(h.el('image-gallery').children.length,2);
  assert.equal(h.el('pending-images').children.length,1,'Only the confirmed selection should be attached to next message');
  assert.equal(h.requests.filter(x=>x.route.startsWith('/api/chat/attachments/upload')).length,2);
}
async function largeFilesStreamDirectlyAndHaveCards(){
  const h=setup(),files=[file('large.py','',2**25),file('large.pdf','',2**26),file('large.png','image/png',2**24)];
  for(const f of files)f.arrayBuffer=()=>{throw new Error('Do not materialize upload');};
  await h.upload(files);assert.equal(h.accepted.length,3);assert.equal(h.el('pending-files').children.length,2);
  for(const r of h.requests.filter(x=>x.route.includes('/upload')))assert.ok(files.includes(r.body),'Raw File body must be streamed by browser');
}
async function removalChangesActualSendManifestAndKeepsOriginal(){
  const h=setup();await h.upload([file('keep.py'),file('remove.pdf')]);
  await h.el('pending-files').children[1].children.at(-1).click();
  assert.equal(h.accepted.length,2);assert.equal(h.el('pending-files').children.length,1);
  h.el('chat-input').value='read';await h.test.send();
  assert.deepEqual(JSON.parse(JSON.stringify(h.requests.find(r=>r.route==='/api/chat/send').body.attachments)),[{kind:'text',path:'inputs/keep.py',sha256:'a'.repeat(64)}]);
  assert.equal(h.el('pending-files').children.length,0);
}
async function acceptedSendPreservesNewerChoiceAndSessionDrafts(){
  const h=setup({delaySend:true});await h.upload([file('one.py')]);h.el('chat-input').value='read';
  const sent=h.test.send();await tick();
  h.bridge.chooseMaterial('text',h.accepted[0].row); // A newly selected choice must outlive the in-flight receipt.
  h.finishSend();await sent;assert.equal(h.el('pending-files').children.length,1);
  h.test.setCurrent({...h.session,id:'two'});h.test.render(true);assert.equal(h.el('pending-files').children.length,0);
  h.test.setCurrent(h.session);h.test.render(true);assert.equal(h.el('pending-files').children.length,1);
  assert.equal(JSON.parse(h.storage.get('agentguard-chat-materials:one')).length,1);
}
async function emptySelectionIsExplicitAndLibraryCanBeReused(){
  const h=setup();h.el('chat-input').value='hello';await h.test.send();
  assert.deepEqual(JSON.parse(JSON.stringify(h.requests.find(r=>r.route==='/api/chat/send').body.attachments)),[]);
  h.bridge.chooseMaterial('office',{id:'doc-1',name:'report.pdf',size:4,sha256:'b'.repeat(64)});
  assert.equal(h.el('office-mode').checked,true);assert.equal(h.el('pending-files').children.length,1);
}
async function librarySelectionReenablesAfterUploadFinishes(){
  const h=setup();await h.upload([file('reuse.py')]);
  const choose=h.el('workspace-files').children[0].children.find(node=>node.textContent==='用于本轮');assert.ok(choose);assert.equal(choose.disabled,false);
  await h.el('pending-files').children[0].children.at(-1).click();assert.equal(h.el('pending-files').children.length,0);
  await choose.click();assert.equal(h.el('pending-files').children.length,1);
}
async function documentExampleIsPreparedInASeparateChat(){
  const h=setup({example:true});
  await tick();
  await tick();
  assert.deepEqual(h.requests.find(row=>row.route==='/api/chat/sessions')?.body,{mode:'deepseek'});
  assert.equal(h.accepted.length,1);
  assert.equal(h.accepted[0].sid,'example-chat');
  assert.match(h.accepted[0].row.name,/\.md$/);
  assert.equal(h.el('pending-files').children.length,1);
  assert.match(h.el('chat-input').value,/发货量.*退货量/);
  assert.equal(h.el('send-chat').disabled,false);
  assert.equal(h.storage.get('agentguard-chat-draft:new:deepseek'),'保留我的新对话草稿');
  assert.deepEqual(h.replaced,['/chat']);
  assert.equal(h.requests.some(row=>row.route==='/api/chat/send'),false);
  await h.test.send();
  const sent=h.requests.find(row=>row.route==='/api/chat/send')?.body;
  assert.equal(sent.session_id,'example-chat');
  assert.equal(sent.project_id,null);
  assert.equal(sent.browser,false);
  assert.equal(sent.attachments[0].path,h.accepted[0].row.path);
}
(async()=>{let failed=0;for(const t of [mixedBatchKeepsSessionAndDoesNotSend,wholeBatchValidatedBeforeAnyUpload,partialFailureKeepsEarlierFilesWithoutRetry,scopeCannotChangeDuringUpload,lostImageReceiptIsListedButNotSelectedOrRetried,largeFilesStreamDirectlyAndHaveCards,removalChangesActualSendManifestAndKeepsOriginal,acceptedSendPreservesNewerChoiceAndSessionDrafts,emptySelectionIsExplicitAndLibraryCanBeReused,librarySelectionReenablesAfterUploadFinishes,documentExampleIsPreparedInASeparateChat]){try{await t();console.log('PASS',t.name);}catch(e){failed++;console.error('FAIL',t.name,e);}}process.exitCode=failed?1:0;})();

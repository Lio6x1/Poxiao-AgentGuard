// Offline image UI contracts. Exercises the real chat.js with DOM/network edges replaced.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(tag = '') { this.tagName = tag; this.value = ''; this.children = []; this.listeners = {}; this.dataset = {}; this.textContent = ''; this.files = []; this.checked = false; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = [...items]; }
  setAttribute(name, value) { this[name] = value; }
  removeAttribute(name) { delete this[name]; }
  focus() {}
  click() { return this.listeners.click?.({preventDefault() {}}); }
  showModal() { this.open = true; }
  close() { this.open = false; }
}
const attachment = (id, name = id + '.png') => ({id, name, mime:'image/png', width:20, height:10, size:123, sha256:'a'.repeat(64)});
const file = (name = '微信截图.png', type = 'image/png', size = 4) => ({name, type, size, arrayBuffer:async()=>new Uint8Array([1,2,3,4]).buffer});
const tick = async () => { for (let i=0;i<20;i++) await Promise.resolve(); };

function setup() {
  const elements = new Map(), storage = new Map(), requests = [], revoked = [];
  const images = {a:[attachment('a-image')], b:[attachment('b-image')], created:[]};
  const sessions = {};
  const make = (id, turns = [], mode = 'deepseek') => ({id, mode, title:id, state:'completed', sequence:2, turns});
  sessions.a = make('a'); sessions.b = make('b');
  const el = id => { if (!elements.has(id)) elements.set(id,new Element(id)); return elements.get(id); };
  const response = value => ({ok:true,json:async()=>value,blob:async()=>({type:'image/png'})});
  let resolveSend, resolveUpload, resolveSession, resolveImages, delayedUpload = false, delayedSession = '', delayedImages = '', failHistory = false, objectCount = 0;
  const context = {
    console, Map, Set, AbortController, AbortSignal, TextDecoder, Date, Uint8Array,
    crypto:{randomUUID:()=> 'request-image-test'}, btoa:value=>Buffer.from(value,'binary').toString('base64'),
    URL:{createObjectURL:()=> 'blob:test-' + (++objectCount),revokeObjectURL:value=>revoked.push(value)},
    document:{getElementById:el,createElement:tag=>new Element(tag),querySelectorAll:()=>[],documentElement:{scrollHeight:100},body:new Element('body')},
    window:{scrollY:0,scrollTo(){},addEventListener(){}},innerHeight:100,
    navigator:{clipboard:{writeText:async()=>{}}},setInterval(){},setTimeout(){},
    localStorage:{getItem:key=>storage.get(key)||null,setItem:(key,value)=>storage.set(key,value),removeItem:key=>storage.delete(key)},
    fetch:async(route,options={})=>{
      requests.push({route,options,body:typeof options.body==='string' ? JSON.parse(options.body) : options.body});
      if (route === '/api/chat/bootstrap' || route.startsWith('/api/chat/events')) return new Promise(()=>{});
      if (route === '/api/chat/send') return new Promise(resolve=>{resolveSend=resolve;});
      if (route === '/api/chat/sessions/archive') {
        const body=JSON.parse(options.body);sessions[body.session_id]={...sessions[body.session_id],archived:body.archived,sequence:3};
        return response(sessions[body.session_id]);
      }
      if (route.startsWith('/api/chat/attachments/upload')) {
        const params=new URLSearchParams(route.split('?')[1]); const body={session_id:params.get('session_id'),name:params.get('name')}, image=attachment('uploaded-'+images[body.session_id].length,body.name);
        images[body.session_id].push(image);
        if (delayedUpload) return new Promise(resolve=>{resolveUpload=()=>resolve(response(image));});
        return response(image);
      }
      if (route.startsWith('/api/chat/images?')) {
        const id=new URLSearchParams(route.split('?')[1]).get('session_id');
        if (id===delayedImages) return new Promise(resolve=>{resolveImages=()=>resolve(response({images:images[id]}));});
        return response({images:images[id]});
      }
      if (route.startsWith('/api/chat/image?')) return response({});
      if (route.startsWith('/api/chat/files?')) return response({files:[]});
      if (route.startsWith('/api/chat/sessions?')) {
        if (failHistory) {failHistory=false;throw new Error('History request failed');}
        return response({sessions:[]});
      }
      if (route === '/api/chat/sessions') { sessions.created=make('created'); return response(sessions.created); }
      if (route.startsWith('/api/chat/sessions/')) {
        const id=route.split('/').at(-1);
        if (id===delayedSession) return new Promise(resolve=>{resolveSession=()=>resolve(response(sessions[id]));});
        return response(sessions[id]);
      }
      throw new Error('Unexpected request '+route);
    }
  };
  const source=fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat.js'),'utf8');
  const injected=source.replace(/\}\)\(\);\s*$/, 'globalThis.test={send,select,render,setCurrent:value=>{current=value;enabled=true;token="test-token";models=[{id:"deepseek",configured:true,images:true}];},getCurrent:()=>current};})();');
  vm.runInNewContext(injected,context,{filename:'chat.js'});
  const test=context.test;
  test.setCurrent(sessions.a); test.render(true);
  return {el,test,storage,requests,images,sessions,make,revoked,
    delayUpload:()=>{delayedUpload=true;},finishUpload:()=>resolveUpload(),
    delaySession:id=>{delayedSession=id;},finishSession:()=>resolveSession(),
    delayImages:id=>{delayedImages=id;},finishImages:()=>resolveImages(),failHistory:()=>{failHistory=true;},
    finishSend:value=>{assert.ok(resolveSend,'Image-only input must start a send request');resolveSend(response(value||{...sessions.a,state:'running',sequence:3}));}};
}
async function upload(h, files = [file()]) {
  assert.equal(typeof h.el('image-input').listeners.change,'function','Image upload picker must be connected');
  h.el('image-input').files=files;
  await h.el('image-input').listeners.change(); await tick();
}
function buttons(root, text) {
  return root.children.flatMap(child=>[...(child.tagName==='button' && (!text || child.textContent===text) ? [child] : []),...buttons(child,text)]);
}

async function imageOnlySendUsesIDsAndDisablesTools() {
  const h=setup(); h.el('file-mode').checked=true;
  await upload(h);
  assert.equal(h.requests.some(r=>r.route==='/api/chat/send'),false,'Uploading must not send to provider');
  assert.equal(h.el('file-mode').checked,true); assert.equal(h.el('file-mode').disabled,false);
  assert.equal(h.el('send-chat').disabled,false,'An attached image enables sending without text');
  const sending=h.test.send(); await tick();
  const body=h.requests.find(r=>r.route==='/api/chat/send')?.body;
  assert.deepEqual(body?.images,['uploaded-1']); assert.equal(body.files,true); assert.equal(body.message,'');
  h.finishSend(); await sending;
  assert.equal(h.storage.has('agentguard-chat-images:a'),false,'Accepted selection must be cleared');
  assert.equal([...h.storage.values()].some(value=>value.includes('AQIDBA==')),false,'No base64 in local storage');
}
async function pasteHandlesScreenshotAndPreservesTextPaste() {
  const h=setup(); const paste=h.el('chat-input').listeners.paste;
  assert.equal(typeof paste,'function','Screenshot paste must be connected');
  let prevented=0;
  await paste({clipboardData:{items:[{kind:'string',type:'text/plain'}]},preventDefault(){prevented++;}});
  assert.equal(prevented,0,'Normal text paste must keep browser behavior');
  await paste({clipboardData:{items:[{kind:'file',type:'image/png',getAsFile:()=>file()}]},preventDefault(){prevented++;}});
  await tick(); assert.equal(prevented,1);
  assert.equal(h.requests.filter(r=>r.route.startsWith('/api/chat/attachments/upload')).length,1);
  assert.equal(h.requests.some(r=>r.route==='/api/chat/send'),false);
}
async function selectionAndBlobURLsStayWithSession() {
  const h=setup(); await upload(h);
  await h.test.select('b'); await tick();
  assert.equal(h.el('pending-images').children.length,0,'A selection must not leak to B');
  assert.ok(h.revoked.length,'Session switch must revoke image URLs');
  assert.equal(h.storage.get('agentguard-chat-images:a'),'["uploaded-1"]');
  await h.test.select('a'); await tick();
  assert.equal(h.el('pending-images').children.length,1,'Selection must restore for A');
  for (const request of h.requests.filter(r=>r.route.startsWith('/api/chat/image?'))) {
    assert.equal(request.options.headers['X-Judge-Token'],'test-token');
    assert.ok(!request.route.includes('test-token'),'Preview URL must not contain credentials');
  }
}
async function newerSelectionSurvivesAcknowledgement() {
  const h=setup(); await upload(h); h.el('chat-input').value='analyse';
  const sending=h.test.send(); await tick();
  const remove=buttons(h.el('pending-images'),'移除')[0]; assert.ok(remove); await remove.click();
  const card=h.el('image-gallery').children.find(item=>item.children.some(child=>child.textContent==='微信截图.png'));
  const reuse=buttons(card,'选择')[0]; assert.ok(reuse); await reuse.click();
  h.finishSend(); await sending;
  assert.equal(h.el('pending-images').children.length,1,'Send acknowledgement must keep newer selection');
  assert.equal(h.storage.get('agentguard-chat-images:a'),'["uploaded-1"]','Re-selecting the same image is a new choice');
}
async function legacyPasteDoesNotSwitchModelOrUpload() {
  const h=setup(); h.test.setCurrent(h.make('unsupported',[],'unsupported')); h.test.render(true);
  const paste=h.el('chat-input').listeners.paste; assert.equal(typeof paste,'function');
  await paste({clipboardData:{items:[{kind:'file',type:'image/png',getAsFile:()=>file()}]},preventDefault(){}});
  assert.equal(h.test.getCurrent().mode,'unsupported'); assert.equal(h.el('upload-image').disabled,true);
  assert.equal(h.requests.some(r=>r.route.startsWith('/api/chat/attachments/upload')),false);
}
async function imageLimitPreventsFifthUpload() {
  const h=setup(); await upload(h,[file('1.png'),file('2.png'),file('3.png'),file('4.png')]);
  await upload(h,[file('5.png')]);
  assert.equal(h.requests.filter(r=>r.route.startsWith('/api/chat/attachments/upload')).length,4);
  assert.equal(h.el('pending-images').children.length,4);
}
async function supersededSessionSelectionKeepsAttachmentDraft() {
  const h=setup(); await upload(h); h.delaySession('b');
  const first=h.test.select('b'); await tick();
  assert.equal(h.el('send-chat').disabled,true,'Sending stays disabled while selecting a session');
  await h.test.select('a'); h.finishSession(); await first; await tick();
  assert.equal(h.test.getCurrent().id,'a');
  assert.equal(h.storage.get('agentguard-chat-images:a'),'["uploaded-1"]','A superseded selection must not erase the previous image draft');
  assert.equal(h.el('pending-images').children.length,1);
}
async function invalidAndOversizeFilesNeverUpload() {
  const h=setup();
  await upload(h,[file('empty.png','image/png',0)]);
  await upload(h,[file('bad.svg','image/svg+xml')]);
  assert.equal(h.requests.some(r=>r.route.startsWith('/api/chat/attachments/upload')),false);
}
async function uploadingFromNewConversationPreservesNewDraft() {
  const h=setup(); h.test.setCurrent(null);h.test.render(true);h.delayUpload();
  h.el('chat-input').value='first draft';h.el('chat-input').listeners.input();
  const uploading=upload(h);await tick();
  assert.equal(h.test.getCurrent().id,'created');
  h.el('chat-input').value='updated draft';h.el('chat-input').listeners.input();
  h.finishUpload();await uploading;
  assert.equal(h.el('chat-input').value,'updated draft');
  assert.equal(h.storage.get('agentguard-chat-draft:created'),'updated draft');
  assert.equal(h.storage.get('agentguard-chat-images:created'),'["uploaded-0"]');
}
async function compositionEnterDoesNotSendAttachedImage() {
  const h=setup();await upload(h);
  h.el('chat-input').listeners.keydown({key:'Enter',isComposing:true,shiftKey:false,preventDefault(){}});
  await tick();assert.equal(h.requests.some(r=>r.route==='/api/chat/send'),false);
}
async function historyImagePreviewUsesAuthenticatedBlob() {
  const h=setup();h.test.setCurrent(h.make('a',[{id:'turn-image',user:'describe',assistant:'done',status:'completed',images:[attachment('a-image')]}]));h.test.render(true);
  await tick();
  const preview=buttons(h.el('messages')).find(item=>item.className==='image-thumbnail');assert.ok(preview);
  await preview.click();assert.equal(h.el('image-preview').open,true);
  assert.ok(h.el('image-preview-picture').src.startsWith('blob:'));
  assert.equal(h.el('file-mode').disabled,false);
  await h.test.select('b');assert.equal(h.el('image-preview').open,false);
}
async function historyFailureDoesNotUnlockPendingImageLoad() {
  const h=setup();h.delayImages('b');h.failHistory();
  const selecting=h.test.select('b').catch(error=>error);await tick();
  assert.equal(h.el('upload-image').disabled,true,'An unrelated history failure must not unlock upload while the gallery is loading');
  h.finishImages();await selecting;
  assert.equal(h.el('upload-image').disabled,false);
}
async function restoringConversationEnablesGalleryReuse() {
  const h=setup();h.sessions.a.archived=true;await h.test.select('a');
  assert.equal(buttons(h.el('image-gallery'),'选择')[0].disabled,true);
  await h.el('archive-chat').click();
  assert.equal(buttons(h.el('image-gallery'),'选择')[0].disabled,false,'Restored conversation must permit selecting existing images');
}

(async()=>{
  let failures=0;
  for (const test of [imageOnlySendUsesIDsAndDisablesTools,pasteHandlesScreenshotAndPreservesTextPaste,selectionAndBlobURLsStayWithSession,newerSelectionSurvivesAcknowledgement,legacyPasteDoesNotSwitchModelOrUpload,imageLimitPreventsFifthUpload,supersededSessionSelectionKeepsAttachmentDraft,invalidAndOversizeFilesNeverUpload,uploadingFromNewConversationPreservesNewDraft,compositionEnterDoesNotSendAttachedImage,historyImagePreviewUsesAuthenticatedBlob,historyFailureDoesNotUnlockPendingImageLoad,restoringConversationEnablesGalleryReuse]) {
    try { await test();console.log('PASS',test.name); } catch(error) {failures++;console.error('FAIL',test.name+':',error.message);}
  }
  process.exitCode=failures?1:0;
})();

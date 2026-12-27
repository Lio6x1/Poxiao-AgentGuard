// Offline UI behavior checks; the actual chat.js runs with a minimal DOM and HTTP boundary.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(tag = '') { this.tagName=tag; this.value=''; this.children=[]; this.listeners={}; this.dataset={}; this.textContent=''; this.files=[]; this.checked=false; }
  addEventListener(name,fn) { this.listeners[name]=fn; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children=[...items]; }
  setAttribute(name,value) { this[name]=value; }
  removeAttribute(name) { delete this[name]; }
  focus() {}
  click() { return this.listeners.click?.({preventDefault(){}}); }
  showModal() { this.open=true; }
  close() { this.open=false; }
}
const tick=async()=>{for(let i=0;i<30;i++) await Promise.resolve();};
const textOf=node=>node.textContent + node.children.map(textOf).join(' ');
const buttons=(node,label)=>node.children.flatMap(child=>[...(child.tagName==='button'&&(!label||child.textContent===label)?[child]:[]),...buttons(child,label)]);
const project={id:'project-a',display_name:'示例项目',root:'D:/样例 项目',allow_write:true};
const change={change_id:'change-a',project_id:project.id,state:'applied',diffs:[{path:'main.py',diff:'--- main.py\n+++ main.py\n- return 1\n+ return 2'}]};

function setup({sourceCursor=false,pickerResult={status:"selected",path:"D:/Chosen Project"},deferPicker=false}={}) {
  const elements=new Map(),requests=[],storage=new Map(),sessions={};
  const make=(id,extra={})=>({id,mode:'deepseek',title:id,state:'completed',sequence:2,turns:[],...extra});
  sessions.a=make('a',{project_id:project.id,project});sessions.b=make('b');
  const el=id=>{if(!elements.has(id)) elements.set(id,new Element(id));return elements.get(id);};
  const response=value=>({ok:true,json:async()=>value});
  let delayFiles=false,delayChange=false,delayApproval=false,resolveFiles,resolveChange,resolveApproval;
  let failFiles=false,failChanges=false,resolvePicker;
  const context={console,Map,Set,AbortController,AbortSignal,TextDecoder,Date,Uint8Array,
    crypto:{randomUUID:()=> 'request-project-test'},btoa:v=>Buffer.from(v,'binary').toString('base64'),
    URL:{createObjectURL:()=> 'blob:test',revokeObjectURL(){}},
    document:{getElementById:el,createElement:tag=>new Element(tag),querySelectorAll:()=>[],documentElement:{scrollHeight:100},body:new Element('body')},
    window:{scrollY:0,scrollTo(){},addEventListener(){}},innerHeight:100,navigator:{clipboard:{writeText:async()=>{}}},setInterval(){},setTimeout(){},
    localStorage:{getItem:k=>storage.get(k)||null,setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},
    fetch:async(route,options={})=>{
      const body=options.body?JSON.parse(options.body):null;requests.push({route,options,body});
      if(route==='/api/chat/bootstrap'||route.startsWith('/api/chat/events')) return new Promise(()=>{});
      if(route==='/api/chat/projects/choose-folder')return deferPicker?new Promise(resolve=>{resolvePicker=()=>resolve(response(pickerResult));}):response(pickerResult);
      if(route==='/api/chat/projects') return response({projects:[project]});
      if(route==='/api/chat/projects/register') return response({...project,root:body.root,allow_write:body.allow_write});
      if(route==='/api/chat/projects/select') {sessions[body.session_id]=make(body.session_id,{project_id:body.project_id,project:body.project_id?project:null,sequence:3});return response(sessions[body.session_id]);}
      if(route==='/api/chat/projects/revoke') return response({ok:true});
      if(route.startsWith('/api/chat/projects/files?')) {const value={files:[{path:'main.py',name:'main.py',kind:'file',size:20}],next_cursor:null,truncated:false};return delayFiles?new Promise((resolve,reject)=>{resolveFiles=()=>failFiles?reject(Error('Old directory offline')):resolve(response(value));}):response(value);}
      if(route.startsWith('/api/chat/projects/source-search?')) {
        const next=new URL(route,'http://local').searchParams.get('cursor');
        return response({hits:[{path:next?'next.py':'main.py',line:12,text:'return 2'}],next_cursor:sourceCursor&&!next?'cursor-exact-token':null,truncated:sourceCursor&&!next});
      }
      if(route.startsWith('/api/chat/projects/search?')) return response({ok:true,matches:[{path:'main.py',line:12,text:'return 2'}],next_cursor:null,truncated:false});
      if(route.startsWith('/api/chat/projects/source-read?')) {
        const next=new URL(route,'http://local').searchParams.get('start_byte');
        if(sourceCursor)return response({path:'main.py',text:next?'tail of same line':'first long fragment',start_line:1,end_line:1,total_lines:1,truncated:!next,next_byte:next?null:32768,sha256:'f'.repeat(64)});
        return response({path:'main.py',text:'<script>unsafe()</script>\nreturn 2',start_line:9,end_line:13,total_lines:13,truncated:false,next_byte:null,sha256:'f'.repeat(64)});
      }
      if(route.startsWith('/api/chat/projects/read?')) return response({ok:true,path:'main.py',content:'<script>unsafe()</script>\nreturn 2',start_line:9,end_line:13,total_lines:13,truncated:false,sha256:'f'.repeat(64)});
      if(route.startsWith('/api/chat/projects/changes?')) return response({changes:[change]});
      if(route.startsWith('/api/chat/projects/change?')) return delayChange?new Promise(resolve=>{resolveChange=()=>resolve(response(change));}):response(change);
      if(route==='/api/chat/projects/revert') return response(make(body.session_id,{state:'awaiting_approval',sequence:4,project_id:project.id,project}));
      if(route==='/api/chat/files/approve') return delayApproval?new Promise(resolve=>{resolveApproval=()=>resolve(response(make('a',{state:'running',sequence:4,project_id:project.id,project})));}):response(make('a',{state:'running',sequence:4,project_id:project.id,project}));
      if(route==='/api/chat/send') return response({...sessions[body.session_id],state:'running',sequence:4});
      if(route==='/api/chat/sessions') {sessions.created=make('created',body.project_id?{project_id:body.project_id,project}:{});return response(sessions.created);}
      if(route.startsWith('/api/chat/sessions?')) return response({sessions:[]});
      if(route.startsWith('/api/chat/sessions/')) return response(sessions[route.split('/').at(-1)]);
      if(route.startsWith('/api/chat/files?')) return response({files:[]});
      if(route.startsWith('/api/chat/images?')) return response({images:[]});
      throw Error('Unexpected request '+route);
    }
  };
  const source=fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat.js'),'utf8');
  const injected=source.replace(/\}\)\(\);\s*$/,`globalThis.test={send,select,render,answerFile,
    projectFiles:typeof projectFiles==='function'?projectFiles:null,
    inspectChange:typeof inspectChange==='function'?inspectChange:null,
    bindProject:typeof bindProject==='function'?bindProject:null,
    revokeProject:typeof revokeProject==='function'?revokeProject:null,
    newProjectChat:typeof newProjectChat==='function'?newProjectChat:null,
    setCurrent:value=>{current=value;enabled=true;token='test-token';models=[{id:'deepseek',configured:true,images:true}];},getCurrent:()=>current};})();`);
  vm.runInNewContext(injected,context,{filename:'chat.js'});
  context.test.setCurrent(sessions.a);context.test.render(true);
  return {finishPicker:()=>resolvePicker(),el,requests,storage,sessions,make,test:context.test,
    delayFiles:()=>{delayFiles=true;},finishFiles:()=>resolveFiles(),
    failFiles:()=>{failFiles=true;},
    delayChange:()=>{delayChange=true;},finishChange:()=>resolveChange(),
    delayApproval:()=>{delayApproval=true;},finishApproval:()=>resolveApproval()};
}

async function selectedProjectSendsBoundIDAndDisablesUploads() {
  const h=setup();h.el('file-mode').checked=true;h.test.render();
  assert.equal(h.el('upload-file').disabled,false,'Uploaded session files stay separate from the selected project');
  assert.equal(h.el('upload-image').disabled,false,'Screenshots may accompany a project task');
  assert.equal(h.el('file-mode').checked,true);
  h.el('chat-input').value='Read main.py';await h.test.send();
  const body=h.requests.find(r=>r.route==='/api/chat/send')?.body;
  assert.equal(body?.project_id,project.id);assert.equal(body.files,true);
  assert.equal(h.storage.has('agentguard-project-root'),false,'Authorization roots remain server-side');
}
async function staleDirectoryCannotEnterNewSession() {
  const h=setup();assert.equal(typeof h.test.projectFiles,'function','Project directory browser must be connected');
  h.delayFiles();const loading=h.test.projectFiles('');await tick();await h.test.select('b');h.finishFiles();await loading;
  assert.equal(h.test.getCurrent().id,'b');assert.ok(!textOf(h.el('project-files')).includes('main.py'));
}
async function staleDiffCannotOpenInNewSession() {
  const h=setup();assert.equal(typeof h.test.inspectChange,'function','Project change viewer must be connected');
  h.delayChange();const loading=h.test.inspectChange('change-a');await tick();await h.test.select('b');h.finishChange();await loading;
  assert.notEqual(h.el('project-change-dialog').open,true);assert.ok(!textOf(h.el('project-change-content')).includes('return 2'));
}
async function approvalDisplaysDiffAndSubmitsOnlyOnce() {
  const h=setup();const proposal={tool:'apply_project_changes',request_id:'apply-a',digest:'digest-a',project_id:project.id,change_id:'change-a',diffs:change.diffs,reason:'修改两个关联文件'};
  h.test.setCurrent(h.make('a',{project_id:project.id,project,state:'awaiting_approval',turns:[{id:'turn-a',status:'awaiting_approval',user:'fix',assistant:'',pending_tool:proposal}]}));h.test.render(true);
  assert.ok(textOf(h.el('messages')).includes('return 2'),'Approve panel must show actual multi-file diff');
  assert.ok(textOf(h.el('messages')).includes('确认项目修改'),'Project approval identifies the modification');
  const approve=buttons(h.el('messages'),'允许这一次')[0];assert.ok(approve,'Project approval requires explicit one-time consent');
  h.delayApproval();const first=approve.click();const second=approve.click();await tick();
  const calls=h.requests.filter(r=>r.route==='/api/chat/files/approve');assert.equal(calls.length,1);
  assert.deepEqual(calls[0].body,{session_id:'a',request_id:'apply-a',digest:'digest-a',approved:true});
  h.finishApproval();await first;await second;
  const git=setup(),pending={tool:'commit_project_changes',request_id:'git-a',digest:'git-digest',reason:'local commit',
    head_ref:'refs/heads/main',parent_oid:'a'.repeat(40),commit_oid:'b'.repeat(40),paths:['app.py'],message:'selected',author:{name:'Fixture'},diff:'-old\n+new\r\n'};
  git.test.setCurrent(git.make('a',{project_id:project.id,project,state:'awaiting_approval',turns:[{id:'git-turn',status:'awaiting_approval',user:'commit',assistant:'',pending_tool:pending}]}));git.test.render(true);
  assert.ok(textOf(git.el('messages')).includes('确认提交到本地分支'),'Commit card identifies the write action');
  assert.ok(buttons(git.el('messages'),'允许这一次')[0],'Commit requires one-time consent');
  assert.ok(textOf(git.el('messages')).includes('+new␍'));
}
async function projectBindingBlockedDuringTask() {
  const h=setup();assert.equal(typeof h.test.bindProject,'function','Project selection must be connected');
  h.test.setCurrent(h.make('a',{state:'running',project_id:project.id,project}));h.test.render();await h.test.bindProject(null);
  assert.equal(h.requests.some(r=>r.route==='/api/chat/projects/select'),false);
  assert.equal(h.el('choose-project').disabled,true);
}
async function imageConversationCannotBindProject() {
  const h=setup();assert.equal(typeof h.test.bindProject,'function');
  h.test.setCurrent(h.make('b',{turns:[{id:'vision',user:'pic',assistant:'done',status:'completed',images:[{id:'picture'}]}]}));
  await h.test.bindProject(project.id);assert.equal(h.requests.some(r=>r.route==='/api/chat/projects/select'),true);
}
async function registerRootRequiresExplicitFormAndBindsAfterSuccess() {
  const h=setup();h.test.setCurrent(h.sessions.b);h.test.render();
  const submit=h.el('project-register-form').listeners.submit;assert.equal(typeof submit,'function','Project root registration form must exist');
  h.el('project-root').value='D:/授权的 项目';h.el('project-write').checked=true;
  await submit({preventDefault(){}});await tick();
  const registration=h.requests.find(r=>r.route==='/api/chat/projects/register');assert.deepEqual(registration?.body,{root:'D:/授权的 项目',allow_write:true});
  assert.equal(h.test.getCurrent().project_id,project.id);
  assert.ok(![...h.storage.values()].some(value=>value.includes('D:/授权的 项目')),'The UI must not cache root grants');
}
async function revokeClearsCurrentBindingAndShowsOutcome() {
  const h=setup();assert.equal(typeof h.test.revokeProject,'function','Root grant revocation must be connected');
  await h.test.revokeProject(project.id);await tick();
  assert.ok(h.requests.some(r=>r.route==='/api/chat/projects/revoke'&&r.body.project_id===project.id));
  assert.ok(!h.test.getCurrent().project_id,'Revocation must detach selected project before next send');
}
async function staleApprovalCannotActOnDifferentSession() {
  const h=setup();await h.test.select('b');
  await h.test.answerFile('a',{request_id:'old',digest:'old',tool:'apply_project_changes'},true,0);
  assert.equal(h.requests.some(r=>r.route==='/api/chat/files/approve'),false);
}
async function searchMatchOpensLiteralSnippetAtMatchedLine() {
  const h=setup();h.el('project-query').value='return';
  const search=h.el('project-search-form').listeners.submit;assert.equal(typeof search,'function');
  await search({preventDefault(){}});
  const match=buttons(h.el('project-files'))[0];assert.ok(match);await match.click();
  const read=h.requests.find(r=>r.route.startsWith('/api/chat/projects/source-read?'));assert.ok(read?.route.includes('start_line=9'));
  assert.equal(h.el('project-file-content').textContent,'<script>unsafe()</script>\nreturn 2');
  assert.equal(h.el('project-file-content').children.length,0,'Code must remain literal text');assert.equal(h.el('project-file-dialog').open,true);
}
async function revertOnlyStagesConfirmationAndIsSessionBound() {
  const h=setup();assert.equal(typeof h.test.inspectChange,'function');await h.test.inspectChange(change.change_id);
  const revert=h.el('revert-project-change');assert.equal(revert.hidden,false);await revert.click();
  const call=h.requests.find(r=>r.route==='/api/chat/projects/revert');assert.deepEqual(call?.body,{session_id:'a',change_id:'change-a'});
  assert.equal(h.test.getCurrent().state,'awaiting_approval');assert.equal(h.requests.some(r=>r.route==='/api/chat/files/approve'),false,'Revert still requires a second exact approval');
  await h.test.select('b');await revert.click();assert.equal(h.requests.filter(r=>r.route==='/api/chat/projects/revert').length,1);
}
async function staleDirectoryFailureCannotOverwriteNewStatus() {
  const h=setup();h.delayFiles();h.failFiles();
  const loading=h.el('project-home').click();await tick();await h.test.select('b');h.finishFiles();await loading;
  assert.ok(!h.el('chat-status').textContent.includes('Old directory offline'),'Old project errors must stay with old session');
}
async function markupHasRealProjectControlsAndNoExecutionPromise() {
  const html=fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat.html'),'utf8');
  for(const id of ['choose-project','project-dialog','project-register-form','project-root','project-write','project-files','project-changes','project-change-dialog']) assert.ok(html.includes('id="'+id+'"'),'Missing project control '+id);
  assert.ok(!/id="(?:run-tests|project-run-tests)"/.test(html),'No test button before a real executor exists');
}
async function opaqueSearchCursorIsForwardedWithoutReinterpretation() {
  const h=setup({sourceCursor:true});await h.test.projectFiles('',null,'return');
  assert.equal(h.el('project-more').hidden,false);await h.el('project-more').click();
  const calls=h.requests.filter(r=>r.route.startsWith('/api/chat/projects/source-search?'));
  assert.equal(calls.length,2);assert.match(calls[1].route,/cursor=cursor-exact-token/);
  assert.ok(textOf(h.el('project-files')).includes('next.py'));
}
async function longSingleLineCanContinueByOriginalBytePosition() {
  const h=setup({sourceCursor:true});await h.test.projectFiles('');
  await buttons(h.el('project-files'))[0].click();
  assert.equal(h.el('project-file-more').hidden,false,'Last line can still have unread bytes');
  await h.el('project-file-more').click();
  const calls=h.requests.filter(r=>r.route.startsWith('/api/chat/projects/source-read?'));
  assert.equal(calls.length,2);assert.match(calls[1].route,/start_byte=32768/);
  assert.ok(calls[1].route.includes('expected_sha256='+'f'.repeat(64)),'Continuation must bind the original SHA to avoid mixing edited versions');
  assert.equal(h.el('project-file-content').textContent,'tail of same line');
}
async function pathPreviewHasExplicitConfirmationAndNoUndefinedFilename() {
  const h=setup();const proposal={tool:'apply_project_changes',change_kind:'paths',project_id:project.id,change_id:'paths-a',request_id:'path-a',digest:'path-digest',diffs:[{path:'old.py',diff:'重命名：old.py → new.py'}],reason:'确认以上路径变更。'};
  h.test.setCurrent(h.make('a',{project_id:project.id,project,state:'awaiting_approval',turns:[{id:'path-turn',status:'awaiting_approval',user:'rename',assistant:'',pending_tool:proposal}]}));h.test.render(true);
  assert.ok(textOf(h.el('messages')).includes('重命名：old.py → new.py'));
  assert.ok(!textOf(h.el('messages')).includes('undefined'));
  assert.ok(textOf(h.el('messages')).includes('确认路径变更'));
  const button=buttons(h.el('messages'),'允许这一次')[0];assert.ok(button);await button.click();
  assert.equal(h.requests.find(r=>r.route==='/api/chat/files/approve').body.digest,'path-digest');
}
async function nativeChoiceOnlyFillsExplicitGrantForm(){
  const h=setup();await h.el('choose-project').click();
  assert.equal(typeof h.el('choose-folder').listeners.click,'function');
  await h.el('choose-folder').click();
  assert.equal(h.el('project-root').value,'D:/Chosen Project');
  assert.equal(Boolean(h.el('project-write').checked),false);
  assert.equal(h.requests.some(r=>['/api/chat/projects/register','/api/chat/projects/select','/api/chat/send'].includes(r.route)),false);
}
async function cancelledPickerAndLateReplyDoNotChangeSelection(){
  const h=setup({pickerResult:{status:'cancelled'}});await h.el('choose-project').click();h.el('project-root').value='old root';
  await h.el('choose-folder').click();assert.equal(h.el('project-root').value,'old root');
  const delayed=setup({deferPicker:true});await delayed.el('choose-project').click();
  const pending=delayed.el('choose-folder').click();await tick();
  await delayed.el('choose-folder').click();assert.equal(delayed.requests.filter(r=>r.route==='/api/chat/projects/choose-folder').length,1);
  await delayed.el('close-project-dialog').click();delayed.finishPicker();await pending;
  assert.notEqual(delayed.el('project-root').value,'D:/Chosen Project');
}
async function newProjectChatKeepsEarlierSessionAndUsesBoundCreate(){
  const h=setup();await h.test.newProjectChat(project.id);
  const call=h.requests.find(r=>r.route==='/api/chat/sessions');assert.equal(call.body.project_id,project.id);
  assert.equal(h.test.getCurrent().id,'created');assert.equal(h.sessions.a.project_id,project.id);
  assert.equal(h.requests.some(r=>r.route==='/api/chat/send'),false);
}
async function newerPathChoiceSurvivesLateNativeSelection(){
  const h=setup({deferPicker:true});await h.el('choose-project').click();const pending=h.el('choose-folder').click();await tick();
  h.el('project-root').value='D:/Newer explicit choice';h.el('project-root').listeners.input?.();h.finishPicker();await pending;
  assert.equal(h.el('project-root').value,'D:/Newer explicit choice');
}
(async()=>{let failures=0;for(const test of [selectedProjectSendsBoundIDAndDisablesUploads,staleDirectoryCannotEnterNewSession,staleDiffCannotOpenInNewSession,approvalDisplaysDiffAndSubmitsOnlyOnce,projectBindingBlockedDuringTask,imageConversationCannotBindProject,registerRootRequiresExplicitFormAndBindsAfterSuccess,revokeClearsCurrentBindingAndShowsOutcome,staleApprovalCannotActOnDifferentSession,searchMatchOpensLiteralSnippetAtMatchedLine,revertOnlyStagesConfirmationAndIsSessionBound,staleDirectoryFailureCannotOverwriteNewStatus,markupHasRealProjectControlsAndNoExecutionPromise,opaqueSearchCursorIsForwardedWithoutReinterpretation,longSingleLineCanContinueByOriginalBytePosition,pathPreviewHasExplicitConfirmationAndNoUndefinedFilename,nativeChoiceOnlyFillsExplicitGrantForm,cancelledPickerAndLateReplyDoNotChangeSelection,newProjectChatKeepsEarlierSessionAndUsesBoundCreate,newerPathChoiceSurvivesLateNativeSelection]){try{await test();console.log('PASS',test.name);}catch(error){failures++;console.error('FAIL',test.name+':',error.message);}}process.exitCode=failures?1:0;})();

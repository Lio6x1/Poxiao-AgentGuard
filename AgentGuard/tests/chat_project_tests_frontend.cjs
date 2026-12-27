// Execute the real browser script against an offline DOM/HTTP boundary.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
class Element {
  constructor(tag=''){this.tagName=tag;this.value='';this.children=[];this.listeners={};this.dataset={};this.textContent='';this.files=[];this.checked=false;this.hidden=false;this.open=false;}
  addEventListener(name,fn){this.listeners[name]=fn;} append(...items){this.children.push(...items);} replaceChildren(...items){this.children=[...items];}
  setAttribute(name,value){this[name]=value;} removeAttribute(name){delete this[name];} focus(){} showModal(){this.open=true;} close(){this.open=false;}
  click(){return this.listeners.click?.({preventDefault(){}});} set innerHTML(_){throw Error('Untrusted output must never be interpreted as HTML');}
}
const tick=async()=>{for(let i=0;i<35;i++)await Promise.resolve();};
const textOf=node=>(node.textContent||'')+node.children.map(textOf).join(' ');
const descendants=(node,tag)=>node.children.flatMap(child=>[...(child.tagName===tag?[child]:[]),...descendants(child,tag)]);
const button=(node,text)=>descendants(node,'button').find(item=>item.textContent===text);
const project={id:'project-a',display_name:'Sample',root:'D:/sample',allow_write:true};
const profile={id:'profile-a',engine:'unittest',test_path:'tests',image_id:'sha256:'+'a'.repeat(64),argv:['python3','-m','unittest','discover','-s','tests'],cwd:'/workspace',timeout_seconds:60};
const proposal={tool:'run_project_test',request_id:'request-run',digest:'digest-run',command_display:'python3 -m unittest discover -s tests',cwd:'/workspace',timeout_seconds:60,isolation:'Docker · 无网络 · 项目快照只读',reason:'执行所选测试'};

function setup(){
  const elements=new Map(),requests=[],storage=new Map();
  const el=id=>{if(!elements.has(id))elements.set(id,new Element(id));return elements.get(id);};
  const make=(id,extra={})=>({id,mode:'deepseek',title:id,state:'completed',sequence:2,turns:[],...extra});
  const sessions={a:make('a',{project_id:project.id,project}),b:make('b')};
  const response=(value,ok=true)=>({ok,json:async()=>value});
  let deferProfiles=false,resolveProfiles,profileFailure='',deferApproval=false,resolveApproval,resolveStream;
  const context={console,Map,Set,AbortController,AbortSignal,TextDecoder,TextEncoder,Date,Uint8Array,innerHeight:100,
    crypto:{randomUUID:()=> 'test-request'},btoa:v=>Buffer.from(v,'binary').toString('base64'),
    URL:{createObjectURL:()=> 'blob:test',revokeObjectURL(){}},setInterval(){},setTimeout(){},
    document:{getElementById:el,createElement:tag=>new Element(tag),querySelectorAll:()=>[],documentElement:{scrollHeight:100},body:new Element('body')},
    window:{scrollY:0,scrollTo(){},addEventListener(){}},navigator:{clipboard:{writeText:async()=>{}}},
    localStorage:{getItem:key=>storage.get(key)||null,setItem:(key,value)=>storage.set(key,value),removeItem:key=>storage.delete(key)},
    fetch:async(route,options={})=>{
      const body=options.body?JSON.parse(options.body):null;requests.push({route,body,options});
      if(route==='/api/chat/bootstrap')return new Promise(()=>{});
      if(route.startsWith('/api/chat/projects/test-profiles?'))return deferProfiles?new Promise(resolve=>{resolveProfiles=()=>resolve(response({profiles:[profile]}));}):response({profiles:[profile]});
      if(route==='/api/chat/projects/test-profiles')return profileFailure?response({error:profileFailure},false):response({...profile,engine:body.engine,test_path:body.test_path,timeout_seconds:body.timeout_seconds});
      if(route==='/api/chat/projects/test-run')return response(make('a',{state:'awaiting_approval',sequence:3,project_id:project.id,project,turns:[{id:'turn-test',status:'awaiting_approval',user:'运行测试',assistant:'',pending_tool:proposal}]}));
      if(route==='/api/chat/files/approve')return deferApproval?new Promise(resolve=>{resolveApproval=()=>resolve(response(make('a',{state:'running',sequence:4,project_id:project.id,project})));}):response(make('a',{state:'running',sequence:4,project_id:project.id,project}));
      if(route==='/api/chat/stop')return response(make(body.session_id,{state:'stopping',sequence:6,project_id:project.id,project}));
      if(route.startsWith('/api/chat/events?')){let sent=false;return{ok:true,body:{getReader:()=>({read:()=>sent?Promise.resolve({done:true}):new Promise(resolve=>{resolveStream=update=>{sent=true;resolve({done:false,value:Buffer.from('data: '+JSON.stringify(update)+'\n\n')});};})})}};}
      if(route.startsWith('/api/chat/projects/files?'))return response({files:[],next_cursor:null,truncated:false});
      if(route.startsWith('/api/chat/projects/changes?'))return response({changes:[]});
      if(route.startsWith('/api/chat/sessions?'))return response({sessions:[]});
      if(route.startsWith('/api/chat/sessions/'))return response(sessions[route.split('/').at(-1)]);
      if(route.startsWith('/api/chat/files?'))return response({files:[]});
      if(route.startsWith('/api/chat/images?'))return response({images:[]});
      throw Error('Unexpected route '+route);
    }};
  const source=fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat.js'),'utf8');
  const injected=source.replace(/\}\)\(\);\s*$/,`globalThis.test={render,select,watch,
    loadTestProfiles:typeof loadTestProfiles==='function'?loadTestProfiles:null,
    setCurrent:value=>{current=value;enabled=true;token='token';models=[{id:'deepseek',configured:true,images:true}];},getCurrent:()=>current,getEpoch:()=>epoch};})();`);
  vm.runInNewContext(injected,context,{filename:'chat.js'});context.test.setCurrent(sessions.a);context.test.render(true);
  return {el,test:context.test,requests,make,sessions,
    deferProfiles:()=>{deferProfiles=true;},finishProfiles:()=>resolveProfiles(),
    failProfile:text=>{profileFailure=text;},deferApproval:()=>{deferApproval=true;},finishApproval:()=>resolveApproval(),stream:update=>resolveStream(update)};
}

async function configurationRequiresExplicitSaveAndShowsActualCommand(){
  const h=setup();assert.equal(typeof h.test.loadTestProfiles,'function','Test profile integration missing');await h.test.loadTestProfiles();
  assert.ok(textOf(h.el('project-test-command')).includes('python3 -m unittest discover -s tests'));
  assert.equal(h.requests.some(r=>r.route==='/api/chat/projects/test-profiles'),false,'Listing is not registration');
  await h.el('configure-project-tests').click();assert.equal(h.el('project-test-form').hidden,false);
  h.el('project-test-image').value='python:3.11-slim';h.el('project-test-engine').value='pytest';h.el('project-test-path').value='tests/unit';h.el('project-test-timeout').value='90';
  await h.el('project-test-form').listeners.submit({preventDefault(){}});
  const call=h.requests.find(r=>r.route==='/api/chat/projects/test-profiles');
  assert.deepEqual(call?.body,{session_id:'a',image:'python:3.11-slim',engine:'pytest',test_path:'tests/unit',timeout_seconds:90});
  assert.equal(call.options.headers['X-Judge-Token'],'token');
}
async function manualRunStagesExactApprovalAndDoesNotAutoApprove(){
  const h=setup();assert.equal(typeof h.test.loadTestProfiles,'function');await h.test.loadTestProfiles();await h.el('run-project-profile').click();
  assert.deepEqual(h.requests.find(r=>r.route==='/api/chat/projects/test-run')?.body,{session_id:'a',profile_id:profile.id});
  assert.equal(h.requests.some(r=>r.route==='/api/chat/files/approve'),false);
  const content=textOf(h.el('messages'));for(const expected of [proposal.command_display,'/workspace','60','无网络'])assert.ok(content.includes(expected),expected);
  assert.ok(content.includes('确认运行项目测试'),'The approval identifies the actual operation');
  const approve=button(h.el('messages'),'允许这一次');assert.ok(approve,'Test execution needs explicit one-time approval');
  h.deferApproval();const first=approve.click();const second=approve.click();await tick();
  assert.equal(h.requests.filter(r=>r.route==='/api/chat/files/approve').length,1);
  assert.deepEqual(h.requests.find(r=>r.route==='/api/chat/files/approve').body,{session_id:'a',request_id:'request-run',digest:'digest-run',approved:true});
  h.finishApproval();await first;await second;
}
async function logsAreLiteralCollapsedAndUseRealExitCode(){
  const h=setup();h.test.setCurrent(h.make('a',{project_id:project.id,project,turns:[{id:'t',user:'test',assistant:'',status:'completed',test_runs:[{run_id:'run-1',profile_id:profile.id,status:'completed',exit_code:1,stdout:'<script>evil()</script>',stderr:'AssertionError: expected 2',elapsed_seconds:2.5,truncated:false}]}]}));h.test.render(true);
  const content=textOf(h.el('messages'));assert.ok(content.includes('测试未通过'));assert.ok(content.includes('退出码 1'));assert.ok(content.includes('<script>evil()</script>'));
  const logs=descendants(h.el('messages'),'details').find(node=>textOf(node).includes('AssertionError'));
  assert.ok(logs,'Actual stdout/stderr need expandable logs');assert.notEqual(logs.open,true);assert.equal(descendants(h.el('messages'),'script').length,0);
  assert.ok(!content.includes('UNKNOWN'),'A known nonzero exit code is a test failure, not unknown execution');
}
async function staleProfilesCannotLeakIntoAnotherSession(){
  const h=setup();assert.equal(typeof h.test.loadTestProfiles,'function');h.deferProfiles();const pending=h.test.loadTestProfiles();await tick();await h.test.select('b');h.finishProfiles();await pending;
  assert.equal(h.test.getCurrent().id,'b');assert.equal(h.el('project-tests').hidden,true);assert.ok(!textOf(h.el('project-test-command')).includes('python3'));
}
async function staleStreamLogsStayWithTheirOriginalSession(){
  const h=setup();const waiting=h.test.watch('a',2,h.test.getEpoch());await tick();await h.test.select('b');
  h.stream({sequence:3,state:'completed',title:'old',turn:{id:'old',status:'completed',user:'',assistant:'',test_runs:[{status:'completed',exit_code:0,stdout:'OLD LOG',stderr:''}]}});await waiting;
  assert.equal(h.test.getCurrent().id,'b');assert.ok(!textOf(h.el('messages')).includes('OLD LOG'));
}
async function activeTestsDisableProfileChangesAndStopUsesExistingEndpoint(){
  const h=setup();h.test.setCurrent(h.make('a',{project_id:project.id,project,state:'running',turns:[{id:'t',user:'test',assistant:'',status:'running',phase:'test_run'}]}));h.test.render(true);
  assert.equal(h.el('configure-project-tests').disabled,true);assert.equal(h.el('project-test-save').disabled,true);assert.equal(h.el('run-project-profile').disabled,true);
  assert.ok(h.el('chat-status').textContent.includes('运行测试'));assert.equal(h.el('stop-chat').hidden,false);
  await h.el('stop-chat').click();assert.deepEqual(h.requests.find(r=>r.route==='/api/chat/stop')?.body,{session_id:'a'});
  assert.equal(h.test.getCurrent().state,'stopping');
}
async function missingDockerGivesActionWithoutDisablingProjectEditing(){
  const h=setup();h.failProfile('Docker 服务未启动');await h.el('configure-project-tests').click();
  h.el('project-test-image').value='python:3.11-slim';h.el('project-test-engine').value='unittest';h.el('project-test-path').value='tests';h.el('project-test-timeout').value='60';
  assert.equal(typeof h.el('project-test-form').listeners.submit,'function');await h.el('project-test-form').listeners.submit({preventDefault(){}});
  assert.ok(h.el('project-test-note').textContent.includes('Docker'));assert.ok(/启动|准备/.test(h.el('project-test-note').textContent));
  assert.equal(h.el('choose-project').disabled,false);h.el('chat-input').value='Read main.py';h.test.render();assert.equal(h.el('send-chat').disabled,false);
  assert.equal(h.requests.some(r=>r.route==='/api/chat/projects/test-run'),false);
}
async function markupProvidesBoundedConfigurationAndExistingImageControls(){
  const html=fs.readFileSync(path.join(__dirname,'../judge_ui/assets/chat.html'),'utf8');
  for(const id of ['project-tests','project-test-form','project-test-image','project-test-engine','project-test-path','project-test-timeout','project-test-profile','run-project-profile','project-test-command-preview','upload-image','image-input'])assert.ok(html.includes('id="'+id+'"'),id);
  assert.ok(/id="project-test-timeout"[^>]*max="300"/.test(html));assert.ok(html.includes('python:3.11-slim'));
}
(async()=>{let failures=0;for(const test of [configurationRequiresExplicitSaveAndShowsActualCommand,manualRunStagesExactApprovalAndDoesNotAutoApprove,logsAreLiteralCollapsedAndUseRealExitCode,staleProfilesCannotLeakIntoAnotherSession,staleStreamLogsStayWithTheirOriginalSession,activeTestsDisableProfileChangesAndStopUsesExistingEndpoint,missingDockerGivesActionWithoutDisablingProjectEditing,markupProvidesBoundedConfigurationAndExistingImageControls]){try{await test();console.log('PASS',test.name);}catch(error){failures++;console.error('FAIL',test.name+':',error.message);}}process.exitCode=failures?1:0;})();

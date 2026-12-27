// Real optional search panel; no browser, model, network or credential access.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const source=path.resolve(__dirname,'../judge_ui/assets/chat_search.js');
function setup(custom) {
  const ids=new Map(),events=new Map(),requests=[];
  class Element {
    constructor(){this.children=[];this.listeners={};this.textContent='';this.disabled=false;}
    set id(v){this._id=v;ids.set(v,this);} get id(){return this._id;}
    set innerHTML(v){throw new Error('HTML injection');}
    append(...v){this.children.push(...v);} replaceChildren(...v){this.children=[...v];}
    addEventListener(k,v){this.listeners[k]=v;} setAttribute(k,v){this[k]=v;}
    click(){if(!this.disabled)return this.listeners.click?.();}
  }
  const root=new Element();root.id='chat-search-panel';
  let current={id:'chat-a',state:'completed'},busy=false;
  const context={console,document:{getElementById:id=>ids.get(id),createElement:()=>new Element()},
    window:{AgentGuardChat:{getSession:()=>current,isBusy:()=>busy,api:async(route,payload)=>{
      requests.push({route,payload});return custom?.(route)||{available:false,reason:'not_configured',endpoint:null};}},
      addEventListener:(key,value)=>events.set(key,value)}};
  assert.ok(fs.existsSync(source),'search panel must be implemented');
  vm.runInNewContext(fs.readFileSync(source,'utf8'),context);
  return {ids,requests,state(row){current=row;events.get('agentguard-chat-state')?.({detail:{...row,busy}});},
    busy(value){busy=value;this.state(current);},el:id=>{assert.ok(ids.has(id),'missing '+id);return ids.get(id);}};
}
const flush=async()=>{for(let i=0;i<15;i++)await Promise.resolve();};
const text=node=>[node.textContent,...node.children.map(text)].join('\n');
function exactConfirmationRendering(){
  class Element{
    constructor(){this.children=[];this.listeners={};this.value='';this.textContent='';this.dataset={};}
    set innerHTML(value){throw new Error('HTML injection');}
    append(...nodes){this.children.push(...nodes);}replaceChildren(...nodes){this.children=[...nodes];}
    addEventListener(key,value){this.listeners[key]=value;}focus(){}
  }
  const ids=new Map(),el=id=>{if(!ids.has(id))ids.set(id,new Element());return ids.get(id);};
  const ctx={console,AbortController,AbortSignal,TextDecoder,Date,Map,innerHeight:100,
    crypto:{randomUUID:()=> 'fixture-request'},
    document:{getElementById:el,createElement:()=>new Element(),querySelectorAll:()=>[],documentElement:{scrollHeight:100}},
    window:{scrollY:0,scrollTo(){},addEventListener(){}},navigator:{clipboard:{writeText:async()=>{}}},
    localStorage:{getItem:()=>null,setItem(){},removeItem(){}},setInterval(){},setTimeout(){},fetch:()=>new Promise(()=>{})};
  const original=fs.readFileSync(path.resolve(__dirname,'../judge_ui/assets/chat.js'),'utf8');
  const injected=original.replace(/\}\)\(\);\s*$/,'globalThis.test={paint(turn){current={id:"chat-a",mode:"deepseek",state:"awaiting_approval"};renderTurn(turn);return nodes.get(turn.id);}};})();');
  assert.notEqual(injected,original);vm.runInNewContext(injected,ctx);
  const query='<literal> & public facts',url='https://search.example.org/?q=%3Cliteral%3E+%26+public+facts';
  const parts=ctx.test.paint({id:'turn-1',user:'Find facts.',assistant:'',status:'awaiting_approval',
    pending_tool:{tool:'search_web',query,url,request_id:'search-1',digest:'a'.repeat(64)}});
  assert.ok(text(parts.approval).includes(query)&&text(parts.approval).includes(url));
  assert.ok(text(parts.approval).includes('确认发送搜索查询'));
  assert.ok(text(parts.approval).includes('允许这一次')&&text(parts.approval).includes('拒绝并继续'));
}
(async()=>{
  let app=setup();await flush();
  assert.match(text(app.el('chat-search-panel')),/AGENTGUARD_SEARCH_ENDPOINT/);
  assert.match(text(app.el('search-status')),/未配置/);
  assert.equal(app.requests.filter(r=>r.payload!==undefined).length,0,'render must never configure or search');
  app=setup(()=>({available:true,reason:null,endpoint:'https://search.example.org/<literal>'}));await flush();
  assert.ok(text(app.el('search-status')).includes('https://search.example.org/<literal>'),'endpoint must be literal text');
  app.busy(true);assert.equal(app.el('search-refresh').disabled,true);
  app.busy(false);assert.equal(app.el('search-refresh').disabled,false);
  let release;app=setup(()=>new Promise(resolve=>{release=resolve;}));await flush();
  app.state({id:'chat-b',state:'running'});release({available:true,endpoint:'https://old.invalid/private'});await flush();
  assert.ok(!text(app.el('search-status')).includes('old.invalid'),'old request must not update switched session');
  exactConfirmationRendering();
  let releaseBeforeToken,calls=0;
  app=setup(()=>++calls===1?new Promise(resolve=>{releaseBeforeToken=resolve;}):
    {available:true,reason:null,endpoint:'https://search.example.org/configured'});
  await flush();
  app.state({id:'chat-a',state:'completed',enabled:true});await flush();
  assert.equal(calls,2,'bootstrap token becoming ready must replace an in-flight pre-token status request');
  releaseBeforeToken({available:false,reason:'not_configured',endpoint:null});await flush();
  assert.ok(text(app.el('search-status')).includes('configured'),'late pre-token result must not replace authenticated status');
  assert.equal(app.el('search-refresh').disabled,false,'replaced request must release its busy state');
  console.log('chat_search_frontend: 7 behavioral checks passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

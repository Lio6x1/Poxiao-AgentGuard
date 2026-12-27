'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');

class Element{
  constructor(tag){this.tag=tag;this.children=[];this.attrs={};this.listeners={};this.textContent='';this.parentNode=null;}
  set innerHTML(_){throw Error('Provenance must render literal text');}
  append(...items){
    for(const item of items){
      item.remove();
      item.parentNode=this;this.children.push(item);
    }
  }
  replaceChildren(...items){for(const item of this.children)item.parentNode=null;this.children=[];this.append(...items);}
  remove(){
    if(!this.parentNode)return;
    this.parentNode.children=this.parentNode.children.filter(node=>node!==this);this.parentNode=null;
  }
  setAttribute(key,value){this.attrs[key]=String(value);}
  addEventListener(key,fn){this.listeners[key]=fn;}
}
const all=(node,condition)=>[...(condition(node)?[node]:[]),...node.children.flatMap(child=>all(child,condition))];
const find=(node,condition)=>all(node,condition)[0];
const text=node=>[node.textContent,...node.children.map(text)].join(' ');
const originalId='artifact-'+'a'.repeat(24);
const data=(sid,tid)=>({schema:'agentguard-chat-provenance-v1',session_id:sid,task_id:tid,state:'complete',
  nodes:[{id:'task',kind:'task',label:'本轮任务',status:'completed'},
    {id:'source',kind:'source',label:'<img src=x onerror=alert(1)> '+tid,body:'DO_NOT_RENDER_BODY',artifact_id:originalId},
    {id:'invalid',kind:'source',label:'不完整原件',artifact_id:originalId+'\n'},
    {id:'isolated',kind:'effect',label:'无连边的观察'}],
  edges:[{from:'source',to:'task',kind:'used_by',label:'提供资料'}],
  events:[{id:'event-source',kind:'source',label:'读取资料 '+tid,at:'2026-11-25T12:30:00Z',task_id:tid,node_ids:['source']},
    {id:'event-task',kind:'complete',label:'完成任务 '+tid,at:null,task_id:tid,node_ids:['task']}],
  gaps:[{code:'core_partial',label:'部分记录仍待核查。'}],truncated:true});

async function exercise(){
  const html=fs.readFileSync('judge_ui/assets/chat.html','utf8');
  assert.match(html,/<script src="\/assets\/chat_provenance\.js" defer><\/script>/);
  assert.match(html,/<link rel="stylesheet" href="\/assets\/chat_provenance\.css">/);
  const requests=[],downloads=[],listeners={},hosts=new Map();
  let current={id:'chat-A',turns:[{task_id:'older'},{task_id:'latest'}]},reply;
  const bridge={getSession:()=>current,taskHost:tid=>{
    const key=current.id+'-'+tid;
    if(!hosts.has(key))hosts.set(key,new Element('div'));
    return hosts.get(key);
  },download:async(url,name)=>downloads.push([url,name]),api:async(url,payload)=>{
    requests.push([url,payload]);
    const {searchParams}=new URL(url,'https://local.test');
    return reply(searchParams.get('session_id'),searchParams.get('task_id'));
  }};
  reply=async(sid,tid)=>data(sid,tid);
  const window={AgentGuardChat:bridge,addEventListener:(name,fn)=>{listeners[name]=fn;}};
  vm.runInNewContext(fs.readFileSync('judge_ui/assets/chat_provenance.js','utf8'),
    {window,document:{createElement:tag=>new Element(tag)},URLSearchParams,Date,Intl,console});
  const older=hosts.get('chat-A-older'),latest=hosts.get('chat-A-latest');
  const panel=host=>find(host,node=>node.tag==='details');
  assert.equal(panel(older).children[0].textContent,'来源与时间线');
  assert.equal(panel(latest).children[0].textContent,'来源与时间线');
  assert.equal(requests.length,0,'Collapsed history should not fan out HTTP requests');
  panel(older).open=true;await panel(older).listeners.toggle();
  assert.deepEqual(requests,[['/api/chat/tasks/provenance?session_id=chat-A&task_id=older',undefined]]);
  assert.match(text(older),/<img src=x onerror=alert\(1\)> older/);
  assert.doesNotMatch(text(older),/DO_NOT_RENDER_BODY/);
  assert.match(text(older),/来源关系/);
  assert.match(text(older),/执行时间线/);
  assert.match(text(older),/无连边的观察/);
  assert.match(text(older),/部分记录仍待核查/);
  assert.match(text(older),/部分记录.*显示|显示.*部分记录/);
  const source=find(older,node=>node.tag==='button'&&text(node).includes('alert(1)'));
  const event=find(older,node=>node.tag==='button'&&text(node).includes('读取资料 older'));
  await source.listeners.click();
  assert.equal(source.attrs['aria-pressed'],'true');
  assert.equal(event.attrs['data-related'],'true');
  const original=find(older,node=>node.tag==='button'&&node.textContent==='下载原件');
  assert.equal(original.hidden,false);
  await original.listeners.click();
  assert.deepEqual(downloads,[['/api/chat/artifact?session_id=chat-A&id='+originalId,'AgentGuard-原件']]);
  await event.listeners.click();
  assert.equal(original.hidden,true);
  assert.equal(event.attrs['aria-pressed'],'true');
  assert.equal(source.attrs['aria-pressed'],'false');
  assert.equal(source.attrs['data-related'],'true');
  await find(older,node=>node.tag==='button'&&text(node).includes('不完整原件')).listeners.click();
  assert.equal(original.hidden,true);
  await original.listeners.click();
  assert.equal(downloads.length,1);
  assert.doesNotMatch(text(latest),/读取资料|onerror/);

  let resolveA;
  reply=async(sid,tid)=>sid==='chat-A'?new Promise(resolve=>{resolveA=()=>resolve(data(sid,tid));}):data(sid,tid);
  const refresh=find(older,node=>node.tag==='button'&&node.textContent==='刷新记录');
  const pending=refresh.listeners.click();
  current={id:'chat-B',turns:[{task_id:'latest'}]};listeners['agentguard-chat-state']();
  const fresh=hosts.get('chat-B-latest');
  panel(fresh).open=true;await panel(fresh).listeners.toggle();
  resolveA();await pending;
  assert.equal(older.children.length,0);
  await original.listeners.click();
  assert.equal(downloads.length,1);
  assert.match(text(fresh),/读取资料 latest/);
  assert.doesNotMatch(text(fresh),/读取资料 older/);
  assert.ok(requests.every(([,payload])=>payload===undefined));

  reply=async(sid,tid)=>({...data(sid,tid),gaps:[{code:'projection_truncated',label:'本页达到展示上限。'}]});
  const retry=find(fresh,node=>node.tag==='button'&&node.textContent==='刷新记录');
  await retry.listeners.click();
  assert.match(text(fresh),/本页达到展示上限/);
  assert.doesNotMatch(text(fresh),/此处只显示部分记录/);
  const staleNode=find(fresh,node=>node.tag==='button'&&text(node).includes('alert(1)'));
  await staleNode.listeners.click();
  const staleDownload=find(fresh,node=>node.tag==='button'&&node.textContent==='下载原件');
  await retry.listeners.click();
  await staleDownload.listeners.click();
  assert.equal(downloads.length,1);
  reply=async(sid,tid)=>({...data(sid,tid),session_id:'foreign'});
  await retry.listeners.click();
  assert.match(text(fresh),/记录暂时无法读取/);
  assert.doesNotMatch(text(fresh),/执行时间线|onerror/);
  reply=async(sid,tid)=>({...data(sid,tid),nodes:[],edges:[],events:[],gaps:[],truncated:false});
  await retry.listeners.click();
  assert.match(text(fresh),/本轮暂无可查看的溯源记录/);
}

exercise().catch(error=>{console.error(error);process.exitCode=1;});

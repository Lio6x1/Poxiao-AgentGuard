'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const source=fs.readFileSync(path.resolve(__dirname,'../judge_ui/assets/chat_skills.js'),'utf8');
function setup(){
 const nodes=new Map(),events={},calls=[];let session={id:'chat-A',project_id:null},busy=false;
 class Node {
  constructor(tag){this.tag=tag;this.children=[];this.listeners={};this.value='';this.hidden=false;this.disabled=false;this.textContent='';}
  set id(value){this._id=value;nodes.set(value,this);}get id(){return this._id;}
  set innerHTML(value){throw Error('Unsafe HTML');}append(...items){this.children.push(...items);}
  replaceChildren(...items){this.children=items;if(this.tag==='select')this.value='';}
  addEventListener(name,fn){this.listeners[name]=fn;}setAttribute(){}
  click(){return this.listeners.click?.({preventDefault(){}});}change(){return this.listeners.change?.();}
 }
 nodes.set('chat-extras',new Node('div'));
 let respond=async()=>({available:[],installed:[]});
 const bridge={getSession:()=>session,isBusy:()=>busy,api:async(url,payload)=>{calls.push({url,payload});return respond(url,payload);}};
 vm.runInNewContext(source,{document:{createElement:t=>new Node(t),getElementById:id=>nodes.get(id)},window:{AgentGuardChat:bridge,addEventListener:(name,fn)=>events[name]=fn},TextEncoder,JSON,Set,Error});
 return {nodes,bridge,calls,reply:fn=>respond=fn,session:value=>{session=value;events['agentguard-chat-state']();},busy:value=>{busy=value;events['agentguard-chat-state']();}};
}
const hash='a'.repeat(64),evil='<script>literal()</script>';
const manifest={id:'research_report',name:evil,description:evil,required_tool_ids:['list_files','read_file','create_document'],input_schema:{type:'object',properties:{topic:{type:'string'}},required:['topic'],additionalProperties:false},steps:[{id:'read',tool_id:'read_file',instruction:evil,arguments:{}}],source_refs:['builtin://report']};
const skill={id:'skill-one',skill_id:'research_report',name:evil,description:evil,sha256:hash,enabled:true,required_tool_ids:manifest.required_tool_ids,input_schema:manifest.input_schema};
async function load(s){s.reply(async()=>({available:[manifest],installed:[]}));await s.nodes.get('skills-load').click();s.nodes.get('skills-available').value='research_report';s.nodes.get('skills-available').change();}
(async()=>{
 const s=setup();assert.equal(s.calls.length,0);assert.equal(s.bridge.skillConfig(),null);await load(s);
 s.reply(async(url,payload)=>url.endsWith('/prepare')?{id:'proposal-one',digest:hash,manifest,expires:9999999999}:url.endsWith('/accept')?{skill}:{skill:{...skill,enabled:false}});
 await s.nodes.get('skills-preview').click();assert(s.nodes.get('skills-accept'));
 await s.nodes.get('skills-accept').click();assert.equal(s.bridge.skillConfig(),null,'Acceptance cannot silently select skill');
 s.nodes.get('skills-selected').value=skill.id;s.nodes.get('skills-selected').change();s.nodes.get('skills-inputs').value=JSON.stringify({topic:evil});
 assert.equal(JSON.stringify(s.bridge.skillConfig()),JSON.stringify({config_id:skill.id,inputs:{topic:evil}}));
 s.nodes.get('skills-inputs').value='bad json';assert.throws(()=>s.bridge.skillConfig());s.nodes.get('skills-inputs').value=JSON.stringify({topic:'fact'});
 await s.nodes.get('skills-disable-0').click();assert.equal(s.bridge.skillConfig(),null);assert(s.calls.some(c=>c.url.endsWith('/disable')&&c.payload.id===skill.id));
 const stale=setup();await load(stale);let resolve;stale.reply(()=>new Promise(r=>resolve=r));const pending=stale.nodes.get('skills-preview').click();
 stale.session({id:'chat-B',project_id:'project-new'});resolve({id:'old',digest:hash,manifest});await pending;assert.equal(stale.bridge.skillConfig(),null);assert.equal(stale.nodes.get('skills-preview-body').children.length,0);
 const dup=setup();await load(dup);let finish;dup.reply(()=>new Promise(r=>finish=r));const first=dup.nodes.get('skills-preview').click();const before=dup.calls.length;await dup.nodes.get('skills-preview').click();assert.equal(dup.calls.length,before);finish({id:'once',digest:hash,manifest});await first;
 console.log('skills UI: literal workflow, explicit selection, typed inputs, disabled/stale/duplicate fences passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

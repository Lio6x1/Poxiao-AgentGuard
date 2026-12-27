'use strict';
// Run the production login/logout scripts with a DOM and controlled HTTP boundary.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
class Element{
  constructor(){this.listeners={};this.value='';this.disabled=false;this.textContent='';this.children=[];}
  addEventListener(name,fn){this.listeners[name]=fn;}
  append(child){this.children.push(child);}
}
const settle=async()=>{for(let n=0;n<20;n++)await Promise.resolve();};
function harness(script,fetch){
  const elements=new Map(),redirects=[],requests=[];
  const get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id);};
  const context={document:{getElementById:get,createElement:()=>new Element(),querySelector:()=>get('sidebar'),body:get('body')},
    window:{location:{assign:url=>redirects.push(url)}},fetch:async(url,options)=>{requests.push({url,options});return fetch(url,options);},console};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../judge_ui/assets',script),'utf8'),context);
  return {get,redirects,requests};
}
(async()=>{
  for(const status of [200,401,429]){
    const h=harness('login.js',async()=>({ok:status===200,status}));
    h.get('login-user').value='<img src=x onerror=evil()>';h.get('login-password').value='fixture-password';
    await h.get('login-form').listeners.submit({preventDefault(){}});
    const request=h.requests[0];
    assert.equal(request.url,'/api/auth/login');assert.equal(request.options.credentials,'same-origin');
    assert.deepEqual(JSON.parse(request.options.body),{username:'<img src=x onerror=evil()>',password:'fixture-password'});
    assert.equal(h.get('login-password').value,'');assert.equal(h.get('login-submit').disabled,false);
    assert.deepEqual(h.redirects,status===200?['/chat']:[]);
    assert.ok(!h.get('login-error').textContent.includes('<img'));
  }
  {
    const h=harness('login.js',async()=>{throw Error('network');});h.get('login-password').value='fixture-password';
    await h.get('login-form').listeners.submit({preventDefault(){}});
    assert.equal(h.get('login-password').value,'');assert.equal(h.get('login-submit').disabled,false);
    assert.deepEqual(h.redirects,[]);
  }
  {
    const h=harness('web-auth.js',async()=>({status:401,ok:false}));await settle();assert.deepEqual(h.redirects,['/login']);
    assert.equal(h.get('sidebar').children.length,0);
  }
  {
    const h=harness('web-auth.js',async(url)=>url==='/api/auth/session'?{ok:true,json:async()=>({network_mode:true,token:'current-session-csrf'})}:{ok:true});
    await settle();const button=h.get('sidebar').children[0];assert.equal(button.textContent,'退出登录');
    await button.listeners.click();const request=h.requests[1];
    assert.equal(request.url,'/api/auth/logout');assert.equal(request.options.headers['X-Judge-Token'],'current-session-csrf');
    assert.equal(request.options.credentials,'same-origin');assert.equal(request.options.body,'{}');
    assert.deepEqual(h.redirects,['/login']);
  }
  {
    const h=harness('web-auth.js',async()=>({ok:true,json:async()=>({network_mode:false})}));await settle();
    assert.equal(h.get('sidebar').children.length,0);assert.deepEqual(h.redirects,[]);
  }
  console.log('web auth: login, errors, cookie credentials, CSRF logout and local mode passed');
})().catch(error=>{console.error(error);process.exitCode=1;});

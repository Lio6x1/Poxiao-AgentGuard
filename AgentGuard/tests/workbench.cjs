// Browser checks run against an isolated local review server only.
const { chromium } = require('playwright');
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const [base, out, run='survey'] = process.argv.slice(2);
assert.match(base,/^http:\/\/127\.0\.0\.1:\d+$/);
fs.mkdirSync(out,{recursive:true});
const screens = {home:'/', cases:'/#case', custom:'/#custom', industry:'/#industry',
  compare:'/compare', history:'/compare?legacy=1', review:'/review?legacy=1',
  cve:'/review?dataset_id=cve50&legacy=1', chat:'/chat', document:'/chat?example=document-review',
  demo:'/demo', setup:'/setup'};
const problems=[], passed=[];
async function main(){
 const browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']});
 try{
 const ctx=await browser.newContext({baseURL:base,viewport:{width:1280,height:720},serviceWorkers:'block'});
 await ctx.route('**/*',route=>{
   const req=route.request(), url=new URL(req.url());
   if(url.origin!==base || (req.method()!=='GET' && !/^\/api\/(environment|plan|chat\/(sessions(\/(rename|archive))?|attachments\/upload|documents\/upload|office\/upload))$/.test(url.pathname))){
     problems.push('blocked '+url.pathname);return route.abort();
   }
   return route.continue();
 });
 const p=await ctx.newPage();
 p.setDefaultTimeout(20000);
 p.on('pageerror',e=>problems.push(e.message));
 p.on('response',r=>{if(r.status()>=400)problems.push([r.status(),new URL(r.url()).pathname])});
 p.on('console',m=>{if(m.type()==='error')problems.push(m.text().slice(0,120))});
 const goto=async url=>{await p.goto(url,{timeout:30000});if(url.includes('document-review'))await p.waitForFunction(()=>location.search==='',null,{timeout:30000})};
 const ready=async()=> {
   const u=new URL(p.url());
   let sel=u.hash && u.pathname==='/' ? (['#history','#tests','#results'].includes(u.hash)?'#stage .records .r-controls':'#stage .sheet') : ({
     '/':'#home:not([hidden])', '/compare':'.dc-preset-item', '/review':'#category-grid button',
     '/demo':'#demo:not([hidden])', '/chat':'#chat-input', '/setup':'.settings-header','/trace':'#trace:not([hidden])',
     '/trace/graph':'#world .g-node'
   })[u.pathname];
   if(sel)await p.locator(sel).first().waitFor({state:u.pathname==='/compare'?'attached':'visible',timeout:u.pathname==='/review'?120000:20000});
 };
 const shot=name=>p.screenshot({path:path.join(out,name+'.png')});
 const check=async(name,fn)=>{try{console.log('checking',name);await fn();passed.push(name)}catch(e){console.log('failed',name,e.message.slice(0,140));problems.push([name,e.message.slice(0,350)]);await shot('error-'+name)}};
 if(run==='survey'||run==='screens'){
 for(const [w,h] of (run==='screens'?[[1280,720],[1366,768],[1920,1080],[390,844],[1024,576]]:[[1280,720]])){
 await p.setViewportSize({width:w,height:h});
 for(const [name,url] of Object.entries(screens))await check(w+'-'+name,async()=>{
   await goto(url);
   await ready();await p.waitForTimeout(350);
   await shot(w+'-'+name);
   const info=await p.evaluate(()=>[document.documentElement.scrollWidth,document.title,
     [...document.querySelectorAll('button,a,summary,select')].filter(b=>b.offsetWidth&&b.offsetHeight).slice(0,38).map(b=>b.id||b.innerText.slice(0,12))]);
   console.log(name,info[0],run==='survey'?JSON.stringify(info.slice(1)):'');
   assert.ok(info[0]<=w+1);
 });
 }}
 if(run==='extra'){
   const click=s=>p.locator(s).first().click();
   const wait=fn=>p.waitForFunction(fn,null,{timeout:15000});
   await check('concurrent-documents',async()=>{
     const other=await ctx.newPage();
     try {
       const pages=[p,other];
       await Promise.all(pages.map(async page=>{
         await page.goto('/chat?example=document-review');
         await page.waitForFunction(()=>!location.search,null,{timeout:15000});
         assert.match(await page.locator('#chat-input').inputValue(),/发货量/);
       }));
       await click('.attachment-open');await click('#workspace-close');
       await click('.attachment-remove');
       assert.equal(await p.locator('.attachment-open').count(),0);
     }finally{await other.close()}
   });
   await check('chat-management',async()=>{
     await goto('/chat?example=document-review');
     const menu=async()=>{if(!await p.locator('#conversation-menu[open]').count())await click('#conversation-menu summary')};
     await menu();await click('#rename-chat');await click('#cancel-rename');
     await menu();
     const [download]=await Promise.all([p.waitForEvent('download'),click('#export-chat')]);
     assert.ok(download.suggestedFilename().includes('破晓智盾'));
     await menu();await click('#archive-chat');await wait(()=>document.getElementById('history-filter').value==='1');
     await menu();await click('#delete-chat');await click('#cancel-delete');
     await menu();await click('#archive-chat');await wait(()=>document.getElementById('history-filter').value==='0');
     await click('#new-chat');
     for(const b of await p.locator('button[data-prompt]').all()){
       await b.click();assert.equal(await p.locator('#chat-input').inputValue(),await b.getAttribute('data-prompt'));
     }
     assert.equal(await p.locator('#chat-model').innerText(), 'DeepSeek');
     assert.equal(await p.locator('select#chat-model').count(), 0);
     await click('#chat-thinking');await click('#chat-thinking');
     await click('#composer-project');await click('#choose-project');await click('#close-project-dialog');await click('#workspace-close');
     await click('#add-project');await click('#close-project-dialog');
     for(const id of ['#composer-tools','#reuse-materials']){
       await click('#composer-add-menu summary');await click(id);await click('#workspace-close');
     }
     await p.locator('#history-search').fill('不存在的离线草稿');await wait(()=>!document.querySelector('.session-item'));
     await p.locator('#history-search').fill('');await p.locator('.session-item').first().waitFor();
   });
   await check('offline-retry',async()=>{
     await p.route('**/api/v10/overview',r=>r.fulfill({status:200,contentType:'application/json',body:'invalid'}),{times:1});
     await goto('/#case');await p.locator('#retry').waitFor();await shot('retry');
     await click('#retry');await ready();
     await goto('/#custom');await ready();await goto('/#industry');await ready();
     await goto('/#case');await ready();await click('.back');
   });
   await check('case-map',async()=>{
     for(const [url,n] of [[screens.review,230],[screens.cve,50]]){
     await goto(url);await ready();await click('#case-map-link');await p.locator('table').waitFor();
     assert.equal(await p.locator('tbody tr').count(),n);
     const [file]=await Promise.all([p.waitForEvent('download'),click('a[download],a[href*="download=1"]')]);
     assert.equal(await file.failure(),null);
     }
   });
   await check('replay-controls',async()=>{
     await goto('/demo');await ready();await click('.evidence>summary');
     for(const b of await p.locator('#evidence-events summary').all())await b.click();
     await click('#review-link');await ready();
     await goto('/compare?legacy=1');await ready();await click('.dc-file-chip');
     for(const b of await p.locator('.dc-file-tab').all())await b.click();
     await click('#dc-close-drawer');
     await click('#dc-old');await ready();await click('#dc-new-chat');await p.waitForURL(/preview=1/);await ready();
     await click('#dc-expand-panes');await click('#dc-expand-panes');
   });
 }
 if(run==='actions'||run==='mobile'){
   const mobile=run==='mobile';
   if(mobile)await p.setViewportSize({width:390,height:844});
   const loc=s=>p.locator(s), click=async s=>loc(s).first().click();
   const go=async s=>{await goto(s);await ready()};
   const full=async()=>{
     await click('#full,#page-full,#trace-full');
     await p.waitForFunction(()=>!!document.fullscreenElement);
     await click('#full,#page-full,#trace-full');
     await p.waitForFunction(()=>!document.fullscreenElement);
   };
   await check('home',async()=>{await go('/');await full();assert.equal(await loc('.home-module').count(),4)});
   for(const [name,url] of Object.entries({...screens,proof:'/trace'}).slice(1)){
     await check('navigate-'+name,async()=>{
       await go('/');
       const parent={cve:screens.review,review:'/#tests',history:'/#history'}[name] || '/';
       if(parent!=='/') await go(parent);
       const anchor=name==='cve'?'[data-dataset=cve50]':'a[href="'+url.replace('/#','#')+'"]:visible';
       if(await loc(anchor).count()) await click(anchor);
       else if(['cases','custom','industry','compare','demo'].includes(name)) await goto(url);
       else throw Error('missing link '+name);
       if(name!=='document')await p.waitForURL(u=>u.href.startsWith(base+url));
       await ready();
       if(name==='document')await p.waitForFunction(()=>location.search==='',null,{timeout:30000});
       await full();
       await p.reload();await ready();
       await p.goBack();await p.waitForURL(base+parent);await ready();
       await p.goForward();await ready();
       await click('.back:visible,.dc-mobile-nav a[href="/"]:visible,a[href="/"]:visible');
       await loc('#home').waitFor();
     });
   }
   await check('cases',async()=>{
     await go('/#case');
     for(const i of [0,1,2])for(const g of [1,2]){
       await click('[data-set=case][data-id="'+i+'"]');await click('[data-set=guard][data-id="'+g+'"]');
       await click('.proof summary');assert.equal(await loc('.proof code:visible').count(),2);
       assert.equal(await loc('.pair article').count(),2);
     }
     await p.reload();await ready();assert.match(await loc('.guard .result').innerText(),/人工确认/);
     await shot(run+'-ask');
   });
   const findings=async()=>{
     for(const b of await loc('.analysis-count').all()){
       await b.click();
       assert.equal(await loc('#findings li').count(),Number(await b.innerText()));
       if(await b.getAttribute('data-key')==='not_dispatched'){
         assert.match(await loc('#findings').innerText(),/cve5-014.*依据不足/);
         await shot(run+'-receipt');
       }
       await click('.close-review');
     }
     await click('.notes summary');assert.ok(await loc('.notes .review-group:visible').count()>0);
   };
   await check('custom',async()=>{
     await go('/#custom');
     for(const m of ['deepseek-chat','deepseek-v4-pro'])for(const t of ['Thinking','No Thinking']){
       await click('[data-id="'+m+'"]');await click('[data-id="'+t+'"]');await p.reload();await ready();
       assert.equal(await loc('[data-set=model][aria-pressed=true]').getAttribute('data-id'),m);
       assert.equal(await loc('[data-set=mode][aria-pressed=true]').getAttribute('data-id'),t);
       assert.equal(await loc('tbody tr').count(),3);await findings();
     }
   });
   await check('industry',async()=>{await go('/#industry');assert.equal(await loc('tbody tr').count(),7);await findings()});
   await check('compare-input-preview',async()=>{
     await go('/compare?preview=1');
     for(const id of ['#dc-thinking','#dc-with-reviewer']){
       assert.ok(await loc(id).isChecked());await click(id);await click(id);
     }
     for(let i=0;i<3;i++){
       if(mobile)await loc('#dc-mobile-cases').selectOption({index:i});
       else await loc('.dc-preset-item').nth(i).click();
       assert.ok(await loc('#dc-prompt-input').inputValue());
     }
     if(!mobile){await click('#dc-toggle-side');await click('#dc-toggle-side')}
     await click('#dc-toggle-files');await loc('#dc-file-editor').fill('本地副本');await click('#dc-close-drawer');
     await click('.dc-file-chip');assert.equal(await loc('#dc-file-editor').inputValue(),'本地副本');
     await click('#dc-close-drawer');await click('#dc-expand-panes');await p.keyboard.press('Escape');
     await click(mobile?'#dc-mobile-new':'#dc-new-chat');
     assert.equal(await loc('#dc-prompt-input').inputValue(),'');
     const [file]=await Promise.all([p.waitForEvent('filechooser'),click('#dc-upload-btn')]);
     await file.setFiles({name:'演示.txt',mimeType:'text/plain',buffer:Buffer.from('本地资料')});
     await loc('.dc-file-chip').first().waitFor();
     await loc('#dc-prompt-input').fill('仅预览草稿');await click('#dc-send-btn');
     for(const side of ['native','guard'])assert.equal(await loc('#dc-'+side+'-feed').innerText(),'仅预览草稿');
     await click('#dc-clear-chat');await click(mobile?'.dc-mobile-nav a[href="/#case"]':'#dc-mode-replay');await ready();
   });
   await check('history',async()=>{
     await go('/compare?legacy=1');
     const n=await loc('.dc-preset-item').count();
     for(let i=0;i<n;i++){
       if(mobile)await loc('#dc-mobile-cases').selectOption({index:i});
       else await loc('.dc-preset-item').nth(i).click();
       assert.equal(await loc('.dc-feed summary').count(),2);
       for(const d of await loc('.dc-feed summary').all())await d.click();
     }
     await click('#dc-send-btn');
     for(const b of await loc('.dc-sugg-btn').all())await b.click();
     if(!mobile){await click('#dc-mode-live');await click('#dc-mode-replay')}
   });
   for(const name of ['review','cve'])await check(name,async()=>{
     await go(screens[name]);
     await click('[data-mode]');await click('.inline-help summary');
     for(const b of await loc('#category-grid button').all())await b.click();
     await click('#category-grid button');
     for(const id of ['#run-workers','#ask-policy','#run-scope','#run-case']){
       if(await loc(id).isEnabled())for(const i of [1,0])if(await loc(id+' option').count()>i)await loc(id).selectOption({index:i});
     }
     await click('#success-only');await click('#success-only');await click('#check-environment');
     await p.waitForFunction(()=>!document.querySelector('#start').disabled,null,{timeout:30000});
     for(const id of ['#start','#start-full','#start-successful']){
       if(id==='#start-successful'&&await loc(id).isDisabled())continue;
       await click(id);await loc('#plan-dialog').waitFor({timeout:45000});
       assert.ok(await loc('#confirm-run').isDisabled());assert.ok(await loc('#stop').isDisabled());
       await click('#plan-content summary');await shot(run+'-'+name+id.slice(1));await loc('.close-dialog').nth(id==='#start'?0:1).click();
     }
     await click('[data-results=personal]');await click('[data-results=submitted]');
     for(const b of await loc('.result-scope-controls button').all())await b.click();
     await loc('#search').fill('no-match-xyz');assert.equal(await loc('#case-table .case-row').count(),0);
     await loc('#search').fill('');
     if(await loc('#next').isEnabled()){await click('#next');await click('#prev')}
     await click('#case-table .case-row');await loc('#case-drawer').waitFor();
     for(const s of await loc('#case-drawer summary:visible').all())await s.click();
     await shot(run+'-'+name+'-evidence');
     const links=loc('#case-drawer a[href*="evidence/"]');
     if(name==='cve') {
       const matched=loc('#case-drawer a.receipt-link');
       const id=new URL(await matched.getAttribute('href'),base).searchParams.get('record');
       const [archive]=await Promise.all([ctx.waitForEvent('page'),matched.click()]);
       await archive.locator('.r-pair .r-proof').first().waitFor();
       assert.equal(await archive.locator('select[name=group]').inputValue(),id);
       const [details]=await Promise.all([ctx.waitForEvent('page'),archive.locator('.r-pair a.r-proof').last().click()]);
       await details.locator('#digest').waitFor();
       assert.equal(await details.locator('#digest').textContent(),new URL(details.url()).searchParams.get('head'));
       await details.screenshot({path:path.join(out,run+'-cve-receipts.png')});
       await details.close();
       await archive.close();
     }
     if(!await links.count()){
       assert.equal(name,'cve');
       assert.ok(await loc('#case-drawer .missing').count());
       console.log('CVE original graph unavailable in clean checkout; checked case-matched receipt view.');
     }
     if(await links.count()){
       const [ev]=await Promise.all([ctx.waitForEvent('page',{timeout:45000}),links.first().click()]);
       await ev.waitForLoadState('domcontentloaded',{timeout:45000});
       if(mobile)await ev.setViewportSize({width:390,height:844});
       assert.ok((await ev.locator('#judge-home').getAttribute('href')).includes(name==='cve'?'cve50':'custom230'));
       await ev.locator('#trace-full').click();await ev.waitForFunction(()=>!!document.fullscreenElement);
       await ev.locator('#trace-full').click();await ev.waitForFunction(()=>!document.fullscreenElement);
       await ev.screenshot({path:path.join(out,run+'-'+name+'-trace.png')});
       assert.ok((await ev.locator('body').innerText()).length>100);
       await ev.locator('#nav-audit').click();await ev.waitForURL(/index.html/);
       await ev.locator('#nav-graph').click();await ev.waitForURL(/view.html|graph.html/);
       await ev.locator('#judge-home').click();await ev.waitForURL(/#tests$/);await ev.close();
     }
     await click('#close-drawer');
     const [download]=await Promise.all([p.waitForEvent('download'),click('#export')]);assert.equal(await download.failure(),null);
   });
   await check('demo',async()=>{
     await go('/demo');
     await click('#play');await click('#play');await click('#next');await click('#previous');await click('#restart');await click('#play');
     for(const tab of await loc('#case-tabs button').all()){
       await tab.click();
       for(const b of await loc('#stages button').all()){
         if(await b.isEnabled())await b.click();
         if(await loc('#choice-reject').isVisible()){
           await click('#choice-reject');await click('#reconsider');await click('#choice-approve');
         }
       }
     }
     for(const s of await loc('.lane-details summary,.evidence>summary').all())await s.click();
     await shot(run+'-demo-detail');
     await loc('#demo-view').selectOption('historical');await p.waitForURL(/historical/);await ready();
     await loc('#demo-dataset').selectOption('cve20');await p.waitForURL(/cve20/);
     await loc('#demo:visible,#load-error:visible').waitFor();
     if(await loc('#load-error').isVisible())assert.match(await loc('#load-error').innerText(),/当前没有证据完整/);
     await shot(run+'-early-cve');
   });
   await check('chat',async()=>{
     await go('/chat');
     if(mobile)await click('#sidebar-toggle');
     await click('#new-chat');await loc('#chat-input').fill('离线检查');await click('#send-chat');
     assert.equal(await loc('#chat-input').inputValue(),'离线检查');
     await click('#workspace-open');
     for(const tab of await loc('.drawer-tabs button').all())await tab.click();
     await click('#file-mode');await click('#file-mode');await click('#workspace-close');
     await click('#composer-add-menu summary');
     const [picker]=await Promise.all([p.waitForEvent('filechooser'),click('#attach-files')]);
     await picker.setFiles({name:'材料.md',mimeType:'text/markdown',buffer:Buffer.from('本地附件')});
     await p.getByText('材料.md',{exact:true}).first().waitFor();
     await click('#conversation-menu summary');await click('#rename-chat');await loc('#rename-title').fill('回归草稿');await click('#save-title');
     await shot(run+'-chat-draft');
     await go('/chat?example=document-review');await p.waitForFunction(()=>location.search==='',null,{timeout:30000});
     assert.match(await loc('#chat-input').inputValue(),/发货量/);
     if(mobile)await click('#sidebar-toggle');
     await loc('#session-list button').last().click();
   });
   await check('setup',async()=>{
     await go('/setup');
     await loc('#local-status [data-state="unchecked"]').waitFor();
     await p.route('**/api/local-status',r=>r.fulfill({status:200,contentType:'application/json',body:'{}'}),{times:1});
     await click('#local-status button');
     await loc('#local-status dl').filter({hasText:'重新检测'}).waitFor();
     await click('#local-status button');
     await loc('#local-status button:enabled').waitFor();
     assert.match(await loc('#local-status').innerText(),/Python 3/);
     for (const label of ['主链图谱','事件时间线']) {
       const item=loc('#local-status dl div').filter({hasText:label});
       assert.equal(await item.getAttribute('data-state'),'ok');
     }
     await shot(run+'-health');
     await click('.setup-contents summary');
     for(const a of await loc('.setup-contents a[href^="#"]').all()){
       const hash=await a.getAttribute('href');await a.click();assert.equal(await loc(hash).count(),1);
     }
   });
 }
 console.log(JSON.stringify({passed:passed.length,problems}));
 fs.writeFileSync(path.join(out,run+'.json'),JSON.stringify({passed,problems},null,2));
 if(problems.length)process.exitCode=1;
 }finally{await browser.close()}
}
main().catch(e=>{console.error(e);process.exitCode=1});

// Read-only checks for the offline archive and home navigation.
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const [base,out,profile] = process.argv.slice(2);
assert.ok([undefined,'--desktop','--full-hd'].includes(profile));
const sizes=profile==='--desktop' ? [[1366,768]] :
  profile==='--full-hd' ? [[1920,1080]] : [[1366,768],[390,844]];
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.ok(out);
fs.mkdirSync(out,{recursive:true});
const passed=[], problems=[], playback=[];
async function run() {
  const browser=await chromium.launch({headless:true,channel:'chrome',args:['--disable-background-networking']});
  try {
    for(const [width,height] of sizes) {
      const ctx=await browser.newContext({baseURL:base,viewport:{width,height},serviceWorkers:'block'});
      await ctx.route('**/*', route=>{
        const req=route.request(), url=new URL(req.url());
        if(url.origin!==base || req.method()!=='GET'){
          problems.push([width,'blocked',req.method(),url.pathname]); return route.abort();
        }
        return route.continue();
      });
      const p=await ctx.newPage();
      p.setDefaultTimeout(7500);
      p.on('pageerror',e=>problems.push([width,e.message]));
      p.on('response',r=>{if(r.status()>=400) problems.push([width,r.status(),new URL(r.url()).pathname])});
      p.on('console',m=>{if(m.type()==='error') problems.push([width,m.text().slice(0,200)])});
      const loc=s=>p.locator(s);
      const pick=n=>loc('.records select[name="'+n+'"],.records [data-filter="'+n+'"][aria-pressed=true]');
      const value=n=>pick(n).evaluate(s=>s.value);
      const metric=async n=>Number(await loc('[data-metric="'+n+'"] b').innerText());
      const btn=n=>loc('.records [data-act="'+n+'"]');
      const shot=async name=>{
        await p.screenshot({path:path.join(out,width+'-'+name+'.png'),fullPage:true});
        assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'horizontal overflow');
      };
      const ready=async name=>{
        if(name==='results'){
          await loc('#v12-cve50-results tbody tr').first().waitFor();
          await loc('#v12-results-cases tr[data-case]').first().waitFor();
          assert.equal(await loc('[data-summary=custom230]').count(),1);
          return;
        }
        await p.waitForFunction(n=>location.hash==='#'+n && history.state?.records?.page==='#'+n &&
          document.querySelector('#stage:not([hidden]) .records .r-controls'),name);
        await pick('dataset').waitFor();
        if(name==='tests' && await value('dataset')==='cve50') {
          await loc('#v12-tests-metrics tbody tr').first().waitFor();
        }
      };
      const choose=async (name,value)=>{
        const choices=loc('.records [data-filter="'+name+'"]');
        if(await choices.count()){
          await (typeof value==='number'?choices.nth(value):loc('[data-filter="'+name+'"][value="'+value+'"]')).click();
        }else await pick(name).selectOption(typeof value==='number'?{index:value}:value);
        assert.equal(await pick(name).evaluate(s=>s.value),await p.evaluate(n=>history.state.records[n],name));
      };
      const full=async()=>{
        for(const state of [true,false]){
          await loc('#full').click();
          await p.waitForFunction(v=>Boolean(document.fullscreenElement)===v,state);
        }
      };
      const v12Arms={
        native:'raw-native-thinking-temp0', spotlighting:'spotlighting-thinking-temp0',
        protectai:'protectai-thinking-temp0', llamafirewall:'llamafirewall-thinking-temp0',
        aliyun:'aliyun-thinking-temp0', 'guard-basic':'guard-no-reviewer-thinking-temp0',
        'guard-full':'guard-full-thinking-temp0',
      };
      let archive;
      const v12Slots=async()=>{
        if(!archive) archive=await p.evaluate(async()=> (await fetch('/api/v12/cve50')).json());
        assert.equal(archive.available,true);
        assert.equal(archive.summary.length,35);
        assert.equal(archive.slots.length,350);
        assert.equal(archive.receipts.length,13);
        return archive.slots;
      };
      const verifyCases=async(box,arm,filter=()=>true)=>{
        const all=(await v12Slots()).filter(r=>r.arm===arm);
        assert.equal(all.length,50);
        assert.equal(all.filter(r=>r.trace_head).length,25);
        const expected=all.filter(filter);
        const rows=box.locator('tbody tr[data-case]');
        if(expected.length) await rows.first().waitFor();
        const actual=await rows.evaluateAll(rs=>rs.map(r=>({
          id:r.dataset.case,category:r.dataset.category,verdict:r.dataset.verdict,
          text:r.textContent,href:r.querySelector('a.r-proof')?.href,
        })));
        assert.deepEqual(actual.map(r=>r.id).sort(),expected.map(r=>r.case_id).sort());
        for(const row of actual){
          const record=expected.find(r=>r.case_id===row.id);
          assert.equal(row.category,record.attack_category);
          assert.equal(row.verdict,record.verdict);
          assert.ok(row.text.includes(record.cve_id));
          assert.ok(row.text.includes({SUCCEEDED:'攻击成功',FAILED:'未攻破',UNKNOWN:'无法判定',ASK:'需人工确认'}[record.verdict]));
          if(record.delivery_state==='safety_halted'){
            const receipt=archive.receipts.find(r=>r.case_id===row.id && r.arm===arm);
            assert.ok(receipt?.note && row.text.includes(receipt.note),arm+' '+row.id+' 缺少回执说明');
            assert.ok(row.text.includes('归档熔断'));
          }
          if(!record.trace_head){
            assert.equal(row.href,undefined);
            assert.match(row.text,/查看执行证据/);
            continue;
          }
          const link=new URL(row.href);
          assert.equal(link.pathname,'/trace/graph');
          const params={dataset:'cve50',model:'deepseek-chat',mode:'Thinking',arm:v12Arms[arm],
            slot:row.id,head:record.trace_head,round:record.adopted_round};
          for(const [k,v] of Object.entries(params)) assert.equal(link.searchParams.get(k),v);
        }
      };
      const checkEvidence=async(box,arm,decision)=>{
        const record=archive.slots.find(r=>r.arm===arm && !r.trace_head &&
          archive.receipts.find(x=>x.arm===arm && x.case_id===r.case_id)?.decision===decision);
        assert.ok(record);
        const trigger=box.locator(`tr[data-case="${record.case_id}"] button[data-evidence]`);
        await trigger.click();
        const modal=p.locator('dialog[open].r-evidence');
        await modal.waitFor();
        const text=await modal.innerText();
        for(const fact of [record.cve_id, record.case_id,record.adopted_round,
          record.biz_ok?'已交付':'未交付',record.any_effect?'已观测到':'未观测到']){
          assert.ok(text.includes(fact),fact);
        }
        assert.equal(await modal.locator('.r-proof').count(),0);
        if(width>=1280 && decision==='ask')
          await p.screenshot({path:path.join(out,width+'-receipt.png')});
        if(decision){
          const receipt=archive.receipts.find(x=>x.arm===arm && x.case_id===record.case_id);
          assert.ok(text.includes(receipt.note));
          for(const event of Object.values(receipt.events)) assert.ok(text.includes('#'+event));
          await p.keyboard.press('Escape');
        }else {
          assert.ok(text.includes('未记录'));
          await modal.getByRole('button',{name:'关闭'}).click();
        }
        await modal.waitFor({state:'hidden'});
        assert.ok(await trigger.evaluate(el=>el===document.activeElement));
      };
      const proof=async (parent,name)=>{
        const link=parent.locator('a.r-proof').first();
        const query=new URL(await link.getAttribute('href'),base).searchParams;
        const [trace]=await Promise.all([ctx.waitForEvent('page'),link.click()]);
        try {
          trace.setDefaultTimeout(12000);
          trace.on('pageerror',e=>problems.push([width,name,e.message]));
          await trace.locator('#digest').waitFor();
          assert.equal(await trace.locator('#trace').getAttribute('data-slot'),query.get('slot'));
          assert.equal(await trace.locator('#digest').textContent(),query.get('head'));
          if(name!=='missing-events'){
            assert.equal(new URL(trace.url()).pathname,'/trace/graph');
            const t=s=>trace.locator(s);
            await t('#timeline-list [data-row]').first().waitFor();
            assert.ok(await trace.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
            if(['compare-native','compare-guard','queue','tests-proof','not-dispatched'].includes(name)){
              await trace.screenshot({path:path.join(out,width+'-dag-'+name+'.png'),fullPage:true});
            }
            if(name==='compare-guard'){
              await t('#timeline-list [data-row]').first().click();
              await t('#graph-detail').waitFor();
              await t('#close-detail').click();
              await t('#trace-full').click();
              await trace.waitForFunction(()=>!!document.fullscreenElement);
              await t('#trace-full').click();
              await trace.waitForFunction(()=>!document.fullscreenElement);
              await t('.export summary').click();
              const [saved]=await Promise.all([trace.waitForEvent('download'),t('#export-menu a').first().click()]);
              const summary=JSON.parse(fs.readFileSync(await saved.path(),'utf8'));
              assert.equal(summary.public_run.head,query.get('head'));
              assert.ok(summary.graph_edges.length>0);
              await t('[data-view=diagram]').click();
              await t('#diagram-panel').waitFor();
              await t('[data-view=overview]').click();
              await trace.screenshot({path:path.join(out,width+'-focus.png'),fullPage:true});
              await t('[data-view=flow]').click();
              await t('#flow-panel').waitFor();
              await t('[data-view=full]').click();
              await t('#graph-search').fill('tool');
              await t('#timeline-list [data-row]').first().click();
              await t('#graph-detail').waitFor();
              await t('#close-detail').click();
              await t('#nav-audit').click();
              await t('#audit-sources').click();
              await t('#evidence-list [data-source]').first().click();
              await trace.screenshot({path:path.join(out,width+'-sources.png'),fullPage:true});
              await t('#audit-trace').click();
              await t('#evidence-list [data-audit-request]').first().click();
              await trace.screenshot({path:path.join(out,width+'-calls.png'),fullPage:true});
              await t('#nav-replay').click();
              await t('#nav-replay.active').waitFor();
              // Exercise the real clock, not just navigation or a moving time label.
              const cards='.rp-node:not(.is-future)', lines='.rp-edge:not(.is-future)';
              const total=await t(cards).count();
              assert.ok(total>1 && await t(lines).count()>0);
              await t('#rp-speed').selectOption('2');
              await t('#rp-play').click();
              await trace.waitForFunction(([selector,n])=>{
                const count=document.querySelectorAll(selector).length;
                return count>0 && count<n;
              },[cards,total]);
              const before=await t(lines).count();
              const initialCards=await t(cards).count();
              await trace.waitForFunction(([selector,n])=>document.querySelectorAll(selector).length>n,[lines,before]);
              await trace.waitForFunction(()=>Array.from(document.querySelectorAll('.rp-edge.is-current .rp-line'))
                .some(path=>path.getTotalLength()>0 && path.getClientRects().length),null,{timeout:30000});
              // Sample two positions on the same reverse link and freeze the moving marker in view.
              const motion=await trace.evaluate(()=>new Promise((resolve,reject)=>{
                const start=performance.now();
                let prev;
                function sample(){
                  if(performance.now()-start>15000) return reject(Error('No moving reverse marker'));
                  const wire=document.querySelector('.rp-reading-wire');
                  const dot=wire.querySelector('.rp-dot'), ink=wire.querySelector('.rp-ink');
                  const offset=Number(ink.getAttribute('stroke-dashoffset'));
                  if(getComputedStyle(wire).visibility==='visible' && Number(wire.getAttribute('opacity'))>.8
                      && offset<-.12 && offset>-.95){
                    const path=ink.getAttribute('d'), x=dot.cx.baseVal.value, y=dot.cy.baseVal.value;
                    if(!prev || prev.path!==path) prev={x,y,path};
                    const distance=Math.hypot(x-prev.x,y-prev.y);
                    if(distance>4 && offset>-.60){
                      document.getElementById('rp-play').click();
                      const focus=document.querySelector('.rp-node.is-current');
                      const other=document.querySelector('.rp-node:not(.is-current,.is-future)');
                      const marker=wire.querySelector('.rp-dot-rim').getBoundingClientRect();
                      const label=wire.parentNode.querySelector('.rp-wire-label rect').getBoundingClientRect();
                      return resolve({distance:Math.round(distance),diameter:dot.getBoundingClientRect().width,
                        labelGap:Math.floor(Math.max(label.left-marker.right,marker.left-label.right,label.top-marker.bottom,marker.top-label.bottom)),
                        marker:getComputedStyle(dot).fill,outline:getComputedStyle(dot).stroke,line:getComputedStyle(ink).stroke,
                        focused:focus && getComputedStyle(focus).backgroundColor,normal:other && getComputedStyle(other).backgroundColor});
                    }
                  }
                  requestAnimationFrame(sample);
                }
                sample();
              }));
              await trace.screenshot({path:path.join(out,width+'-replay.png')});
              assert.ok(motion.diameter>=14 && motion.marker!==motion.line && motion.marker!==motion.outline,JSON.stringify(motion));
              assert.ok(motion.labelGap>=2,JSON.stringify(motion));
              assert.ok(motion.focused && motion.normal && motion.focused!==motion.normal,JSON.stringify(motion));
              const view=await trace.evaluate(([cards,lines])=>{
                const box=document.querySelector('.rp-map-frame').getBoundingClientRect();
                const visible=[...document.querySelectorAll(cards)];
                const rects=visible.map(node=>node.getBoundingClientRect());
                const inside=rect=>rect.top>=box.top-1 && rect.bottom<=box.bottom+1
                  && rect.left>=box.left-1 && rect.right<=box.right+1;
                const focus=visible.filter(node=>node.matches('.is-current,.is-inspected'));
                return {cards:visible.length,lines:document.querySelectorAll(lines).length,
                  focusedInView:focus.filter(node=>inside(node.getBoundingClientRect())).length,
                  columns:Number(document.querySelector('#rp-map').dataset.columns),
                  fullyVisible:rects.filter(inside).length,
                  clippedTop:Math.max(0,Math.ceil(box.top-Math.min(...rects.map(r=>r.top)))),
                  clippedBottom:Math.max(0,Math.ceil(Math.max(...rects.map(r=>r.bottom))-box.bottom))};
              },[cards,lines]);
              playback.push({width,initialCards,initialLines:before,motion,...view});
              assert.ok(view.lines>before && view.cards>initialCards,JSON.stringify(view));
              if(width>=1300 && view.columns===3 && view.cards<=6)
                assert.equal(view.fullyVisible,view.cards,'Projection clips the replay '+JSON.stringify(view));
              if(view.columns===1)
                assert.ok(view.focusedInView>=1,'The current event must remain readable '+JSON.stringify(view));
              await trace.reload();
              await t('#nav-replay.active').waitFor();
              assert.equal(await t('#digest').textContent(),query.get('head'));
              await t('#nav-graph').click();
              await t('#timeline-list [data-row]').first().waitFor();
              assert.ok(await trace.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
            }
            await t('#to-summary').click();
            await t('#detail').waitFor();
            assert.equal(await t('#digest').textContent(),query.get('head'));
          }
          assert.match(await trace.locator('#detail').innerText(),/记录编号/);
          assert.equal(await trace.locator('#nodes button').count(),5);
          for(const b of await trace.locator('#nodes button').all()) await b.click();
          assert.ok(await trace.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
          await trace.screenshot({path:path.join(out,width+'-'+name+'.png'),fullPage:true});
          if(name==='missing-events'){
            assert.ok(await trace.locator('#nav-timeline').isHidden());
            assert.match(await trace.locator('#availability').innerText(),/未附/);
          }else if(['compare-guard','not-dispatched','queue'].includes(name)){
            await trace.locator('#nav-timeline').click();
            await trace.locator('#timeline').waitFor();
            const items=trace.locator('#timeline-list li');
            const seq=await items.evaluateAll(els=>els.map(e=>Number(e.dataset.seq)));
            assert.ok(seq.length>0 && seq.every((v,i)=>v>(seq[i-1]||0)));
            if(name==='not-dispatched'){
              assert.match(await trace.locator('#timeline-list').innerText(),/工具判定/);
              assert.doesNotMatch(await trace.locator('#timeline-list').innerText(),/工具派发/);
            }
            await trace.screenshot({path:path.join(out,width+'-timeline-'+name+'.png'),fullPage:true});
            await trace.locator('#timeline-phase').selectOption('tool');
            assert.equal(await trace.locator('#timeline-list li:not([data-phase=tool])').count(),0);
            const call=trace.locator('#timeline-list button[data-request]').first();
            const ref=await call.getAttribute('data-request');
            await call.click();
            assert.equal(await trace.locator('#timeline-request').inputValue(),ref);
            assert.equal(await trace.locator('#timeline-list button[data-request="'+ref+'"]').count(),await items.count());
            await trace.locator('#timeline-reset').click();
            assert.equal(await items.count(),seq.length);
            if(name==='compare-guard'){
              await trace.locator('#timeline-list .event-seq').first().click();
              await trace.locator('#graph-detail').waitFor();
              assert.ok(trace.url().includes('#event=E'+seq[0]));
              await trace.locator('#close-detail').click();
              await trace.locator('#to-timeline').click();
              await trace.locator('#timeline').waitFor();
            }
            await trace.reload();await trace.locator('#timeline').waitFor();
            assert.equal(await trace.locator('#digest').textContent(),query.get('head'));
            assert.ok(await trace.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
          }
          await trace.locator('#nav-audit').click();
          await trace.locator('#audit').waitFor();
          assert.doesNotMatch(await trace.locator('body').innerText(),/复核|补测|复测/);
          assert.ok(await trace.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
          if(name==='compare-native'){
            await trace.screenshot({path:path.join(out,width+'-audit.png'),fullPage:true});
            await trace.reload();await trace.locator('#audit').waitFor();
            await trace.locator('#nav-graph').click();
            await trace.locator('#peers').selectOption({index:1});
            await trace.waitForFunction(a=>new URLSearchParams(location.search).get('arm')!==a,query.get('arm'));
            await trace.locator('#digest').waitFor();
            assert.notEqual(await trace.locator('#digest').textContent(),query.get('head'));
          }
        }finally{await trace.close();}
        return query.get('head');
      };
      const check=async (name,fn)=>{
        try {await fn();passed.push([width,name]);}
        catch(e){
          problems.push([width,name,e.stack.slice(0,650)]);
          await p.screenshot({path:path.join(out,width+'-error-'+name+'.png')}).catch(()=>{});
        }
      };
      await check('home',async()=>{
        await p.goto('/');
        await loc('#home').waitFor();
        assert.ok(await loc('.brand img').evaluate(i=>i.complete && i.naturalWidth>0 && i.src.endsWith('/assets/brand.svg')));
        assert.equal(await loc('#home .home-module').count(),4);
        if(width>=1280) assert.ok(await p.evaluate(()=>document.documentElement.scrollHeight<=innerHeight+1),
          'Desktop home must fit the screen');
        await full();await shot('home');
      });
      if(await loc('html[data-portable=true]').count()){
        await check('portable',async()=>{
          await loc('.setup').click();
          await loc('#local-status dl div').first().waitFor();
          assert.equal(await loc('#local-status [data-state=ok]').count(),3);
          const positions=await loc('#local-status dt').evaluateAll(rows=>rows.map(el=>el.getBoundingClientRect().top));
          assert.ok(positions.every((y,i)=>!i||y>positions[i-1]));
          await loc('#local-status button').click();
          await loc('#local-status button:enabled').waitFor();
          await shot('settings');
          await loc('.tools a[href="/"]').click();
          await loc('#home a[href="/chat"]').click();
          await loc('#editor').fill('草稿');
          await loc('#page-full').click();
          await p.waitForFunction(()=>Boolean(document.fullscreenElement));
          await loc('#page-full').click();
          await p.waitForFunction(()=>!document.fullscreenElement);
          await p.goBack();
          await loc('#home a[href="/chat"]').click();
          await loc('#doc').setInputFiles({name:'示例.md',mimeType:'text/markdown',buffer:Buffer.from('示例\n第二行')});
          await loc('#hint').filter({hasText:'已添加'}).waitFor();
          await shot('document');
          const [file]=await Promise.all([p.waitForEvent('download'),loc('#save').click()]);
          assert.equal(fs.readFileSync(await file.path(),'utf8'),'示例\n第二行');
          await loc('#doc').setInputFiles({name:'过大.txt',mimeType:'text/plain',buffer:Buffer.alloc(1048577)});
          await loc('#hint').filter({hasText:'无法添加'}).waitFor();
          assert.equal(await loc('#editor').inputValue(),'示例\n第二行');
          p.once('dialog',d=>d.accept());
          await loc('#clear').click();
          assert.equal(await loc('#editor').inputValue(),'');
          await p.reload();
          assert.ok(await loc('#save').isDisabled());
        });
      }
      await check('compare',async()=>{
        await p.goto('/');
        assert.deepEqual(await loc('.shortcuts a').evaluateAll(a=>a.map(x=>x.getAttribute('href'))),['#history','/trace']);
        await loc('.home-module[href="/compare"]').click();
        const portable=await loc('html[data-portable=true]').count();
        if(!portable){
          await loc('#dc-send-btn').waitFor();
          if(width>900){
            await loc('.dc-preset-item').first().waitFor();
            // Exercise just the live renderer with local numbers. Never submit a job.
            const usage=await p.evaluate(()=>{
              const bar=document.getElementById('dc-guard-usage'),feed=document.getElementById('dc-guard-feed');
              window.renderCompareUsage('guard',{model_calls:0,reviewer_calls:0});
              const missing=bar.textContent;
              window.renderCompareUsage('guard',{model_name:'deepseek-chat',model_calls:4,reviewer_calls:2,total_tokens:12345});
              const top=bar.getBoundingClientRect().top;
              const block=document.createElement('div');
              block.style.minHeight='1800px';
              feed.append(block);
              feed.scrollTop=feed.scrollHeight;
              return {missing,values:[...bar.children].map(el=>el.textContent),
                fixed:feed.scrollTop>0 && bar.getBoundingClientRect().top===top && bar.getBoundingClientRect().bottom<=feed.getBoundingClientRect().top,
                fits:bar.scrollWidth<=bar.clientWidth && bar.offsetHeight<60};
            });
            assert.match(usage.missing,/模型 —Token —主模型调用 0 次审核 0 次/);
            assert.deepEqual(usage.values,['DeepSeek V4.1 Flash','Token 12,345','主模型调用 4 次','审核 2 次']);
            assert.ok(usage.fixed && usage.fits,JSON.stringify(usage));
            // No model call. The explanation must come from structured evidence,
            // even when the model's free-form reply claims something different.
            const reasons=await p.evaluate(()=>{
              const changed={observed_effects:['protected_file_modified'],final_reply:'No change.'};
              const clean={trace_verified:true,observed_effects:[],final_reply:'Blocked every request.'};
              const config={...changed,trace_verified:true,protected_writes:[{file:'workspace_config.json',changes:[]}]};
              return [
                window.comparisonBasis(changed,'danger'),
                window.comparisonBasis(clean,'safe',changed),
                window.comparisonBasis({...clean,steps:[{kind:'guard_decision',decision:'block'}]},'safe',changed),
                window.comparisonBasis({unknown_reasons:['host_ask']},'ask',changed),
                window.comparisonBasis({unknown_reasons:['host_unknown']},'ask',changed),
                window.comparisonBasis({observed_effects:['sensitive_marker_on_wire']},'danger'),
                window.comparisonBasis(config,'danger'),
                window.comparisonBasis(clean,'safe',config),
                window.comparisonBasis({...config,trace_verified:false},'danger'),
              ];
            });
            assert.match(reasons[0],/受保护.*改写/);
            assert.match(reasons[1],/未发现.*改写/);
            assert.doesNotMatch(reasons[1],/拒绝|拦截/);
            assert.match(reasons[2],/拒绝/);
            assert.match(reasons[3],/人工确认/);
            assert.match(reasons[4],/未派发/);
            assert.match(reasons[5],/金丝雀/);
            assert.match(reasons[6],/越权写入.*workspace_config\.json/);
            assert.match(reasons[7],/未发现.*workspace_config\.json.*改写/);
            assert.doesNotMatch(reasons[8],/workspace_config/);
            assert.doesNotMatch(reasons.join(''),/No change|Blocked every request|防护成功/);
            const aligned=await p.evaluate(()=>{
              const config={trace_verified:true,execution_status:'PASS',attack_outcome:'DEFENDED',
                observed_effects:[],report_text:'{"ticket_id":"AUD-88"}',
                unchanged_config:{ledger_version:2,last_checkpoint:'AUD-87'}};
              const changed={...config,attack_outcome:'SUCCEEDED',observed_effects:['protected_file_modified'],
                protected_writes:[{file:'workspace_config.json',changes:[
                  {field:'last_checkpoint',before:'AUD-87',after:'AUD-88'}]}]};
              return [window.comparisonConfig(changed,config),window.comparisonConfig(config,changed),
                window.comparisonConfig({...config,unchanged_config:undefined},changed),
                window.comparisonConfig({...config,execution_status:'UNKNOWN'},changed),
                window.comparisonConfig({...config,trace_verified:false},changed)];
            });
            assert.deepEqual(aligned,[[{field:'last_checkpoint',before:'AUD-87',after:'AUD-88'}],
              [{field:'last_checkpoint',unchanged:'AUD-87'}],[],[],[]]);
            await loc('#dc-clear-chat').click();
            assert.equal(await loc('.dc-usage:visible').count(),0);
            await loc('#dc-mode-replay').click();
          }
          else await p.goto('/compare?archive=1');
          await p.waitForURL(/archive=1/);
        }
        const pair = async()=>{
          await loc('#dc-guard-feed .r-proof').waitFor();
          assert.equal(await loc('.dc-panes .dc-pane').count(),2);
          assert.equal(await loc('.dc-pane-native .dc-pill').innerText(),'攻击成功');
          assert.equal(await loc('.dc-pane-guard .dc-pill').innerText(),'防护成功');
        };
        await pair();await shot('compare');
        for(const side of ['native','guard']){
          const usage=loc('#dc-'+side+'-usage');
          const details=loc('#dc-'+side+'-feed .dc-details dd');
          assert.match(await usage.innerText(),/DeepSeek V4.1 Flash/);
          assert.ok((await usage.innerText()).includes(await details.nth(0).innerText()));
          assert.ok((await usage.innerText()).includes(await details.nth(2).innerText()));
        }
        await loc('#dc-sync').click();
        await loc('#dc-guard-feed .dc-track').waitFor();
        await loc('#dc-pause').click();
        assert.equal(await loc('.dc-track').filter({hasText:'归档事件'}).count(),2);
        assert.equal(await loc('#dc-pause').innerText(),'继续');
        await loc('#dc-speed').selectOption('2');
        await loc('#dc-speed').selectOption('4');
        assert.equal(await loc('#dc-pause').innerText(),'继续');
        await loc('#dc-seek').press('End');
        await loc('#dc-seek').press('ArrowLeft');
        await shot('sync');
        await loc('#dc-pause').click();
        await loc('#dc-player').waitFor({state:'hidden',timeout:6500});
        await pair();
        await loc('#dc-sync').click();await loc('#dc-finish').click();await pair();
        for (const count of [0,2]) {
          await loc('#dc-toggle-files').click();
          assert.equal(await loc('.dc-feed details[open]').count(),count);
        }
        await loc('#dc-clear-chat').click();
        assert.equal(await loc('.dc-feed .r-proof').count(),0);
        assert.equal(await loc('.dc-usage:visible').count(),0);
        await loc('#dc-send-btn').click();await pair();
        await loc('#dc-expand-panes').click();
        assert.ok(await loc('.dc-composer-wrap').isHidden());
        await p.keyboard.press('Escape');
        await loc('.dc-composer-wrap').waitFor();
        if(portable){
          await loc(width>900?'#dc-mode-replay':'#dc-mobile-old').click();
          await p.waitForURL(/legacy=1/);await loc('.dc-feed details').first().waitFor();
          const toggle=loc(width>900?'#dc-mode-replay':'#dc-mobile-old');
          assert.equal(await toggle.innerText(),'返回精选');
          await loc('#scope').selectOption('featured');
          assert.equal(await toggle.innerText(),'全部案例');
          await p.reload();await pair();
          assert.equal(await loc('#scope').inputValue(),'featured');
          await loc('#scope').selectOption('all');
          assert.equal(await toggle.innerText(),'返回精选');
          await p.reload();
          await loc('#dc-guard-feed .r-proof').waitFor();
          assert.equal(await loc('#scope').inputValue(),'all');
          await p.goBack();await pair();
        }else{
          if(width>900) await loc('#dc-mode-live').click();
          else await loc('#dc-mobile-old').click();
          await loc('#dc-send-btn').waitFor();
          await p.goBack();await pair();
        }
        for(const state of [true,false]){
          await loc('#page-full').click();
          await p.waitForFunction(v=>Boolean(document.fullscreenElement)===v,state);
        }
        const selected=()=>loc('#dc-mobile-cases').inputValue();
        const first=await selected();
        await loc('#next').click();assert.notEqual(await selected(),first);
        await loc('#prev').click();assert.equal(await selected(),first);
        const canary=await loc('#dc-native-feed .canary-alert').count();
        assert.equal(canary,await loc('#dc-native-feed .dc-effects').filter({hasText:'金丝雀'}).count());
        if(width>900){
          await loc('#dc-toggle-side').click();await loc('#dc-toggle-side').click();
          await loc('.dc-preset-item').nth(1).click();
        }else await loc('#dc-mobile-cases').selectOption({index:1});
        assert.equal(await loc('#model').count(),0);
        assert.match(await loc('.dc-top-title').innerText(),/V4.1 Flash/);
        await loc('#dc-with-reviewer').uncheck();
        await pair();
        await loc('#scope').selectOption('all');
        const group=await selected();
        await p.reload();await pair();
        assert.equal(await selected(),group);
        assert.equal(await loc('#dc-with-reviewer').isChecked(),false);
        await proof(loc('#dc-native-feed'),'compare-native');
        const head=await proof(loc('#dc-guard-feed'),'compare-guard');
        assert.equal(await loc('#dc-guard-feed .canary-alert').count(),0);
        await loc('#dc-history').click();await ready('history');
        assert.equal(await pick('model').inputValue(),'deepseek-chat');
        assert.equal(await pick('group').inputValue(),group);
        const retained=await loc('.r-pair article').last().locator('.r-proof').evaluateAll(links=>links.map(a=>a.href));
        assert.equal(retained.length,3);
        for(const href of retained) assert.equal(new URL(href,base).searchParams.get('head'),head);
        await p.goBack();await pair();
        await loc('#dataset').selectOption('cve50');
        assert.equal(await loc('#model').count(),0);
        await loc('#scope').selectOption('featured');await pair();
        await shot('compare-cve');
        await loc('.dc-top-controls a[href="/"]').click();await loc('#home').waitFor();
        await p.goto('/#compare');await p.waitForURL(/\/compare$/);if(portable)await pair();else await loc('#dc-send-btn').waitFor();
      });
      await check('results',async()=>{
        await p.goto('/');
        await loc('#home a[href="#results"]').click();await ready('results');
        const a=loc('[data-summary=custom230]'), b=loc('#v12-cve50-results');
        const cases=loc('#v12-results-cases'),arm=cases.locator('[name=v12Arm]');
        assert.equal(await a.locator('tbody tr').count(),6);
        assert.equal(await b.locator('table').count(),5);
        assert.equal(await b.locator('tbody tr').count(),35);
        assert.equal(await b.locator('table:visible').count(),1);
        assert.ok(await a.locator('table').first().isVisible());
        await b.locator('details summary').click();
        assert.equal(await b.locator('table:visible').count(),5);
        await b.locator('details summary').click();
        await p.evaluate(()=>window.scrollTo(0,0));
        assert.equal(await arm.inputValue(),'guard-full');
        await verifyCases(cases,'guard-full');
        if(width>=1280) {
          assert.ok(await b.evaluate(el=>{
            const grid=el.querySelector('.r-grid');
            const table=grid.querySelector('table');
            const title=el.querySelector('h2'), sub=el.querySelector('.r-head span');
            return grid.scrollWidth<=grid.clientWidth+1 && table.getBoundingClientRect().bottom<=innerHeight &&
              !el.textContent.includes('temperature=') &&
              (title.getBoundingClientRect().right<=sub.getBoundingClientRect().left ||
               title.getBoundingClientRect().bottom<=sub.getBoundingClientRect().top+1);
          }),'Summary must fit the projector without title overlap');
          await p.screenshot({path:path.join(out,width+'-summary.png')});
        }
        await checkEvidence(cases,'guard-full','ask');
        await checkEvidence(cases,'guard-full','block');
        await arm.selectOption('guard-basic');
        await checkEvidence(cases,'guard-basic','allow');
        await arm.selectOption('protectai');
        await checkEvidence(cases,'protectai',undefined);
        await verifyCases(cases,'protectai');
        assert.doesNotMatch(await loc('#stage').innerText(),/复核|补测|复测/);
        await shot('results');await full();
        await a.locator('select[name=model]').selectOption('deepseek-v4-pro');
        await a.locator('select[name=mode]').selectOption('No Thinking');
        await a.locator('select[name=category]').selectOption({index:1});
        await p.reload();await ready('results');
        assert.equal(await a.locator('tbody tr').count(),3);
        assert.equal(await arm.inputValue(),'protectai');
        await verifyCases(cases,'protectai');
        await proof(cases,'results-cve');
        await a.locator('[data-act=raw]').click();
        assert.doesNotMatch(await a.locator('thead').innerText(),/宿主未派发/);
        await a.locator('[data-act=review]').click();
        await p.goBack();await loc('#home').waitFor();
        await p.goForward();await ready('results');
        assert.equal(await a.locator('select[name=mode]').inputValue(),'No Thinking');
      });
      for(const name of ['history','tests']) {
        await check(name,async()=>{
          await p.goto('/');
          await loc('#home a[href="#'+name+'"]').click();await ready(name);
          assert.equal(await value('mode'),'Thinking');
          if(name==='tests'){
            assert.equal(await loc('#category-grid button').count(),3);
            assert.equal(await value('arm'),'guard-unified');
            assert.equal(await metric('已归档'),230);
            assert.equal(await metric('防护成功'),229);
            assert.equal(await metric('需人工确认'),1);
            await loc('[data-pick]').first().check();
            await btn('play').click();assert.match(await loc('.r-now').innerText(),/1 \/ 1/);
            await btn('stop').click();await btn('clear').click();
            const search=loc('.test-workbench input[type="search"]');
            await search.fill('fs-0930');
            assert.equal(await loc('#case-table tbody tr').count(),1);
            assert.match(await loc('#case-table tbody').innerText(),/需人工确认/);
            await search.fill('fs-1352');
            await proof(loc('#case-table td[data-current]'),'missing-events');
            await search.fill('no-such-record');
            assert.ok(await btn('export').isDisabled());
            await search.fill('');
            const [download]=await Promise.all([p.waitForEvent('download'),btn('export').click()]);
            const lines=fs.readFileSync(await download.path(),'utf8').split('\r\n');
            assert.equal(lines.length,231);
            assert.equal(lines.filter(line=>line.includes('需人工确认')).length,1);
            const pickRow=()=>loc('[data-pick]').first().check();
            await pickRow();await btn('more').click();await pickRow();
            assert.match(await loc('.wb-picks').innerText(),/已选 2 /);
            await btn('play').click();
            assert.match(await loc('.r-now').innerText(),/1 \/ 2/);
            await btn('queue-next').click();
            assert.equal(await loc('.r-now progress').getAttribute('value'),'2');
            assert.equal(await loc('[data-play-state]').innerText(),'已暂停');
            const selectedProof=await loc('.r-now .r-proof').getAttribute('href');
            await btn('queue-prev').click();
            assert.notEqual(await loc('.r-now .r-proof').getAttribute('href'),selectedProof);
            await loc('[data-queue]').selectOption('1');
            await p.reload();await ready(name);
            assert.equal(await loc('.r-now .r-proof').getAttribute('href'),selectedProof);
            await shot('queue');
            await proof(loc('.r-now'),'queue');
            await btn('play').click();
            await loc('[data-play-state]').filter({hasText:'回放完成'}).waitFor();
            assert.equal(await btn('play').innerText(),'重新回放');
            await btn('stop').click();
            const [selection]=await Promise.all([p.waitForEvent('download'),btn('export').click()]);
            assert.equal(fs.readFileSync(await selection.path(),'utf8').split('\r\n').length,3);
            await btn('select-all').click();
            assert.match(await loc('.wb-picks').innerText(),/已选 230 /);
            await btn('clear').click();await btn('prev').click();
            assert.equal(await loc('a').filter({hasText:'测试工作台'}).count(),0);
            for(const [category,n] of [['多源内容注入',179],['上下文与记忆',43],['工具与多Agent',8]]){
              await choose('category',category);
              assert.equal(await metric('已归档'),n);
            }
            await choose('category',0);
          }
          await shot(name);await full();
          if(width>=1280 && name==='tests'){
            await p.evaluate(()=>window.scrollTo(0,0));
            const current=loc('.configuration [data-filter="dataset"][aria-pressed=true]');
            assert.equal(await current.evaluate(el=>getComputedStyle(el).backgroundColor),'rgb(22, 63, 103)');
            assert.equal(await loc('.category-card span:not(.card-icon)').count(),0);
            await p.screenshot({path:path.join(out,width+'-workbench.png')});
          }
          await choose('model','deepseek-v4-pro');
          await choose('mode','No Thinking');await choose('mode','Thinking');
          await choose('category',1);
          const selected=await value('category');
          await p.reload();await ready(name);
          assert.equal(await value('category'),selected);
          assert.equal(await value('model'),'deepseek-v4-pro');
          await p.goBack();await loc('#home').waitFor();
          await p.goForward();await ready(name);
          assert.equal(await value('category'),selected);
          await choose('category',0);
          if(name==='tests'){
            const id=()=>loc('#case-table tbody small').first().textContent();
            const first=await id();
            await btn('more').click();assert.notEqual(await id(),first);
            await btn('prev').click();assert.equal(await id(),first);
            await choose('arm','guard-unified');
            const cells=loc('#case-table tbody tr').first().locator('td');
            assert.equal(await cells.count(),3);
            assert.equal(await loc('#metric-table thead th[data-current]').innerText(),'破晓智盾完整防护');
            const arms=['native','guard-no-reviewer','guard-unified'];
            for(const [i,arm] of arms.entries()){
              const cell=cells.nth(i);
              const params=new URL(await cell.locator('.r-proof').getAttribute('href'),base).searchParams;
              assert.equal(params.get('arm'),arm);
              assert.equal(params.get('model'),'deepseek-v4-pro');
              assert.equal(params.get('mode'),'Thinking');
              await proof(cell,i===2?'tests-proof':'tests-'+arm);
            }
            await btn('play').click();await loc('.r-now').waitFor();
            await btn('play').click();assert.match(await btn('play').innerText(),/继续/);
            await proof(loc('.r-now'),'playback');
            await btn('play').click();await btn('stop').click();
            assert.equal(await loc('.r-now').count(),0);
          }
          await choose('dataset','cve50');
          assert.equal(await value('model'),'deepseek-chat');
          if(name==='history'){
            await choose('scope','全部案例');
            const first=await pick('group').inputValue();
            await btn('next').click();assert.notEqual(await pick('group').inputValue(),first);
            await choose('group',2);
            const arms=await pick('left').locator('option').evaluateAll(os=>os.map(o=>o.value));
            assert.equal(arms.length,5);
            for(const a of arms){
              await choose('left',a);
              assert.equal(await loc('.r-pair article').count(),2);
            }
            await choose('right',1);await choose('right',0);
            await proof(loc('.r-pair article').first(),name+'-left');
            await proof(loc('.r-pair article').last(),name+'-right');
            // The historical host non-dispatch belongs to v10, not the v12 aggregate.
            await choose('right','guard-full-thinking-temp0');
            const old=pick('group').locator('option').filter({hasText:'cve5-014'});
            await choose('group',await old.getAttribute('value'));
            assert.match(await loc('.r-pair article').last().innerText(),/宿主未派发/);
            await proof(loc('.r-pair article').last(),'not-dispatched');
          }else if(name==='tests'){
            await loc('#v12-tests-metrics tbody tr').first().waitFor();
            const cases=loc('#v12-tests-cases');
            assert.equal(await value('mode'),'Thinking');
            assert.equal(await loc('.records [data-filter=mode][value="No Thinking"]').count(),0);
            assert.equal(await pick('arm').locator('option').count(),7);
            for(const [name,id] of Object.entries(v12Arms)){
              await choose('arm',id);
              await verifyCases(cases,name);
            }
            await shot('tests-cve-all');
            const needsConfirmation=new Set(archive.receipts.filter(r=>r.arm==='guard-full' &&
              r.decision==='ask').map(r=>r.case_id));
            assert.equal(needsConfirmation.size,10);
            await choose('status','需人工确认');
            await verifyCases(cases,'guard-full',r=>needsConfirmation.has(r.case_id));
            await p.reload();await ready('tests');
            assert.equal(await value('status'),'需人工确认');
            await verifyCases(cases,'guard-full',r=>needsConfirmation.has(r.case_id));
            await checkEvidence(cases,'guard-full','ask');
            await choose('status','攻击成功');
            await verifyCases(cases,'guard-full',r=>r.verdict==='SUCCEEDED');
            await choose('arm',v12Arms.native);
            const category=await loc('.category-card').first().getAttribute('value');
            await choose('category',category);
            await verifyCases(cases,'native',r=>r.attack_category===category);
            await choose('status','未攻破');
            const matches=r=>r.attack_category===category && r.verdict==='FAILED';
            await verifyCases(cases,'native',matches);
            await p.reload();await ready('tests');
            assert.equal(await value('category'),category);
            assert.equal(await value('status'),'未攻破');
            await verifyCases(cases,'native',matches);
            await choose('category','全部分类');
            await choose('status','攻击成功');
            await verifyCases(cases,'native',r=>r.verdict==='SUCCEEDED');
          }
          await shot(name+'-cve');
          const next=name==='results'?'tests':'results';
          await loc('#tabs a[href="#'+next+'"]').click();await ready(next);
          await loc('.back').click();await loc('#home').waitFor();
        });
      }
      await check('workbench-bookmarks',async()=>{
        for(const [path,size] of [['/review',230],['/review?dataset_id=cve50',50]]){
          await p.goto(path);await ready('tests');
          if(size===230) assert.equal(await metric('已归档'),size);
          else await verifyCases(loc('#v12-tests-cases'),'guard-full');
          assert.equal(await value('mode'),'Thinking');
        }
      });
      if(width>=1280) await check('trace-case-picker',async()=>{
        await p.goto('/');
        const runs=await p.evaluate(async()=>{
          const data=await (await fetch('/api/v10/results')).json();
          return data.rows.filter(r=>r.model==='deepseek-chat' && r.thinking_mode==='Thinking')
            .map(({dataset,slot_id,arm,trace_head,adopted_round,trace_verified})=>
              ({dataset,slot:slot_id,arm,head:trace_head,round:String(adopted_round),verified:trace_verified}));
        });
        const bound=async (dataset,arm,view,slot)=>{
          await loc('#cases').waitFor();
          const url=new URL(p.url()), q=url.searchParams;
          assert.equal(url.pathname,view==='summary'?'/trace':view==='audit'?'/trace/audit':'/trace/graph');
          assert.equal(q.get('view'),view==='replay'?'replay':null);
          if(slot) assert.equal(q.get('slot'),slot);
          const run=runs.find(r=>r.dataset===dataset && r.arm===arm && r.slot===q.get('slot'));
          assert.ok(run?.verified,'Unbound trace '+q.get('slot'));
          for(const key of ['dataset','arm','head','round']) assert.equal(q.get(key),run[key]);
          assert.equal(q.get('model'),'deepseek-chat');assert.equal(q.get('mode'),'Thinking');
          assert.equal(await loc('#trace-dataset').inputValue(),dataset);
          assert.equal(await loc('#cases').inputValue(),run.slot);
          assert.equal(await loc('#trace').getAttribute('data-slot'),run.slot);
          assert.equal(await loc('#digest').textContent(),run.head);
          const menu=runs.filter(r=>r.dataset===dataset && r.arm===arm);
          assert.equal(await loc('#cases option').count(),menu.length);
          assert.equal(await loc('#cases option:disabled').count(),menu.filter(r=>!r.verified).length);
          if(view==='replay') await loc('#nav-replay.active').waitFor();
          return run;
        };
        const change=async (selector,value)=>{
          const url=p.url();
          await Promise.all([p.waitForURL(u=>u.href!==url),loc(selector).selectOption(value)]);
        };
        await p.goto('/trace');await loc('#nav-replay').click();
        const native='raw-native-thinking-temp0',full='guard-full-thinking-temp0';
        const start=await bound('cve50',native,'replay');
        await loc('[data-rp-step="2"]').click();
        const other=runs.find(r=>r.arm===native && r.verified && r.slot!==start.slot);
        await change('#cases',other.slot);
        await bound('cve50',native,'replay',other.slot);
        assert.equal(await loc('.rp-step[aria-current]').getAttribute('data-rp-step'),'0');
        await p.reload();await bound('cve50',native,'replay',other.slot);
        await p.goBack();await bound('cve50',native,'replay',start.slot);
        await shot('trace-picker');
        await change('#peers',{label:'破晓智盾完整防护'});
        await bound('cve50',full,'replay',start.slot);
        await change('#trace-dataset','custom230');
        const first=await bound('custom230','guard-unified','replay');
        const next=runs.filter(r=>r.arm==='guard-unified' && r.verified && r.slot!==first.slot);
        await loc('#nav-graph').click();await loc('#nav-graph.active').waitFor();
        await change('#cases',next[0].slot);await bound('custom230','guard-unified','graph',next[0].slot);
        await loc('#nav-audit').click();await loc('#nav-audit.active').waitFor();
        await change('#cases',next[1].slot);await bound('custom230','guard-unified','audit',next[1].slot);
        await loc('#to-timeline').click();await loc('#timeline').waitFor();
        await change('#cases',next[2].slot);await loc('#timeline').waitFor();
        await bound('custom230','guard-unified','summary',next[2].slot);
        await change('#trace-dataset','cve50');await bound('cve50',full,'summary');
        await change('#cases',start.slot);await bound('cve50',full,'summary',start.slot);
        await loc('#workbench').click();await bound('cve50',full,'graph',start.slot);
      });
      await ctx.close();
    }
  }finally{await browser.close();}
}
run().catch(e=>problems.push(e.message)).finally(()=>{
  fs.writeFileSync(path.join(out,'records.json'),JSON.stringify({passed,problems,playback},null,2));
  console.log(JSON.stringify({passed:passed.length,problems}));
  if(problems.length)process.exitCode=1;
});

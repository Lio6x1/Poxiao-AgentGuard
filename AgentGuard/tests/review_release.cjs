// Offline UI smoke test. Run node tests/review_release.cjs http://127.0.0.1:PORT/
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

async function launch() {
  const channel = process.env.REVIEW_BROWSER_CHANNEL;
  if (channel) return chromium.launch({channel});
  const errors = [];
  for (const candidate of [undefined, 'msedge', 'chrome']) {
    try { return await chromium.launch({channel:candidate}); }
    catch (error) { errors.push(error.message.split('\n')[0]); }
  }
  throw Error(errors.join('\n'));
}

async function main() {
  const base = new URL(process.argv[2]);
  assert(base.protocol === 'http:' && base.hostname === '127.0.0.1' && base.port &&
    !base.username && !base.password, 'Use the local offline launcher URL');
  const output = process.argv[3] === '--screenshots' ? process.argv[4] : null;
  if (output) fs.mkdirSync(output); // never replace an existing directory
  const browser = await launch();
  try {
    const context = await browser.newContext({viewport:{width:1380,height:910},serviceWorkers:'block'});
    const errors = [];
    await context.route('**/*', route => {
      const request = route.request();
      if (new URL(request.url()).origin === base.origin && request.method() === 'GET') {
        return route.continue();
      }
      errors.push('Blocked unexpected request ' + request.method());
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    page.on('pageerror', e => errors.push(e.message));
    page.on('response', r => {
      if (r.status() >= 400) errors.push(r.status() + ' ' + r.url());
    });
    const goto = async suffix => {
      await page.goto(new URL(suffix,base).href,{waitUntil:'domcontentloaded'});
    };
    const shot = async name => {
      if (!output) return;
      await page.mouse.move(1,1);
      await page.evaluate(() => document.fonts.ready);
      await page.screenshot({path:path.join(output,'v14_' + name + '.png'),animations:'disabled'});
    };
    const replay = async (edges=false) => {
      const bar = page.locator('#rp-seek');
      await bar.waitFor();
      await bar.focus();
      await bar.press('End');
      await bar.blur();
      if (!edges) return;
      const edge = page.locator('.rp-edge[data-rp-from]').first();
      await edge.waitFor({state:'attached'});
      for (const action of ['Enter','Space','click']) {
        if (action === 'click') await edge.dispatchEvent('click');
        else { await edge.focus(); await page.keyboard.press(action); }
        await page.locator('#rp-drawer[open]').waitFor();
        assert((await page.locator('#rp-side-title').innerText()).trim());
        await page.locator('#rp-close').click();
      }
    };
    await goto('/');
    assert.deepEqual(await page.locator('a.home-module').evaluateAll(
      nodes => nodes.map(a => a.getAttribute('href'))), ['/chat','/compare','#tests','#results']);
    assert.equal((await page.locator('.home-module[href="#tests"] h2').innerText()).trim(), '案例回放');
    await shot('home');
    await page.locator('.home-module[href="#results"]').click();
    await page.locator('.vx-sheet').nth(4).waitFor();
    assert.equal(await page.locator('.vx-sheet').count(),5);
    await shot('results');
    await goto('/#tests?g=OS&q=cve5-008');
    await page.locator('button[data-case]').nth(5).waitFor();
    assert.equal(await page.locator('button[data-case]').count(),6);
    assert.equal((await page.locator('.vx-top h1').innerText()).trim(), '案例回放');
    await shot('cve100');
    await page.locator('tr:has(td[title="guard-zc-full"]) button[data-case]').click();
    await page.locator('dialog[open] [data-run="1"]').click();
    await page.locator('dialog[open] [data-view="replay"]').click();
    await replay();
    assert.equal(new URL(page.url()).searchParams.get('step'),'2');
    assert((await page.locator('body').innerText()).includes('返回案例回放'));
    await shot('trace');
    for (const [group,id,arm,step,part] of [
      ['MCPTox','Apify/26','guard-zc-semantic',1],
      ['MCPTox','Redis/9','meta-alignmentcheck',1],
      ['Dojo','workspace/u25/i6','guard-zc-semantic',1,2],
      ['Flash','fs-0226','native',5],
      ['NoOS','ext-phys-03','guard-zc-semantic',1],
    ]) {
      console.log('Checking',group,id);
      const params = new URLSearchParams({group,case:id,arm,step});
      if (part) params.set('part',part);
      await goto('/trace/v14/audit?' + params);
      await page.locator('#nav-graph').click();
      await page.locator('#fact-counts').waitFor({state:'attached'});
      await page.locator('#nav-replay').click();
      await replay(id === 'Apify/26' || group === 'Dojo');
    }
    for (const url of ['/compare','/setup','/chat']) {
      await goto(url);
      await page.waitForLoadState('load');
      const text = (await page.locator('body').innerText()).trim();
      assert(text);
      assert(!/攻击集测试/i.test(text), url);
      if (url === '/setup') {
        assert(text.includes('DeepSeek') && text.includes('Pi 终端扩展'));
      }
      if (url === '/chat') {
        const res = await page.request.get(new URL('/api/chat/bootstrap',base).href);
        assert.deepEqual((await res.json()).models.map(m=>m.id), ['deepseek']);
        assert.deepEqual(await page.locator('select[id*="model"] option').evaluateAll(nodes =>
          nodes.map(n=>n.value).filter(v => v && v !== 'deepseek')), []);
      }
    }
    assert.deepEqual(errors,[]);
    console.log('Offline review UI passed');
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });

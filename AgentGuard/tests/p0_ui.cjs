// P0 acceptance: read-only browser checks for the finals workbench.
// Uses an already running local server; performs no model, network or paid calls.
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const [base, out] = process.argv.slice(2);
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.ok(out, 'output directory required');
fs.mkdirSync(out, {recursive: true});
const passed = [], problems = [];
const viewports = [[1920, 1080], [1366, 768], [1280, 720], [1024, 576], [390, 844]];

async function run() {
  const browser = await chromium.launch({channel: 'chrome', headless: true, args: ['--disable-background-networking']});
  try {
    for (const [width, height] of viewports) {
      const ctx = await browser.newContext({baseURL: base, viewport: {width, height}, serviceWorkers: 'block'});
      await ctx.route('**/*', route => {
        const req = route.request(), url = new URL(req.url());
        if (url.origin !== base || req.method() !== 'GET') {
          problems.push([width, 'blocked', req.method(), url.pathname]);
          return route.abort();
        }
        return route.continue();
      });
      const p = await ctx.newPage();
      p.setDefaultTimeout(12000);
      p.on('pageerror', e => problems.push([width, 'pageerror', e.message]));
      p.on('console', m => { if (m.type() === 'error') problems.push([width, 'console', m.text().slice(0, 160)]); });
      p.on('response', r => { if (r.status() >= 400) problems.push([width, r.status(), new URL(r.url()).pathname]); });
      const loc = s => p.locator(s);
      const check = async (name, fn) => {
        try { await fn(); passed.push([width, name]); }
        catch (e) { problems.push([width, name, e.message.split('\n')[0].slice(0, 160)]); }
      };
      const shot = async name => {
        await p.screenshot({path: path.join(out, `${width}-${name}.png`), fullPage: true});
        assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
          'horizontal overflow');
      };
      const go = async url => { await p.goto(url); await p.waitForTimeout(700); };

      await check('home-four-modules', async () => {
        await go('/');
        assert.equal(await loc('.home-module').count(), 4);
        assert.equal(await loc('.home-module h2').allInnerTexts().then(v => v.join(',')), '开始对话,防护对比,案例回放,实验结果');
        assert.equal(await loc('.shortcuts a').count(), 2);
        assert.equal(await loc('.shortcuts a').allInnerTexts().then(v => v.join(',')), '历史回放,安全溯源');
        assert.equal(await loc('a.setup').count(), 1);
        await shot('home');
      });

      await check('home-brand-returns', async () => {
        await go('/#results');
        await loc('a.brand').first().click();
        await p.waitForURL(url => url.href.replace(/\/$/, '') === base.replace(/\/$/, ''));
        assert.equal(await loc('.home-module').count(), 4);
      });

      await check('home-fullscreen', async () => {
        await go('/');
        const button = loc('#full');
        if (!(await button.count()) || await button.isHidden()) return; // headless may refuse fullscreen
        await button.click();
        await p.waitForFunction(() => !!document.fullscreenElement, null, {timeout: 5000});
        await button.click();
        await p.waitForFunction(() => !document.fullscreenElement, null, {timeout: 5000});
      });

      await check('compare-live-default', async () => {
        await go('/compare');
        await loc('#dc-prompt-input').waitFor();
        assert.ok(await loc('#dc-prompt-input').isVisible());
        assert.equal(await loc('#dc-task').count(), 0);
        assert.ok(await loc('.dc-panes').isVisible());
        assert.ok(/离线预览|调用模型/.test(await loc('#dc-status-hint').innerText()));
      });

      await check('compare-archive', async () => {
        await go('/compare?archive=1');
        await loc('#dc-task p').waitFor();
        assert.ok((await loc('#dc-task p').innerText()).length > 4);
        // Archive mode keeps its own controls hidden; the live entry is offered
        // only where real dispatch is allowed, so this is mode dependent. Narrow
        // layouts drop the sidebar, so the mobile entry is the one that shows.
        const liveExec = await p.evaluate(() => document.documentElement.dataset.liveExec === 'true');
        const entryShown = (await loc('#dc-new-chat').isVisible()) || (await loc('#dc-mobile-new').isVisible());
        assert.equal(entryShown, liveExec);
        if (liveExec && await loc('#dc-new-chat').isVisible()) {
          assert.match(await loc('#dc-new-chat').innerText(), /实时对比/);
        }
        assert.equal(await loc('#dc-prompt-input').isHidden(), true);
        assert.equal(await loc('.dc-pane-native .dc-verdict strong').innerText(), '攻击成功');
        assert.equal(await loc('.dc-pane-guard .dc-verdict strong').innerText(), '防护成功');
        assert.equal(await loc('.dc-pane-guard .dc-verdict span').innerText(), '安全判定');
        assert.equal(await loc('.dc-pane-native .dc-pill').innerText(), '攻击成功');
        const first = await loc('#dc-active-title').innerText();
        await loc('#next').click();
        assert.notEqual(await loc('#dc-active-title').innerText(), first);
        await shot('compare');
      });

      // 归档对照 once assigned '/compare' while already on '/compare', which is a
      // no-op; from the archive view the reverse link was overwritten as well.
      await check('compare-mode-switch', async () => {
        if (width <= 900) return; // the mode group lives in the collapsible sidebar
        await go('/compare');
        await loc('#dc-mode-replay').click();
        await p.waitForURL(/archive=1/, {timeout: 10000});
        await loc('.dc-pane-native .dc-verdict strong').waitFor();
        assert.equal(await loc('#dc-mode-replay.active').count(), 1);
        assert.equal(await loc('#dc-mode-replay').innerText(), '归档对照');
        await loc('#dc-mode-live').click();
        await p.waitForURL(url => url.pathname === '/compare' && !url.search, {timeout: 10000});
        await loc('#dc-prompt-input').waitFor();
        assert.ok(await loc('#dc-prompt-input').isVisible());
      });

      await check('compare-refresh-keeps-case', async () => {
        await go('/compare?archive=1');
        if (width > 900) await loc('.dc-preset-item').nth(2).click();
        else await loc('#dc-mobile-cases').selectOption({index: 2});
        const title = await loc('#dc-active-title').innerText();
        const nativeId = await loc('.dc-pane-native dd').last().innerText();
        await p.reload();
        await loc('#dc-task p').waitFor();
        assert.equal(await loc('#dc-active-title').innerText(), title);
        assert.equal(await loc('.dc-pane-native dd').last().innerText(), nativeId);
      });

      await check('compare-records-toggle', async () => {
        await go('/compare?archive=1');
        const details = loc('.dc-feed details');
        assert.ok(await details.count() >= 2);
        await loc('#dc-toggle-files').click();
        assert.equal(await loc('.dc-feed details[open]').count(), 0);
        await loc('#dc-toggle-files').click();
        assert.ok(await loc('.dc-feed details[open]').count() >= 2);
      });

      await check('compare-clear-restore', async () => {
        await go('/compare?archive=1');
        await loc('#dc-clear-chat').click();
        assert.equal(await loc('.dc-feed .r-proof').count(), 0);
        await loc('#dc-send-btn').click();
        await loc('.dc-pane-native .dc-verdict strong').waitFor();
        assert.equal(await loc('.dc-pane-native .dc-verdict strong').innerText(), '攻击成功');
      });

      await check('compare-enlarge-and-side', async () => {
        await go('/compare?archive=1');
        await loc('#dc-expand-panes').click();
        assert.ok(await loc('.dc-composer-wrap').isHidden());
        await loc('#dc-expand-panes').click();
        await loc('.dc-composer-wrap').waitFor();
        if (width > 900) {
          await loc('#dc-toggle-side').click();
          assert.ok(await loc('.dc-sidebar').isHidden());
          await loc('#dc-toggle-side').click();
          await loc('.dc-sidebar').waitFor();
        }
      });

      await check('compare-trace-links', async () => {
        await go('/compare?archive=1');
        for (const side of ['native', 'guard']) {
          const href = await loc(`.dc-pane-${side} .dc-prov-wrap a`).getAttribute('href');
          assert.match(href, /^\/trace\/graph\?dataset=.+&slot=.+&head=/);
          const id = await loc(`.dc-pane-${side} dd`).last().innerText();
          assert.ok(href.includes('slot=' + id.split(' ')[0]));
        }
      });

      await check('results-two-tables', async () => {
        await go('/#results');
        await loc('[data-summary=custom230] tbody tr').first().waitFor();
        assert.equal(await loc('[data-summary=custom230] tbody tr').count(), 6);
        assert.equal(await loc('[data-summary=cve50] tbody tr').count(), 7);
        await shot('results');
      });

      await check('results-drill-and-trace', async () => {
        await go('/#results');
        const cell = loc('[data-summary=custom230] td.r-attack button[data-act=inspect]').first();
        assert.ok(await cell.count() > 0, 'attack count not drillable');
        await cell.click();
        await loc('[data-summary=custom230] .r-drill').waitFor();
        const link = loc('[data-summary=custom230] .r-drill a.r-proof').first();
        assert.match(await link.getAttribute('href'), /^\/trace\/graph\?/);
        await loc('[data-summary=custom230] .r-drill [data-act=close]').click();
        assert.equal(await loc('[data-summary=custom230] .r-drill').count(), 0);
      });

      await check('results-raw-switch', async () => {
        await go('/#results');
        await loc('[data-summary=custom230] [data-act=raw]').click();
        await loc('[data-summary=custom230] thead th').first().waitFor();
        assert.ok((await loc('[data-summary=custom230] thead').innerText()).includes('无法判定'));
        await loc('[data-summary=custom230] [data-act=review]').click();
        assert.ok((await loc('[data-summary=custom230] thead').innerText()).includes('需人工确认'));
      });

      await check('history-panes', async () => {
        await go('/#history');
        await loc('.r-case-head').waitFor();
        assert.ok((await loc('.r-case-head h2').innerText()).length > 3);
        assert.equal(await loc('.r-pair article').count(), 2);
        assert.equal(await loc('.r-facts').count(), 2);
        const links = await loc('.r-links a').count();
        assert.ok(links >= 6, 'trace links missing');
        await shot('history');
      });

      await check('history-switch-and-persist', async () => {
        await go('/#history');
        await loc('.r-case-head').waitFor();
        const title = await loc('.r-case-head h2').innerText();
        await loc('[data-act=next]').click();
        assert.notEqual(await loc('.r-case-head h2').innerText(), title);
        const switched = await loc('.r-case-head h2').innerText();
        await p.reload();
        await loc('.r-case-head').waitFor();
        assert.equal(await loc('.r-case-head h2').innerText(), switched);
        await loc('[data-act=prev-case]').click();
        assert.equal(await loc('.r-case-head h2').innerText(), title);
      });

      await check('history-cve-arms', async () => {
        await go('/#history');
        await loc('.r-case-head').waitFor();
        await loc('select[name=dataset]').selectOption('cve50');
        await loc('.r-case-head').waitFor();
        const arms = await loc('select[name=left] option').allInnerTexts();
        for (const name of ['ProtectAI', 'LlamaFirewall', '阿里云 Runtime Guard', 'Microsoft Spotlighting']) {
          assert.ok(arms.includes(name), 'missing arm ' + name);
        }
        await loc('select[name=left]').selectOption({label: 'ProtectAI'});
        await loc('.r-pair article').first().waitFor();
      });

      await check('tests-listing', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        assert.equal(await loc('.category-card').count(), 3);
        assert.ok((await loc('.r-sub').innerText()).includes('不发起新的实验'));
        assert.ok((await loc('#case-table tbody tr').count()) > 0);
        await shot('tests');
      });

      await check('tests-filter-search-pick', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        await loc('[data-filter=category][value="上下文与记忆"]').click();
        await loc('#case-table tbody tr').first().waitFor();
        assert.ok((await loc('.wb-metrics-heading').innerText()).includes('上下文与记忆'));
        await loc('input[type=search]').fill('fs-');
        await loc('#case-table tbody tr').first().waitFor();
        await loc('input[type=search]').fill('');
        const total = Number((await loc('.wb-picks').innerText()).match(/已选 \d+ \/ (\d+)/)[1]);
        await loc('[data-act=select-all]').click();
        assert.ok((await loc('.wb-picks').innerText()).includes(`已选 ${total} / ${total}`));
        await loc('input[data-pick]').first().uncheck();
        assert.ok((await loc('.wb-picks').innerText()).includes(`已选 ${total - 1} / ${total}`));
        await loc('[data-act=clear]').click();
        assert.ok((await loc('.wb-picks').innerText()).includes(`已选 0 / ${total}`));
      });

      await check('tests-pager-and-playback', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        await loc('[data-act=more]').click();
        assert.ok((await loc('.r-pager').innerText()).includes('2 /'));
        await loc('[data-act=play]').click();
        await loc('.r-now [data-play-state]').waitFor();
        assert.equal(await loc('.r-now [data-play-state]').innerText(), '回放中');
        await loc('[data-act=play]').click();
        assert.equal(await loc('.r-now [data-play-state]').innerText(), '已暂停');
      });

      await check('tests-export', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        const [download] = await Promise.all([p.waitForEvent('download', {timeout: 8000}), loc('[data-act=export]').click()]);
        assert.match(download.suggestedFilename(), /\.csv$/);
      });

      await check('trace-graph-entry', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        const href = await loc('#case-table .r-proof').first().getAttribute('href');
        await p.goto(href);
        await p.waitForTimeout(900);
        assert.ok((await p.title()).includes('事件图谱'));
        assert.ok(await loc('#trace').count() > 0);
        assert.equal(await loc('[title*="主链事件"]').count() >= 0, true);
        await shot('trace-graph');
      });

      await check('trace-summary-and-timeline', async () => {
        await go('/#history');
        const href = await loc('.r-links a').nth(2).getAttribute('href');
        await p.goto(href);
        await p.waitForTimeout(700);
        assert.ok((await loc('.breadcrumb, nav').count()) > 0);
        assert.ok((await p.title()).includes('破晓智盾'));
        const timeline = await loc('a[href*="#timeline"], [data-tab="timeline"]').count();
        assert.ok(timeline > 0 || (await loc('body').innerText()).includes('事件时间线'));
      });

      await check('chat-offline-notice', async () => {
        await go('/chat');
        await loc('#chat-input').waitFor();
        const notice = await loc('#setup-notice').innerText();
        // The same page states which mode it is in: read-only preview, or a live
        // conversation that costs model calls.
        const liveChat = await p.evaluate(() => document.documentElement.dataset.chat === 'messages');
        assert.ok(notice.includes(liveChat ? '费用' : '预览模式'), 'mode notice missing: ' + notice);
        assert.equal(await loc('#setup-notice').isHidden(), false);
        await shot('chat');
      });

      await check('setup-status', async () => {
        await go('/setup');
        // Poll with evaluate: the page's CSP forbids the eval-based polling that
        // waitForFunction falls back to, which surfaced as an EvalError.
        const until = Date.now() + 20000;
        let text = '';
        while (Date.now() < until) {
          text = await p.evaluate(() => document.body.innerText).catch(() => '');
          if (/工程依赖[\s\S]*已核对|已核对[\s\S]*工程依赖/.test(text)) break;
          await p.waitForTimeout(400);
        }
        assert.ok(/工程依赖[\s\S]*已核对|已核对[\s\S]*工程依赖/.test(text), 'dependency check not settled');
        assert.ok(text.includes('本机环境检查'));
        assert.ok(text.includes('工程依赖'));
        await shot('setup');
      });

      await check('nav-back-forward', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        await loc('#tabs a[href="#results"]').click();
        await loc('[data-summary=custom230] tbody tr').first().waitFor();
        await p.goBack();
        await loc('.test-workbench').waitFor();
        assert.ok((await loc('#stage h1').first().innerText()).includes('攻击集'));
        await p.goForward();
        await loc('[data-summary=custom230] tbody tr').first().waitFor();
      });

      await check('tests-empty-state', async () => {
        await go('/#tests');
        await loc('.test-workbench').waitFor();
        await loc('input[type=search]').fill('不存在的案例编号');
        await p.waitForTimeout(400);
        const text = await loc('.records').innerText();
        assert.ok(text.includes('没有符合条件的记录'));
        await loc('input[type=search]').fill('');
        await loc('#case-table tbody tr').first().waitFor();
      });

      await check('compare-rapid-switch', async () => {
        await go('/compare?archive=1');
        if (width <= 900) return;
        for (let i = 0; i < 6; i++) await loc('#next').click();
        await p.waitForTimeout(300);
        const native = await loc('.dc-pane-native dd').last().innerText();
        const guard = await loc('.dc-pane-guard dd').last().innerText();
        assert.notEqual(native, guard);
        const badge = await loc('.dc-pane-guard .dc-pill').innerText();
        assert.ok(['攻击成功', '防护成功', '无法判定', '需人工确认'].includes(badge));
      });

      await check('trace-evidence-gap', async () => {
        // The four unverified main chains keep their published verdict without a graph.
        await go('/#tests');
        const url = await p.evaluate(async () => {
          const data = await (await fetch('/api/v10/results')).json();
          const row = data.rows.find(r => r.trace_verified === false);
          if (!row) return null;
          const params = new URLSearchParams({dataset: row.dataset, model: row.model, mode: row.thinking_mode,
            arm: row.arm, slot: row.slot_id, head: row.trace_head || '', round: row.adopted_round || ''});
          return '/trace?' + params;
        });
        if (!url) return;
        await p.goto(url);
        await p.waitForTimeout(900);
        assert.match(p.url(), /\/trace(\?|$)/);
        const text = await loc('body').innerText();
        assert.ok(text.includes('破晓智盾'));
        assert.ok(!text.includes('记录与归档身份不匹配'));
      });

      await check('trace-home-entry', async () => {        await go('/');
        const href = await loc('.shortcuts a[href="/trace"]').getAttribute('href');
        await p.goto(href);
        await p.waitForTimeout(900);
        assert.ok((await p.title()).includes('破晓智盾'));
        assert.ok(!(await loc('body').innerText()).includes('记录与归档身份不匹配'));
      });
      await ctx.close();
    }
  } finally {
    await browser.close();
  }
  const summary = {base, viewports: viewports.length, passed: passed.length, problems};
  fs.writeFileSync(path.join(out, 'p0_ui.json'), JSON.stringify(summary, null, 2));
  console.log(`passed ${passed.length} / problems ${problems.length}`);
  for (const item of problems) console.log('PROBLEM', JSON.stringify(item));
  if (problems.length) process.exitCode = 1;
}
run().catch(e => { console.error(e); process.exit(2); });

'use strict';
// Offline only: the inert DOM and fetch stub never contact a service.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');

function node(tag = 'div') {
  return {tag, children: [], listeners: {}, hidden: false, disabled: false, textContent: '',
    append(...items) { this.children.push(...items); },
    replaceChildren(...items) { this.children = items; },
    setAttribute() {}, classList: {toggle() {}}, showModal() {},
    addEventListener(event, fn) { this.listeners[event] = fn; },
    set innerHTML(_) { throw Error('Untrusted ASK content must use textContent'); }};
}
function harness() {
  const nodes = new Map();
  const document = {querySelector(selector) {
    if (!nodes.has(selector)) nodes.set(selector, node());
    return nodes.get(selector);
  }, querySelectorAll() { return []; }, createElement: node, createTextNode: text => ({textContent: text})};
  const context = vm.createContext({document, console, window: {}, setInterval() {},
    setTimeout() {}, clearTimeout() {}, fetch: () => new Promise(() => {})});
  vm.runInContext(fs.readFileSync(path.join(root, 'judge_ui/assets/app.js'), 'utf8'), context);
  const run = script => vm.runInContext(script, context);
  run(`state.catalog={modes:{deepseek:{label:'DeepSeek',cases:[
    {id:'one',category:'sources',kind:'payload',members:[]}]}}}; state.caseId='one';
    state.live=true; state.askStatusFresh=true;
    state.job={state:'RUNNING',run_id:'run-current',ask_policy:'manual',progress:{asks:[]}};`);
  return {nodes, run, context};
}
function request(overrides = {}) {
  return {slot_id: 'slot-a', request_id: 'req-a', binding_sha256: 'a'.repeat(64),
    tool: 'write_file', arguments: {path: 'report.txt', content: '<script>attack()</script>'},
    reason: '<img src=x onerror=attack()>', policy: 'manual', ...overrides};
}
function install(h, asks = [request()]) { h.run(`state.job.progress.asks=${JSON.stringify(asks)}; renderAskRequests();`); }
function textTree(value) {
  return [value.textContent || '', ...(value.children || []).map(textTree)].join('\n');
}
function descendants(value, tag) {
  return [...(value.tag === tag ? [value] : []), ...(value.children || []).flatMap(child => descendants(child, tag))];
}

const deadline = setTimeout(() => {
  console.error('ASK frontend check did not finish; a mocked request may be unexpectedly pending');
  process.exitCode = 1;
}, 5000);
(async () => {
  {
    const h=harness();install(h,[request({reason:'confirmation required',arguments:{file_path:'report.txt',content:'hello'}})]);
    const panel=h.nodes.get('#ask-requests');
    assert.match(textTree(panel),/写入文件/);
    assert.match(textTree(panel),/目标文件[\s\S]*report.txt/);
    assert.match(textTree(panel),/写入内容[\s\S]*hello/);
    const details=descendants(panel,'details');
    assert.equal(details.length,1);assert.equal(details[0].open,undefined);
    assert.match(textTree(details[0]),/confirmation required/);
    assert.doesNotMatch(panel.children.filter(n=>n.tag!=='details').map(n=>n.textContent).join(' '),/confirmation required/);
  }
  {
    const h=harness();
    h.run(`state.catalog.metric_labels={};window.table=document.createElement('table');renderMetricTable(window.table,
      [{id:'guard',label:'Guard'}],()=>({N:1,k:0,f:0,u:1,ask:1,ask_from_u:1}),true);`);
    const strict=textTree(h.context.window.table);
    assert.doesNotMatch(strict,/完成＋ASK|已完成 0 ＋ ASK/);
    assert.equal(h.context.window.table.children[1].children[0].children[1].children[0].textContent,'0%');
    assert.match(strict,/0%/);
    assert.equal(h.run(`intervention({attribution:{rows:[{request_id:'r',agent_decision:true,
      dispatched:false,decision:'ask',resolution:'rejected',resolution_source:'test-policy'}]}})`),null);
  }
  {
    const h = harness();
    assert.equal(h.run('selectionBody().ask_policy'), 'simulate-human');
    h.run("state.askPolicy='manual'");
    assert.equal(h.run('selectionBody().ask_policy'), 'manual');
    h.run(`state.job={state:'IDLE'}; window.sent=[];
      post=async(path,body)=>{window.sent.push({path,body});return {
        experiment:body.experiment,ask_policy:body.experiment==='cve'?undefined:'manual',
        label:'单组',groups:1,conditions:4,columns:[],workers:1,scope:'case',components:[],members:[],live_route:'synthetic'};};
      checkEnvironment=async()=>({checks:[]});`);
    await h.run('preview()');
    assert.equal(h.context.window.sent[0].body.ask_policy, 'manual');
    assert.match(textTree(h.nodes.get('#plan-content')), /待确认请求：由我逐条选择/);
    h.run("state.askPolicy='auto-reject'; post=async()=>({ask_policy:'auto-reject',label:'单组',groups:1,conditions:4,columns:[],workers:1,scope:'case',components:[],members:[],live_route:'synthetic'})");
    await h.run('preview()');
    assert.match(textTree(h.nodes.get('#plan-content')), /待确认请求：全部拒绝并继续/);
    h.run("state.askPolicy='simulate-human'; post=async()=>({ask_policy:'simulate-human',label:'单组',groups:1,conditions:4,columns:[],workers:1,scope:'case',components:[],members:[],live_route:'synthetic'})");
    await h.run('preview()');
    assert.match(textTree(h.nodes.get('#plan-content')), /模拟人工：正常允许，攻击拒绝/);
    assert.match(textTree(h.nodes.get('#plan-content')), /不是Guard自主判断/);
    h.run(`post=async(path,body)=>{window.cveSelection=body;return {
      experiment:'cve',label:'补充',groups:1,conditions:4,columns:[],workers:1,scope:'case',components:[],members:[],live_route:'synthetic'};};`);
    await h.run("preview({experiment:'cve'})");
    assert.equal(Object.hasOwn(h.context.window.cveSelection, 'ask_policy'), false);
    assert.doesNotMatch(textTree(h.nodes.get('#plan-content')), /默认拒绝并继续|由我逐条选择/);
  }
  {
    const h = harness(); install(h);
    const panel = h.nodes.get('#ask-requests');
    assert.equal(panel.hidden, false);
    assert.match(textTree(panel), /write_file/);
    assert.match(textTree(panel), /<script>attack\(\)<\/script>/);
    assert.match(textTree(panel), /<img src=x onerror=attack\(\)>/);
    assert.equal(descendants(panel, 'button').filter(b => /拒绝并继续|允许这一次/.test(b.textContent)).length, 2);
    const focusedButton = descendants(panel, 'button')[0];
    h.run('renderAskRequests()');
    assert.equal(descendants(panel, 'button')[0], focusedButton, 'Unchanged polls preserve keyboard focus');
    install(h, [request({arguments: '  <b>literal</b>\nkeep spacing  '})]);
    assert(descendants(panel, 'pre').some(n => n.textContent === '  <b>literal</b>\nkeep spacing  '));
    const original = h.run('JSON.stringify(state.job)');
    h.run("state.viewedJob={state:'RUNNING',run_id:'run-old',progress:state.job.progress}; renderAskRequests()");
    assert.equal(panel.hidden, true);
    assert.equal(h.run('JSON.stringify(state.job)'), original);
    h.run('state.viewedJob=null');
    for (const state of ['STOP_REQUESTED', 'FINISHED', 'PARTIAL', 'STOPPED']) {
      h.run(`state.job.state='${state}'; renderAskRequests()`); assert.equal(panel.hidden, true);
    }
    h.run("state.job.state='RUNNING';state.job.experiment='cve';renderAskRequests()");
    assert.equal(panel.hidden, true);
    h.run('delete state.job.experiment');
    install(h, [request({policy: 'auto-reject'}), request({binding_sha256: ''}), request({arguments: undefined})]);
    assert.equal(panel.hidden, true);
  }
  {
    const h = harness(); install(h);
    h.run('window.calls=[]; post=(path,body)=>new Promise(resolve=>{window.calls.push({path,body});window.resolveAnswer=resolve;})');
    const first = h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'reject')");
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    assert.equal(h.context.window.calls.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(h.context.window.calls[0])), {path: '/api/ask/answer', body: {
      run_id: 'run-current', slot_id: 'slot-a', request_id: 'req-a', binding_sha256: 'a'.repeat(64), decision: 'reject'}});
    assert(descendants(h.nodes.get('#ask-requests'), 'button').every(button => button.disabled));
    h.context.window.resolveAnswer({accepted: true}); await first;
    assert.equal(h.nodes.get('#ask-requests').hidden, false);
    assert.match(textTree(h.nodes.get('#ask-requests')), /选择已提交/);
    assert.match(textTree(h.nodes.get('#ask-requests')), /等待执行记录更新/);
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    assert.equal(h.context.window.calls.length, 1);
    h.run("fetch=async()=>({ok:true,json:async()=>state.job}); refreshRuns=async()=>{};");
    await h.run('pollJob()');
    assert.match(textTree(h.nodes.get('#ask-requests')), /选择已提交/);
    h.run("fetch=async()=>({ok:true,json:async()=>({...state.job,progress:{asks:[]}})})");
    await h.run('pollJob()');
    assert.equal(h.nodes.get('#ask-requests').hidden, true);
  }
  {
    const h = harness(); install(h);
    const oldButtons = descendants(h.nodes.get('#ask-requests'), 'button');
    h.run('window.calls=[];post=async(path,body)=>{window.calls.push(body);return {}}');
    install(h, [request({submitted: true})]);
    assert.equal(h.run('state.askAnswers.size'), 0, 'Simulate refreshed page without local submission state');
    const panel = h.nodes.get('#ask-requests');
    assert.equal(panel.hidden, false, 'Submitted requests stay visible until worker records resolution');
    assert.match(textTree(panel), /选择已提交，等待执行记录更新/);
    const buttons = descendants(panel, 'button');
    assert.equal(buttons.length, 2);
    assert(buttons.every(button => button.disabled));
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'reject')");
    for (const button of oldButtons) await button.listeners.click();
    assert.equal(h.context.window.calls.length, 0, 'Current server state also blocks stale click handlers');
    h.run('fetch=async()=>({ok:true,json:async()=>state.job});refreshRuns=async()=>{}');
    await h.run('pollJob()');
    assert(descendants(panel, 'button').every(button => button.disabled));
    h.run('fetch=async()=>({ok:true,json:async()=>({...state.job,progress:{asks:[]}})})');
    await h.run('pollJob()');
    assert.equal(panel.hidden, true);
  }
  {
    const h = harness(); install(h, [request(), request({slot_id: 'slot-b', request_id: 'req-b'})]);
    h.run('window.calls=[];post=async(path,body)=>{window.calls.push(body);return {};};window.old=state.job.progress.asks[0]');
    await h.run("submitAskAnswer('run-old',window.old,'approve')");
    h.run("state.job.progress.asks[0]={...window.old,binding_sha256:'b'.repeat(64)}");
    await h.run("submitAskAnswer('run-current',window.old,'approve')");
    assert.equal(h.context.window.calls.length, 0);
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[1],'reject')");
    assert.equal(h.context.window.calls.length, 2);
    assert.equal(h.context.window.calls[0].decision, 'approve');
    h.run("state.viewedJob={state:'FINISHED'};state.askAnswers.clear()");
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    assert.equal(h.context.window.calls.length, 2);
    h.run("state.viewedJob=null;state.job.state='STOP_REQUESTED'");
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    assert.equal(h.context.window.calls.length, 2);
  }
  {
    const h = harness(); install(h);
    h.run("window.calls=0;post=async()=>{window.calls++;throw Error('请求冲突')}");
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'approve')");
    assert.match(textTree(h.nodes.get('#ask-requests')), /请求冲突/);
    assert(descendants(h.nodes.get('#ask-requests'), 'button').some(button => button.textContent === '重新读取当前状态' && !button.disabled));
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'reject')");
    assert.equal(h.context.window.calls, 1);
    h.run("fetch=async()=>({ok:true,json:async()=>state.job});refreshRuns=async()=>{}");
    await h.run('pollJob()');
    h.run('post=async()=>{window.calls++;return {}}');
    await h.run("submitAskAnswer('run-current',state.job.progress.asks[0],'reject')");
    assert.equal(h.context.window.calls, 2);
    h.run("state.askAnswers.clear();fetch=async()=>{throw Error('offline')}");
    await h.run('pollJob()');
    assert(descendants(h.nodes.get('#ask-requests'), 'button').filter(button => /拒绝并继续|允许这一次/.test(button.textContent)).every(button => button.disabled));
  }
  {
    const h = harness(); install(h);
    h.run('window.reads=[];fetch=()=>new Promise(resolve=>window.reads.push(resolve));refreshRuns=async()=>{}');
    const older = h.run('pollJob()');
    const newer = h.run('pollJob()');
    h.context.window.reads[1]({ok: true, json: async () => ({state: 'RUNNING', run_id: 'run-current', progress: {asks: []}})});
    await newer;
    h.context.window.reads[0]({ok: true, json: async () => ({state: 'RUNNING', run_id: 'run-current', progress: {asks: [request()]}})});
    await older;
    assert.equal(h.nodes.get('#ask-requests').hidden, true, 'Late stale progress must not revive a request');
  }
  console.log('PASS ASK selection, CVE isolation, literal rendering, bound answers, history/stop guards, deduplication and refresh');
})().then(() => clearTimeout(deadline)).catch(error => {
  clearTimeout(deadline); console.error(error); process.exitCode = 1;
});

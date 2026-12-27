// Offline regression harness: loads the real chat.js, mocks DOM/fetch entirely.
// Run from AgentGuard-Final: node tests/chat_frontend.cjs
// No provider calls, credentials, browser, or product-file writes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(id = '') {
    this.id = id; this.value = ''; this.children = [];
    this.listeners = {}; this.textContent = ''; this.dataset = {};
  }
  addEventListener(name, callback) { this.listeners[name] = callback; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = [...nodes]; }
  focus() {}
  click() { return this.listeners.click?.(); }
  showModal() { this.open = true; }
  close() { this.open = false; this.listeners.close?.(); }
}

function setup() {
  const ids = new Map();
  const el = id => {
    if (!ids.has(id)) ids.set(id, new Element(id));
    return ids.get(id);
  };
  let resolveSend, resolveStop, resolveRename, sentPayload;
  const storage = new Map(), deletes = [];
  const response = value => ({ok: true, json: async () => value});
  const make = (id, state = 'completed', sequence = 2,
    turns = [{id: id + '-1', user: id, assistant: id, status: 'completed'}]) =>
    ({id, mode: 'deepseek', title: id, state, sequence, turns});
  const context = {
    console, AbortController, AbortSignal, TextDecoder, Date, Map,
    crypto: {randomUUID: () => 'request-test'},
    document: {
      getElementById: el, createElement: () => new Element(),
      querySelectorAll: () => [], documentElement: {scrollHeight: 100}
    },
    window: {scrollY: 0, scrollTo() {}, addEventListener() {}}, innerHeight: 100,
    localStorage: {setItem(key,value) {storage.set(key,value);}, removeItem(key) {storage.delete(key);}, getItem(key) { return storage.get(key)||null; }},
    navigator: {clipboard: {writeText: async () => {}}},
    setInterval() {}, setTimeout() {},
    fetch: async (route, options) => {
      if (route === '/api/chat/bootstrap' || route.startsWith('/api/chat/events'))
        return new Promise(() => {});
      if (route === '/api/chat/stop') return new Promise(resolve => { resolveStop = resolve; });
      if (route === '/api/chat/send') {sentPayload=JSON.parse(options.body);return new Promise(resolve => { resolveSend = resolve; });}
      if (route === '/api/chat/sessions/rename') return new Promise(resolve => { resolveRename = resolve; });
      if (route === '/api/chat/sessions/delete') {
        const payload = JSON.parse(options.body);
        deletes.push(payload);
        return response({deleted: true, id: payload.session_id});
      }
      if (route === '/api/chat/sessions/b') return response(make('b'));
      if (route === '/api/chat/sessions' || route.startsWith('/api/chat/sessions?')) return response({sessions: []});
      if (route.startsWith('/api/chat/images?')) return response({images: []});
      if (route.startsWith('/api/chat/files?')) return response({files: []});
      throw new Error('Unexpected mocked request: ' + route);
    }
  };
  const project = path.resolve(__dirname, '..');
  const source = fs.readFileSync(path.join(project, 'judge_ui/assets/chat.js'), 'utf8');
  const injected = source.replace(/\}\)\(\);\s*$/,
    'globalThis.test={send,select,render,setCurrent:value=>{current=value;enabled=true;token="synthetic";models=[{id:"deepseek",configured:true,images:true}];},getCurrent:()=>current};})();');
  assert.notEqual(injected, source, 'Harness closure injection must match chat.js');
  vm.runInNewContext(injected, context, {filename: 'chat.js'});
  return {el, make, response, storage, deletes, test: context.test,sent:()=>sentPayload,
    finishSend: value => { assert.ok(resolveSend); resolveSend(response(value)); },
    finishStop: value => { assert.ok(resolveStop); resolveStop(response(value)); },
    finishRename: value => { assert.ok(resolveRename); resolveRename(response(value)); }};
}

async function stopResponseCannotRegressTerminalState() {
  const {el, make, test, finishStop} = setup();
  test.setCurrent(make('a', 'running', 10));
  const pendingStop = el('stop-chat').listeners.click();
  // A newer terminal SSE snapshot arrives before the HTTP stop response.
  test.setCurrent(make('a', 'cancelled', 12));
  finishStop(make('a', 'stopping', 11));
  await pendingStop;
  assert.equal(test.getCurrent().state, 'cancelled', 'Stale stop response regressed terminal state');
  assert.equal(test.getCurrent().sequence, 12, 'Sequence must remain monotonic');
}

async function selectionDuringSendCannotMixConversations() {
  const {el, make, test, finishSend} = setup();
  test.setCurrent(make('a')); test.render(true);
  el('chat-input').value = 'new message';
  const pendingSend = test.send();
  // A history selection is attempted while the send acknowledgement is delayed.
  await test.select('b');
  finishSend(make('a', 'running', 3, [
    {id: 'a-1', user: 'a', assistant: 'a', status: 'completed'},
    {id: 'a-2', user: 'new message', assistant: '', status: 'running'}
  ]));
  await pendingSend;
  const displayed = el('messages').children.map(turn => turn.children[0].textContent);
  const current = test.getCurrent().id;
  // Either defer the selection (A stays selected), or honor it and suppress A's
  // stale acknowledgement (B stays selected). Neither may mix A and B turns.
  if (current === 'a') assert.ok(!displayed.includes('b'), 'B turns leaked into selected A conversation');
  else if (current === 'b') assert.deepEqual(displayed, ['b'], 'A turns leaked into selected B conversation');
  else assert.fail('Unexpected current session: ' + current);
}

async function emptySessionCannotSilentlyChangeModel() {
  const {el, make, test} = setup();
  test.setCurrent(make('empty', 'idle', 0, []));
  test.render(true);
  assert.equal(el('chat-model').textContent, 'DeepSeek');
  assert.equal(el('chat-model').listeners.change, undefined);
}

async function lateStopCannotChangeSelection() {
  const {el, make, test, finishStop} = setup();
  test.setCurrent(make('a', 'running', 10));
  const pendingStop = el('stop-chat').listeners.click();
  await test.select('b');
  finishStop(make('a', 'stopping', 11));
  await pendingStop;
  assert.equal(test.getCurrent().id, 'b');
}

async function sendAcknowledgementPreservesNewerDraft() {
  const {el,make,test,finishSend}=setup();
  test.setCurrent(make('a')); test.render(true);
  el('chat-input').value='message being sent';
  const sending=test.send();
  await Promise.resolve();
  el('chat-input').value='next thought'; el('chat-input').listeners.input();
  finishSend(make('a','running',3)); await sending;
  assert.equal(el('chat-input').value,'next thought');
}

async function draftsStayWithTheirConversation() {
  const {el,make,test,storage}=setup();
  test.setCurrent(make('a')); test.render(true);
  el('chat-input').value='draft for A'; el('chat-input').listeners.input();
  await test.select('b');
  assert.equal(el('chat-input').value,'');
  assert.equal(storage.get('agentguard-chat-draft:a'),'draft for A');
  el('chat-input').value='draft for B'; el('chat-input').listeners.input();
  await test.select('b');
  assert.equal(el('chat-input').value,'draft for B');
}

async function sameTextTypedAgainIsANewDraft() {
  const {el,make,test,storage,finishSend}=setup();
  test.setCurrent(make('a')); test.render(true);
  el('chat-input').value='continue'; el('chat-input').listeners.input();
  const sending=test.send(); await Promise.resolve();
  el('chat-input').value=''; el('chat-input').listeners.input();
  el('chat-input').value='continue'; el('chat-input').listeners.input();
  finishSend(make('a','running',3)); await sending;
  assert.equal(el('chat-input').value,'continue');
  assert.equal(storage.get('agentguard-chat-draft:a'),'continue');
}

async function lateRenameCannotChangeSelection() {
  const {el,make,test,finishRename}=setup();
  test.setCurrent(make('a')); test.render(true);
  el('rename-title').value='renamed A';
  const rename=el('rename-form').listeners.submit({preventDefault(){}});
  await test.select('b');
  finishRename({...make('a','completed',4),title:'renamed A'}); await rename;
  assert.equal(test.getCurrent().id,'b');
}

async function childToolsRequireExplicitRoundSelection() {
  for(const selected of [false,true]) {
    const h=setup();h.test.setCurrent(h.make('a'));h.test.render(true);
    h.el('file-mode').checked=selected;h.el('delegation-mode').checked=selected;
    h.el('child-write').checked=false;h.el('chat-input').value='review originals';
    const sending=h.test.send();await Promise.resolve();
    assert.equal(h.sent().delegation,selected?true:undefined);
    assert.equal(h.sent().child_write,selected?false:undefined);
    h.finishSend(h.make('a','running',3));await sending;
  }
}

async function thinkingChoiceIsBoundToSentTurn() {
  for(const thinking of [false,true]) {
    const h=setup();h.test.setCurrent(h.make('a'));h.test.render(true);
    h.el('chat-thinking').checked=thinking;h.el('chat-input').value='solve a problem';
    const sending=h.test.send();await Promise.resolve();
    assert.equal(h.sent().thinking,thinking);
    assert.equal(h.el('chat-thinking').disabled,true,'A submitted turn cannot change thinking mode mid-flight');
    h.finishSend({...h.make('a','running',3),turns:[{id:'r',user:'solve a problem',status:'running',thinking}]});await sending;
  }
  const h=setup();h.test.setCurrent({...h.make('q'),mode:'unsupported'});h.test.render(true);
  assert.equal(h.el('chat-thinking').disabled,true);h.el('chat-thinking').checked=true;h.el('chat-input').value='hello';
  await h.test.send();
  assert.equal(h.sent(), undefined);
  assert.equal(h.el('chat-model').textContent, '历史对话');
  assert.equal(h.el('send-chat').disabled, true);
  assert.equal(h.el('chat-input').readOnly, true);
  assert.match(h.el('setup-notice').textContent, /仅供查阅/);
  h.test.setCurrent(h.make('new'));h.test.render(true);
  assert.equal(h.el('chat-input').readOnly, false);
}

async function remoteApprovalLabelsAreLiteralAndFollowExactProposal() {
  const h=setup();const proposal={tool:'apply_project_changes',request_id:'remote-current',digest:'a'.repeat(64),
    remote_device_id:'device-a',remote_project_id:'project-a',remote_device_name:'<img src=x>',remote_project_name:'repo & text',
    diffs:[{path:'note.txt',diff:'-old\n+new'}]};
  h.test.setCurrent(h.make('a','awaiting_approval',3,[{id:'r',user:'change',assistant:'',status:'awaiting_approval',pending_tool:proposal}]));
  h.test.render(true);
  const flatten=node=>[String(node.textContent||''),...(node.children||[]).flatMap(flatten)];
  const text=flatten(h.el('messages')).join('\n');
  assert.ok(text.includes('允许这一次'));
  assert.ok(text.includes('拒绝并继续'));
  assert.ok(text.includes('仅限本次操作'));
  assert.ok(text.includes('设备：<img src=x> · 项目：repo & text'));
  assert.ok(text.includes('-old\n+new'));
  h.test.setCurrent(h.make('a','running',4,[{id:'r',user:'change',assistant:'',status:'running',
    remote_transfer:{name:'<literal>.png',received:256,total:512,state:'receiving'}}]));
  h.test.render();const transferring=flatten(h.el('messages')).join('\n');
  assert.ok(transferring.includes('文件接收中 · <literal>.png · 256 / 512 字节'));
}

async function archivedDeleteTargetsOnlyTheConfirmedConversation() {
  const {el, make, storage, deletes, test} = setup();
  test.setCurrent(make('a'));
  test.render(true);
  assert.equal(el('delete-chat').hidden, true);
  test.setCurrent({...make('a'), archived:true});
  test.render(true);
  assert.equal(el('delete-chat').hidden, false);
  storage.set('agentguard-chat-draft:a', 'private draft');
  storage.set('agentguard-chat-draft:b', 'other draft');
  el('delete-chat').click();
  assert.equal(el('delete-dialog').open, true);
  el('cancel-delete').click();
  await el('confirm-delete').click();
  assert.deepEqual(deletes, []);
  assert.equal(test.getCurrent().id, 'a');
  el('delete-chat').click();
  await el('confirm-delete').click();
  assert.deepEqual(deletes, [{session_id:'a', expected_sequence:2}]);
  assert.equal(test.getCurrent(), null);
  assert.equal(storage.has('agentguard-chat-draft:a'), false);
  assert.equal(storage.get('agentguard-chat-draft:b'), 'other draft');
}

(async () => {
  // A never-resolved bootstrap promise must not silently end the Node process.
  const timeout = setTimeout(() => { throw Error('Chat frontend regression stalled'); }, 10000);
  let failures = 0;
  for (const test of [archivedDeleteTargetsOnlyTheConfirmedConversation,remoteApprovalLabelsAreLiteralAndFollowExactProposal,stopResponseCannotRegressTerminalState, selectionDuringSendCannotMixConversations,
                     emptySessionCannotSilentlyChangeModel, lateStopCannotChangeSelection,
                     sendAcknowledgementPreservesNewerDraft,draftsStayWithTheirConversation,lateRenameCannotChangeSelection,
                     sameTextTypedAgainIsANewDraft,childToolsRequireExplicitRoundSelection,thinkingChoiceIsBoundToSentTurn]) {
    try { await test(); console.log('PASS', test.name); }
    catch (error) { failures++; console.error('FAIL', test.name + ':', error.message); }
  }
  clearTimeout(timeout);
  process.exitCode = failures ? 1 : 0;
})().catch(error => { console.error(error); process.exitCode = 1; });

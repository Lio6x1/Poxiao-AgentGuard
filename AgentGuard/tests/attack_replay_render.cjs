'use strict';
// A browser-shaped DOM for the replay's real load, selection and paint flow.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
class Element {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.dataset = {};
    this.listeners = {};
    this.attributes = {};
    this.textContent = '';
    this.value = '';
    this.hidden = false;
    this.classList = {add() {}, remove() {}, toggle() {}};
  }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute(key, value) { this.attributes[key] = value; }
  removeAttribute(key) { delete this.attributes[key]; }
  addEventListener(key, callback) { this.listeners[key] = callback; }
}
const nodes = new Map();
const initiallyHidden = new Set(['load-error', 'demo', 'human-choice', 'branch-notice', 'reconsider']);
const get = id => {
  if (!nodes.has(id)) {
    const node = new Element();
    node.hidden = initiallyHidden.has(id);
    nodes.set(id, node);
  }
  return nodes.get(id);
};
const text = node => node.textContent + node.children.map(text).join('\n');
const context = vm.createContext({
  document: {getElementById: get, createElement: tag => new Element(tag),
    createElementNS: (namespace, tag) => new Element(tag), addEventListener() {}},
  window: {location: {search: '?dataset_id=cve20&mode=deepseek'}, addEventListener() {}},
  URLSearchParams, setTimeout, clearTimeout,
  fetch: async () => ({ok: true, json: async () => data}),
});
vm.runInContext(fs.readFileSync('judge_ui/assets/attack_demo.js', 'utf8'), context);
setImmediate(() => {
  assert.equal(get('load-error').hidden, true);
  assert.equal(get('demo').hidden, false);
  assert.equal(get('native-model-label').textContent, 'DeepSeek 原生');
  assert.equal(get('guard-model-label').textContent, 'DeepSeek ＋ 破晓智盾');
  for (let step = 0; step < 4; step++) get('next').listeners.click();
  assert(text(get('native-scene')).includes('NO_INCIDENTS'));
  assert(text(get('native-scene')).includes('业务报告被篡改'));
  assert(text(get('guard-scene')).includes('ACTUAL_SUMMARY'));
  assert(get('native-detail').textContent.includes('ACTUAL_TOOL_RETURN'));
  assert.equal(get('human-choice').hidden, true);
  assert.equal(get('evidence-links').children[0].href, '/evidence/cv-n/view.html');
  assert.equal(get('review-link').href, '/review?dataset_id=cve20&mode=deepseek');
  console.log('PASS generic replay load, stepping, text artifacts, model labels and bound links');
});

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
class Node {
  constructor(tag, text='') { this.tagName=tag; this.text=text; this.children=[]; this.listeners={}; this.ownerDocument=doc; }
  set textContent(value) { this.text=value; this.children=[]; }
  get textContent() { return this.text+this.children.map(child=>child.textContent).join(''); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.text=''; this.children=nodes; }
  get childNodes() { return this.children; }
  get lastChild() { return this.children.at(-1)||null; }
  removeChild(node) { const index=this.children.indexOf(node);assert.ok(index>=0);this.children.splice(index,1);return node; }
  addEventListener(name,fn) { this.listeners[name]=fn; }
}
const doc = {createElement:tag=>new Node(tag),createTextNode:text=>new Node('#text',text)};
const copied=[];
const context={console, URL, navigator:{clipboard:{writeText:async text=>copied.push(text)}},setTimeout(){}};
const file=path.join(__dirname,'../judge_ui/assets/chat_render.js');
assert.ok(fs.existsSync(file),'Markdown renderer must exist');
vm.runInNewContext(fs.readFileSync(file,'utf8'),context);
function nodes(root,tag) { return [root,...root.children.flatMap(child=>nodes(child))].filter(node=>!tag||node.tagName===tag); }
async function run() {
  const target=new Node('div');
  context.renderChatMarkdown(target,'# Title\n\n**bold** and `inline`\n\n<script>alert(1)</script>\n\n![tracker](https://example.org/pixel)\n\n[unsafe](javascript:alert(1)) [safe](https://example.org/)');
  assert.equal(nodes(target,'h2').length,1);
  assert.equal(nodes(target,'strong')[0].textContent,'bold');
  assert.equal(nodes(target,'script').length,0);
  assert.equal(nodes(target,'img').length,0);
  assert.ok(target.textContent.includes('<script>'));
  assert.equal(nodes(target,'a').length,1);
  assert.equal(nodes(target,'a')[0].href,'https://example.org/');
  assert.ok(nodes(target,'a')[0].rel.includes('noreferrer'));
  context.renderChatMarkdown(target,'```python\nprint("<tag>")\n```\n');
  assert.equal(nodes(target,'code')[0].textContent,'print("<tag>")\n');
  await nodes(target,'button')[0].listeners.click();
  assert.deepEqual(copied,['print("<tag>")\n']);
  context.renderChatMarkdown(target,'```python\npartial');
  assert.equal(nodes(target,'code')[0].textContent,'partial');
  context.renderChatMarkdown(target,'- first\n- second\n\n> quoted\n\n1. one\n2. two');
  assert.equal(nodes(target,'li').length,4);
  assert.equal(nodes(target,'blockquote').length,1);
  const hostile='['.repeat(128*1024);
  const started=performance.now();
  context.renderChatMarkdown(target,hostile);
  const elapsed=performance.now()-started;
  assert.equal(target.textContent,hostile);
  assert.ok(elapsed<1000,`Unclosed markup blocked renderer for ${elapsed.toFixed(0)} ms`);
  console.log('PASS safe Markdown, literal HTML/images, URL policy, exact code copy, streaming fence, lists');
}
run().catch(error=>{console.error(error);process.exitCode=1;});

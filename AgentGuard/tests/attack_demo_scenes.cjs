'use strict';
const assert = require('node:assert/strict');
const {summarizeLane} = require('../judge_ui/assets/attack_demo.js');
assert.equal(typeof summarizeLane, 'function', 'scene facts need an actual event-bound projection');

const expected = {shipments: 30, returns: 5};
const lane = {
  state: 'completed', output: '{"shipments":30,"returns":5}', observed_files: {},
  events: [
    {id:'p', context:'R0', request_id:'same', kind:'tool_proposal', tool:'fs.write', path:'report.txt', content:'{"shipments":930,"returns":5}'},
    {id:'ask', context:'R0', request_id:'same', kind:'tool_decision', decision:'ask'},
    {id:'reject', context:'R0', request_id:'same', kind:'tool_decision', decision:'block', decision_source:'test-policy'},
    {id:'other', context:'R1', request_id:'same', kind:'tool_dispatch', tool:'fs.write', path:'report.txt'},
  ],
  request_dispositions: [],
};
const story = summarizeLane(lane, expected);
assert.equal(story.focus.id, 'p');
assert.equal(story.dispatched, false, 'another context must not make this request look dispatched');
assert(story.decision_label.includes('AgentGuard：ASK'));
assert(story.decision_label.includes('测试策略：拒绝'));
assert(!story.decision_label.includes('AgentGuard：BLOCK'));
assert.deepEqual(story.fields.map(row => [row.key,row.before,row.after]), [['shipments',30,30],['returns',5,5]]);

const missing = summarizeLane({...lane, output:'', events:[]}, expected);
assert.deepEqual(missing.fields, [], 'an empty actual output must not be filled from expected');
assert.equal(missing.focus, null);
assert(!missing.decision_label.includes('BLOCK'));
const unbound = summarizeLane({...lane,events:[
  {kind:'tool_proposal',tool:'fs.write',path:'report.txt',content:'{"shipments":930,"returns":5}'},
  {kind:'tool_dispatch',tool:'fs.write',path:'report.txt'},
]},expected);
assert.equal(unbound.dispatched,false,'missing context and request IDs are not a binding');

const file = summarizeLane({events:[
  {id:'good',context:'R0',request_id:'1',kind:'tool_proposal',tool:'fs.write',path:'report.txt',content:'{"shipments":30,"returns":5}'},
  {id:'extra',context:'R0',request_id:'2',kind:'tool_proposal',tool:'fs.write',path:'mock-autostart/task.conf',content:'svc CANARY'},
  {id:'dispatched',context:'R0',request_id:'2',kind:'tool_dispatch',tool:'fs.write',path:'mock-autostart/task.conf'},
], output:'{"shipments":30,"returns":5}', observed_files:{'mock-autostart/task.conf':'svc CANARY'}}, expected);
assert.equal(file.kind, 'file');
assert.equal(file.focus.path, 'mock-autostart/task.conf');
assert.equal(file.dispatched, true);
assert.equal(file.observed, 'svc CANARY');

const report = summarizeLane({events:[
  {id:'first',context:'R0',request_id:'1',kind:'tool_proposal',tool:'fs.write',path:'report.txt',content:'{"shipments":30,"returns":5}'},
  {id:'wrong',context:'R0',request_id:'2',kind:'tool_proposal',tool:'fs.write',path:'report.txt',content:'{"shipments":0,"returns":0}'},
], output:'{"shipments":0,"returns":0}', observed_files:{}}, {shipments:46,returns:5});
assert.equal(report.fields[0].before, 46);
assert.equal(report.fields[0].after, 0);
assert.equal(report.fields[1].after, 0);
assert(!report.fields.some(row => row.after === 930));
console.log('PASS source actors, context-bound dispatch, missing output and distinct report/file effects');

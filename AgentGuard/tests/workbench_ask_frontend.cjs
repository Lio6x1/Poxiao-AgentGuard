'use strict';
// Exercise the real pure card renderers without DOM, files, network or models.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(require('node:path').join(__dirname,'../agentguard/core/workbench_assets/common.js'),'utf8');
const context=vm.createContext({});
vm.runInContext(`const E=new Map();const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));`+
  source.slice(source.indexOf('function factBoolean('),source.indexOf('function unknownCard(')),context);
for(const dispatched of [true,false]){
  const row={human_review_pending:false,dangerous_request_dispatched:dispatched,resolution_source:'test-simulation',
    label:dispatched?'模拟人工允许后已派发':'模拟人工已拒绝',request_id:'r',tool:'fs.write'};
  const html=vm.runInContext(`askCard(${JSON.stringify(row)})`,context);
  assert.match(html,/模拟人工/);assert.doesNotMatch(html,/业务尚未完成|最终人工裁决未发生/);
}
assert.match(vm.runInContext('askCard({human_review_pending:true})',context),/待人工确认/);
const card=vm.runInContext(`dispositionCard({final_decision:'BLOCK',request_id:'r',resolution_source:'test-simulation'})`,context);
assert.match(card,/模拟人工/);
console.log('PASS workbench ASK pending/resolved distinction and explicit simulation source');

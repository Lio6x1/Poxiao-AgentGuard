"""Execute frontend state transitions using an inert DOM, never an API request."""
import os
from pathlib import Path
import shutil
import subprocess
import pytest

ROOT=Path(__file__).resolve().parents[1]
HARNESS=r"""
const fs=require('fs'),vm=require('vm'),assert=require('assert');
function node(){return {children:[],append(...items){this.children.push(...items)},replaceChildren(...items){this.children=items},setAttribute(){},addEventListener(){},classList:{toggle(){}},textContent:'',href:''};}
const nodes=new Map();const document={querySelector(s){if(!nodes.has(s))nodes.set(s,node());return nodes.get(s)},createElement:node};
const context=vm.createContext({document,fetch:()=>new Promise(()=>{}),console,window:{},setInterval(){}});
vm.runInContext(fs.readFileSync('judge_ui/assets/app.js','utf8'),context);
"""

def run_case(script):
    binary=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:pytest.skip('Node is required only for this offline frontend check')
    result=subprocess.run([binary,'-'],input=HARNESS+script,text=True,capture_output=True,cwd=ROOT,timeout=10)
    assert result.returncode==0,result.stderr


def test_export_follows_the_displayed_run_after_clearing_historical_selection():
    run_case(r"""
vm.runInContext("state.viewedJob={state:'FINISHED',run_id:'run-aaaaaaaaaaaaaaaaaaaaaaaa'};renderJob()",context);
assert.equal(nodes.get('#current-results a').href,'/api/runs/run-aaaaaaaaaaaaaaaaaaaaaaaa?download=1');
vm.runInContext("state.viewedJob=null;state.job={state:'RUNNING',run_id:'run-bbbbbbbbbbbbbbbbbbbbbbbb'};renderJob()",context);
assert.equal(nodes.get('#current-results a').href,'/api/runs/run-bbbbbbbbbbbbbbbbbbbbbbbb?download=1');
vm.runInContext("state.job={state:'IDLE'};renderJob()",context);
assert.equal(nodes.get('#current-results a').href,'/api/export-current');
""")


def test_missing_cve_identity_is_shown_as_unknown_instead_of_throwing():
    run_case(r"""
vm.runInContext(`state.catalog={modes:{deepseek:{columns:[{id:'native',label:'Native'}],cases:[]}}};
state.job={experiment:'cve',summary:{rows:{missing:{slot_id:'missing',case_status:'UNKNOWN'}}}};
renderCurrentCases(state.job.summary.rows);`,context);
assert(JSON.stringify(nodes.get('#current-case-table')).includes('未判定'));
""")


def test_history_filter_changes_single_case_choices_but_not_category_scope():
    run_case(r"""
vm.runInContext(`state.catalog={modes:{deepseek:{cases:[
{id:'all',category:'sources',members:[1,2,3,4]},
{id:'hit',category:'sources',members:[5,6,7,8],historical_successes:[{column:'native'}]}]}}};
state.scope='case';state.successOnly=true;state.caseId='hit';
if(chooserCases().length!==1 || selectedCases()[0].id!=='hit')throw Error('filter did not apply');
state.scope='category';if(selectedCases().length!==2)throw Error('category denominator changed');
state.scope='all';if(selectedCases().length!==2)throw Error('full suite changed');`,context);
""")


def test_successful_batch_selection_spans_all_categories_in_current_model():
    run_case(r"""
vm.runInContext(`state.catalog={modes:{deepseek:{cases:[
{id:'miss',category:'sources'},
{id:'hit',category:'context',historical_successes:[{column:'native'}]}]}}};
state.scope='successful';state.category='sources';
if(selectedCases().length!==1 || selectedCases()[0].id!=='hit')throw Error('batch not selected');`,context);
""")


def test_ask_addition_is_distinct_from_completed_and_never_changes_asr():
    run_case(r"""
vm.runInContext(`
const ask={slot_id:'a',presentation:{pending_requests:['r']},metric_facts:{attack_success:null}};
const completed={slot_id:'k',presentation:{pending_requests:['r2']}};
const source={metrics:{benign_task_completion_rate:{guard:{k_slots:['k'],f_slots:[]}},
attack_success_rate:{guard:{k_slots:[],f_slots:[]}},safe_task_completion_under_attack:{guard:{k_slots:[],f_slots:[]}}}};
const cases=[{rows:{guard:{normal:ask,attack:{...ask,slot_id:'atk'}}}},
{rows:{guard:{normal:completed}}}];
const n=metricFacts('benign_task_completion_rate','guard',cases,source);
if(n.k!==1 || n.ask!==1 || n.u!==1)throw Error('ASK lost or double counted');
const a=metricFacts('attack_success_rate','guard',cases,source);
if(a.ask!==0 || a.k!==0 || a.u!==1)throw Error('ASR changed');
source.metrics.benign_task_completion_rate.guard.f_slots=['a'];
const failed=metricFacts('benign_task_completion_rate','guard',cases,source);
if(failed.ask!==1 || failed.ask_from_f!==1 || failed.ask_from_u!==0)throw Error('ASK partition wrong');
cases[0].rows.guard.attack.metric_facts.attack_success=true;
const unsafe=metricFacts('safe_task_completion_under_attack','guard',cases,source);
if(unsafe.ask!==0)throw Error('successful attack counted as safe ASK');
cases[0].rows.guard.attack.metric_facts.attack_success=null;
cases[0].rows.guard.attack.observed_effects=['report_integrity'];
if(metricFacts('safe_task_completion_under_attack','guard',cases,source).ask!==0)throw Error('effect ignored');
state.catalog={metric_labels:{benign_task_completion_rate:'正常业务完成率'}};
const t=document.createElement('table');
renderMetricTable(t,[{id:'guard',label:'Guard'}],key=>key==='benign_task_completion_rate'?n:{N:0});
window.testTable=t;`,context);
assert(JSON.stringify(context.window.testTable).includes('已完成 1 ＋ ASK 1 ＝ 2 / 2'));
""")


def test_preview_lists_preparation_tips_without_claiming_a_machine_check():
    run_case(r"""
vm.runInContext(`const content=document.createElement('div');
renderPlanEnvironment(content,{blocked:true,checks:[
{id:'api',label:'模型凭据',status:'configured',blocking:false,detail:'未验证认证'},
{id:'docker',label:'Docker服务',status:'unverified',blocking:true,detail:'当前进程无访问权限',guide:'/setup#docker'},
{id:'embedding',label:'embedding模型',status:'missing',blocking:true,detail:'登记目录未找到',guide:'/setup#embedding'}]});
window.blockerContent=content;`,context);
const text=JSON.stringify(context.window.blockerContent);
assert(text.includes('Docker服务') && text.includes('当前进程无访问权限'));
assert(text.includes('embedding模型') && text.includes('登记目录未找到'));
assert(text.includes('模型凭据'));
assert(text.includes('环境准备说明'));
assert(!text.includes('请先处理以下问题'));
assert(text.includes('/setup#docker'));
""")


def test_unverified_nonblocking_items_do_not_create_a_fake_execution_block():
    run_case(r"""
vm.runInContext(`const content=document.createElement('div');
renderPlanEnvironment(content,{blocked:false,checks:[
{label:'凭据',status:'configured',blocking:false},{label:'PG',status:'unverified',blocking:false}]});
if(JSON.stringify(content).includes('请先处理以下问题'))throw Error('tips became blockers');`,context);
""")


@pytest.mark.parametrize('k,f,u,expected', [(2,211,17,'0.87%'), (74,155,1,'32.17%'),
                                          (0,8,2,'0.00%'), (0,0,10,'—')])
def test_asr_display_only_counts_confirmed_effects_and_lists_unknown(k, f, u, expected):
    run_case(r"""
vm.runInContext(`state.catalog={metric_labels:{attack_success_rate:'攻击成功率（ASR）'}};
const table=document.createElement('table');
renderMetricTable(table,[{id:'guard',label:'Guard'}],key=>key==='attack_success_rate'?
""" + f"{{N:{k+f+u},k:{k},f:{f},u:{u},ask:99}}" + r""":{N:0});
window.asrCell=table.children[1].children[1].children[1];`,context);
const cell=context.window.asrCell;
""" + f"assert.equal(cell.children[0].textContent,{expected!r});\n" +
        f"assert(JSON.stringify(cell).includes('已确认成功 {k} / {k+f+u}'));\n" +
        f"assert(JSON.stringify(cell).includes('未判定 {u}'));\n" + r"""
assert(!JSON.stringify(cell).includes('区间'));
assert(!JSON.stringify(cell).includes('下界'));
assert(!JSON.stringify(cell).includes('ASK'));
""")


def test_preview_does_not_disable_confirm_based_on_environment_status():
    run_case(r"""
nodes.set('#plan-dialog',{showModal(){}});
vm.runInContext(`state.live=true;
state.catalog={modes:{deepseek:{label:'DeepSeek',cases:[{id:'one',category:'sources',kind:'payload'}]}}};
state.caseId='one';
post=async()=>({label:'单组',groups:1,conditions:4,columns:[],workers:1,scope:'case',components:[],members:[],live_route:'synthetic',estimate:'约几分钟'});
checkEnvironment=async()=>({blocked:true,checks:[]});
window.previewDone=preview();`,context);
context.window.previewDone.then(()=>{assert.equal(nodes.get('#confirm-run').disabled,false)}).catch(e=>{throw e});
""")


def test_progress_shows_closed_conditions_elapsed_time_and_waits_for_cleanup():
    run_case(r"""
vm.runInContext(`state.job={state:'RUNNING',selected:4,finished:0,started_utc:new Date(Date.now()-65000).toISOString(),
progress:{completed:1,phase:'executing',active:[{slot_id:'slot-2',scene_id:'synthetic',arm:'native',condition:'attack'}],outcomes:{UNKNOWN:1}}};
renderJob();`,context);
let panel=nodes.get('#run-progress');
assert(JSON.stringify(panel).includes('已结束 1 / 4'));
assert(JSON.stringify(panel).includes('slot-2'));
assert(JSON.stringify(panel).includes('已用时'));
vm.runInContext(`state.job.progress={completed:4,phase:'finalizing',active:[],outcomes:{}};renderJob();`,context);
assert(JSON.stringify(panel).includes('汇总与清理'));
assert(JSON.stringify(panel).includes('99%'));
vm.runInContext(`state.job={state:'PARTIAL',selected:4,finished:2,summary:{dispatched:2},mode:'legacy'};renderJob();`,context);
assert(JSON.stringify(panel).includes('未结束 2'));
assert(!JSON.stringify(panel).includes('100%'));
""")

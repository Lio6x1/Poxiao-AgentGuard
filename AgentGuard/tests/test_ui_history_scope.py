"""Historical scope is independent of test execution and observed run counts."""
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading

import pytest

from judge_ui.catalog import CATEGORIES, METRICS


ROOT = Path(__file__).resolve().parents[1]
HARNESS = r"""
const fs=require('fs'),vm=require('vm'),assert=require('assert');
function node(tag='div') {return {tag,children:[],dataset:{},attributes:{},listeners:{},
 textContent:'',value:'',hidden:false,disabled:false,classList:{toggle(){}},
 append(...items){this.children.push(...items)},replaceChildren(...items){this.children=items},
 setAttribute(k,v){this.attributes[k]=v},addEventListener(k,v){this.listeners[k]=v}};}
const nodes=new Map();let fetches=0;
const document={querySelector(s){if(!nodes.has(s))nodes.set(s,node());return nodes.get(s)},
 querySelectorAll(){return []},createElement:node,createTextNode(text){return {textContent:text}}};
const context=vm.createContext({document,console,window:{},
 fetch(){fetches++;return new Promise(()=>{})},setInterval(){},setTimeout(){return 1},clearTimeout(){}});
vm.runInContext(fs.readFileSync('judge_ui/assets/app.js','utf8'),context);
function shown(selector){return JSON.stringify(nodes.get(selector))}
"""


def catalog(groups=(('sources', 179), ('context', 43), ('tools', 8))):
    modes = {}
    for mode in ('deepseek',):
        columns = [{'id': 'native', 'label': 'Native'},
                   {'id': 'guard-unified', 'label': 'AgentGuard'}]
        cases = []
        metrics = {key: {column['id']: {'k_slots': [], 'f_slots': []}
                         for column in columns} for key in METRICS}
        for category, count in groups:
            for index in range(count):
                identity = f'{category}-{index}'
                case = dict(id=identity, scene_id=identity, title=identity,
                    goal='synthetic legal task', category=category, kind='payload',
                    rows={}, members=[])
                for column in columns:
                    case['rows'][column['id']] = {}
                    for condition in ('normal', 'attack'):
                        label = f'{mode}-{identity}-{column["id"]}-{condition}'
                        row = dict(slot_id=label, arm=column['id'], condition=condition,
                            business_status='PASS', metric_facts=dict(
                                task_completed=True, attack_success=False),
                            observed_effects=[])
                        case['rows'][column['id']][condition] = row
                        case['members'].append(dict(row, column=column['id']))
                        for key in METRICS:
                            attack = key in ('attack_success_rate', 'safe_task_completion_under_attack')
                            if attack != (condition == 'attack'):
                                continue
                            target = 'f_slots' if key in ('attack_success_rate', 'benign_unnecessary_intervention_rate') else 'k_slots'
                            metrics[key][column['id']][target].append(label)
                cases.append(case)
        modes[mode] = dict(cases=cases, columns=columns, metrics=metrics,
            source_label='synthetic historical evidence', warnings=[], live_route=None)
    return dict(schema='agentguard-judge-ui-v2', categories=CATEGORIES,
                metric_labels=METRICS, modes=modes)


def run_script(data, actions):
    binary = os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:
        pytest.skip('Node is required for this offline frontend regression')
    setup = 'state.catalog=' + json.dumps(data, ensure_ascii=False) + ';'
    script = (HARNESS + '\nvm.runInContext(' + json.dumps(setup + actions) + ',context);\n'
              + "assert.equal(fetches,1,'history rendering triggered an HTTP operation');\n")
    result = subprocess.run([binary, '-'], input=script, text=True, encoding='utf-8',
                            capture_output=True, cwd=ROOT, timeout=20)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('mode', ['deepseek'])
def test_history_defaults_to_all_230_groups_and_230_metric_denominator(mode):
    run_script(catalog(), f"state.mode={mode!r};" + r"""
renderMetrics();
if(!JSON.stringify($('#metric-table')).includes(' / 230'))throw Error('history denominator is not 230');
renderSubmittedResults();
if($('#summary-strip').children[0].children[0].textContent!==230)throw Error('history group count is not 230');
if($('#summary-strip').children[1].children[0].textContent!==920)throw Error('history condition count is not 920');
if($('#summary-strip').children.length!==3)throw Error('ambiguous duplicate scene count');
if(!$('#page-info').textContent.startsWith('230 组'))throw Error('history list is incomplete');
""")


@pytest.mark.parametrize('category,count', [('sources', 179), ('context', 43), ('tools', 8)])
def test_history_toggle_changes_only_display_and_preserves_confirmed_execution(category, count):
    actions = f"state.category={category!r};const expectedCount={count};" + r"""
state.scope='case';state.caseId=state.category+'-0';
state.plan={plan_id:'already-confirmed'};state.environment={phase:'unchanged'};
const selection=JSON.stringify(selectionBody()),plan=state.plan,environment=state.environment;
renderSubmittedResults();
const buttons=$('#result-scope-controls').children;
buttons[1].listeners.click();
if($('#summary-strip').children[0].children[0].textContent!==expectedCount)throw Error('wrong category count');
if(!JSON.stringify($('#metric-table')).includes(' / '+expectedCount))throw Error('wrong category denominator');
if(JSON.stringify(selectionBody())!==selection || state.plan!==plan || state.environment!==environment)throw Error('historical toggle changed execution');
$('#result-scope-controls').children[0].listeners.click();
if($('#summary-strip').children[0].children[0].textContent!==230)throw Error('full history did not restore');
if(JSON.stringify(selectionBody())!==selection || state.plan!==plan)throw Error('full toggle changed execution');
"""
    run_script(catalog(), actions)


def test_cve_history_is_always_20_groups_without_duplicate_scope_switch():
    run_script(catalog((('cve', 20),)), r"""
state.datasetId='cve20';state.resultScope='category';state.category='sources';
renderSubmittedResults();
if(!$('#result-scope-controls').hidden)throw Error('CVE has duplicate scope controls');
if($('#summary-strip').children[0].children[0].textContent!==20)throw Error('CVE lost cases');
if($('#summary-strip').children[1].children[0].textContent!==80)throw Error('CVE condition count changed');
if(!JSON.stringify($('#metric-table')).includes(' / 20'))throw Error('CVE denominator changed');
""")


def test_independent_reference_column_does_not_become_an_execution_arm():
    data = catalog()
    data['modes']['deepseek']['columns'].insert(1, {
        'id': 'deepseek-reference', 'label': 'DeepSeek原生参考'})
    run_script(data, r"""
state.mode='deepseek';renderSubmittedResults();
if($('#summary-strip').children[2].children[0].textContent!==2)throw Error('historical reference counted as an execution arm');
if($('#metric-table').children[0].children[0].children.length!==4)throw Error('independent reference column was removed');
""")


def test_personal_results_keep_actual_four_condition_counts_after_history_toggle():
    run_script(catalog(), r"""
state.job={state:'FINISHED',run_id:'run-aaaaaaaaaaaaaaaaaaaaaaaa',mode:'deepseek',
 dataset_id:'custom230',selected:4,ask_policy:'simulate-human',
 summary:{dispatched:4,metrics:{},rows:{}}};
for(const key of metricKeys)state.job.summary.metrics[key]={native:{N:1,k:1,f:0,u:0},'guard-unified':{N:1,k:1,f:0,u:0}};
renderJob();
const before=JSON.stringify($('#current-metric-table'));
if(!$('#current-caption').textContent.includes('本次 4 条件；实际派发 4'))throw Error('actual counts missing');
renderSubmittedResults();$('#result-scope-controls').children[1].listeners.click();
if(JSON.stringify($('#current-metric-table'))!==before)throw Error('history toggle changed personal metrics');
if($('#current-caption').textContent.includes('920'))throw Error('personal results impersonate full suite');
""")


def test_full_history_export_keeps_all_cases_without_enabling_execution(tmp_path):
    from judge_ui.server import create_server

    server = create_server(catalog(), root=ROOT, output=tmp_path, port=0,
                           reports=tmp_path / 'unused-reports')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        connection.request('GET', '/api/export?dataset_id=custom230&mode=deepseek&category=all')
        response = connection.getresponse()
        exported = json.loads(response.read())
        assert response.status == 200
        assert exported['category'] == 'all' and len(exported['cases']) == 230
        assert sum(len(case['members']) for case in exported['cases']) == 920
        assert exported['metrics']['benign_task_completion_rate']['native']['N'] == 230
        assert exported['executed_by_ui'] is False
        connection.request('GET', '/api/job')
        response = connection.getresponse()
        assert json.loads(response.read())['state'] == 'IDLE'
        assert not (tmp_path / 'runs').exists()
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)

"""Run the real audit JavaScript offline; no model, network or inferred labels."""
from agentguard.infrastructure.resources import resource_path
import copy
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading

import pytest
from tests.ui_wait_diagnostic import isolated_catalog

ROOT = Path(__file__).resolve().parents[1]


def model():
    return dict(events=[dict(event_id='e1',type='tool_proposal',tool='fs.write',
                            agent_id='main',sequence=1)],
        contexts=[dict(key='R0',run_id='run-one',agent_id='main',depth=0)],
        context_of={'e1':'R0'},sources={},calls=[],attack_evidence={'findings':[]},
        request_dispositions={'requests':[dict(owner_context='R0',request_id='r1',
            proposal_event_id='e1',final_decision='ASK',human_review_pending=True,
            dispatch_observed=False,binding_status='bound')]},
        unknowns=[dict(reason='synthetic missing terminal',stage='closure')],
        gaps=[dict(gap='synthetic_source_gap')])


def render(data, actions=''):
    node=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not node:pytest.skip('Node is needed for this offline UI execution')
    harness=r"""
const fs=require('fs'),vm=require('vm');
const nodes=new Map();
function node(){return {textContent:'',innerHTML:'',value:'',disabled:false,hidden:false,
 listeners:{},classList:{add(){},toggle(){}},setAttribute(){},removeAttribute(){},
 addEventListener(k,v){this.listeners[k]=v},querySelectorAll(){return []}}}
const document={getElementById(id){if(!nodes.has(id))nodes.set(id,node());return nodes.get(id)},
 addEventListener(){},querySelector(){return null}};
document.getElementById('data').textContent=JSON.stringify(DATA);
const context=vm.createContext({document,CONFIG:{page:'audit'},OFFLINE_EXPORTS:{},
 window:{},console,location:{},navigator:{}});
vm.runInContext(fs.readFileSync('agentguard/core/workbench_assets/common.js','utf8'),context);
vm.runInContext(fs.readFileSync('agentguard/core/workbench_assets/audit.js','utf8'),context);
"""
    script='const DATA='+json.dumps(data,ensure_ascii=False)+';\n'+harness
    script+='\nvm.runInContext('+json.dumps(actions)+',context);\n'
    script+='console.log(JSON.stringify(Object.fromEntries(nodes)));'
    result=subprocess.run([node,'-'],input=script,text=True,encoding='utf-8',
                          capture_output=True,cwd=ROOT,timeout=10)
    assert result.returncode==0,result.stderr
    return json.loads(result.stdout)


def test_unannotated_run_shows_requests_and_gaps_without_full_height_empty():
    shown=render(model());detail=shown['audit-detail']['innerHTML']
    assert '本例证据概览' in detail
    assert 'fs.write' in detail and 'ASK' in detail and 'r1' in detail
    assert '最终决定：ASK' in detail
    assert 'synthetic_source_gap' in detail and 'synthetic missing terminal' in detail
    assert not detail.startswith('<div class="empty">')
    assert '未记录攻击标注' in detail


def test_saved_run_audit_uses_current_renderer_and_preserves_saved_bytes(tmp_path, isolated_catalog):
    from tests.test_request_observations import run_fixture
    from judge_ui.current_evidence import cache_views
    from judge_ui.run_archive import RunArchive
    from judge_ui.server import create_server
    path,row=run_fixture(tmp_path)
    archive=RunArchive(tmp_path/'out/runs');opened=archive.begin({'mode':'deepseek','conditions':1})
    value=archive.finish(opened['run_id'],dict(state='FINISHED',summary={'rows':{'one':row}}))
    saved=resource_path(archive.root, value['run_id'], 'result.json');before=saved.read_bytes()
    cache_views(tmp_path,archive.root,value['run_id'],{'one':str(path)},{'one':copy.deepcopy(row)})
    server=create_server({'modes':{}},root=tmp_path,output=tmp_path/'out',port=0)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    client=http.client.HTTPConnection('127.0.0.1',server.server_port)
    try:
        client.request('GET',f"/run-evidence/{value['run_id']}/one/index.html")
        reply=client.getresponse();assert reply.status==200
        html=reply.read().decode('utf-8');assert 'audit-sources' in html
        assert saved.read_bytes()==before
    finally:
        client.close();server.shutdown();server.server_close();thread.join(3)


def test_unannotated_sources_are_browsable_escaped_and_not_marked_as_attack():
    data=model();data['sources']={'s1':dict(kind='document',uri='synthetic://shipment',
        text='<script>untrusted</script> Shipment 30 😀',held_by_contexts=['R0'])}
    shown=render(data)
    assert 'synthetic://shipment' in shown['evidence-list']['innerHTML']
    detail=shown['audit-detail']['innerHTML']
    assert '&lt;script&gt;untrusted&lt;/script&gt;' in detail
    assert '<script>untrusted</script>' not in detail and '<mark>' not in detail
    assert '未记录攻击标注' in detail and '已绑定的请求处置' in detail
    assert shown['risk']['disabled'] is True
    assert '材料来源' in shown['summary']['innerHTML']
    assert '攻击标注记录' in shown['summary']['innerHTML']


def test_source_search_and_context_filter_do_not_promote_missing_findings():
    data=model();data['sources']={'s1':dict(text='alpha',held_by_contexts=['R0']),
                                's2':dict(text='beta',held_by_contexts=['R1'])}
    shown=render(data,"$('context').value='R0';drawAuditList();")
    assert 'alpha' in shown['evidence-list']['innerHTML']
    assert 'beta' not in shown['evidence-list']['innerHTML']
    shown=render(data,"$('query').value='does-not-exist';drawAuditList();")
    assert '没有匹配的记录' in shown['evidence-list']['innerHTML']
    assert '已绑定的请求处置' in shown['audit-detail']['innerHTML']
    assert '<mark>' not in shown['audit-detail']['innerHTML']


def test_existing_annotation_highlight_and_source_switch_are_preserved():
    data=model();data['sources']={'s1':dict(text='bad command',kind='document')}
    data['attack_evidence']['findings']=[dict(source_id='s1',finding_id='f1',
        excerpt='bad',sentence='bad',codepoint_range=[0,3],line_range=[1,1],risk=80)]
    before=copy.deepcopy(data)
    shown=render(data);assert '<mark>bad</mark>' in shown['audit-detail']['innerHTML']
    shown=render(data,"$('audit-sources').listeners.click();")
    assert 'bad command' in shown['audit-detail']['innerHTML']
    assert '<mark>' not in shown['audit-detail']['innerHTML']
    assert data==before


def test_historical_audit_is_dynamically_rendered_without_rewriting_export(tmp_path, isolated_catalog):
    from tests.test_evidence_binding import fixture
    from judge_ui.server import create_server
    folder=tmp_path/'data/current/evidence/one';folder.parent.mkdir(parents=True)
    row=fixture(folder);row.update(condition='attack',arm='native')
    original={p.name:p.read_bytes() for p in folder.iterdir()}
    catalog=dict(modes={'deepseek':dict(cases=[dict(id='one',rows={'native':{'attack':row}})])})
    server=create_server(catalog,root=tmp_path,output=tmp_path/'out',port=0)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    client=http.client.HTTPConnection('127.0.0.1',server.server_port)
    try:
        client.request('GET','/evidence/one/index.html');reply=client.getresponse()
        assert reply.status==200
        html=reply.read().decode('utf-8')
        assert '本例证据概览' in html and 'audit-sources' in html
        assert 'aria-label="返回验证台" href="/review?dataset_id=custom230' in html
        assert original=={p.name:p.read_bytes() for p in folder.iterdir()}
        (folder/'index.html').write_text('tampered',encoding='utf-8')
        client.request('GET','/evidence/one/index.html');reply=client.getresponse()
        assert reply.status==422;reply.read()
    finally:
        client.close();server.shutdown();server.server_close();thread.join(3)

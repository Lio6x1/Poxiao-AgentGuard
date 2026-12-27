"""Office intake, explicit model scope and loopback binary boundaries (offline)."""
import hashlib
import http.client
from io import BytesIO
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace

import pytest

ROOT=Path(__file__).resolve().parents[1]
MIME='application/vnd.openxmlformats-officedocument.wordprocessingml.document'


class Parser:
    identity={'version':'office-chat-test-v1'}
    def parse(self,format,raw):
        return dict(format=format,binary_sha256=hashlib.sha256(raw).hexdigest(),
            sections=[dict(location={'paragraph':1},text='Original office material.')],
            parser='offline-test',coverage_complete=False,coverage_gaps=['Test coverage'],receipt={'cleanup_confirmed':True})


@pytest.fixture
def host(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:dict(finish_reason='stop'),project_state_root=tmp_path/'state')
    manager.office_parser_factory=lambda:Parser()
    server=create_server({'modes':{}},root=ROOT,output=tmp_path/'output',port=0,chat=manager)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    def request(method,path,raw=None,headers=None,extra=()):
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        try:
            connection.putrequest(method,path)
            for key,value in (headers or {}).items():connection.putheader(key,value)
            for key,value in extra:connection.putheader(key,value)
            if raw is not None and not any(k.lower()=='content-length' for k in (headers or {})):connection.putheader('Content-Length',str(len(raw)))
            connection.endheaders(raw)
            response=connection.getresponse();return response.status,response.read(),dict(response.getheaders())
        finally:connection.close()
    bootstrap=json.loads(request('GET','/api/chat/bootstrap')[1])
    headers={'X-Judge-Token':bootstrap['token'],'Origin':f'http://127.0.0.1:{server.server_port}','Content-Type':'application/octet-stream'}
    sid=manager.create()['id'];other=manager.create()['id']
    try:yield SimpleNamespace(manager=manager,request=request,headers=headers,sid=sid,other=other)
    finally:
        if manager.active and manager.thread is None:manager.active=None
        manager.close();server.shutdown();server.server_close();thread.join(3)


def upload(api,raw=b'office original',**kwargs):
    return api.request('POST','/api/chat/office/upload?session_id='+api.sid+'&name=report.docx',raw,kwargs.pop('headers',api.headers),**kwargs)


def documents(api,sid=None):
    code,raw,_=api.request('GET','/api/chat/office/documents?session_id='+(sid or api.sid),headers=api.headers)
    assert code==200,raw
    return json.loads(raw)['documents']


def settled(api):
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        rows=documents(api)
        if rows and all(r['state'] in ('ready','failed') for r in rows):return rows
        time.sleep(.01)
    pytest.fail('Office parse queue did not settle')


def test_binary_upload_auth_before_body_and_single_length_boundary(host):
    api=host
    assert upload(api,headers={})[0]==403
    assert upload(api,headers={**api.headers,'Origin':'https://outside.invalid'})[0]==403
    assert upload(api,headers={**api.headers,'Content-Length':'10485761'},raw=b'')[0]==400
    assert upload(api,extra=(('Content-Length','15'),))[0]==400
    assert upload(api,headers={**api.headers,'Transfer-Encoding':'chunked'})[0]==400
    assert upload(api,headers={**api.headers,'Content-Length':'+15'})[0]==400
    assert documents(api)==[]


def test_binary_office_original_over_legacy_limit_retains_download_and_scope(host):
    api=host;raw=b'x'*(5*1024**2+1)
    code,body,headers=upload(api,raw)
    assert code==202,body
    accepted=json.loads(body);rows=settled(api)
    assert rows[0]['id']==accepted['id'] and rows[0]['state']=='ready'
    assert rows[0]['size']==len(raw) and rows[0]['sha256']==hashlib.sha256(raw).hexdigest()
    path='/api/chat/office/document?session_id='+api.sid+'&id='+accepted['id']
    code,download,headers=api.request('GET',path,headers=api.headers)
    assert code==200 and download==raw and 'attachment' in headers['Content-Disposition']
    wrong=path.replace(api.sid,api.other)
    assert api.request('GET',wrong,headers=api.headers)[0] in (403,404)
    assert documents(api,api.other)==[]


def test_failed_parse_retains_original_and_safe_error(host):
    class Broken(Parser):
        def parse(self,*args):raise RuntimeError('PRIVATE LOCAL PATH must not reach HTTP')
    host.manager.office_parser_factory=lambda:Broken()
    code,body,_=upload(host)
    assert code==202,body
    item=settled(host)[0]
    assert item['state']=='failed' and item['error_code']=='parse_failed'
    assert 'PRIVATE' not in json.dumps(item)
    assert host.request('GET','/api/chat/office/document?session_id='+host.sid+'&id='+item['id'],headers=host.headers)[1]==b'office original'


def test_office_upload_busy_archived_and_bounded_stream(host):
    api=host
    api.manager.active=api.sid
    assert upload(api)[0]==409
    api.manager.active=None;api.manager.archive(api.sid,True)
    assert upload(api)[0] in (400,409)
    assert documents(api)==[]


def test_office_service_streams_without_holding_chat_condition(host):
    from judge_ui.chat_office import office_service
    api=host;sizes=[];observed=[]
    class Stream(BytesIO):
        def read(self,n=-1):
            sizes.append(n)
            thread=threading.Thread(target=lambda:observed.append(api.manager.read(api.sid)['id']))
            thread.start();thread.join(1)
            assert not thread.is_alive(),'Manager condition held during request stream'
            return super().read(n)
    result=office_service(api.manager).upload(api.sid,'stream.docx',Stream(b'x'*140000),expected_size=140000)
    assert result['size']==140000 and sizes and max(sizes)<=65536 and min(sizes)>0
    assert observed and settled(api)[0]['state']=='ready'


@pytest.mark.parametrize('office,toolset',[(False,'none'),(True,'office-v1')])
def test_office_chat_tools_are_explicit_frozen_and_task_scoped(host,office,toolset):
    api=host;assert upload(api)[0]==202;item=settled(api)[0];seen=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        seen.append({r['function']['name'] for r in tools or []});emit('Read accepted material.');return dict(finish_reason='stop')
    api.manager.provider=provider
    api.manager.send(api.sid,'Read accepted material.','office-turn',office=office)
    with api.manager.condition:assert api.manager.condition.wait_for(lambda:api.manager.active is None,timeout=10)
    row=api.manager.read(api.sid);task=api.manager._task_store().get(row['turns'][-1]['task_id'])
    assert row['state']=='completed',row
    assert task['spec']['tool_set_id']==toolset
    assert ('read_document_chunks' in seen[0]) is office
    assert task['spec']['artifact_ids']==([item['id']] if office else [])
    assert row['turns'][-1].get('office_mode',False) is office


def test_legacy_artifact_writer_read_bound_does_not_expand_input(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskContext
    ctx=TaskContext('owner','chat-test','task-'+'1'*24,'task-'+'1'*24,'a'*64)
    raw=b'x'*(5*1024**2+1)
    ref=ArtifactStore(tmp_path/'artifacts',profile='office-v1').ingest(ctx,BytesIO(raw),name='report.docx',mime=MIME,intake=True)
    reader=ArtifactStore(tmp_path/'artifacts',max_read_bytes=10*1024**2)
    assert reader.metadata(ctx,ref.id)['size']==len(raw)
    with reader.open_read(ctx,ref.id) as stream:assert stream.read()==raw
    with pytest.raises(ValueError):reader.ingest(ctx,BytesIO(raw),name='legacy.docx',mime=MIME)
    with pytest.raises(ValueError):ArtifactStore(tmp_path/'bad',max_read_bytes=10*1024**2+1)


def test_office_tools_read_only_accepted_original_and_register_same_ledger_source(host):
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.office_host import OfficeToolHost
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_office import office_service
    api=host;assert upload(api)[0]==202;item=settled(api)[0]
    base=GeneralToolHost(api.manager._workspace(api.sid),project_root=ROOT,goal='Read original.',
        stop=threading.Event(),confirm=lambda p:False,report=lambda e:None)
    adapter=OfficeToolHost(base,context=api.manager._intake_context(api.sid),
        task_spec=TaskSpec(api.sid,'office-read','Read original.',artifact_ids=(item['id'],),tool_set_id='office-v1'),service=office_service(api.manager))
    try:
        assert adapter.ledger is base.ledger
        result=adapter.call('read_document_chunks',{'artifact_id':item['id']})
        assert result['ok'],result
        chunk=result['chunks'][0];source=base.ledger.get(chunk['source_ref'])
        assert source.text=='Original office material.' and len(source.parent_ids)==1
        original=base.ledger.get(source.parent_ids[0])
        assert original.uri=='artifact://'+item['id']+'/original' and item['sha256'] in original.text
        assert chunk['source_ref'] in base.sources
        assert adapter.call('read_document_chunks',{'artifact_id':'artifact-'+'f'*24})['ok'] is False
        assert adapter.call('read_document_chunks',{'artifact_id':item['id'],'path':'C:/private'})['ok'] is False
    finally:adapter.close();base.close()


def test_truncated_stream_registers_no_original_and_clears_upload_busy(host):
    from judge_ui.chat_office import office_service
    service=office_service(host.manager)
    with pytest.raises(ValueError):service.upload(host.sid,'short.docx',BytesIO(b'short'),expected_size=100)
    assert service.list(host.sid)==[] and not host.manager._office_uploading
    assert service.artifacts.list(host.manager._intake_context(host.sid))==[]


def test_office_queue_is_bounded_single_parser_and_restart_never_replays(host):
    from judge_ui.chat import ChatBusy
    from judge_ui.chat_office import office_service,OfficeService
    release=threading.Event();entered=threading.Event();calls=[]
    class Waiting(Parser):
        def parse(self,format,raw):
            calls.append(raw);entered.set();assert release.wait(3)
            return super().parse(format,raw)
    host.manager.office_parser_factory=lambda:Waiting();service=office_service(host.manager)
    try:
        first=service.upload(host.sid,'one.docx',BytesIO(b'one'),expected_size=3)
        assert entered.wait(1)
        for i in range(4):service.upload(host.sid,str(i)+'.docx',BytesIO(b'one'),expected_size=3)
        with pytest.raises(ChatBusy):service.upload(host.sid,'overflow.docx',BytesIO(b'one'),expected_size=3)
        assert calls==[b'one']
    finally:release.set()
    assert len(settled(host))==5
    assert service.close()['cleanup_confirmed'] is True
    item=service.metadata(host.sid,first['id']);service._store(dict(item,state='parsing'))
    previous=len(calls);replacement=OfficeService(host.manager);host.manager._office_service=replacement
    assert replacement.metadata(host.sid,first['id'])['error_code']=='parse_interrupted'
    assert replacement.queue.unfinished_tasks==0 and len(calls)==previous


def test_office_frontend_asset_and_stale_response_guard():
    import os,shutil,subprocess
    from judge_ui.server import ASSETS,ASSET_TYPES
    assert ASSET_TYPES.get('chat_office.js')=='text/javascript'
    html=(ASSETS/'chat.html').read_text(encoding='utf-8')
    assert '/assets/chat_office.js' in html and 'id="office-mode"' in html
    node=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not node:pytest.skip('Node required for offline frontend assertion')
    result=subprocess.run([node,'tests/chat_office_frontend.cjs'],cwd=ROOT,capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr


def test_model_office_inventory_is_bounded_even_with_many_coverage_gaps(host):
    from agentguard.agent.office_host import OfficeToolHost
    from agentguard.agent.contracts import TaskSpec
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_office import office_service
    class Wide(Parser):
        def parse(self,*args):
            result=super().parse(*args);result['coverage_gaps']=['缺口'+str(n)+'x'*1000 for n in range(32)];return result
    host.manager.office_parser_factory=lambda:Wide()
    assert upload(host)[0]==202;item=settled(host)[0]
    base=GeneralToolHost(host.manager._workspace(host.sid),project_root=ROOT,goal='List bounded materials.',
        stop=threading.Event(),confirm=lambda p:False,report=lambda e:None)
    tool=OfficeToolHost(base,context=host.manager._intake_context(host.sid),
        task_spec=TaskSpec(host.sid,'bounded-list','List materials.',artifact_ids=(item['id'],),tool_set_id='office-v1'),service=office_service(host.manager))
    try:
        result=tool.call('list_office_documents',{})
        assert len(json.dumps(result,ensure_ascii=False).encode('utf-8'))<=32768
        assert result['documents'][0]['coverage_gap_count']==32
    finally:tool.close();base.close()


def test_office_tool_schemas_only_allow_fixed_bounded_table_operations():
    from agentguard.agent.office_host import OFFICE_TOOLS
    from agentguard.agent.tools import validate_value
    definitions={row['function']['name']:row['function']['parameters'] for row in OFFICE_TOOLS}
    assert {'read_spreadsheet_cells','calculate_table','read_calculation'}<=set(definitions)
    valid={'artifact_id':'artifact-'+'a'*24,'sheet':'金额','range':'A1:B4',
        'operation':{'kind':'aggregate','aggregates':[{'column':'金额','function':'sum','as':'合计'}]}}
    validate_value(definitions['calculate_table'],valid)
    for invalid in (dict(valid,operation={'kind':'eval','code':'import os'}),dict(valid,path='C:/private'),
            dict(valid,operation={'kind':'aggregate','aggregates':[{'column':'金额','function':'eval','as':'合计'}]})):
        with pytest.raises(ValueError):validate_value(definitions['calculate_table'],invalid)
    with pytest.raises(ValueError):validate_value(definitions['read_calculation'],{'calculation_id':'calculation-'+'a'*24,'limit':21})


def test_office_model_reads_real_xlsx_calculates_decimal_and_keeps_original_lineage(host,monkeypatch):
    from tests.test_spreadsheet_input import workbook_bytes
    from tests.test_document_chunks import FixtureParser
    from agentguard.agent.office_host import OfficeToolHost
    host.manager.office_parser_factory=lambda:FixtureParser()
    raw=workbook_bytes()
    code,body,_=host.request('POST','/api/chat/office/upload?session_id='+host.sid+'&name=facts.xlsx',raw,host.headers)
    assert code==202,body
    artifact=settled(host)[0];observed=[];hosts=[];answers=[]
    original=OfficeToolHost.__init__
    def capture(self,*args,**kwargs):original(self,*args,**kwargs);hosts.append(self)
    monkeypatch.setattr(OfficeToolHost,'__init__',capture)
    op={'kind':'aggregate','aggregates':[{'column':'金额','function':'sum','as':'合计'}]}
    def provider(mode,messages,stop,emit,*,tools=None):
        step=len(observed);observed.append(step)
        if step:
            answer=json.loads(messages[-1]['content']);answers.append(answer);assert answer['ok'],answer
        if step==0:
            tool='read_spreadsheet_cells';args={'artifact_id':artifact['id'],'sheet':'金额','range':'A1:B4'}
        elif step==1:
            assert next(c for c in answers[-1]['cells'] if c['coordinate']=='B2')['value']=='0.1'
            tool='calculate_table';args={'artifact_id':artifact['id'],'sheet':'金额','range':'A1:B4','operation':op}
        elif step==2:
            assert answers[-1]['rows']==[['0.3']]
            tool='read_calculation';args={'calculation_id':answers[-1]['calculation_id'],'offset':0,'limit':20}
        else:
            assert answers[-1]['rows']==[['0.3']];emit('合计0.3，已保留原始单元格来源。');return dict(finish_reason='stop')
        return dict(finish_reason='tool_calls',tool_calls=[dict(id='office-call-'+str(step),type='function',function=dict(name=tool,arguments=json.dumps(args,ensure_ascii=False)))])
    host.manager.provider=provider
    host.manager.send(host.sid,'读取表格并计算金额合计。','xlsx-calculation',office=True)
    with host.manager.condition:assert host.manager.condition.wait_for(lambda:host.manager.active is None,timeout=15)
    row=host.manager.read(host.sid);task=host.manager._task_store().get(row['turns'][-1]['task_id'])
    assert row['state']=='completed',row
    assert task['used']=={'model_requests':4,'tool_calls':3}
    tool=hosts[0];cell_source=tool.ledger.get(answers[0]['source_ref']);assert cell_source.parent_ids
    origin=tool.ledger.get(cell_source.parent_ids[0])
    assert origin.uri=='artifact://'+artifact['id']+'/original' and artifact['sha256'] in origin.text
    calculation=tool.ledger.get(answers[1]['source_ref']);assert calculation.parent_ids
    def ancestors(source_id):
        record=tool.ledger.get(source_id)
        return {source_id}.union(*(ancestors(parent) for parent in record.parent_ids))
    assert origin.source_id in ancestors(calculation.source_id)
    assert calculation.labels==origin.labels and calculation.purposes==origin.purposes and calculation.recipients==origin.recipients
    for answer in answers:assert answer['source_ref'] in tool.sources
    assert tool.call('calculate_table',{'artifact_id':'artifact-'+'f'*24,'sheet':'金额','range':'A1:B4','operation':op})['ok'] is False
    assert tool.call('calculate_table',{'artifact_id':artifact['id'],'sheet':'金额','range':'A1:B4',
        'operation':{'kind':'join','left_on':'名称','right_on':'名称'},'right':{'artifact_id':'artifact-'+'f'*24,'sheet':'金额','range':'A1:B4'}})['ok'] is False

"""D orchestration with synthetic planner/reviewer and real original file bytes.

The offline version uses a TXT renderer test adapter, not Docker or a real LLM.
An independent component exercise may supply the real OfficeGenerator explicitly.
"""
import hashlib
from io import BytesIO
import json
import time

from tests.test_chat_office import host
from tests.test_office_publication_host import FixedRenderer


def exercise(manager,sid,*,formats=('txt',),native=False):
    from judge_ui.chat_office import office_service
    from tests.test_document_chunks import FixtureParser,docx
    from tests.test_spreadsheet_input import workbook_bytes
    from tests.test_semantic_compact import CompactClient
    from judge_ui.chat_general import GeneralToolHost
    if not native:manager.office_parser_factory=lambda:FixtureParser()
    manager.file_host_factory=lambda *a,**k:GeneralToolHost(*a,**k,reviewer=CompactClient())
    service=office_service(manager)
    originals=[]
    for name,raw in [('first.docx',docx('First source: public decimal report.')),
                     ('second.docx',docx('Second source: sum only the explicitly read cells.')),
                     ('facts.xlsx',workbook_bytes())]:
        originals.append(service.upload(sid,name,BytesIO(raw),expected_size=len(raw)))
    until=time.monotonic()+30
    while time.monotonic()<until:
        rows=service.list(sid)
        if len(rows)==3 and all(row['state'] in {'ready','failed'} for row in rows):break
        time.sleep(.02)
    assert len(rows)==3 and all(row['state']=='ready' for row in rows),rows
    sources=[];calcs=[];answers=[];calls=[];published=[];prepared=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        step=len(calls)
        if step:
            answer=json.loads(messages[-1]['content']);answers.append(answer);assert answer.get('ok') is True,answer
            previous=calls[-1]
            if previous=='read_document_chunks':sources.extend(row['source_ref'] for row in answer['chunks'])
            if previous=='read_spreadsheet_cells':sources.append(answer['source_ref'])
            if previous=='calculate_table':calcs.append(answer['calculation_id']);sources.append(answer['source_ref'])
            if previous=='prepare_document':prepared.append(answer['prepared'])
            if previous=='publish_document':published.append(answer['artifact'])
        if step<2:
            name='read_document_chunks';args=dict(artifact_id=originals[step]['id'])
        elif step==2:
            name='read_spreadsheet_cells';args=dict(artifact_id=originals[2]['id'],sheet='金额',range='A1:B3')
        elif step in (3,4):
            operation=dict(kind='aggregate' if step==3 else 'group',aggregates=[dict(column='金额',function='sum',**{'as':'合计'})])
            if step==4:operation['group_by']=['名称']
            name='calculate_table';args=dict(artifact_id=originals[2]['id'],sheet='金额',range='A1:B3',operation=operation)
        elif step<5+3*len(formats):
            index,phase=divmod(step-5,3);format=formats[index]
            if phase==0:
                name='prepare_document';args=dict(format=format,name='report.'+format,spec=dict(title='公开材料汇总',
                    sections=[dict(heading='汇总',text='两份公开材料；金额合计0.3。未缓存的公式不作为已计算事实。')],
                    tables=[dict(id='total',title='金额合计',calculation_id=calcs[0]),
                            dict(id='groups',title='分项',calculation_id=calcs[1])],
                    charts=[dict(type='bar',title='分项金额',table_id='groups',x='名称',y='合计')],source_refs=sources))
            elif phase==1:name='publish_document';args=dict(prepared_id=prepared[-1]['id'])
            else:name='verify_output';args=dict(artifact_id=published[-1]['id'])
        else:
            assert len(published)==len(formats)
            emit('产物已保存，可下载；保留材料来源与核算回执。')
            return dict(finish_reason='stop')
        calls.append(name)
        return dict(finish_reason='tool_calls',tool_calls=[dict(id='office-flow-'+str(step),type='function',
            function=dict(name=name,arguments=json.dumps(args,ensure_ascii=False)))])
    manager.provider=provider
    manager.send(sid,'读取两份公开材料和表格，核算金额并生成'+','.join(formats)+'汇总产物。','office-flow',files=True,office=True,
        budget=dict(api_requests=64,tool_calls=64,deadline_seconds=900))
    approvals=[];deadline=time.monotonic()+600
    while time.monotonic()<deadline:
        row=manager.read(sid)
        if row['state']=='awaiting_approval':
            proposal=row['turns'][-1]['pending_tool']
            if proposal['request_id'] not in {p['request_id'] for p in approvals}:
                assert proposal['tool']=='publish_document' and proposal['sha256']==prepared[-1]['sha256']
                approvals.append(proposal)
                manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
        elif row['state'] not in {'running','stopping'}:break
        time.sleep(.02)
    assert row['state']=='completed',dict(state=row['state'],turn=row['turns'][-1],calls=calls,answers=answers[-1:])
    assert len(approvals)==len(formats) and answers[3]['rows']==[['0.3']]
    task=manager._task_store().get(row['turns'][-1]['task_id'])
    assert task['requires_reconciliation'] is False
    assert all(entry['status']=='observed' for entry in task['events'])
    assert task['spec']['artifact_ids']==[r['id'] for r in service.list(sid)]
    downloaded=[]
    for artifact,draft,format in zip(published,prepared,formats):
        metadata,raw=manager.download_artifact(sid,artifact['id'])
        assert metadata['task_id']==task['id'] and metadata['parent_ids']==task['spec']['artifact_ids']
        assert hashlib.sha256(raw).hexdigest()==draft['sha256']==metadata['sha256']
        assert raw and metadata['name']=='report.'+format
        downloaded.append(dict(format=format,metadata=metadata,content=raw))
    return dict(sid=sid,task=task,approvals=approvals,prepared=prepared,downloads=downloaded,calls=calls)


def test_multi_material_calculation_preview_confirmation_and_download(host,monkeypatch):
    from judge_ui.chat_office import office_service
    from tests.test_document_chunks import FixtureParser
    host.manager.office_parser_factory=lambda:FixtureParser()
    office_service(host.manager).generator=FixedRenderer()
    from agentguard.agent.office_outputs import OfficeOutputs
    prepare=OfficeOutputs.prepare;failures=[]
    def observed(self,*a,**k):
        try:return prepare(self,*a,**k)
        except Exception as error:failures.append((type(error).__name__,str(error)));raise
    monkeypatch.setattr(OfficeOutputs,'prepare',observed)
    try:result=exercise(host.manager,host.sid)
    except AssertionError as error:raise AssertionError(dict(original=str(error),preparation_failures=failures)) from error
    text=result['downloads'][0]['content'].decode('utf-8')
    assert '0.3' in text and '0.1' in text and '0.2' in text
    assert result['calls']==['read_document_chunks','read_document_chunks','read_spreadsheet_cells',
        'calculate_table','calculate_table','prepare_document','publish_document','verify_output']
    assert any(step['tool']=='publish_document' and step['outcome']['ok'] is True for step in result['task']['events'])
    # Actual readonly HTTP re-read of the original generated draft, not model prose.
    draft=result['prepared'][0]
    code,raw,_=host.request('GET','/api/chat/office/draft?session_id='+host.sid+'&id='+draft['id'],headers=host.headers)
    assert code==200 and hashlib.sha256(raw).hexdigest()==draft['sha256']

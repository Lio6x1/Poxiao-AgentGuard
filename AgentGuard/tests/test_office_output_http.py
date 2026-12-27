"""Read-only generated originals and previews preserve conversation identity."""
from dataclasses import asdict
from io import BytesIO
import hashlib
import json
import time

import pytest

from tests.test_chat_office import host


def draft(api,*,state='ready'):
    from agentguard.agent.storage import PrivateStore
    from judge_ui.chat_office import office_service
    from PIL import Image
    service=office_service(api.manager);ctx=api.manager._intake_context(api.sid)
    store=PrivateStore(api.manager._workspace(api.sid).control/'office-output-preparations',max_bytes=4*1024**2)
    identifier='prepared-'+'a'*24;raw=b'The actual generated original.'
    output=BytesIO();Image.new('RGB',(2,2),'white').save(output,format='PNG');png=output.getvalue()
    preview=dict(name='preview-1.png',mime='image/png',page=1,size=len(png),sha256=hashlib.sha256(png).hexdigest())
    row=dict(schema='office-output-v1',id=identifier,context=asdict(ctx),state=state,name='report.txt',format='txt',
        mime='text/plain',size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),expires_at=int(time.time())+900,
        quality=dict(checks=[dict(name='roundtrip',passed=True)],warnings=[],visual_verified=False),previews=[preview])
    if state=='published':
        ref=service.artifacts.ingest(ctx,BytesIO(raw),name=row['name'],mime=row['mime'])
        row['artifact_id']=ref.id
    (store.directory/(identifier+'.bin')).write_bytes(raw)
    (store.directory/(identifier+'-preview-1.png')).write_bytes(png)
    store.write(identifier+'.json',row)
    return row,raw,png,store


def get(api,endpoint,identifier=None,*,sid=None,page=None,headers=None):
    path='/api/chat/office/'+endpoint+'?session_id='+(sid or api.sid)
    if identifier:path+='&id='+identifier
    if page is not None:path+='&page='+str(page)
    return api.request('GET',path,headers=api.headers if headers is None else headers)


def test_output_original_preview_auth_and_conversation_boundary(host):
    row,raw,png,_=draft(host)
    assert get(host,'outputs',headers={})[0]==403
    code,body,_=get(host,'outputs');assert code==200,body
    output=json.loads(body)['outputs'][0]
    assert output['id']==row['id'] and output['sha256']==row['sha256'] and output['state']=='ready'
    assert 'context' not in output and 'directory' not in output
    code,body,headers=get(host,'draft',row['id'])
    assert code==200 and body==raw and 'attachment' in headers['Content-Disposition']
    code,body,headers=get(host,'preview',row['id'],page=1)
    assert code==200 and body==png and headers['Content-Type']=='image/png'
    assert get(host,'draft',row['id'],sid=host.other)[0] in (403,404)
    assert get(host,'preview',row['id'],page=1,sid=host.other)[0] in (403,404)
    assert json.loads(get(host,'outputs',sid=host.other)[1])['outputs']==[]


def test_output_changed_original_or_preview_is_not_exposed(host):
    row,raw,png,store=draft(host)
    path=store.directory/(row['id']+'.bin');path.write_bytes(b'changed')
    assert get(host,'draft',row['id'])[0]==400
    path.write_bytes(raw)
    (store.directory/(row['id']+'-preview-1.png')).write_bytes(b'changed preview')
    assert get(host,'preview',row['id'],page=1)[0]==400


def test_output_queries_cannot_select_paths_or_duplicate_identity(host):
    row,_,_,_=draft(host)
    for suffix in ('&path=C:/private','&id='+row['id'],'&page=../secret'):
        path='/api/chat/office/preview?session_id='+host.sid+'&id='+row['id']+'&page=1'+suffix
        assert host.request('GET',path,headers=host.headers)[0]==400
    assert get(host,'preview','prepared-'+'f'*24,page=1)[0]==404
    assert get(host,'preview',row['id'],page=101)[0]==400


def test_published_output_is_verified_against_artifact_catalog(host):
    row,raw,_,store=draft(host,state='published')
    code,body,_=get(host,'outputs');assert code==200,body
    assert json.loads(body)['outputs'][0]['artifact_id']==row['artifact_id']
    from judge_ui.chat_office import office_service
    blob=office_service(host.manager).artifacts.directory/(row['artifact_id']+'.blob')
    blob.write_bytes(b'catalog changed')
    assert get(host,'outputs')[0]==400


def test_publishing_and_expired_drafts_are_not_reported_completed(host):
    row,_,_,store=draft(host,state='publishing')
    assert json.loads(get(host,'outputs')[1])['outputs'][0]['state']=='publishing'
    row.update(state='ready',expires_at=int(time.time())-1);store.write(row['id']+'.json',row)
    assert json.loads(get(host,'outputs')[1])['outputs'][0]['state']=='expired'


def test_office_output_frontend_uses_literal_names_and_rejects_stale_preview():
    import os,shutil,subprocess
    from pathlib import Path
    node=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not node:pytest.skip('Node required for offline frontend assertion')
    result=subprocess.run([node,'tests/office_output_frontend.cjs'],cwd=Path(__file__).resolve().parents[1],
        capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr

"""Multimodal chat tests with generated raster bytes and synthetic API streams."""
import base64
import http.client
from io import BytesIO
import json
from pathlib import Path
import threading

import pytest
Image = pytest.importorskip('PIL.Image')
from judge_ui.chat import ChatManager
from agentguard.core.chat_stream import TextStreamClient, ChatStreamError
from test_judge_chat import Connection, Response, event, wait_done

ROOT = Path(__file__).resolve().parents[1]


def picture(size=(8,6), compress=6):
    out=BytesIO()
    Image.new('RGB',size,(20,100,180)).save(out,format='PNG',compress_level=compress)
    return out.getvalue()


def image_content(raw=None):
    return [{'type':'text','text':'Describe this screenshot.'},
            {'type':'image_url','image_url':{'url':'data:image/png;base64,'+base64.b64encode(raw or picture()).decode()}}]


def test_stream_sends_actual_multimodal_blocks_with_existing_deepseek_model():
    wire=event({'choices':[{'delta':{'content':'A blue picture.'},'finish_reason':'stop'}]})+b'data: [DONE]\n\n'
    connection=Connection(Response([wire]))
    client=TextStreamClient(ROOT,connection_factory=lambda *a,**k:connection,api_key='synthetic')
    content=image_content()
    client('deepseek',[{'role':'user','content':content}],threading.Event(),lambda _:None)
    assert connection.requests[0]['model']=='deepseek-flash'
    assert connection.requests[0]['messages'][0]['content']==content
    assert connection.requests[0]['stream'] is True


@pytest.mark.parametrize('mode,role,content',[
    ('unsupported','user',image_content()), ('deepseek','assistant',image_content()),
    ('deepseek','user',[{'type':'image_url','image_url':{'url':'https://private.example/picture.png'}}]),
    ('deepseek','user',[{'type':'image_url','image_url':{'url':'data:image/svg+xml;base64,PHN2Zz4='}}]),
])
def test_invalid_image_routes_never_dispatch(mode,role,content):
    connection=Connection(Response([]))
    client=TextStreamClient(ROOT,connection_factory=lambda *a,**k:connection,api_key='synthetic')
    with pytest.raises(ChatStreamError):
        client(mode,[{'role':role,'content':content}],threading.Event(),lambda _:None)
    assert not connection.requests


def test_images_preserved_in_history_but_not_embedded_in_chat_json(tmp_path):
    calls=[]
    def provider(mode,messages,stop,emit,**kwargs):
        calls.append(messages);emit('A blue rectangle.');return {}
    manager=ChatManager(tmp_path,provider=provider)
    try:
        sid=manager.create()['id']
        attachment=manager.upload_image(sid,'screenshot.png',picture())
        manager.send(sid,'','first',images=[attachment['id']])
        first=wait_done(manager,sid)
        assert first['turns'][0]['user']=='请描述这些图片。'
        assert first['turns'][0]['images']==[attachment]
        assert calls[0][-1]['content'][1]['type']=='image_url'
        manager.send(sid,'这是什么颜色？','second')
        wait_done(manager,sid)
        assert calls[1][1]['content'][1]['type']=='image_url'
        manager.send(sid,'','first',images=[attachment['id']])
        assert len(calls)==2
        with pytest.raises(ValueError):manager.send(sid,'','first',images=[])
        manager.send(sid,'说明文件和图片','third',files=True)
        assert wait_done(manager,sid)['state']=='completed'
        saved=(tmp_path/(sid+'.json')).read_text(encoding='utf-8')
        assert 'data:image' not in saved and attachment['sha256'] in saved
        transcript=manager.export_markdown(sid).decode()
        assert 'screenshot.png' in transcript and 'base64' not in transcript
    finally:manager.close()


def test_image_permissions_archived_legacy_and_other_session(tmp_path):
    manager=ChatManager(tmp_path,provider=lambda *a:pytest.fail('no provider call'))
    try:
        sid=manager.create()['id']; other=manager.create()['id']; legacy=manager.create()['id']
        manager.records[legacy]['mode']='unsupported'
        attachment=manager.upload_image(sid,'clip.png',picture())
        with pytest.raises(ValueError):manager.upload_image(legacy,'clip.png',picture())
        with pytest.raises((FileNotFoundError,ValueError)):manager.image_blob(other,attachment['id'])
        with pytest.raises((FileNotFoundError,ValueError)):manager.send(other,'看图','one',images=[attachment['id']])
        with pytest.raises(ValueError):manager.send(sid,'看图','one',images=[attachment['id']],files='true')
        manager.archive(sid,True)
        with pytest.raises(ValueError):manager.upload_image(sid,'other.png',picture())
        assert manager.image_blob(sid,attachment['id'])[1]
    finally:manager.close()


def test_http_image_upload_beyond_text_limit_and_private_blob(tmp_path):
    from judge_ui.server import create_server
    manager=ChatManager(tmp_path/'chats')
    server=create_server({'modes':{}},root=ROOT,output=tmp_path,port=0,chat=manager)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    def request(method,path,payload=None,headers=None):
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        conn.request(method,path,None if payload is None else json.dumps(payload),headers or {})
        response=conn.getresponse();result=response.status,response.read(),dict(response.getheaders());conn.close();return result
    try:
        boot=json.loads(request('GET','/api/chat/bootstrap')[1]);sid=manager.create()['id']
        headers={'X-Judge-Token':boot['token'],'Origin':f'http://127.0.0.1:{server.server_port}','Content-Type':'application/json'}
        raw=picture((320,320),0);assert len(raw)>128*1024
        payload=dict(session_id=sid,name='WeChat-screenshot.png',content_base64=base64.b64encode(raw).decode())
        assert request('POST','/api/chat/images/upload',payload)[0]==403
        status,body,_=request('POST','/api/chat/images/upload',payload,headers)
        assert status==201
        item=json.loads(body);route='/api/chat/image?session_id='+sid+'&id='+item['id']
        assert request('GET',route)[0]==403
        status,body,info=request('GET',route,headers=headers)
        assert status==200 and body.startswith(b'\x89PNG')
        assert info['Content-Type']=='image/png'  # Browser Blob.type must remain a raster MIME.
        assert info['X-Content-Type-Options']=='nosniff'
        assert boot['default_model'] == 'deepseek'
        assert [(m['id'], m['images']) for m in boot['models']] == [('deepseek', True)]
        assert request('POST','/api/chat/sessions',{'mode':'unsupported'},headers)[0] == 400
    finally:
        manager.close();server.shutdown();server.server_close();thread.join(3)

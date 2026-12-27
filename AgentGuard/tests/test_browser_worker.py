"""The pure worker server accepts only original-session ordered operations."""
import base64
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import time
import pytest
from agentguard.agent.browser_protocol import encode_frame,decode_frame,ResultAssembler

SESSION='browser-'+'a'*24
PAGE='page-'+'b'*24


def hello():
    return dict(scope_digest='c'*64,origins=['https://example.com'],methods=['GET','HEAD'],expires_at=int(time.time())+120,
        request_limit=128,byte_limit=64*1024**2,playwright_version='1.63.0',chromium_revision='1243')


def packet(sequence,operation,arguments,**kw):
    value=dict(version=1,session_id=SESSION,sequence=sequence,call_id='call-'+f'{sequence:024x}',kind='request',payload=dict(operation=operation,arguments=arguments))
    value.update(kw);return encode_frame(value)


class Driver:
    info=dict(playwright_version='1.63.0',chromium_revision='1243')
    def __init__(self,scope,network):self.scope=scope;self.network=network;self.closed=False;self.calls=[]
    def open(self,page_id,url):self.calls.append(('open',page_id,url));return dict(page_id=page_id,url=url)
    def snapshot(self,page_id):self.calls.append(('snapshot',page_id));return dict(page_id=page_id,text='<script>普通文字</script>',revision='d'*64,nodes=[])
    def screenshot(self,page_id):return dict(page_id=page_id,content_base64='e'*200000)
    def action(self,**arguments):self.calls.append(('action',arguments));return dict(observed=True)
    def close(self):self.closed=True


def serve(raw):
    from agentguard.agent.browser_worker import BrowserWorker
    output=io.BytesIO();drivers=[]
    def factory(scope,network):driver=Driver(scope,network);drivers.append(driver);return driver
    worker=BrowserWorker(SESSION,io.BytesIO(raw),output,driver_factory=factory)
    code=worker.serve();frames=[]
    for seq,line in enumerate(output.getvalue().splitlines(keepends=True),1):frames.append(decode_frame(line,session_id=SESSION,expected_sequence=seq))
    return code,frames,drivers


def test_worker_hello_open_snapshot_and_close_are_one_profile_and_ordered():
    code,frames,drivers=serve(packet(1,'hello',hello())+packet(2,'open',dict(page_id=PAGE,url='https://example.com/a'))
        +packet(3,'snapshot',dict(page_id=PAGE))+packet(4,'close',{}))
    assert code==0 and len(drivers)==1 and drivers[0].closed
    assert [f['call_id'] for f in frames]==['call-'+f'{n:024x}' for n in range(1,5)]
    assert frames[2]['payload']['text']=='<script>普通文字</script>' and frames[-1]['payload']=={'closed':True}


@pytest.mark.parametrize('prefix',[packet(1,'snapshot',dict(page_id=PAGE)),packet(1,'hello',hello(),session_id='browser-'+'f'*24)])
def test_worker_does_not_create_driver_before_valid_original_handshake(prefix):
    code,frames,drivers=serve(prefix);assert code!=0 and not drivers


def test_unknown_page_or_changed_origin_stops_without_dispatching_it():
    for operation,arguments in (('snapshot',dict(page_id=PAGE)),('open',dict(page_id=PAGE,url='https://other.example/a'))):
        code,frames,drivers=serve(packet(1,'hello',hello())+packet(2,operation,arguments))
        assert code!=0 and drivers[0].closed and not drivers[0].calls and frames[-1]['kind']=='failure'


def test_worker_large_result_uses_same_call_and_does_not_discard_tail():
    code,frames,drivers=serve(packet(1,'hello',hello())+packet(2,'open',dict(page_id=PAGE,url='https://example.com'))
        +packet(3,'screenshot',dict(page_id=PAGE))+packet(4,'close',{}))
    selected=[f for f in frames if f['call_id']=='call-'+f'{3:024x}'];assembler=ResultAssembler(selected[0]['payload']);value=None
    for frame in selected[1:]:value=assembler.consume(frame['kind'],frame['payload'])
    assert code==0 and value['content_base64']=='e'*200000 and drivers[0].closed


def test_expired_handshake_cannot_launch_a_new_profile():
    arguments=hello();arguments['expires_at']=int(time.time())-1
    code,frames,drivers=serve(packet(1,'hello',arguments));assert code!=0 and not drivers


def test_worker_eof_after_effect_is_not_reported_as_clean_close():
    code,frames,drivers=serve(packet(1,'hello',hello())+packet(2,'open',dict(page_id=PAGE,url='https://example.com')))
    assert code!=0 and drivers[0].closed and frames[-1]['payload']!={'closed':True}


def test_worker_reused_call_identifier_is_not_dispatched_twice():
    original='call-'+f'{2:024x}'
    code,frames,drivers=serve(packet(1,'hello',hello())+packet(2,'open',dict(page_id=PAGE,url='https://example.com'))
        +packet(3,'open',dict(page_id=PAGE,url='https://example.com'),call_id=original))
    assert code!=0 and len(drivers[0].calls)==1 and drivers[0].closed


def upload_packet(*,change=None):
    artifact='artifact-'+'a'*24;body=b'approved attachment'
    args=dict(page_id=PAGE,revision='d'*64,node_id='node-'+'e'*24,action='upload',values={'artifact_id':artifact},approval_digest='f'*64)
    attachment=dict(version=1,artifact_id=artifact,sha256=hashlib.sha256(body).hexdigest(),mime_type='text/plain',size=len(body),body_base64=base64.b64encode(body).decode('ascii'))
    attachment.update(change or {})
    raw=packet(1,'hello',hello())+packet(2,'open',dict(page_id=PAGE,url='https://example.com'))+packet(3,'action',args)
    raw+=encode_frame(dict(version=1,session_id=SESSION,sequence=4,call_id='call-'+f'{3:024x}',kind='attachment',payload=attachment))
    return raw+packet(5,'close',{}),body


def test_worker_only_passes_verified_current_action_attachment_bytes_to_driver():
    raw,body=upload_packet();code,frames,drivers=serve(raw)
    assert code==0 and frames[-1]['payload']=={'closed':True}
    action=drivers[0].calls[1][1]
    assert action['values']=={'artifact_id':'artifact-'+'a'*24}
    assert action['attachment']==dict(artifact_id='artifact-'+'a'*24,sha256=hashlib.sha256(body).hexdigest(),mime_type='text/plain',size=len(body),body=body)


@pytest.mark.parametrize('change',[{'artifact_id':'artifact-'+'b'*24},{'sha256':'0'*64},{'size':1},
    {'body_base64':'!!!'},{'mime_type':'text/plain\r\nCookie: stolen'},{'host_path':'C:/secret'},{'version':2}])
def test_worker_invalid_attachment_never_reaches_original_action_driver(change):
    raw,_=upload_packet(change=change);code,frames,drivers=serve(raw)
    assert code!=0 and all(row[0]!='action' for row in drivers[0].calls) and drivers[0].closed


def test_worker_large_post_request_uses_chunks_and_original_action_cause(monkeypatch):
    from agentguard.agent.browser_worker import BrowserWorker
    from agentguard.agent.browser_protocol import ResultAssembler
    import agentguard.agent.browser_worker as module
    monkeypatch.setattr(module.secrets,'token_hex',lambda n:'a'*24)
    body=b'x'*180000;scope=hello();scope['methods'].append('POST');drivers=[]
    class NetworkDriver(Driver):
        def action(self,**arguments):
            self.network(dict(page_id=PAGE,url='https://example.com/submit',method='POST',resource_type='document',request_version=2,
                content_type='application/octet-stream',body_base64=base64.b64encode(body).decode('ascii')))
            return dict(observed=True)
    def factory(scope,network):driver=NetworkDriver(scope,network);drivers.append(driver);return driver
    args=dict(page_id=PAGE,revision='d'*64,node_id='node-'+'e'*24,action='submit',values={},approval_digest='f'*64)
    response=dict(url='https://example.com/submit',status=200,headers={},body_base64='',body_sha256=hashlib.sha256(b'').hexdigest())
    reply=encode_frame(dict(version=1,session_id=SESSION,sequence=4,call_id='call-'+f'{3:024x}',kind='network_reply',payload=dict(request_id='net-'+'a'*24,kind='result',payload=response)))
    raw=packet(1,'hello',scope)+packet(2,'open',dict(page_id=PAGE,url='https://example.com'))+packet(3,'action',args)+reply+packet(5,'close',{})
    output=io.BytesIO();worker=BrowserWorker(SESSION,io.BytesIO(raw),output,driver_factory=factory)
    assert worker.serve()==0
    lines=output.getvalue().splitlines(keepends=True);frames=[decode_frame(line,session_id=SESSION,expected_sequence=n) for n,line in enumerate(lines,1)]
    network=[f for f in frames if f['kind'].startswith('network_request')]
    assert len(network)>2 and all(len(line)<=128*1024 for line in lines)
    assembler=ResultAssembler(network[0]['payload']);value=None
    for frame in network[1:]:value=assembler.consume(frame['kind'].replace('network_request_','result_'),frame['payload'])
    assert value['cause_call_id']=='call-'+f'{3:024x}' and base64.b64decode(value['body_base64'])==body


@pytest.mark.skipif(os.name!='nt',reason='Native child ownership is verified through Windows Jobs.')
@pytest.mark.parametrize('mode',['lifetime','scope-expiry'])
def test_worker_hard_deadline_stops_even_when_parent_keeps_stdin_open(mode):
    from agentguard.core.process_tree import ProcessTree
    source="""
import sys
from agentguard.agent.browser_worker import BrowserWorker
class Driver:
    info={'playwright_version':'1.63.0','chromium_revision':'1243'}
    def close(self):pass
options={'lifetime':.2} if sys.argv[1]=='lifetime' else {}
worker=BrowserWorker('browser-'+'a'*24,sys.stdin.buffer,sys.stdout.buffer,driver_factory=lambda *a:Driver(),**options)
raise SystemExit(worker.serve())
"""
    tree=ProcessTree([sys.executable,'-B','-X','utf8','-u','-c',source,mode],cwd=str(Path(__file__).resolve().parents[1]),
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,memory_mib=256,pids=4,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    try:
        if mode=='scope-expiry':
            scope=hello();scope['expires_at']=int(time.time())+2
            tree.process.stdin.write(packet(1,'hello',scope));tree.process.stdin.flush()
        assert tree.process.wait(timeout=5)==124
    finally:
        tree.close()
        for pipe in (tree.process.stdin,tree.process.stdout,tree.process.stderr):pipe.close()
    assert tree.cleanup_confirmed


@pytest.mark.parametrize('lifetime',[0,-1,901,float('inf'),True])
def test_worker_lifetime_can_only_lower_original_nine_hundred_second_limit(lifetime):
    from agentguard.agent.browser_worker import BrowserWorker
    with pytest.raises(ValueError):BrowserWorker(SESSION,io.BytesIO(),io.BytesIO(),lifetime=lifetime)

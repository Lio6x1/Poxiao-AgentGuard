"""Native IPC tests use an inert Python peer, never Docker or a real browser."""
import os
from pathlib import Path
import sys
import time
import pytest

pytestmark=pytest.mark.skipif(os.name!='nt',reason='Native browser IPC currently uses verified Windows Job ownership.')
SESSION='browser-'+'a'*24
PAGE='page-'+'b'*24
PEER=r'''
import json,sys,time,base64,hashlib
mode=sys.argv[1];sequence=0
if mode=='ignore':time.sleep(60)
for raw in sys.stdin.buffer:
    request=json.loads(raw);sequence+=1
    if mode=='stall':time.sleep(60)
    if mode=='oversize':sys.stdout.buffer.write(b'x'*(128*1024+1)+b'\n');sys.stdout.buffer.flush();continue
    if mode=='eof':break
    if mode.startswith('blob'):
        size=7*1024**2 if mode=='blob-large' else 180000
        body=json.dumps({'text':'x'*size}).encode('utf-8');sha=hashlib.sha256(body).hexdigest();sequence-=1
        parts=[('result_start',{'size':len(body),'sha256':sha})]
        for offset in range(0,len(body),65536):parts.append(('result_chunk',{'offset':offset+(1 if mode=='blob-offset' else 0),'data':base64.b64encode(body[offset:offset+65536]).decode('ascii')}))
        parts.append(('result_end',{'sha256':'0'*64 if mode=='blob-digest' else sha}))
        for kind,payload in parts:
            sequence+=1;print(json.dumps(dict(version=1,session_id=request['session_id'],sequence=sequence,call_id=request['call_id'],kind=kind,payload=payload)),flush=True)
        continue
    result=dict(version=1,session_id=request['session_id'],sequence=sequence,call_id=request['call_id'],kind='result',payload={'text':'<script>普通文字</script>'})
    if mode=='big':result['payload']={'text':'x'*500}
    if mode=='wrong':result['session_id']='browser-'+'c'*24
    if mode=='call':result['payload']={'call_id':request['call_id'],'received':sequence}
    if mode=='attachment' and request['payload']['operation']=='action':
        start=json.loads(sys.stdin.buffer.readline());assert start['call_id']==request['call_id']
        count=1;maximum=len(json.dumps(start).encode());encoded=bytearray()
        if start['kind']=='attachment':attachment=start['payload']
        else:
            assert start['kind']=='attachment_start'
            while True:
                rawpart=sys.stdin.buffer.readline();part=json.loads(rawpart);count+=1;maximum=max(maximum,len(rawpart))
                assert part['call_id']==request['call_id']
                if part['kind']=='attachment_end':break
                assert part['kind']=='attachment_chunk' and part['payload']['offset']==len(encoded)
                encoded.extend(base64.b64decode(part['payload']['data']))
            assert len(encoded)==start['payload']['size'] and hashlib.sha256(encoded).hexdigest()==start['payload']['sha256']
            attachment=json.loads(encoded)
        body=base64.b64decode(attachment['body_base64'])
        result['payload']={'call_id':request['call_id'],'artifact_id':attachment['artifact_id'],'sha256':hashlib.sha256(body).hexdigest(),'size':len(body),'parts':count,'max_frame':maximum}
    if mode.startswith('network'):
        payload={'page_id':'page-'+'b'*24,'url':'https://example.com','method':'GET','resource_type':'document','body_base64':'','request_id':'net-'+'d'*24,'scope_digest':'e'*64,'cause_call_id':request['call_id']}
        if mode=='network-wrong-cause':payload['cause_call_id']='call-'+'0'*24
        if mode=='network-missing-cause':del payload['cause_call_id']
        result.update(kind='network_request',payload=payload)
        if mode.startswith('network-large'):
            payload.update(body_base64=base64.b64encode(b'x'*180000).decode('ascii'),content_type='application/octet-stream',method='POST',request_version=2)
            if mode=='network-large-wrong-cause':payload['cause_call_id']='call-'+'0'*24
            body=json.dumps(payload).encode();sha=hashlib.sha256(body).hexdigest()
            parts=[('network_request_start',{'size':len(body),'sha256':sha})]
            parts.extend(('network_request_chunk',{'offset':offset,'data':base64.b64encode(body[offset:offset+65536]).decode('ascii')}) for offset in range(0,len(body),65536))
            parts.append(('network_request_end',{'sha256':sha}));sequence-=1
            for kind,data in parts:
                sequence+=1;print(json.dumps(dict(result,sequence=sequence,kind=kind,payload=data)),flush=True)
        else:print(json.dumps(result),flush=True)
        reply=json.loads(sys.stdin.buffer.readline());assert reply['kind']=='network_reply' and reply['call_id']==request['call_id']
        sequence+=1;result.update(sequence=sequence,kind='result',payload={'text':reply['payload']['text']})
    print(json.dumps(result,ensure_ascii=False),flush=True)
    if mode=='once':break
'''


def transport(tmp_path,mode='normal',**kwargs):
    from agentguard.agent.browser_transport import BrowserTransport
    peer=tmp_path/'peer.py';peer.write_text(PEER,encoding='utf-8')
    return BrowserTransport(SESSION,[sys.executable,'-B','-X','utf8','-u',str(peer),mode],**kwargs)


def test_native_transport_round_trip_and_actual_kernel_limits(tmp_path):
    stream=transport(tmp_path)
    try:
        assert stream.alive
        assert stream.host_limits['memory_bytes']==256*1024**2 and stream.host_limits['pids']==4 and stream.host_limits['kill_on_close']
        first=stream.request('snapshot',dict(page_id=PAGE))
        second=stream.request('snapshot',dict(page_id=PAGE))
        assert first==second=={'text':'<script>普通文字</script>'}
    finally:stream.close()
    assert stream.native_cleanup_confirmed
    assert not stream.alive


@pytest.mark.parametrize('mode',['wrong','oversize','eof'])
def test_bad_reply_is_unknown_and_native_peer_is_closed_without_retry(tmp_path,mode):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,mode)
    with pytest.raises(BrowserTransportError) as caught:stream.request('snapshot',dict(page_id=PAGE),timeout=2)
    assert caught.value.state=='unknown' and stream.native_cleanup_confirmed
    with pytest.raises(BrowserTransportError):stream.request('snapshot',dict(page_id=PAGE))


@pytest.mark.parametrize('mode',['stall','ignore'])
def test_deadline_interrupts_blocked_reads_and_writes(tmp_path,mode):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,mode);start=time.monotonic()
    args=dict(page_id=PAGE)
    if mode=='ignore':
        op='action';args.update(revision='e'*64,node_id='node-'+'f'*24,action='fill',values={'text':'x'*16000},approval_digest='1'*64)
    else:op='snapshot'
    with pytest.raises(BrowserTransportError):stream.request(op,args,timeout=.25)
    assert time.monotonic()-start<5 and stream.native_cleanup_confirmed


def test_network_messages_only_use_explicit_host_callback_and_original_call(tmp_path):
    stream=transport(tmp_path,'network');seen=[];bound=[]
    def network(payload):
        assert bound==[payload['cause_call_id']]
        seen.append(payload);return [{'text':'verified host response'}]
    try:assert stream.request('snapshot',dict(page_id=PAGE),network_handler=network,on_dispatch=bound.append)=={'text':'verified host response'}
    finally:stream.close()
    assert len(seen)==1 and stream.native_cleanup_confirmed


def test_dispatch_hook_receives_actual_original_call_once_per_request(tmp_path):
    stream=transport(tmp_path,'call');bound=[]
    try:
        first=stream.request('snapshot',dict(page_id=PAGE),on_dispatch=bound.append)
        second=stream.request('snapshot',dict(page_id=PAGE),on_dispatch=bound.append)
        assert bound==[first['call_id'],second['call_id']]
        assert first['call_id']!=second['call_id'] and [first['received'],second['received']]==[1,2]
    finally:stream.close()


def test_invalid_dispatch_hook_is_refused_before_any_wire_dispatch(tmp_path):
    stream=transport(tmp_path,'call')
    try:
        with pytest.raises(ValueError):stream.request('snapshot',dict(page_id=PAGE),on_dispatch={'call_id':'call-'+'f'*24})
        assert stream.request('snapshot',dict(page_id=PAGE))['received']==1
    finally:stream.close()


def test_failed_dispatch_binding_is_not_started_and_never_sends_or_retries(tmp_path):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,'call');bound=[]
    def refuse(call_id):
        bound.append(call_id);raise PermissionError('Original approval no longer live.')
    try:
        with pytest.raises(BrowserTransportError) as caught:stream.request('snapshot',dict(page_id=PAGE),on_dispatch=refuse)
        assert caught.value.state=='not_started' and len(bound)==1
        fresh=stream.request('snapshot',dict(page_id=PAGE))
        assert fresh['received']==1 and fresh['call_id']!=bound[0]
    finally:stream.close()


@pytest.mark.parametrize('mode',['network-wrong-cause','network-missing-cause'])
def test_network_cause_must_match_actual_transport_call_before_host_callback(tmp_path,mode):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,mode);seen=[]
    def network(payload):seen.append(payload);return [{'text':'must not be sent'}]
    with pytest.raises(BrowserTransportError) as caught:stream.request('snapshot',dict(page_id=PAGE),network_handler=network)
    assert caught.value.state=='unknown' and not seen and stream.native_cleanup_confirmed


def test_after_dispatch_binding_wire_failure_still_has_unknown_outcome(tmp_path):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,'eof');bound=[]
    with pytest.raises(BrowserTransportError) as caught:stream.request('snapshot',dict(page_id=PAGE),on_dispatch=bound.append)
    assert caught.value.state=='unknown' and len(bound)==1 and stream.native_cleanup_confirmed


def test_invalid_operation_is_rejected_before_any_protocol_dispatch(tmp_path):
    stream=transport(tmp_path)
    try:
        with pytest.raises(ValueError):stream.request('evaluate',{'code':'location.href'})
        assert stream.request('snapshot',dict(page_id=PAGE))['text'].startswith('<script>')
    finally:stream.close()


def test_wire_budget_counts_requests_and_replies_together(tmp_path):
    import json
    from agentguard.agent.browser_protocol import encode_frame
    from agentguard.agent.browser_transport import BrowserTransportError
    out=encode_frame(dict(version=1,session_id=SESSION,sequence=1,call_id='call-'+'c'*24,kind='request',payload=dict(operation='snapshot',arguments=dict(page_id=PAGE))))
    incoming=(json.dumps(dict(version=1,session_id=SESSION,sequence=1,call_id='call-'+'c'*24,kind='result',payload={'text':'x'*500}))+ '\n').encode('utf-8')
    stream=transport(tmp_path,'big',wire_limit=max(len(out),len(incoming))+8)
    with pytest.raises(BrowserTransportError):stream.request('snapshot',dict(page_id=PAGE))
    assert stream.native_cleanup_confirmed


def test_native_cleanup_failure_remains_unconfirmed_until_actual_retry(tmp_path,monkeypatch):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,'wrong');original=stream._tree.close
    def fail():raise OSError('synthetic native cleanup observation failure')
    monkeypatch.setattr(stream._tree,'close',fail)
    try:
        with pytest.raises(BrowserTransportError):stream.request('snapshot',dict(page_id=PAGE))
        assert not stream.native_cleanup_confirmed
    finally:
        monkeypatch.setattr(stream._tree,'close',original);stream.close()
    assert stream.native_cleanup_confirmed


def test_idle_eof_is_observable_without_sending_another_operation(tmp_path):
    stream=transport(tmp_path,'once')
    try:
        stream.request('snapshot',dict(page_id=PAGE))
        deadline=time.monotonic()+3
        while stream.alive and time.monotonic()<deadline:time.sleep(.02)
        assert not stream.alive
    finally:stream.close()
    assert stream.native_cleanup_confirmed


def test_large_result_transport_keeps_all_data_and_sequence_across_calls(tmp_path):
    stream=transport(tmp_path,'blob')
    try:
        for _ in range(2):assert stream.request('snapshot',dict(page_id=PAGE))=={'text':'x'*180000}
    finally:stream.close()
    assert stream.native_cleanup_confirmed


@pytest.mark.parametrize('mode',['blob-offset','blob-digest'])
def test_large_result_corruption_is_unknown_without_replay(tmp_path,mode):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,mode)
    with pytest.raises(BrowserTransportError):stream.request('snapshot',dict(page_id=PAGE))
    assert stream.native_cleanup_confirmed


def test_transport_carries_full_screenshot_sized_result_envelope(tmp_path):
    stream=transport(tmp_path,'blob-large')
    try:
        result=stream.request('snapshot',dict(page_id=PAGE))
        assert len(result['text'])==7*1024**2 and set(result['text'])=={'x'}
    finally:stream.close()
    assert stream.native_cleanup_confirmed


def test_uploaded_attachment_uses_original_action_call_and_bounded_frames(tmp_path):
    import hashlib
    stream=transport(tmp_path,'attachment');artifact='artifact-'+'a'*24;body=b'x'*(5*1024**2);bound=[]
    args=dict(page_id=PAGE,revision='e'*64,node_id='node-'+'f'*24,action='upload',values={'artifact_id':artifact},approval_digest='1'*64)
    try:
        result=stream.request('action',args,on_dispatch=bound.append,
            attachment=dict(artifact_id=artifact,sha256=hashlib.sha256(body).hexdigest(),mime_type='application/octet-stream',size=len(body),body=body))
        assert bound==[result['call_id']] and result['artifact_id']==artifact
        assert result['size']==5*1024**2 and result['sha256']==hashlib.sha256(body).hexdigest()
        assert result['parts']>2 and result['max_frame']<=128*1024
    finally:stream.close()


def test_invalid_attachment_is_refused_before_dispatch_binding_or_wire(tmp_path):
    import hashlib
    stream=transport(tmp_path,'call');bound=[];artifact='artifact-'+'a'*24
    args=dict(page_id=PAGE,revision='e'*64,node_id='node-'+'f'*24,action='upload',values={'artifact_id':artifact},approval_digest='1'*64)
    try:
        with pytest.raises(ValueError):stream.request('action',args,on_dispatch=bound.append,
            attachment=dict(artifact_id=artifact,sha256=hashlib.sha256(b'abc').hexdigest(),mime_type='text/plain',size=4,body=b'abc'))
        assert not bound and stream.request('snapshot',dict(page_id=PAGE))['received']==1
    finally:stream.close()


def test_large_network_request_is_reassembled_before_exact_original_call_callback(tmp_path):
    import base64
    stream=transport(tmp_path,'network-large');bound=[];seen=[]
    def network(payload):
        assert payload['cause_call_id']==bound[0] and base64.b64decode(payload['body_base64'])==b'x'*180000
        seen.append(payload);return [{'text':'bounded complete request'}]
    try:assert stream.request('snapshot',dict(page_id=PAGE),network_handler=network,on_dispatch=bound.append)=={'text':'bounded complete request'}
    finally:stream.close()
    assert len(seen)==1


def test_large_network_request_cause_is_checked_before_host_callback(tmp_path):
    from agentguard.agent.browser_transport import BrowserTransportError
    stream=transport(tmp_path,'network-large-wrong-cause');seen=[]
    with pytest.raises(BrowserTransportError):stream.request('snapshot',dict(page_id=PAGE),network_handler=lambda p:seen.append(p))
    assert not seen and stream.native_cleanup_confirmed

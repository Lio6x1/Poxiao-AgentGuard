"""Strict, bounded browser IPC; no executable selectors or arbitrary commands."""
import json
import pytest

SESSION='browser-'+'a'*24
CALL='call-'+'b'*24


def frame(**kw):
    result=dict(version=1,session_id=SESSION,sequence=1,call_id=CALL,kind='request',payload=dict(operation='snapshot',arguments=dict(page_id='page-'+'c'*24)))
    result.update(kw);return result


def test_protocol_preserves_literal_unicode_and_checks_original_session_call_and_sequence():
    from agentguard.agent.browser_protocol import encode_frame,decode_frame
    data=frame(kind='result',payload=dict(text='<script>普通文字</script>'))
    raw=encode_frame(data);assert raw.endswith(b'\n') and len(raw)<128*1024
    assert decode_frame(raw,session_id=SESSION,expected_sequence=1,call_id=CALL)==data
    for kw in (dict(session_id='browser-'+'d'*24,expected_sequence=1,call_id=CALL),dict(session_id=SESSION,expected_sequence=2,call_id=CALL),dict(session_id=SESSION,expected_sequence=1,call_id='call-'+'e'*24)):
        with pytest.raises(ValueError):decode_frame(raw,**kw)


@pytest.mark.parametrize('changes',[dict(version=True),dict(sequence=True),dict(sequence=0),dict(sequence=4097),dict(call_id='model-created-id'),dict(kind='eval'),dict(extra=True),dict(payload=[]),dict(payload={'number':float('nan')})],ids=['bool-version','bool-sequence','zero-sequence','sequence-limit','bad-call','bad-kind','extra-field','bad-payload','nonfinite'])
def test_invalid_headers_are_not_coerced_or_forwarded(changes):
    from agentguard.agent.browser_protocol import encode_frame
    with pytest.raises(ValueError):encode_frame(frame(**changes))


def test_duplicate_json_keys_partial_and_oversize_frames_are_rejected():
    from agentguard.agent.browser_protocol import encode_frame,decode_frame
    raw=encode_frame(frame());duplicate=raw.replace(b'"version":1',b'"version":1,"version":1')
    for value in (duplicate,raw[:-1],b'\xff\n',b'x'*(128*1024)+b'\n'):
        with pytest.raises(ValueError):decode_frame(value,session_id=SESSION,expected_sequence=1)
    with pytest.raises(ValueError):encode_frame(frame(payload={'text':'x'*(128*1024)}))


@pytest.mark.parametrize('operation,arguments',[('evaluate',{'code':'location.href'}),('snapshot',{'selector':'body'}),('close',{'force':True}),('open',{'page_id':'page-'+'c'*24,'url':'file:///etc/passwd'}),('action',{'script':'fetch(...)'})])
def test_request_protocol_has_no_javascript_or_unbounded_command_entry(operation,arguments):
    from agentguard.agent.browser_protocol import validate_request
    with pytest.raises(ValueError):validate_request(dict(operation=operation,arguments=arguments))


def test_malformed_collection_members_are_known_validation_errors():
    from agentguard.agent.browser_protocol import validate_request
    arguments=dict(scope_digest='a'*64,origins=['https://example.com'],methods=[{}],expires_at=100,
        request_limit=1,byte_limit=100,playwright_version='1.63.0',chromium_revision='1243')
    with pytest.raises(ValueError):validate_request(dict(operation='hello',arguments=arguments))


def test_text_fields_remain_literal_data_not_executable_selectors():
    from agentguard.agent.browser_protocol import validate_request
    args=dict(page_id='page-'+'c'*24,revision='d'*64,node_id='node-'+'e'*24,
        action='fill',values={'text':'literal: fetch("https://example.com")'},approval_digest='f'*64)
    assert validate_request(dict(operation='action',arguments=args))['arguments']==args


def test_large_results_are_chunked_without_truncating_unicode_or_original_bytes():
    from agentguard.agent.browser_protocol import result_parts,ResultAssembler,encode_frame
    value={'text':'原始像素或正文'*30000};parts=list(result_parts(value))
    assert parts[0][0]=='result_start' and parts[-1][0]=='result_end'
    assembler=ResultAssembler(parts[0][1]);result=None
    for sequence,(kind,payload) in enumerate(parts,1):
        assert len(encode_frame(frame(sequence=sequence,kind=kind,payload=payload)))<=128*1024
        if sequence>1:result=assembler.consume(kind,payload)
    assert result==value
    with pytest.raises(ValueError):assembler.consume(*parts[-1])


@pytest.mark.parametrize('mutation',['offset','digest','size','duplicate','invalid-json'])
def test_result_assembly_never_publishes_partial_or_corrupted_data(mutation):
    import base64,hashlib
    from agentguard.agent.browser_protocol import ResultAssembler
    raw=b'{"value":1}' if mutation!='invalid-json' else b'not json'
    sha=hashlib.sha256(raw).hexdigest();assembler=ResultAssembler(dict(size=len(raw),sha256=sha))
    chunk=dict(offset=0,data=base64.b64encode(raw).decode('ascii'))
    if mutation=='offset':chunk['offset']=1
    if mutation=='size':chunk['data']=base64.b64encode(raw+b'x').decode('ascii')
    if mutation in ('offset','size'):
        with pytest.raises(ValueError):assembler.consume('result_chunk',chunk)
    else:
        assert assembler.consume('result_chunk',chunk) is None
        with pytest.raises(ValueError):
            if mutation=='duplicate':assembler.consume('result_chunk',chunk)
            else:assembler.consume('result_end',dict(sha256='0'*64 if mutation=='digest' else sha))


def test_upload_attachment_bytes_are_chunked_with_original_artifact_metadata():
    import base64,hashlib
    from agentguard.agent.browser_protocol import attachment_parts,ResultAssembler,encode_frame
    body=b'x'*(5*1024**2);artifact='artifact-'+'a'*24
    parts=list(attachment_parts(dict(artifact_id=artifact,sha256=hashlib.sha256(body).hexdigest(),mime_type='application/octet-stream',size=len(body),body=body),artifact_id=artifact))
    assert parts[0][0]=='attachment_start' and parts[-1][0]=='attachment_end'
    assembler=ResultAssembler(parts[0][1]);value=None
    for sequence,(kind,payload) in enumerate(parts,1):
        assert len(encode_frame(frame(sequence=sequence,kind=kind,payload=payload)))<=128*1024
        if sequence>1:value=assembler.consume(kind.replace('attachment_','result_'),payload)
    assert value=={'version':1,'artifact_id':artifact,'sha256':hashlib.sha256(body).hexdigest(),'mime_type':'application/octet-stream','size':len(body),'body_base64':base64.b64encode(body).decode('ascii')}


@pytest.mark.parametrize('change',[{'artifact_id':'artifact-'+'f'*24},{'sha256':'0'*64},{'size':4},
    {'body':b'x'*(5*1024**2+1)},{'body':'abc'},{'mime_type':'text/plain\r\nCookie: stolen'},{'host_path':'C:/private/secret'}])
def test_attachment_transfer_rejects_changed_identity_bytes_size_mime_and_any_host_path(change):
    import hashlib
    from agentguard.agent.browser_protocol import attachment_parts
    artifact='artifact-'+'a'*24
    value=dict(artifact_id=artifact,sha256=hashlib.sha256(b'abc').hexdigest(),mime_type='text/plain',size=3,body=b'abc');value.update(change)
    with pytest.raises(ValueError):list(attachment_parts(value,artifact_id=artifact))


def test_submit_protocol_preserves_explicit_fields_and_prior_upload_identity():
    from agentguard.agent.browser_protocol import validate_request
    values=dict(fields=[dict(node_id='node-'+'1'*24,text='literal & 原文')],uploads=[dict(node_id='node-'+'2'*24,artifact_id='artifact-'+'3'*24)])
    args=dict(page_id='page-'+'c'*24,revision='d'*64,node_id='node-'+'e'*24,action='submit',values=values,approval_digest='f'*64)
    assert validate_request(dict(operation='action',arguments=args))['arguments']['values']==values
    args['values']={};assert validate_request(dict(operation='action',arguments=args))['arguments']['values']=={}


def test_submit_field_text_utf8_budget_is_shared_and_accepts_exact_sixteen_kib():
    from agentguard.agent.browser_protocol import validate_request
    args=dict(page_id='page-'+'c'*24,revision='d'*64,node_id='node-'+'e'*24,action='submit',approval_digest='f'*64,
        values={'fields':[{'node_id':'node-'+'1'*24,'text':'x'*8192},{'node_id':'node-'+'2'*24,'text':'y'*8192}]})
    assert validate_request(dict(operation='action',arguments=args))['arguments']==args
    args['values']['fields'][1]['text']+='z'
    with pytest.raises(ValueError):validate_request(dict(operation='action',arguments=args))


@pytest.mark.parametrize('values',[
    {'fields':[{'node_id':'node-'+'1'*24,'text':'x'*16385}]},
    {'fields':[{'node_id':'node-'+'1'*24,'text':'原'*6000}]},
    {'fields':[{'node_id':'node-'+'1'*24,'text':'a'},{'node_id':'node-'+'1'*24,'text':'b'}]},
    {'fields':[{'node_id':'node-'+'1'*24,'text':'a'}],'uploads':[{'node_id':'node-'+'1'*24,'artifact_id':'artifact-'+'3'*24}]},
    {'fields':[],'uploads':[{'node_id':'node-'+'2'*24,'artifact_id':'artifact-'+'3'*24},{'node_id':'node-'+'4'*24,'artifact_id':'artifact-'+'5'*24}]},
    {'fields':[{'node_id':'node-'+f'{n:024x}','text':''} for n in range(201)]},
    {'fields':[],'files':[{'node_id':'node-'+'2'*24,'artifact_id':'artifact-'+'3'*24}]},
    {'fields':[{'node_id':'node-'+'1'*24,'text':'a','selector':'#secret'}]},
])
def test_submit_protocol_refuses_oversize_duplicate_or_unbound_field_upload_contract(values):
    from agentguard.agent.browser_protocol import validate_request
    args=dict(page_id='page-'+'c'*24,revision='d'*64,node_id='node-'+'e'*24,action='submit',values=values,approval_digest='f'*64)
    with pytest.raises(ValueError):validate_request(dict(operation='action',arguments=args))

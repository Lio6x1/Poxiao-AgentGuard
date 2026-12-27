"""Strict form serialization and multipart equality; no network is involved."""
import hashlib
import pytest


def module():
    from agentguard.core import browser_forms
    return browser_forms


def parts():
    return [dict(name='message',kind='text',text='hello\nworld'),
        dict(name='attachment',kind='file',artifact_id='artifact-'+'a'*24,mime_type='text/plain',
            body=b'original file',sha256=hashlib.sha256(b'original file').hexdigest(),size=13)]


def multipart(rows=None,boundary='----BrowserBoundary'):
    rows=parts() if rows is None else rows
    result=bytearray()
    for row in rows:
        result.extend(('--'+boundary+'\r\nContent-Disposition: form-data; name="'+row['name']+'"').encode())
        if row['kind']=='file':
            result.extend(('; filename="'+row['artifact_id']+'"\r\nContent-Type: '+row['mime_type']).encode())
            body=row['body']
        else:body=row['text'].replace('\r\n','\n').replace('\r','\n').replace('\n','\r\n').encode()
        result.extend(b'\r\n\r\n'+body+b'\r\n')
    result.extend(('--'+boundary+'--\r\n').encode())
    return bytes(result),'multipart/form-data; boundary='+boundary


def test_form_encodings_bind_actual_utf8_and_browser_crlf_normalization():
    forms=module();fields=[dict(name='message',kind='text',text='a b\n中')]
    assert forms.encode_fields(fields,'application/x-www-form-urlencoded')==b'message=a+b%0D%0A%E4%B8%AD'
    assert forms.encode_fields(fields,'text/plain')=='message=a b\r\n中\r\n'.encode()


def test_multipart_random_boundary_changes_wire_digest_but_never_approved_parts():
    forms=module();approved=parts();body,ctype=multipart(approved)
    receipt=forms.validate_multipart(body,ctype,approved)
    assert receipt['body_sha256']==hashlib.sha256(body).hexdigest() and receipt['body_size']==len(body)
    assert receipt['content_type']==ctype
    second,ctype2=multipart(approved,'----AnotherBoundary')
    assert forms.validate_multipart(second,ctype2,approved)['parts_sha256']==receipt['parts_sha256']


@pytest.mark.parametrize('mode',['extra','duplicate','missing','changed_text','changed_file','filename_alias',
    'extra_header','encoded_filename','nested','transfer_encoding','nonascii_name','ambiguous_boundary','trailing'])
def test_multipart_refuses_any_unapproved_or_ambiguous_wire_part(mode):
    forms=module();approved=parts();body,ctype=multipart(approved)
    if mode=='extra':body,ctype=multipart([*approved,dict(name='extra',kind='text',text='leak')])
    elif mode=='duplicate':body,ctype=multipart([approved[0],*approved])
    elif mode=='missing':body,ctype=multipart(approved[:1])
    elif mode=='changed_text':body=body.replace(b'hello\r\nworld',b'stolen data')
    elif mode=='changed_file':body=body.replace(b'original file',b'changed bytes')
    elif mode=='filename_alias':body=body.replace(approved[1]['artifact_id'].encode(),b'../secret.txt')
    elif mode=='extra_header':body=body.replace(b'Content-Type: text/plain',b'Content-Type: text/plain\r\nX-Extra: hidden')
    elif mode=='encoded_filename':body=body.replace(b'; filename="',b'; filename*="')
    elif mode=='nested':body=body.replace(b'Content-Type: text/plain',b'Content-Type: multipart/mixed; boundary=x')
    elif mode=='transfer_encoding':body=body.replace(b'Content-Type: text/plain',b'Content-Type: text/plain\r\nContent-Transfer-Encoding: base64')
    elif mode=='nonascii_name':body=body.replace(b'name="message"','name="消息"'.encode())
    elif mode=='ambiguous_boundary':ctype+='; boundary=another'
    elif mode=='trailing':body+=b'unapproved trailer'
    with pytest.raises((ValueError,PermissionError)):forms.validate_multipart(body,ctype,approved)


def test_multipart_artifact_limit_stays_5mib_with_bounded_wire_overhead():
    forms=module();row=parts()[1];row.update(body=b'x'*(5*1024**2),size=5*1024**2)
    row['sha256']=hashlib.sha256(row['body']).hexdigest();body,ctype=multipart([row])
    assert forms.validate_multipart(body,ctype,[row])['body_size']==len(body)
    row['body']+=b'x';row['size']+=1;row['sha256']=hashlib.sha256(row['body']).hexdigest();body,ctype=multipart([row])
    with pytest.raises((ValueError,PermissionError)):forms.validate_multipart(body,ctype,[row])


def test_form_names_are_unique_ascii_and_never_header_fragments():
    forms=module()
    for name in ('message\r\nX-Evil: yes','消息','"; filename="secret'):
        with pytest.raises((ValueError,PermissionError)):forms.encode_fields([dict(name=name,kind='text',text='x')],'text/plain')
    with pytest.raises((ValueError,PermissionError)):
        forms.encode_fields([dict(name='same',kind='text',text='x'),dict(name='same',kind='text',text='y')],'text/plain')


def test_html_form_encoding_matches_native_percent_encode_set():
    fields=[dict(name='message',kind='text',text='a~b*c +/%中\nnext')]
    assert module().encode_fields(fields,'application/x-www-form-urlencoded')==b'message=a%7Eb*c+%2B%2F%25%E4%B8%AD%0D%0Anext'


def test_browser_repeated_short_history_metadata_has_lossless_layout_within_existing_budgets():
    from agentguard.core.semantic_compact import pack,unpack
    from agentguard.core.api_capacity import capacity_scope
    from agentguard.core.tokens import MAX_JSON_SOURCE_BINDINGS
    value={'first_history':['observed']*550,'second_history':['observed']*550}
    with capacity_scope('provider-v1'):
        packed=pack(value)
        assert unpack(packed)==value
    pending=[packed];literals=0
    while pending:
        item=pending.pop()
        if type(item) is str:literals+=1
        elif type(item) is list:pending.extend(item)
        elif type(item) is dict:pending.extend(item.values())
    assert literals<=MAX_JSON_SOURCE_BINDINGS==1024


def test_binding_layout_does_not_spend_node_budget_on_metadata_already_in_text_pool():
    from agentguard.core.semantic_compact import pack,unpack
    from agentguard.core.api_capacity import capacity_scope
    metadata='original-metadata-'+('a'*65)
    value={'body':metadata*5,'first':['observed']*700,'second':['observed']*700,'already_pooled':[metadata]*200,'empty':['']*10}
    with capacity_scope('provider-v1'):
        packed=pack(value)
        assert unpack(packed)==value

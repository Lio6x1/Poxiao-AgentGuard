"""Search parsing and source registration with an inert host transport."""
import hashlib
import json
import pytest
from agentguard.core.provenance import SourceLedger
from tests.test_project_ranges import context


def provider(reply=None, endpoint='https://search.example/opensearch'):
    from agentguard.tools.search import SearchProvider
    ctx=context();ledger=SourceLedger();calls=[]
    class Client:
        def fetch(self,url,**options):
            calls.append((url,options))
            raw=json.dumps(reply if reply is not None else ['test',['Title'],['Snippet'],['https://result.example/article']],ensure_ascii=False).encode('utf-8')
            return dict(url=url,status=200,headers={'content-type':'application/json'},body=raw,sha256=hashlib.sha256(raw).hexdigest())
    return SearchProvider(ctx,endpoint=endpoint,ledger=ledger,client=Client()),ctx,ledger,calls


def test_unconfigured_search_leaves_other_capabilities_available_without_request():
    search,ctx,ledger,calls=provider(endpoint=None)
    assert search.capability()=={'available':False,'reason':'not_configured'}
    with pytest.raises(ValueError,match='not_configured'):search.search(ctx,'test',confirm=lambda _:True)
    assert not calls and not ledger.records()


def test_search_confirms_complete_encoded_query_and_registers_actual_sources():
    search,ctx,ledger,calls=provider();previews=[]
    result=search.search(ctx,'test',confirm=lambda p:previews.append(p) or True)
    assert calls[0][0]=='https://search.example/opensearch?q=test'
    assert previews[0]['url']==calls[0][0] and previews[0]['query']=='test'
    assert calls[0][1]['max_bytes']==1024**2
    hit=result['hits'][0];assert hit['title']=='Title' and hit['url']=='https://result.example/article'
    source=ledger.get(hit['source_ref']);raw=ledger.get(result['source_ref'])
    assert source.parent_ids==(raw.source_id,) and json.loads(raw.text)[0]=='test'
    assert search.resolve(ctx,hit['source_ref'])==hit
    # A result URL is source data, never another authorized provider or request.
    assert len(calls)==1 and search.endpoint=='https://search.example/opensearch'


def test_query_characters_cannot_replace_provider_host_or_add_parameters():
    query='a&url=https://private.example/?x=1 #中文'
    search,ctx,_,calls=provider([query,[],[],[]])
    search.search(ctx,query,confirm=lambda _:True)
    from urllib.parse import urlsplit,parse_qs
    parts=urlsplit(calls[0][0])
    assert parts.hostname=='search.example' and parts.path=='/opensearch' and parse_qs(parts.query)=={'q':[query]}


@pytest.mark.parametrize('query',['',' '*3,'x'*513,'hidden\x00query','new\nquery'])
def test_invalid_query_is_refused_before_preview_and_network(query):
    search,ctx,_,calls=provider();previews=[]
    with pytest.raises(ValueError):search.search(ctx,query,confirm=lambda p:previews.append(p) or True)
    assert not previews and not calls


def test_rejection_context_change_or_cancellation_cannot_send_query():
    search,ctx,_,calls=provider()
    with pytest.raises(PermissionError):search.search(ctx,'test',confirm=lambda _:False)
    with pytest.raises(PermissionError):search.search(context('other'),'test',confirm=lambda _:True)
    with pytest.raises(PermissionError):search.search(ctx,'test',confirm=lambda _:True,stop_requested=lambda:True)
    stopped=[False]
    def confirm(_):stopped[0]=True;return True
    with pytest.raises(PermissionError):search.search(ctx,'test',confirm=confirm,stop_requested=lambda:stopped[0])
    assert not calls


@pytest.mark.parametrize('reply',[
    ['other',[],[],[]], ['test',['a'],[],['https://result.example/']],
    ['test',['a']*11,['b']*11,['https://result.example/']*11],
    ['test',[{}],['b'],['https://result.example/']],
    ['test',['a'],['b'],['file:///private']],
    ['test',['a'],['b'],['https://user:password@result.example/']],
    {'query':'test','results':[]}, ['test',['a'],['b']]])
def test_invalid_response_cannot_be_returned_as_search_hits(reply):
    search,ctx,ledger,calls=provider(reply)
    with pytest.raises(ValueError):search.search(ctx,'test',confirm=lambda _:True)
    assert len(calls)==1 and not ledger.records()


def test_search_result_carries_query_source_responsibilities_and_rejects_forged_refs():
    search,ctx,ledger,calls=provider()
    parent=ledger.register('Private task material','user','user://task',labels=('private',),purposes=('task',),recipients=('owner',))
    result=search.search(ctx,'test',confirm=lambda _:True,parent_ids=(parent.source_id,))
    hit=ledger.get(result['hits'][0]['source_ref'])
    assert hit.labels==('private',) and hit.purposes==('task',) and hit.recipients==('owner',)
    with pytest.raises(PermissionError):search.resolve(context('other'),hit.source_id)
    with pytest.raises(PermissionError):search.resolve(ctx,'https://result.example/article')
    with pytest.raises(PermissionError):search.resolve(ctx,parent.source_id)


def test_redirect_and_changed_raw_receipt_are_refused():
    for field,value in (('status',302),('sha256','0'*64),('url','https://other.example/')):
        search,ctx,_,calls=provider();fetch=search.client.fetch
        def changed(url,_field=field,_value=value,**kw):
            result=fetch(url,**kw);result[_field]=_value;return result
        search.client.fetch=changed
        with pytest.raises(ValueError):search.search(ctx,'test',confirm=lambda _:True)
        assert len(calls)==1


@pytest.mark.parametrize('endpoint',['http://search.example/','https://u:p@search.example/',
    'https://search.example/?key=secret','https://search.example/#fragment','https://search.example:444/'])
def test_provider_registration_requires_fixed_credential_free_https_endpoint(endpoint):
    with pytest.raises(ValueError):provider(endpoint=endpoint)

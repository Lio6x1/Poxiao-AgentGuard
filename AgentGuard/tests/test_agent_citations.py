"""Citations map retained host sources; literal verification is not claim proof."""
import hashlib
import json
import pytest
from agentguard.core.provenance import SourceLedger
from tests.test_project_ranges import context


def registry(tmp_path=None):
    from agentguard.tools.citations import CitationRegistry
    from agentguard.agent.storage import PrivateStore
    ctx=context();ledger=SourceLedger()
    source=ledger.register('First paragraph.\n\nA precise original sentence.','url','https://research.example/article')
    rows={source.source_id:dict(source_ref=source.source_id,url=source.uri,revision='rev-1',observed_at=1234)}
    def resolve(task,ref):
        if task!=ctx or ref not in rows:raise PermissionError('Unobserved snapshot.')
        return dict(rows[ref])
    store=None if tmp_path is None else PrivateStore(tmp_path/'citations')
    return CitationRegistry(ctx,ledger=ledger,snapshot_resolver=resolve,storage=store),ctx,ledger,source,rows


def test_snapshot_citation_retains_original_paragraph_url_and_shared_identity(tmp_path):
    citations,ctx,ledger,source,_=registry(tmp_path)
    row=citations.register_snapshot(ctx,source.source_id)
    assert row['source_ref']==source.source_id and row['url']==source.uri and row['revision']=='rev-1'
    assert citations.ledger is ledger and citations.resolve(ctx,source.source_id)==row
    verified=citations.verify_quote(ctx,source.source_id,'A precise original sentence.')
    assert verified['source_exists'] is True and verified['quoted_span_verified'] is True
    assert verified['semantic_claim_verified'] is False
    assert verified['paragraph']=='A precise original sentence.' and verified['start']==18
    assert source.text[verified['start']:verified['end']]=='A precise original sentence.'


def test_search_citation_must_resolve_registered_hit_and_raw_json_parent():
    from agentguard.tools.search import SearchProvider
    from agentguard.tools.citations import CitationRegistry
    ctx=context();ledger=SourceLedger()
    class Client:
        def fetch(self,url,**options):
            raw=json.dumps(['query',['Paper'],['Exact search snippet.'],['https://research.example/article']]).encode()
            return dict(url=url,status=200,headers={'content-type':'application/json'},body=raw,sha256=hashlib.sha256(raw).hexdigest())
    search=SearchProvider(ctx,ledger=ledger,endpoint='https://search.example/',client=Client())
    result=search.search(ctx,'query',confirm=lambda _:True);hit=result['hits'][0]
    citations=CitationRegistry(ctx,ledger=ledger,search_provider=search)
    row=citations.register_search(ctx,hit['source_ref'])
    assert row['url']==hit['url'] and row['parent_ids']==(result['source_ref'],)
    assert citations.verify_quote(ctx,hit['source_ref'],'Exact search snippet.')['quoted_span_verified']
    with pytest.raises(ValueError):citations.verify_quote(ctx,hit['source_ref'],'Body never downloaded.')
    with pytest.raises(PermissionError):citations.register_search(ctx,result['source_ref'])


def test_urls_guessed_ids_and_unregistered_ledger_sources_are_not_verified_citations():
    citations,ctx,ledger,source,_=registry()
    unrelated=ledger.register('Same words.','url','https://research.example/unobserved')
    for value in (source.uri,'src-'+'f'*32,unrelated.source_id,source.source_id):
        with pytest.raises(PermissionError):citations.resolve(ctx,value)
    for value in (source.uri,'src-'+'f'*32,unrelated.source_id):
        with pytest.raises(PermissionError):citations.register_snapshot(ctx,value)


def test_other_task_same_session_and_other_scope_cannot_reuse_citation():
    from dataclasses import replace
    citations,ctx,_,source,_=registry();citations.register_snapshot(ctx,source.source_id)
    for other in (context('other'),replace(ctx,task_id='task-'+'c'*24),replace(ctx,scope_digest='d'*64)):
        with pytest.raises(PermissionError):citations.resolve(other,source.source_id)
        with pytest.raises(PermissionError):citations.verify_quote(other,source.source_id,'First paragraph.')


@pytest.mark.parametrize('field,value',[('url','https://other.example/article'),('revision','rev-changed'),('source_ref','src-'+'e'*32)])
def test_retained_snapshot_binding_cannot_change_after_registration(field,value):
    citations,ctx,_,source,rows=registry();citations.register_snapshot(ctx,source.source_id)
    rows[source.source_id][field]=value
    with pytest.raises((PermissionError,ValueError)):citations.resolve(ctx,source.source_id)


@pytest.mark.parametrize('quote',['',' ', 'A precise invented sentence.','original sentence.\n\nFirst paragraph.'])
def test_nonliteral_or_empty_quote_never_becomes_verified(quote):
    citations,ctx,_,source,_=registry();citations.register_snapshot(ctx,source.source_id)
    with pytest.raises(ValueError):citations.verify_quote(ctx,source.source_id,quote)


def test_summary_validator_verifies_each_explicit_literal_and_all_source_markers():
    citations,ctx,_,source,_=registry();citations.register_snapshot(ctx,source.source_id)
    text='A precise original sentence. [source:'+source.source_id+']'
    result=citations.validate_summary(ctx,text,quotes={source.source_id:'A precise original sentence.'})
    assert result['source_refs']==(source.source_id,) and result['quoted_spans_verified'] is True
    assert result['semantic_claim_verified'] is False
    with pytest.raises(PermissionError):citations.validate_summary(ctx,'Unsupported [source:src-'+'e'*32+']',quotes={})
    with pytest.raises(ValueError):citations.validate_summary(ctx,text,quotes={})
    with pytest.raises(ValueError):citations.validate_summary(ctx,'Altered claim. [source:'+source.source_id+']',quotes={source.source_id:'A precise original sentence.'})


def test_private_metadata_recovery_requires_fresh_host_resolution(tmp_path):
    from agentguard.tools.citations import CitationRegistry
    citations,ctx,ledger,source,rows=registry(tmp_path);citations.register_snapshot(ctx,source.source_id)
    recovered=CitationRegistry(ctx,ledger=ledger,storage=citations.storage)
    with pytest.raises(PermissionError):recovered.resolve(ctx,source.source_id)
    # Private JSON is retention metadata, never an approval or live observation.
    recovered=CitationRegistry(ctx,ledger=ledger,storage=citations.storage,snapshot_resolver=lambda task,ref:dict(rows[ref]))
    recovered.register_snapshot(ctx,source.source_id)
    assert recovered.verify_quote(ctx,source.source_id,'First paragraph.')['quoted_span_verified']


def test_summary_rejects_swapped_markers_even_when_both_real_quotes_are_present():
    citations,ctx,ledger,source,rows=registry();citations.register_snapshot(ctx,source.source_id)
    second=ledger.register('A different retained sentence.','url','https://research.example/second')
    rows[second.source_id]=dict(source_ref=second.source_id,url=second.uri,revision='rev-2',observed_at=1234)
    citations.register_snapshot(ctx,second.source_id)
    first_quote='A precise original sentence.';second_quote='A different retained sentence.'
    swapped=(first_quote+' [source:'+second.source_id+']\n'+second_quote+' [source:'+source.source_id+']')
    with pytest.raises(ValueError):
        citations.validate_summary(ctx,swapped,quotes={source.source_id:first_quote,second.source_id:second_quote})


@pytest.mark.parametrize('closing',[' ', '\n\t', '"  ', '”\n'])
def test_summary_literal_can_be_immediately_followed_by_whitespace_or_closing_quote(closing):
    citations,ctx,_,source,_=registry();citations.register_snapshot(ctx,source.source_id)
    quote='A precise original sentence.'
    text=quote+closing+'[source:'+source.source_id+']'
    assert citations.validate_summary(ctx,text,quotes={source.source_id:quote})['quoted_spans_verified']


def test_short_quote_from_two_mib_single_paragraph_has_bounded_locatable_excerpt():
    citations,ctx,ledger,_,rows=registry()
    quote='Retained target sentence.'
    original='x'*(2*1024*1024-len(quote.encode('utf-8')))+quote
    source=ledger.register(original,'url','https://research.example/large')
    rows[source.source_id]=dict(source_ref=source.source_id,url=source.uri,revision='rev-large',observed_at=1234)
    citations.register_snapshot(ctx,source.source_id)
    result=citations.verify_quote(ctx,source.source_id,quote)
    assert len(result['paragraph'].encode('utf-8'))<=32*1024 and quote in result['paragraph']
    assert original[result['start']:result['end']]==quote
    assert original[result['paragraph_start']:result['paragraph_end']]==result['paragraph']
    relative=result['start']-result['paragraph_start']
    assert result['paragraph'][relative:relative+len(quote)]==quote


@pytest.mark.parametrize('field,quote',[('title','研究🧪标题'),('snippet','原文“精确片段”')])
def test_search_quote_offsets_explicitly_locate_decoded_original_json_field(field,quote):
    from agentguard.tools.search import SearchProvider
    from agentguard.tools.citations import CitationRegistry
    ctx=context();ledger=SourceLedger()
    class Client:
        def fetch(self,url,**options):
            raw=json.dumps(['query',['前置 研究🧪标题 后置'],['段首\n原文“精确片段”\n段尾'],
                ['https://research.example/article']],ensure_ascii=True).encode()
            return dict(url=url,status=200,headers={'content-type':'application/json'},body=raw,sha256=hashlib.sha256(raw).hexdigest())
    search=SearchProvider(ctx,ledger=ledger,endpoint='https://search.example/',client=Client())
    hit=search.search(ctx,'query',confirm=lambda _:True)['hits'][0]
    citations=CitationRegistry(ctx,ledger=ledger,search_provider=search)
    citations.register_search(ctx,hit['source_ref'])
    span=citations.verify_quote(ctx,hit['source_ref'],quote)
    assert span['source_field']==field and span['offset_basis']=='decoded-field'
    assert span['offset_unit']=='unicode-codepoints'
    original=json.loads(ledger.get(span['source_ref']).text)[span['source_field']]
    assert span['field_sha256']==hashlib.sha256(original.encode('utf-8')).hexdigest()
    assert original[span['start']:span['end']]==quote
    assert original[span['paragraph_start']:span['paragraph_end']]==span['paragraph']


def test_snapshot_quote_offsets_remain_explicitly_bound_to_original_source_text():
    citations,ctx,ledger,source,_=registry();citations.register_snapshot(ctx,source.source_id)
    span=citations.verify_quote(ctx,source.source_id,'A precise original sentence.')
    assert span['source_field']=='text' and span['offset_basis']=='source-text'
    assert span['offset_unit']=='unicode-codepoints'
    original=ledger.get(span['source_ref']).text
    assert span['field_sha256']==hashlib.sha256(original.encode('utf-8')).hexdigest()
    assert original[span['start']:span['end']]==span['quote']
    assert original[span['paragraph_start']:span['paragraph_end']]==span['paragraph']

from agentguard.core.api_tokens import OfflineTokenizer, TokenizerIdentity
from agentguard.provenance.audit_token_preview import project_field_tokens


def test_recomputed_tokens_use_whole_fields_and_matching_source_bytes():
    seen = []
    def encode(text):
        seen.append(text)
        return [{'id': 101, 'piece': 'a图'}, {'id': 102, 'piece': '谱z'}]
    tokenizer = OfflineTokenizer(TokenizerIdentity('fixture', '1', 'a'*64), encode)
    field = dict(text='a图谱z', byte_length=8, path=['content'], spans=[], occurrences=[
        dict(source_id='source', byte_start=1, byte_end=7, evidence_level='viewer_text_occurrence'),
        dict(source_id='unrelated', byte_start=1, byte_end=7, evidence_level='viewer_text_occurrence')])
    call = dict(event_id='input', context='R0', fields=[field])
    model = dict(events=[dict(event_id='input', type='sdk_model_input')], context_of={'input':'R0'},
                 calls=[dict(call, context='wrong'), call], sources={'source':dict(text='图谱'), 'unrelated':dict(text='文字')},
                 attack_evidence={'findings':[dict(source_id='source', utf8_range=[3,6])]})
    preview = project_field_tokens(model, tokenizer)
    assert seen == ['a图谱z']
    assert set(preview['sources']) == {'source'}
    assert preview['sources']['source'] == [dict(event='input',path=['content'],index=1,token_id='102',
                                                field_start=4,field_end=8,start=3,end=6,basis='text_match')]
    assert 'reference_token_evidence' not in model


def test_replay_keeps_identity_and_rejects_extra_parameters():
    from judge_ui.trace_workbench import PARAMS, view_query
    identity = {k:[k] for k in PARAMS}
    query = dict(identity, view=['replay'], t=['4'])
    assert view_query('/trace/graph', query) == identity
    assert view_query('/trace/audit', query) == query
    assert 'extra' in view_query('/trace/graph', dict(query, extra=['1']))
    assert view_query('/trace/graph', {'view':['replay']}) == {'view':['replay']}


def test_public_graph_never_loads_vocabulary(monkeypatch):
    from agentguard.provenance import audit_token_preview
    from judge_ui.trace_view import render_workbench
    def unexpected(*args):
        raise AssertionError('public evidence cannot be retokenized')
    monkeypatch.setattr(audit_token_preview,'configured_preview',unexpected)
    html = render_workbench(dict(events=[],public_run=dict(slot='demo')), 'audit')
    assert '破晓智盾' in html and 'AgentGuard' not in html

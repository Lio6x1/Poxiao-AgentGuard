"""Detached exact provenance projection without generic copying of primitives."""
import cProfile
from dataclasses import asdict, dataclass

import pytest

from agentguard.core.tokens import PromptSpan, TextView


def test_standard_span_projection_avoids_recursive_dataclass_copies():
    view=TextView('x'*2048,tuple(PromptSpan(i,i+1) for i in range(2048)))
    profile=cProfile.Profile()
    actual=profile.runcall(view.as_dict)
    assert actual==dict(text=view.text,spans=[asdict(span) for span in view.spans])
    recursive=sum(entry.callcount for entry in profile.getstats()
                  if not isinstance(entry.code,str) and entry.code.co_name=='_asdict_inner')
    assert recursive==0, f'primitive spans used {recursive} recursive copy operations'


def test_fresh_projection_keeps_every_origin_field_and_transform_order():
    span=PromptSpan(0,4,'source-a',2,6,('analysis_nfkc','json'),'document')
    view=TextView('data',(span,))
    first=view.as_dict()
    assert first==dict(text='data',spans=[asdict(span)])
    assert list(first['spans'][0])==list(PromptSpan.__dataclass_fields__)
    first['spans'][0]['source_id']='other'
    first['spans'].clear()
    assert view.as_dict()==dict(text='data',spans=[asdict(span)])
    assert type(view.as_dict()['spans'][0]['transforms']) is tuple
    assert TextView.from_dict(view.as_dict())==view


@pytest.mark.parametrize('field,value',[
    ('source_id',['source']),('source_start',{'offset':[0]}),
    ('source_end',[1]),('kind',{'metadata':['host']}),('source_start',False),
],ids=['source-list','start-mapping','end-list','kind-mapping','bool-offset'])
def test_nonstandard_existing_field_values_keep_deepcopy_compatibility(field,value):
    span=PromptSpan(**{'start':0,'end':1,field:value})
    view=TextView('x',(span,))
    actual=view.as_dict()
    assert actual==dict(text='x',spans=[asdict(span)])
    if isinstance(value,(list,dict)):
        assert actual['spans'][0][field] is not value
        actual['spans'][0][field].clear()
        assert getattr(span,field)==value and value


def test_dataclass_subclass_extra_fields_are_not_lost():
    @dataclass(frozen=True)
    class ExtendedSpan(PromptSpan):
        extra: tuple=('retained',)
    span=ExtendedSpan(0,1)
    assert TextView('x',(span,)).as_dict()==dict(text='x',spans=[asdict(span)])


def test_string_subclass_mutable_metadata_still_gets_detached():
    class Tagged(str):pass
    kind=Tagged('host');kind.metadata=['original']
    span=PromptSpan(0,1,kind=kind)
    result=TextView('x',(span,)).as_dict()['spans'][0]
    assert type(result['kind']) is Tagged and result['kind'] is not kind
    result['kind'].metadata.append('changed')
    assert kind.metadata==['original']


def test_transform_subclass_metadata_still_gets_detached():
    class Tagged(str):pass
    transform=Tagged('json');transform.metadata=['original']
    result=TextView('x',(PromptSpan(0,1,transforms=(transform,)),)).as_dict()['spans'][0]
    assert result['transforms'][0] is not transform
    result['transforms'][0].metadata.clear()
    assert transform.metadata==['original']

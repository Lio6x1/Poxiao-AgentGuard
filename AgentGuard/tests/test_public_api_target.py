"""Offline parsing only; fixed public target helper never sends from tests."""
from agentguard.infrastructure.resources import resource_path
import importlib.util
import json
from pathlib import Path
import pytest

PATH=resource_path(Path(__file__).resolve().parents[1], 'docs/history/v5/evidence/codex-sdk-network-20261016/public_target.py')
from scripts.validation import public_target as target


def response():
    return dict(Status=0,TC=False,Question=[dict(name='api.deepseek.com.',type=1)],Answer=[
        dict(name='api.deepseek.com.',type=5,TTL=30,data='cdn.example.'),
        dict(name='cdn.example.',type=1,TTL=20,data='8.8.8.8')])


def test_closed_cname_chain_preserves_ttl_and_actual_public_ipv4():
    assert target.parse(json.dumps(response()).encode())==dict(
        addresses=['8.8.8.8'],ttl=20,chain=['api.deepseek.com','cdn.example'])


@pytest.mark.parametrize('mutation',['duplicate','truncated','status-bool','question','ttl-bool','zero-ttl',
    'private','fakeip','multicast','reserved','unrelated','cyclic','ambiguous','trailing-dot','oversized'])
def test_bad_answers_never_become_selected_targets(mutation):
    row=response();answer=row['Answer']
    if mutation=='truncated':row['TC']=True
    elif mutation=='status-bool':row['Status']=False
    elif mutation=='question':row['Question'][0]['name']='other.example'
    elif mutation=='ttl-bool':answer[0]['TTL']=True
    elif mutation=='zero-ttl':answer[0]['TTL']=0
    elif mutation in ('private','fakeip','multicast','reserved'):
        answer[1]['data']={'private':'10.0.0.1','fakeip':'198.18.0.1','multicast':'224.0.0.1','reserved':'240.0.0.1'}[mutation]
    elif mutation=='unrelated':answer.append(dict(name='unrelated.example',type=1,TTL=20,data='1.1.1.1'))
    elif mutation=='cyclic':answer[1]=dict(name='cdn.example.',type=5,TTL=20,data='api.deepseek.com')
    elif mutation=='ambiguous':answer.append(dict(name='api.deepseek.com',type=1,TTL=20,data='1.1.1.1'))
    elif mutation=='trailing-dot':row['Question'][0]['name']='api.deepseek.com..'
    raw=json.dumps(row).encode()
    if mutation=='duplicate':raw=raw.replace(b'"Status": 0',b'"Status": 1, "Status": 0')
    elif mutation=='oversized':raw+=b' '*32768
    with pytest.raises(ValueError):target.parse(raw)

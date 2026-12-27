"""Real isolated file effects through typed Reviewer and existing confirmation."""
import io
import json
from pathlib import Path
import threading

import pytest

from agentguard.core.model_contract import canonical_json
from test_jev_review import typed_answer


@pytest.mark.parametrize('approve',[True,False])
def test_real_file_effect_still_requires_exact_human_choice(tmp_path,monkeypatch,approve):
    from judge_ui.chat_files import Workspace,FileToolHost
    from agentguard.core.jev_provider import JevAdapter
    from agentguard.core import model_gateway
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.core.model_providers import ADAPTER_EXISTING_API
    original=model_gateway.build_adapter;calls=[]
    class Opener:
        def open(self,request,timeout):
            wire=json.loads(request.data);calls.append(wire)
            response=io.BytesIO(canonical_json(typed_answer(wire['questions'])).encode());response.status=200;return response
    def build(profile,**kwargs):
        if profile.adapter=='jev-system-one-v1':return JevAdapter(profile,api_key='fixture',opener=Opener())
        if profile.adapter == ADAPTER_EXISTING_API:
            class UnusedTransport:
                def open(self, *args, **kwargs):
                    pytest.fail('the file review must use only the JEV fixture')
            kwargs['credentials'] = {'api_key': 'fixture', 'opener': UnusedTransport()}
        return original(profile,**kwargs)
    monkeypatch.setattr(model_gateway,'build_adapter',build)
    monkeypatch.setenv('JEV_API_KEY','fixture')
    workspace=Workspace(tmp_path,'chat-'+'c'*24);confirmed=[]
    reviewed_at_prompt = []
    def confirm(proposal):
        # The prompt is built from the first review, before any file effect.
        assert not (workspace.root / 'outputs/note.txt').exists()
        assert len(calls) == 1 and calls[0]['questions']
        reviewed_at_prompt.append(len(calls))
        confirmed.append(proposal)
        return approve
    host=FileToolHost(workspace,project_root=Path(__file__).resolve().parents[1],goal='Write my note.',
        stop=threading.Event(),confirm=confirm,report=lambda _:None,reviewer_backend='jev')
    try:
        arguments = dict(path='outputs/note.txt', content='Exact approved contents')
        if approve:
            host.call('write_file', arguments)
        else:
            with pytest.raises(ChatStreamError) as rejected:
                host.call('write_file', arguments)
            assert rejected.value.code == 'rejected'
        assert bool((workspace.root/'outputs/note.txt').exists()) is approve
        assert len(confirmed)==1 and confirmed[0]['content']=='Exact approved contents'
        if approve:
            assert workspace.download('outputs/note.txt')==b'Exact approved contents'
            assert calls and host.runtime.reviewer.client.last_algorithm_receipt.algorithm_id=='jev-reviewer'
            assert host.runtime.reviewer.client.last_algorithm_receipt.evidence_scope=='algorithm-derived'
        else:
            assert reviewed_at_prompt == [1]
            assert calls[reviewed_at_prompt[0]:] == [], 'A rejected write must not trigger another review.'
    finally:host.close()

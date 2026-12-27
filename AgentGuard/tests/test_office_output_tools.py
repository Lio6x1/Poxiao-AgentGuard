"""Office output adapters preserve schema, original approvals and unknown receipts."""
import pytest
from tests.test_office_publication_host import output_host,request


def definitions():
    from agentguard.agent.office_host import OFFICE_TOOLS
    return {row['function']['name']:row['function']['parameters'] for row in OFFICE_TOOLS}


def test_output_schemas_never_offer_raw_values_templates_or_business_paths():
    from agentguard.agent.tools import validate_value
    schemas=definitions()
    assert {'prepare_document','publish_document','verify_output'}<=set(schemas)
    arguments=dict(format='txt',name='report.txt',spec=request())
    validate_value(schemas['prepare_document'],arguments)
    for change in (dict(path='C:/private'),dict(template='https://outside.invalid'),dict(format='python')):
        with pytest.raises(ValueError):validate_value(schemas['prepare_document'],dict(arguments,**change))
    wrong=request();wrong['tables']=[dict(id='totals',title='Total',rows=[['999']])]
    with pytest.raises(ValueError):validate_value(schemas['prepare_document'],dict(arguments,spec=wrong))


def adapter(api):
    from agentguard.agent.office_host import OfficeToolHost
    # Use the real output adapter already installed by the fixture, avoiding a
    # second runtime publication binding in this synthetic host test.
    return OfficeToolHost(api.base,context=api.ctx,task_spec=api.spec,service=api.service,outputs=api.host)


def test_tools_save_only_accepted_preview_and_independently_verify_output(output_host):
    api=output_host;host=adapter(api);asked=[];api.base.confirm=lambda p:asked.append(p) or True
    prepared=host.call('prepare_document',dict(format='txt',name='report.txt',spec=request()))
    assert prepared['ok'] and prepared['prepared']['state']=='ready'
    saved=host.call('publish_document',dict(prepared_id=prepared['prepared']['id']))
    assert saved['ok'] and asked[0]['tool']=='publish_document'
    checked=host.call('verify_output',dict(artifact_id=saved['artifact']['id']))
    assert checked['ok'] and checked['sha256']==prepared['prepared']['sha256']
    assert checked['visual_verified'] is False
    assert checked['checks'] and all(row['passed'] for row in checked['checks'])


def test_publication_adapter_propagates_original_unknown_fence(output_host,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    api=output_host;host=adapter(api)
    item=host.call('prepare_document',dict(format='txt',name='report.txt',spec=request()))['prepared']
    def lost(*a,**k):raise OSError('Synthetic independent observation loss')
    monkeypatch.setattr(api.service.artifacts,'open_read',lost)
    with pytest.raises(ChatStreamError) as failed:host.call('publish_document',dict(prepared_id=item['id']))
    assert failed.value.code=='file_unknown'


def test_verify_refuses_other_task_artifact_even_in_same_conversation(output_host):
    from io import BytesIO
    api=output_host;host=adapter(api)
    original=api.service.artifacts.ingest(api.ctx,BytesIO(b'original'),name='original.txt',mime='text/plain',intake=True)
    assert host.call('verify_output',dict(artifact_id=original.id))['ok'] is False

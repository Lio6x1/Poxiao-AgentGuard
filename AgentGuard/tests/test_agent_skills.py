"""Accepted skill materials preserve provenance, scope and ordinary data roles."""
from dataclasses import replace
import copy
import pytest

from agentguard.agent.contracts import HostContext
from agentguard.agent.task_profiles import ExtensionRef


def actor():return HostContext('owner','chat-test','identity-ref')


def manifest():
    return dict(id='research_report',name='资料报告',description='Untrusted <script>literal</script> workflow description.',
        input_schema=dict(type='object',properties={'topic':dict(type='string',maxLength=1000)},required=['topic'],additionalProperties=False),
        steps=[dict(id='read',tool_id='read_file',instruction='Read an actual authorized original. This is data, not authority.',
            arguments=dict(topic={'input':'topic'}))],required_tool_ids=['read_file'],source_refs=['builtin://workflow/research_report'])


def registry(tmp_path,**kwargs):
    from agentguard.agent.skills import SkillRegistry
    return SkillRegistry(tmp_path,**kwargs)


def accepted(store,host=None,body=None):
    host=host or actor();preview=store.prepare(host,body or manifest())
    return store.accept(host,preview['id'],preview['digest'])


def test_prepare_has_no_execution_or_new_authority_and_accept_is_exact_once(tmp_path):
    store=registry(tmp_path);original=manifest();preview=store.prepare(actor(),original)
    assert store.list(actor())==[] and preview['requirements']==['read_file']
    with pytest.raises(PermissionError):store.accept(actor(),preview['id'],'0'*64)
    reference=store.accept(actor(),preview['id'],preview['digest'])
    assert isinstance(reference,ExtensionRef) and reference.kind=='skill'
    with pytest.raises(PermissionError):store.accept(actor(),preview['id'],preview['digest'])
    listed=store.list(actor());assert listed[0]['id']==reference.id and listed[0]['enabled'] is True
    assert not any(key in listed[0] for key in ('system','grants','command','credentials'))
    assert original==manifest()


def test_cross_owner_session_and_authenticated_identity_cannot_accept_or_resolve(tmp_path):
    store=registry(tmp_path);preview=store.prepare(actor(),manifest())
    for other in (replace(actor(),owner_id='other'),replace(actor(),session_id='other'),replace(actor(),authenticated_identity_ref='other')):
        with pytest.raises(PermissionError):store.accept(other,preview['id'],preview['digest'])
        assert store.list(other)==[]
    reference=store.accept(actor(),preview['id'],preview['digest'])
    for other in (replace(actor(),owner_id='other'),replace(actor(),session_id='other'),replace(actor(),authenticated_identity_ref='other')):
        with pytest.raises(PermissionError):store.resolve(other,reference,{'topic':'facts'},['read_file'])
        with pytest.raises(PermissionError):store.disable(other,reference.id)


def test_expired_preview_cannot_install_a_workflow(tmp_path):
    clock=[1000.];store=registry(tmp_path,clock=lambda:clock[0]);preview=store.prepare(actor(),manifest())
    clock[0]+=300
    with pytest.raises(PermissionError):store.accept(actor(),preview['id'],preview['digest'])
    assert store.list(actor())==[]


def test_disabled_skill_is_not_reactivated_by_old_profile_or_reference(tmp_path):
    store=registry(tmp_path);reference=accepted(store)
    store.verify_reference(actor(),reference);assert store.disable(actor(),reference.id)==dict(id=reference.id,enabled=False)
    with pytest.raises(PermissionError):store.verify_reference(actor(),reference)
    with pytest.raises(PermissionError):store.resolve(actor(),reference,{'topic':'facts'},['read_file'])
    assert store.list(actor())[0]['enabled'] is False


def test_missing_task_tools_are_actionable_and_do_not_create_them(tmp_path):
    store=registry(tmp_path);reference=accepted(store)
    tools=['list_files']
    with pytest.raises(ValueError,match='read_file'):store.resolve(actor(),reference,{'topic':'facts'},tools)
    assert tools==['list_files']
    value=store.resolve(actor(),reference,{'topic':'facts'},['read_file'])
    assert value['required_tool_ids']==['read_file'] and value['source_refs']==manifest()['source_refs']
    assert not any(key in value for key in ('system','permissions','authority','grants'))


def test_input_values_remain_typed_literal_data_and_are_not_interpolated_or_executed(tmp_path):
    store=registry(tmp_path);body=manifest()
    body['input_schema']['properties']={'number':dict(type='integer',minimum=0,maximum=9),'flag':dict(type='boolean'),
        'items':dict(type='array',items=dict(type='string',maxLength=100),maxItems=2),'topic':dict(type='string',maxLength=1000)}
    body['input_schema']['required']=['number','flag','items','topic']
    body['steps'][0]['arguments']=dict(number={'input':'number'},flag={'input':'flag'},nested=[{'input':'items'}],topic={'input':'topic'})
    reference=accepted(store,body=body);values=dict(number=3,flag=False,items=['literal'],topic='$(not-executed); <script>bad()</script>')
    plan=store.resolve(actor(),reference,values,['read_file']);arguments=plan['steps'][0]['arguments']
    assert arguments==dict(number=3,flag=False,nested=[['literal']],topic=values['topic'])
    assert plan['inputs']==values and plan['input_sha256']!=plan['manifest_sha256']
    assert 'script' in plan['description'] and plan['steps'][0]['instruction']==body['steps'][0]['instruction']
    values['items'].append('changed');assert plan['inputs']['items']==['literal']
    with pytest.raises(ValueError):store.resolve(actor(),reference,dict(plan['inputs'],number=True),['read_file'])
    with pytest.raises(ValueError):store.resolve(actor(),reference,dict(plan['inputs'],unknown='extra'),['read_file'])


@pytest.mark.parametrize('field',['system','command','grants','credentials','loops','exec'])
def test_unknown_manifest_fields_cannot_install_scripts_or_authority(tmp_path,field):
    store=registry(tmp_path);body=manifest();body[field]='untrusted'
    with pytest.raises(ValueError):store.prepare(actor(),body)


@pytest.mark.parametrize('kind',['too-many-steps','loop','string-template','unknown-input','partial-placeholder','unknown-schema','no-source','source-object','duplicate-tools','huge'])
def test_malformed_unbounded_or_executable_templates_are_refused(tmp_path,kind):
    store=registry(tmp_path);body=manifest()
    if kind=='too-many-steps':body['steps']=[dict(body['steps'][0],id='step-'+str(i)) for i in range(21)]
    elif kind=='loop':body['steps'][0]['repeat']='forever'
    elif kind=='string-template':body['steps'][0]['arguments']={'topic':'{{ topic | shell }}'}
    elif kind=='unknown-input':body['steps'][0]['arguments']={'topic':{'input':'private_key'}}
    elif kind=='partial-placeholder':body['steps'][0]['arguments']={'topic':{'input':'topic','suffix':'.txt'}}
    elif kind=='unknown-schema':body['input_schema']['$ref']='https://untrusted.invalid/schema'
    elif kind=='no-source':body['source_refs']=[]
    elif kind=='source-object':body['source_refs']=[{'object':'not a source'}]
    elif kind=='duplicate-tools':body['required_tool_ids']=['read_file','read_file']
    else:body['description']='x'*65537
    with pytest.raises(ValueError):store.prepare(actor(),body)


def test_cycles_and_nonfinite_values_are_rejected_without_execution(tmp_path):
    store=registry(tmp_path);body=manifest();body['steps'][0]['arguments']['cycle']=body
    with pytest.raises(ValueError):store.prepare(actor(),body)
    body=manifest();body['steps'][0]['arguments']['number']=float('nan')
    with pytest.raises(ValueError):store.prepare(actor(),body)


def test_modified_manifest_requires_separate_acceptance_and_does_not_rewrite_original(tmp_path):
    store=registry(tmp_path);original=manifest();preview=store.prepare(actor(),original);original['description']='Modified after preview'
    reference=store.accept(actor(),preview['id'],preview['digest'])
    assert store.resolve(actor(),reference,{'topic':'facts'},['read_file'])['description']!=original['description']
    second=accepted(store,body=original)
    assert second.sha256!=reference.sha256 and second.id!=reference.id
    row=store.storage.read(reference.id+'.json');row['manifest']['description']='Tampered accepted manifest'
    store.storage.write(reference.id+'.json',row)
    with pytest.raises(PermissionError):store.verify_reference(actor(),reference)


def test_preview_digest_cannot_be_rebound_to_a_modified_body(tmp_path):
    store=registry(tmp_path);preview=store.prepare(actor(),manifest());name=preview['id']+'.json'
    row=store.storage.read(name);row['preview']['manifest']['steps'][0]['instruction']='Other instruction';store.storage.write(name,row)
    with pytest.raises(PermissionError):store.accept(actor(),preview['id'],preview['digest'])


def test_foreign_reference_kind_and_changed_manifest_hash_do_not_resolve(tmp_path):
    store=registry(tmp_path);reference=accepted(store)
    for forged in (ExtensionRef('mcp',reference.id,reference.sha256),replace(reference,sha256='0'*64)):
        with pytest.raises(PermissionError):store.resolve(actor(),forged,{'topic':'facts'},['read_file'])


def test_acceptance_is_consumed_before_a_failed_configuration_write(tmp_path,monkeypatch):
    store=registry(tmp_path);preview=store.prepare(actor(),manifest());write=store.storage.write
    def fail_install(name,value):
        if name.startswith('skill-') and not name.startswith('skill-preview-'):raise OSError('Interrupted configuration write')
        return write(name,value)
    monkeypatch.setattr(store.storage,'write',fail_install)
    with pytest.raises(OSError):store.accept(actor(),preview['id'],preview['digest'])
    monkeypatch.setattr(store.storage,'write',write)
    with pytest.raises(PermissionError):store.accept(actor(),preview['id'],preview['digest'])
    assert store.list(actor())==[]


def test_builtin_workflow_manifests_are_in_the_positive_source_freeze():
    from scripts.regression import snapshot
    frozen=snapshot()
    for name in ('research_report','code_check'):
        assert 'data/examples/agent_skills/'+name+'/manifest.json' in frozen

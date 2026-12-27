"""Accepted extension identity is in the original task scope, not UI history."""
from dataclasses import replace
import pytest
from agentguard.agent.contracts import HostContext,TaskContext,TaskSpec


def host():return HostContext('owner','chat-test','identity-ref')
def context():return TaskContext('owner','chat-test','task-'+'a'*24,'task-'+'a'*24,'b'*64)


def store_at(tmp_path):
    from agentguard.agent.task_profiles import TaskProfiles,ExtensionRef
    reference=ExtensionRef('mcp','mcp-config-123','c'*64);active={reference.id:reference}
    def verify(actor,ref):
        if actor!=host() or active.get(ref.id)!=ref:raise PermissionError('Reference revoked or belongs to another user.')
    return TaskProfiles(tmp_path,verify_reference=verify),reference,active


def test_new_profile_is_immutable_and_original_tool_set_carries_its_identity(tmp_path):
    from agentguard.agent.task_profiles import strip_profile
    store,ref,active=store_at(tmp_path)
    identifier=store.create(host(),'general',references=(ref,))
    spec=TaskSpec('chat-test','request','Read the accepted document.',tool_set_id=identifier)
    assert identifier.startswith('general--profile-') and strip_profile(identifier)=='general'
    value=store.resolve(host(),context(),spec)
    assert value['references']==[dict(kind='mcp',id=ref.id,sha256=ref.sha256)] and value['base_tool_set']=='general'
    assert store.create(host(),'general',references=(ref,))==identifier
    assert store.create(host(),'general')=='general'
    assert store.resolve(host(),context(),replace(spec,tool_set_id='general')) is None


def test_revocation_and_cross_context_refuse_without_new_capability(tmp_path):
    store,ref,active=store_at(tmp_path);identifier=store.create(host(),'general',references=(ref,))
    spec=TaskSpec('chat-test','request','Read.',tool_set_id=identifier)
    for actor,ctx in [(replace(host(),owner_id='other'),context()),(host(),replace(context(),session_id='other'))]:
        with pytest.raises(PermissionError):store.resolve(actor,ctx,spec)
    active.clear()
    with pytest.raises(PermissionError):store.resolve(host(),context(),spec)


def test_same_owner_can_describe_revoked_history_without_restoring_any_capability(tmp_path):
    store,ref,active=store_at(tmp_path);identifier=store.create(host(),'general',references=(ref,))
    spec=TaskSpec('chat-test','request','Read.',tool_set_id=identifier);active.clear()
    assert store.describe(host(),context(),spec)['references'][0]['id']==ref.id
    with pytest.raises(PermissionError):store.resolve(host(),context(),spec)
    with pytest.raises(PermissionError):store.describe(replace(host(),owner_id='other'),context(),spec)


def test_changed_profile_base_or_private_record_is_not_accepted_under_old_digest(tmp_path):
    store,ref,active=store_at(tmp_path);identifier=store.create(host(),'general',references=(ref,))
    spec=TaskSpec('chat-test','request','Read.',tool_set_id=identifier)
    with pytest.raises((PermissionError,ValueError)):store.resolve(host(),context(),replace(spec,tool_set_id=identifier.replace('general--','project--')))
    name='profile-'+identifier.rsplit('profile-',1)[1]+'.json';row=store.storage.read(name);row['owner_id']='other'
    store.storage.write(name,row)
    with pytest.raises((PermissionError,ValueError)):store.resolve(host(),context(),spec)


def test_workflow_inputs_are_bounded_data_and_do_not_modify_system_or_permissions(tmp_path):
    from agentguard.agent.task_profiles import ExtensionRef
    store,ref,active=store_at(tmp_path);skill=ExtensionRef('skill','research-report','d'*64);active[skill.id]=skill
    inputs={'topic':'$(not-executed); literal <script>','format':'pdf'}
    identifier=store.create(host(),'general',references=(ref,skill),workflow_inputs=inputs)
    value=store.resolve(host(),context(),TaskSpec('chat-test','request','Read.',tool_set_id=identifier))
    assert value['workflow_inputs']==inputs and 'system' not in value
    with pytest.raises(ValueError):store.create(host(),'general',references=(ref,),workflow_inputs=inputs)
    with pytest.raises(ValueError):store.create(host(),'general',references=(skill,),workflow_inputs={'text':'x'*16385})
    with pytest.raises(ValueError):store.create(host(),'general',references=(ref,ref))


def test_profile_suffix_preserves_all_existing_optional_capability_combinations(tmp_path):
    from agentguard.agent.capabilities import memory_mode,strip_memory,with_memory
    from judge_ui.chat_office import has_office_tools
    from judge_ui.chat_search import has_search_tools
    from judge_ui.chat_projects import project_tool_definitions,has_general_tools
    from judge_ui.chat_browser_service import has_browser_tools
    store,ref,active=store_at(tmp_path)
    for base in ('none','general','general-search','project-source','project-source-general-search','office-v1','browser',
                 'general-search-browser-office-v1','project-git-general-search-browser-office-v1'):
        for mode in ('off','user','project'):
            original=with_memory(base,mode);profile=store.create(host(),original,references=(ref,))
            assert memory_mode(profile)==memory_mode(original)
            assert strip_memory(profile)==strip_memory(original)
            assert has_office_tools(profile)==has_office_tools(original)
            assert has_search_tools(profile)==has_search_tools(original)
            assert has_browser_tools(profile)==has_browser_tools(original)
            assert has_general_tools(profile)==has_general_tools(original)
            if base.startswith('project'):
                assert project_tool_definitions(profile)==project_tool_definitions(original)
            else:
                with pytest.raises(ValueError):project_tool_definitions(original)
                with pytest.raises(ValueError):project_tool_definitions(profile)


def test_explicit_false_reference_verification_is_not_ignored(tmp_path):
    from agentguard.agent.task_profiles import TaskProfiles,ExtensionRef
    store=TaskProfiles(tmp_path,verify_reference=lambda *args:False)
    with pytest.raises(PermissionError):store.create(host(),'general',references=(ExtensionRef('mcp','disabled-config','a'*64),))


def test_extension_profile_changes_the_existing_task_scope_and_cannot_replace_accepted_request(tmp_path):
    from agentguard.agent.task_profiles import ExtensionRef
    from agentguard.workspaces.tasks import TaskStore
    store,ref,active=store_at(tmp_path/'profiles');other=ExtensionRef('mcp','other-config','e'*64);active[other.id]=other
    first=TaskSpec('chat-test','original','Read.',tool_set_id=store.create(host(),'general',references=(ref,)))
    second=replace(first,tool_set_id=store.create(host(),'general',references=(other,)))
    tasks=TaskStore(tmp_path/'tasks');a=tasks.create_general(first,host())
    with pytest.raises(ValueError):tasks.create_general(second,host())
    b=tasks.create_general(replace(second,request_id='separate'),host())
    assert a['scope_digest']!=b['scope_digest'] and tasks.get(a['id'])['spec']==first.as_dict()

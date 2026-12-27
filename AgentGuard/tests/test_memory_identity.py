"""Host identity scoping; offline doubles prove wiring, not dense retrieval."""
import copy
import json
from types import SimpleNamespace

import pytest

from agentguard.core import deepagents_memory_lab as lab, full_config
from agentguard.core.embedding_provider import EmbeddingIdentity
from tests.full_test_support import FullWorkspace

IDENTITY = EmbeddingIdentity(resource_id='minilm-multilingual-v1',
                             revision='synthetic-revision', files_sha256='a' * 64)


def config(workspace, user='synthetic-user-a', project='synthetic-project-a'):
    memory = dict(workspace._host_document['memory'],
                  identity={'user_id': user, 'project_id': project}, locator='memory-cap')
    return workspace.host(memory=memory)


def test_config_identity_is_host_owned_and_optional_for_legacy_runs(tmp_path):
    workspace = FullWorkspace(tmp_path)
    assert workspace.host()['memory'].get('identity') is None
    chosen = config(workspace)
    assert chosen['memory']['identity'] == {'user_id': 'synthetic-user-a', 'project_id': 'synthetic-project-a'}
    assert chosen['memory']['locator'] == 'memory-cap'
    for identity in ({'user_id': 'u'}, {'user_id': '', 'project_id': 'p'},
                     {'user_id': 'u', 'project_id': 'p', 'prompt': 'forged'}):
        memory = dict(workspace._host_document['memory'], identity=identity)
        with pytest.raises(full_config.FullConfigError):
            workspace.host(memory=memory)


def test_stable_identity_does_not_depend_on_new_conversation_run_id(tmp_path):
    chosen = config(FullWorkspace(tmp_path))
    first = lab.memory_scope(chosen['memory'], 'conversation-one', IDENTITY)
    second = lab.memory_scope(chosen['memory'], 'conversation-two', IDENTITY)
    assert first == second
    assert 'conversation-one' not in first and 'conversation-two' not in first


@pytest.mark.parametrize('field', ['user_id', 'project_id'])
def test_different_user_or_project_has_a_disjoint_namespace(tmp_path, field):
    chosen = config(FullWorkspace(tmp_path))
    other = copy.deepcopy(chosen['memory'])
    other['identity'][field] += '-other'
    assert lab.memory_scope(chosen['memory'], 'same-run', IDENTITY) != lab.memory_scope(other, 'same-run', IDENTITY)


def test_embedding_identity_change_never_searches_the_old_index(tmp_path):
    chosen = config(FullWorkspace(tmp_path))
    changed = EmbeddingIdentity(resource_id=IDENTITY.resource_id, revision='other-synthetic-revision', files_sha256='b' * 64)
    assert lab.memory_scope(chosen['memory'], 'run', IDENTITY) != lab.memory_scope(chosen['memory'], 'run', changed)


def test_seal_name_does_not_merge_namespace_parts(tmp_path):
    assert lab.memory_seal(tmp_path, ('a-b', 'c')) != lab.memory_seal(tmp_path, ('a', 'b-c'))
    assert lab.memory_seal(tmp_path, ('a', 'b')) == lab.memory_seal(tmp_path, ('a', 'b'))


def test_legacy_memory_remains_per_run_and_has_its_existing_seal_location(tmp_path):
    memory = FullWorkspace(tmp_path).host()['memory']
    assert lab.memory_scope(memory, 'r1', IDENTITY) != lab.memory_scope(memory, 'r2', IDENTITY)
    assert lab.memory_seal(tmp_path, ('p', 'r1'), legacy=True) == tmp_path / 'memory-p-r1'

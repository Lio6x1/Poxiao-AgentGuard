"""Project registrations use synthetic directories and never inspect real credentials."""
from pathlib import Path

import pytest


def register(tmp_path, *, allow_write=False):
    from agentguard.workspaces.projects import ProjectRegistry
    root = tmp_path / '中文 sample project'
    root.mkdir()
    registry = ProjectRegistry(tmp_path / 'host-state')
    metadata = registry.register(str(root), allow_write=allow_write)
    return registry, registry.get(metadata['id']), metadata


def test_registration_persists_unicode_root_alias_and_write_permission(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    registry, project, metadata = register(tmp_path)
    assert set(metadata) == {'id', 'display_name', 'root', 'allow_write'}
    assert metadata['id'].startswith('project-')
    assert metadata['display_name'] == '中文 sample project'
    assert metadata['allow_write'] is False
    assert registry.register(str(project.root / '.'), allow_write=False) == metadata
    reopened = ProjectRegistry(tmp_path / 'host-state')
    assert reopened.list() == [metadata]
    assert reopened.get(metadata['id']).root == project.root
    upgraded = reopened.register(str(project.root), allow_write=True)
    assert upgraded['id'] == metadata['id']
    assert project.metadata()['allow_write'] is True
    assert project.path('new.py', write=True) == project.root / 'new.py'
    assert not project.control.is_relative_to(project.root)


def test_revoked_registration_invalidates_existing_objects_and_does_not_resurrect(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    registry, project, metadata = register(tmp_path)
    (project.root / 'sample.py').write_text('print(1)', encoding='utf-8')
    registry.revoke(metadata['id'])
    for action in (project.validate, project.metadata, lambda: project.download('sample.py'),
                   lambda: registry.get(metadata['id'])):
        with pytest.raises((ValueError, PermissionError)):
            action()
    assert registry.list() == []
    assert ProjectRegistry(tmp_path / 'host-state').list() == []
    replacement = registry.register(str(project.root), allow_write=False)
    assert replacement['id'] != metadata['id']
    with pytest.raises((ValueError, PermissionError)):
        project.validate()


def test_root_replacement_cannot_reuse_registration(tmp_path):
    registry, project, metadata = register(tmp_path)
    original = project.root
    original.rename(tmp_path / 'old-project')
    original.mkdir()
    (original / 'different.py').write_text('different', encoding='utf-8')
    with pytest.raises((ValueError, PermissionError)):
        project.validate()
    with pytest.raises((ValueError, PermissionError)):
        registry.get(metadata['id'])


def test_registration_rejects_broad_roots_missing_relative_and_own_state(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    registry = ProjectRegistry(tmp_path / 'host-state')
    for candidate in (str(Path(tmp_path.anchor)), str(Path.home()), 'relative-project',
                      str(tmp_path / 'missing'), str(tmp_path), str(registry.state_root)):
        with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
            registry.register(candidate, allow_write=False)
    root = tmp_path / '.agentguard-private' / 'nested'
    root.mkdir(parents=True)
    with pytest.raises((ValueError, PermissionError)):
        registry.register(str(root), allow_write=False)


@pytest.mark.parametrize('project_id', ['../state', 'project-xyz', '', None, 'project-' + 'a' * 24])
def test_registration_rejects_forged_identifiers(tmp_path, project_id):
    from agentguard.workspaces.projects import ProjectRegistry
    registry = ProjectRegistry(tmp_path / 'host-state')
    with pytest.raises((ValueError, PermissionError)):
        registry.get(project_id)


def test_readonly_permission_and_unresolved_markers_survive_reopen(tmp_path):
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.workspaces.projects import ProjectRegistry
    registry, project, metadata = register(tmp_path)
    project.prepare()
    with pytest.raises((ValueError, PermissionError)):
        project.path('new.py', write=True)
    marker = project.control / 'unresolved-file-operation.json'
    marker.write_text('{}', encoding='utf-8')
    with pytest.raises(ChatStreamError) as caught:
        project.require_resolved()
    assert caught.value.code == 'file_unknown'
    marker.unlink()
    operation = project.control / 'operation-1'
    operation.mkdir()
    (operation / 'pending-effect-test.json').write_text('{}', encoding='utf-8')
    reopened = ProjectRegistry(tmp_path / 'host-state').get(metadata['id'])
    with pytest.raises(ChatStreamError):
        reopened.require_resolved()


def test_registration_rejects_linked_root_without_reading_target(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    target, alias = tmp_path / 'target', tmp_path / 'alias'
    target.mkdir()
    try:
        alias.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip('Creating symlinks is unavailable on this host.')
    with pytest.raises((ValueError, PermissionError)):
        ProjectRegistry(tmp_path / 'state').register(str(alias), allow_write=False)


def test_host_state_is_separate_even_when_the_subdirectory_is_excluded(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    root = tmp_path / 'editable-project'
    root.mkdir()
    (root / 'main.py').write_text('print(1)', encoding='utf-8')
    registry = ProjectRegistry(root / '.agentguard-tmp/ui/chats/projects')
    with pytest.raises((ValueError,PermissionError)):
        registry.register(str(root),allow_write=True)
    outside=ProjectRegistry(tmp_path/'user-state')
    project=outside.get(outside.register(str(root),allow_write=True)['id'])
    assert project.candidate_paths()['paths']==['main.py']
    unsafe = ProjectRegistry(root / 'unexcluded-host-state')
    with pytest.raises((ValueError, PermissionError)):
        unsafe.register(str(root), allow_write=True)


def test_mutable_host_directory_pin_allows_atomic_child_replace_but_pins_directory(tmp_path):
    import os
    from agentguard.workspaces.projects import pinned_directory
    folder = tmp_path / 'host-control'
    folder.mkdir()
    temporary, final = folder / 'temporary.json', folder / 'state.json'
    temporary.write_bytes(b'{}')
    with pinned_directory(folder, mutable=True):
        os.replace(temporary, final)
        assert final.read_bytes() == b'{}'
        if os.name == 'nt':
            with pytest.raises(OSError):
                folder.rename(tmp_path / 'replacement')

"""Visible execution results must join the ledger shared by other tool hosts."""
from tests.test_project_ranges import project
from tests.test_project_guarded_ranges import make_host
from tests.test_project_obligations import restricted


def tracked_material(project):
    host=make_host(project);restricted(host,'retained material for every execution input','confidential')
    try:assert host.call('propose_project_changes',dict(edits=[dict(path='z-material.txt',expected_sha256=None,new_content='private business fact\n')]))['ok']
    finally:host.close()


def test_command_result_inherits_unread_snapshot_material_into_shared_sources(project):
    from tests.test_command_authority import setup_host
    tracked_material(project);host,cli,spec=setup_host(project)
    try:
        assert host.run_command(spec)['ok']
        assert any('confidential' in host.ledger.get(sid).labels for sid in host.sources)
    finally:host.close()


def test_legacy_test_result_carries_all_snapshot_sources_not_only_first_python_file(project):
    from tests.test_project_test_runner import Docker
    from agentguard.workspaces.testing import ProjectTestRunner
    tracked_material(project);(project.root/'app.py').write_bytes(b'print(1)\n');(project.root/'tests').mkdir()
    (project.root/'tests/test_app.py').write_bytes(b'import unittest\n')
    runner=ProjectTestRunner(project,project.registry.state_root,cli=Docker(),capacity=lambda:8*1024**3)
    profile=runner.register_profile('python:3.11-slim','unittest','tests');host=make_host(project,test_runner=runner)
    try:
        assert host.run_test(profile['id'])['ok']
        assert any('confidential' in host.ledger.get(sid).labels for sid in host.sources)
    finally:host.close()

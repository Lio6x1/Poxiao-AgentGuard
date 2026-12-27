"""Daemon init defaults must not consume the keeper's single PID."""
import copy
import pytest
from tests.test_project_ranges import project,context
from tests.test_command_authority import setup_host


def test_both_roles_explicitly_disable_daemon_init(project):
    host,cli,spec=setup_host(project)
    try:
        assert host.run_command(spec)['ok']
        creates=[args for args in cli.calls if args[1]=='create']
        assert len(creates)==2 and all('--init=false' in args for args in creates)
        record=host.command_runner.state.read(host.command_runner.state.names('command-run-')[0])
        bad=copy.deepcopy(record['keeper']['configuration']);bad['init']=True
        with pytest.raises(PermissionError):host.command_runner._keeper_configuration(bad,record)
    finally:host.close()

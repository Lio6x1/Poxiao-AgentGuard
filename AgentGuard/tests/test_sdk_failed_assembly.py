"""Every post-runtime assembly failure releases exactly this build's peers."""
from pathlib import Path
import pytest

from agentguard.core import deepagents_host as host, deepagents_input
from tests.full_test_support import ScriptedRun


@pytest.mark.parametrize('stage', ['bind', 'delegation', 'binding-persist'])
def test_post_runtime_failure_releases_its_owned_peers(tmp_path, monkeypatch, stage):
    captured = []
    original = deepagents_input.bind_model_inputs

    def bind(models, runtime):
        captured.append(runtime)
        original(models, runtime)
        if stage == 'bind':
            raise RuntimeError('synthetic bind failure')

    monkeypatch.setattr(deepagents_input, 'bind_model_inputs', bind)
    if stage == 'delegation':
        def refuse(**kwargs):
            raise RuntimeError('synthetic delegation failure')
        monkeypatch.setattr(host, '_delegation_manager', refuse)
    if stage == 'binding-persist':
        write = Path.write_text

        def refuse(path, *args, **kwargs):
            if path.name == host.SESSION_BINDINGS:
                raise RuntimeError('synthetic binding persistence failure')
            return write(path, *args, **kwargs)

        monkeypatch.setattr(Path, 'write_text', refuse)
    try:
        with pytest.raises(RuntimeError, match='synthetic'):
            ScriptedRun(tmp_path)
        assert len(captured) == 1
        runtime = captured[0]
        assert runtime._closed is True
        assert all(client._process_tree.cleanup_confirmed for client in runtime.transport.clients.values())
    finally:
        # Contain the first failing regression too; its scene and logs remain.
        for runtime in captured:
            runtime.close()

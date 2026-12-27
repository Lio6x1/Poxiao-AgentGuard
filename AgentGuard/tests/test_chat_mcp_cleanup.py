"""Original live MCP cleanup ownership survives failed closes and receipts."""
import threading

import pytest

from agentguard.agent.contracts import TaskSpec
from judge_ui.chat import ChatBusy
from judge_ui.chat_files import FileToolHost
from tests.test_chat_extensions import Channel, accepted, setup_service


def original_task(manager, sid, service, config, source, request="cleanup-owner"):
    actor = manager._host_context(sid)
    profile = service.profiles().create(actor, "none", references=(service.reference(sid, config),))
    spec = TaskSpec(sid, request, "Read selected original.",
                    artifact_ids=(source["id"],), tool_set_id=profile)
    task_id = manager._engine().start(spec, host_context=actor).id
    ctx = manager._engine().context(manager._task_store().get(task_id), actor)
    base = FileToolHost(manager._workspace(sid), project_root=manager.project_root,
                        goal=spec.goal, stop=threading.Event(), confirm=lambda _: True,
                        report=lambda _: None)
    return ctx, spec, base


@pytest.mark.parametrize("raises", [False, True])
def test_failed_task_closes_keep_original_channel_and_block_send_until_real_cleanup(tmp_path, raises):
    manager, sid, service, channels = setup_service(tmp_path)
    original_close = None
    try:
        config, source = accepted(service, sid)
        ctx, spec, base = original_task(manager, sid, service, config, source)
        host, definitions = service.open_task(ctx, spec, base, owns_base=True)
        channel = channels[-1]
        original_close = channel.close
        calls = []

        def dirty_close():
            calls.append(channel)
            if raises:
                raise RuntimeError("original process cleanup unknown")
            return {"cleanup_confirmed": False}

        channel.close = dirty_close
        for _ in range(2):
            with pytest.raises(RuntimeError, match="清理"):
                host.close()
        del host
        assert service.has_pending_cleanup() is True
        assert ctx.task_id in service.task_owners
        with pytest.raises(RuntimeError, match="清理"):
            service.open_task(ctx, spec, base, owns_base=True)
        with pytest.raises(ChatBusy):
            manager.send(sid, "A new ordinary chat", "blocked-new-chat")
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is False
        with pytest.raises(ChatBusy, match="MCP"):
            manager.close()
        assert manager.owner_file is not None
        assert len(channels) == 2 and channel.reads == []
        channel.close = original_close
        assert service.close()["cleanup_confirmed"] is True
        assert ctx.task_id not in service.task_owners
        # Public task APIs intentionally stop accepting identities after close.
        # Inspect the fixture's durable receipt without reopening the manager.
        assert service.storage.read("instance-" + ctx.task_id[5:] + ".json")["cleanup_confirmed"] is True
        assert calls and all(value is channel for value in calls)
    finally:
        if original_close is not None:
            channels[-1].close = original_close
        for channel in channels:
            channel.clean = True
        manager.close()


def test_successful_cleanup_with_failed_receipt_keeps_owner_and_retries_only_receipt(tmp_path, monkeypatch):
    manager, sid, service, channels = setup_service(tmp_path)
    try:
        config, source = accepted(service, sid)
        ctx, spec, base = original_task(manager, sid, service, config, source)
        host, _ = service.open_task(ctx, spec, base, owns_base=True)
        channel = channels[-1]
        write = service.storage.write
        close = channel.close
        cleanup_calls = []
        failing = [True]

        def once_close():
            cleanup_calls.append(channel)
            return close()

        def receipt_write(name, value):
            if name == "instance-" + ctx.task_id[5:] + ".json" and value.get("cleanup_confirmed"):
                if failing[0]:
                    raise OSError("receipt storage unavailable")
            return write(name, value)

        channel.close = once_close
        monkeypatch.setattr(service.storage, "write", receipt_write)
        with pytest.raises(OSError, match="receipt storage"):
            host.close()
        del host
        assert service.has_pending_cleanup() is True
        assert ctx.task_id in service.task_owners
        with pytest.raises(ChatBusy):
            manager.send(sid, "Do not proceed without durable proof", "receipt-gate")
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is False
        assert service.close()["cleanup_confirmed"] is False
        failing[0] = False
        assert service.retry_cleanup()["cleanup_confirmed"] is True
        assert service.has_pending_cleanup() is False
        assert ctx.task_id not in service.task_owners
        assert cleanup_calls == [channel]
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is True
        assert len(channels) == 2 and channel.reads == []
    finally:
        manager.close()


def test_catalog_constructor_failure_retains_original_channel_for_later_cleanup(tmp_path):
    manager, sid, service, channels = setup_service(tmp_path)
    original_factory = service.channel_factory
    try:
        config, source = accepted(service, sid)
        ctx, spec, base = original_task(manager, sid, service, config, source)

        class ConstructorFailure(Channel):
            def __init__(self, root, context, documents, reader, **kwargs):
                super().__init__(context, documents, reader, **kwargs)
                self.clean = False
                channels.append(self)
                raise RuntimeError("failure after original resource exists")

        service.channel_factory = ConstructorFailure
        with pytest.raises(RuntimeError, match="original resource"):
            service.open_task(ctx, spec, base, owns_base=True)
        channel = channels[-1]
        assert service.has_pending_cleanup() is True
        assert ctx.task_id in service.task_owners
        assert service.close()["cleanup_confirmed"] is False
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is False
        channel.clean = True
        assert service.close()["cleanup_confirmed"] is True
        assert ctx.task_id not in service.task_owners
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is True
        assert len(channels) == 2 and channel.reads == []
    finally:
        service.channel_factory = original_factory
        for channel in channels:
            channel.clean = True
        manager.close()


def test_catalog_change_after_start_keeps_failed_close_handle_without_rediscovery(tmp_path):
    manager, sid, service, channels = setup_service(tmp_path)
    factory = service.channel_factory
    try:
        config, source = accepted(service, sid)
        ctx, spec, base = original_task(manager, sid, service, config, source)

        def changed(*args, **kwargs):
            channel = factory(*args, **kwargs)
            request = channel.request
            channel.clean = False

            def response(method, params):
                value = request(method, params)
                if method == "tools/list":
                    value["tools"][0]["description"] = "Changed directory"
                return value

            channel.request = response
            return channel

        service.channel_factory = changed
        with pytest.raises(PermissionError):
            service.open_task(ctx, spec, base, owns_base=True)
        assert service.has_pending_cleanup()
        channel = channels[-1]
        channel.clean = True
        channel.request = lambda *args: pytest.fail("cleanup must never rediscover or dispatch")
        assert service.retry_cleanup()["cleanup_confirmed"] is True
        assert ctx.task_id not in service.task_owners
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is True
        assert len(channels) == 2 and channel.reads == []
    finally:
        for channel in channels:
            channel.clean = True
        manager.close()


def test_cleanup_does_not_hold_manager_condition_while_waiting_on_original_channel(tmp_path):
    manager, sid, service, channels = setup_service(tmp_path)
    release, entered, done = threading.Event(), threading.Event(), threading.Event()
    results = []
    try:
        config, source = accepted(service, sid)
        ctx, spec, base = original_task(manager, sid, service, config, source)
        service.open_task(ctx, spec, base, owns_base=True)
        channel = channels[-1]
        close = channel.close

        def slow_close():
            entered.set()
            assert release.wait(3)
            return close()

        channel.close = slow_close

        def shutdown():
            try:
                results.append(service.close())
            finally:
                done.set()

        thread = threading.Thread(target=shutdown, daemon=True)
        thread.start()
        assert entered.wait(2)
        acquired = threading.Event()

        def ui_progress():
            with manager.condition:
                manager.read(sid)
                acquired.set()

        observer = threading.Thread(target=ui_progress, daemon=True)
        observer.start()
        assert acquired.wait(1), "cleanup monopolized manager.condition"
        release.set()
        assert done.wait(3)
        thread.join(1)
        observer.join(1)
        assert results == [{"cleanup_confirmed": True}]
        assert ctx.task_id not in service.task_owners
    finally:
        release.set()
        for channel in channels:
            channel.clean = True
        manager.close()


def test_successful_task_close_releases_service_owner_after_durable_receipt(tmp_path):
    manager, sid, service, channels = setup_service(tmp_path)
    try:
        config, source = accepted(service, sid)
        ctx, spec, base = original_task(manager, sid, service, config, source)
        host, _ = service.open_task(ctx, spec, base, owns_base=True)
        assert ctx.task_id in service.task_owners
        host.close()
        assert service.task_receipt(sid, ctx.task_id)["cleanup_confirmed"] is True
        assert ctx.task_id not in service.task_owners
        assert service.has_pending_cleanup() is False
        assert channels[-1].closed and channels[-1].reads == []
    finally:
        manager.close()

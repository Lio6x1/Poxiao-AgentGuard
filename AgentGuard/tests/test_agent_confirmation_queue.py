"""Threaded confirmation-queue contracts; no models, tools, or approval tickets."""
import threading

import pytest

from agentguard.agent.confirmation_queue import ConfirmationQueue


OWNER = "task-" + "1" * 24
OTHER = "task-" + "2" * 24


def proposal(identifier="request-a", digest="a" * 64):
    return {"request_id": identifier, "digest": digest,
            "tool": "write_file", "path": "outputs/a.txt", "content": ["original"]}


def worker(queue, owner=OWNER, value=None, stop=None):
    result, errors, done = [], [], threading.Event()

    def run():
        try:
            result.append(queue.confirm(owner, proposal() if value is None else value, stop=stop))
        except BaseException as exc:
            errors.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, done, result, errors


def finished(job, expected):
    thread, done, result, errors = job
    assert done.wait(2), "confirmation thread did not finish"
    thread.join(1)
    assert not thread.is_alive()
    assert errors == []
    assert result == [expected]


def test_exact_request_and_digest_only_accept_one_boolean_decision():
    shown, cleared = threading.Event(), []
    queue = ConfirmationQueue(lambda owner, p: shown.set(), lambda owner, p: cleared.append(p))
    job = worker(queue)
    try:
        assert shown.wait(2)
        for identifier, digest, decision in [
                ("request-other", "a" * 64, True),
                ("request-a", "b" * 64, True),
                ("request-a", "a" * 64, "approve_all"),
                ("request-a", "a" * 64, 1)]:
            with pytest.raises(ValueError):
                queue.resolve(identifier, digest, decision)
        assert not job[1].is_set()
        queue.resolve("request-a", "a" * 64, True)
        finished(job, True)
        with pytest.raises(ValueError):
            queue.resolve("request-a", "a" * 64, True)
        assert [p["request_id"] for p in cleared] == ["request-a"]
    finally:
        queue.close()


def test_original_and_callback_mutation_cannot_change_bound_digest_or_snapshot():
    shown, allow_present_return, seen, cleared = threading.Event(), threading.Event(), [], []

    def present(owner, p):
        seen.append((owner, p))
        shown.set()
        assert allow_present_return.wait(2)
        p["digest"] = "c" * 64
        p["content"].append("callback mutation")

    queue = ConfirmationQueue(present, lambda owner, p: cleared.append((owner, p)))
    original = proposal()
    job = worker(queue, value=original)
    try:
        assert shown.wait(2)
        original["digest"] = "b" * 64
        original["content"].append("caller mutation")
        queue.resolve("request-a", "a" * 64, True)
        allow_present_return.set()
        finished(job, True)
        assert seen[0][0] == OWNER
        assert cleared[0] == (OWNER, proposal())
    finally:
        allow_present_return.set()
        queue.close()


def test_next_proposal_is_not_presented_until_previous_clear_completes():
    first_shown, second_shown = threading.Event(), threading.Event()
    clearing, release_clear = threading.Event(), threading.Event()
    events = []

    def present(owner, p):
        events.append(("show", p["request_id"]))
        (first_shown if p["request_id"] == "request-a" else second_shown).set()

    def clear(owner, p):
        if p["request_id"] == "request-a":
            clearing.set()
            assert release_clear.wait(2)
        events.append(("clear", p["request_id"]))

    queue = ConfirmationQueue(present, clear)
    first = worker(queue)
    try:
        assert first_shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64))
        queue.resolve("request-a", "a" * 64, True)
        assert clearing.wait(2)
        assert not second_shown.is_set()
        release_clear.set()
        finished(first, True)
        assert second_shown.wait(2)
        assert not second[1].is_set(), "first approval leaked into second request"
        with pytest.raises(ValueError):
            queue.resolve("request-a", "a" * 64, True)
        queue.resolve("request-b", "b" * 64, False)
        finished(second, False)
        assert events == [("show", "request-a"), ("clear", "request-a"),
                          ("show", "request-b"), ("clear", "request-b")]
    finally:
        release_clear.set()
        queue.close()


def test_stop_revokes_decision_before_callback_returns_and_never_approves_next():
    shown, release, second_shown = threading.Event(), threading.Event(), threading.Event()
    stop = threading.Event()

    def present(owner, p):
        if p["request_id"] == "request-a":
            shown.set()
            assert release.wait(2)
        else:
            second_shown.set()

    queue = ConfirmationQueue(present, lambda owner, p: None)
    first = worker(queue, stop=stop)
    try:
        assert shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64))
        queue.resolve("request-a", "a" * 64, True)
        stop.set()
        release.set()
        finished(first, False)
        assert second_shown.wait(2)
        assert not second[1].is_set()
        queue.resolve("request-b", "b" * 64, False)
        finished(second, False)
    finally:
        release.set()
        queue.close()


def test_global_stop_denies_active_and_queued_requests():
    shown, seen, stop = threading.Event(), [], threading.Event()
    queue = ConfirmationQueue(lambda owner, p: (seen.append(p["request_id"]), shown.set()),
                              lambda owner, p: None, stop=stop)
    first = worker(queue)
    try:
        assert shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64))
        stop.set()
        finished(first, False)
        finished(second, False)
        assert seen == ["request-a"]
        with pytest.raises(ValueError):
            queue.resolve("request-a", "a" * 64, True)
    finally:
        queue.close()


def test_waiting_request_stop_does_not_display_it_or_approve_the_active_request():
    shown, stopped, seen = threading.Event(), threading.Event(), []
    queue = ConfirmationQueue(lambda owner, p: (seen.append(p["request_id"]), shown.set()),
                              lambda owner, p: None)
    first = worker(queue)
    try:
        assert shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64), stop=stopped)
        stopped.set()
        finished(second, False)
        assert seen == ["request-a"]
        assert not first[1].is_set()
        queue.resolve("request-a", "a" * 64, False)
        finished(first, False)
    finally:
        queue.close()


def test_cancel_owner_is_sticky_and_does_not_cancel_other_owner():
    shown, second_shown = threading.Event(), threading.Event()
    queue = ConfirmationQueue(lambda owner, p: (shown if owner == OWNER else second_shown).set(),
                              lambda owner, p: None)
    first = worker(queue)
    try:
        assert shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64))
        queue.cancel(OWNER)
        finished(first, False)
        assert queue.confirm(OWNER, proposal("request-c", "c" * 64)) is False
        assert second_shown.wait(2)
        queue.resolve("request-b", "b" * 64, True)
        finished(second, True)
    finally:
        queue.close()


def test_deadline_expires_active_and_waiting_without_approving_either():
    shown, now = threading.Event(), [100.0]
    queue = ConfirmationQueue(lambda owner, p: shown.set(), lambda owner, p: None,
                              deadline=101.0, clock=lambda: now[0])
    first = worker(queue)
    try:
        assert shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64))
        now[0] = 102.0
        finished(first, False)
        finished(second, False)
        with pytest.raises(ValueError):
            queue.resolve("request-a", "a" * 64, True)
    finally:
        queue.close()


def test_close_denies_every_waiter_and_future_confirmations():
    shown = threading.Event()
    queue = ConfirmationQueue(lambda owner, p: shown.set(), lambda owner, p: None)
    first = worker(queue)
    assert shown.wait(2)
    second = worker(queue, OTHER, proposal("request-b", "b" * 64))
    queue.close()
    queue.close()
    finished(first, False)
    finished(second, False)
    assert queue.confirm(OWNER, proposal("request-c", "c" * 64)) is False


def test_callbacks_can_wait_for_other_thread_to_access_queue_without_deadlock():
    callback_errors = []
    queue = None

    def call_from_ui(action):
        done = threading.Event()

        def run():
            try:
                action()
            except BaseException as exc:
                callback_errors.append(exc)
            finally:
                done.set()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        assert done.wait(1), "callback ran while holding queue lock"
        thread.join(1)

    def present(owner, p):
        call_from_ui(lambda: queue.resolve(p["request_id"], p["digest"], True))

    def clear(owner, p):
        call_from_ui(lambda: queue.cancel(OTHER))

    queue = ConfirmationQueue(present, clear)
    try:
        finished(worker(queue), True)
        assert callback_errors == []
    finally:
        queue.close()


def test_reused_request_id_cannot_receive_a_late_decision():
    queue = None

    def present(owner, p):
        queue.resolve(p["request_id"], p["digest"], False)

    queue = ConfirmationQueue(present, lambda owner, p: None)
    assert queue.confirm(OWNER, proposal()) is False
    with pytest.raises(ValueError):
        queue.confirm(OTHER, proposal(digest="b" * 64))
    queue.close()


def test_presentation_failure_clears_active_and_does_not_strand_next_request():
    cleared = []
    queue = None

    def present(owner, p):
        if p["request_id"] == "request-a":
            raise RuntimeError("UI could not display proposal")
        queue.resolve(p["request_id"], p["digest"], False)

    queue = ConfirmationQueue(present, lambda owner, p: cleared.append(p["request_id"]))
    with pytest.raises(RuntimeError, match="could not display"):
        queue.confirm(OWNER, proposal())
    assert queue.confirm(OTHER, proposal("request-b", "b" * 64)) is False
    assert cleared == ["request-a", "request-b"]
    queue.close()


def test_clear_failure_closes_queue_before_next_proposal_can_be_presented():
    shown, clearing, release = threading.Event(), threading.Event(), threading.Event()
    seen = []

    def present(owner, p):
        seen.append(p["request_id"])
        shown.set()

    def clear(owner, p):
        clearing.set()
        assert release.wait(2)
        raise RuntimeError("UI could not clear proposal")

    queue = ConfirmationQueue(present, clear)
    first = worker(queue)
    try:
        assert shown.wait(2)
        second = worker(queue, OTHER, proposal("request-b", "b" * 64))
        queue.resolve("request-a", "a" * 64, True)
        assert clearing.wait(2)
        release.set()
        assert first[1].wait(2)
        first[0].join(1)
        assert first[2] == []
        assert len(first[3]) == 1 and isinstance(first[3][0], RuntimeError)
        finished(second, False)
        assert seen == ["request-a"]
        assert queue.confirm(OTHER, proposal("request-c", "c" * 64)) is False
    finally:
        release.set()
        queue.close()


@pytest.mark.parametrize("owner,value", [
    ("model-chosen-task", proposal()),
    (OWNER, {"request_id": "request-a"}),
    (OWNER, {"request_id": "request-a", "digest": True}),
    (OWNER, {"request_id": "", "digest": "a" * 64}),
])
def test_malformed_binding_is_rejected_before_presentation(owner, value):
    seen = []
    queue = ConfirmationQueue(lambda *args: seen.append(args), lambda *args: None)
    with pytest.raises(ValueError):
        queue.confirm(owner, value)
    assert seen == []
    queue.close()

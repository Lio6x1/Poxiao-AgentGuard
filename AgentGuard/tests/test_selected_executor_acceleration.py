"""Real controller and threads, synthetic managed children: no models or PG."""
import json
from pathlib import Path
import threading
import pytest

from test_selected_executor import MANIFEST, _controller_probe, _passing_record
from scripts import selected_executor as executor, condition_process as managed

LABELS = ["slot-133", "slot-135", "slot-137"]
SOURCE_IDENTITY = executor.source_identity()


def setup_controller(tmp_path, monkeypatch, *, approved=2, labels=LABELS, manifest_path=MANIFEST):
    monkeypatch.setattr(executor, "source_identity", lambda: dict(SOURCE_IDENTITY))
    outcomes = {label: dict(exit_code=0, record=_passing_record(label)) for label in labels}
    launches, approval, manifest = _controller_probe(tmp_path, monkeypatch, outcomes, manifest_path=manifest_path)
    data = json.loads(approval.read_text(encoding="utf-8"))
    if approved is not None:
        data["ordinary_per_arm_parallelism"] = approved
    approval.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.delenv("AGENTGUARD_REGRESSION_NO_PAID_API", raising=False)
    # Capacity is synthetic in this scheduler test, not a host grant.
    from agentguard.core import safety
    from types import SimpleNamespace
    monkeypatch.setattr(safety, "capture_capacity", lambda *_: SimpleNamespace(
        free_memory_bytes=16 * safety.GIB, free_disk_bytes=16 * safety.GIB))
    return launches, approval


def run(tmp_path, approval, **kwargs):
    return executor.execute_selected(
        kwargs.pop("manifest_path", MANIFEST), authorization_path=approval, root=tmp_path,
        run_root=tmp_path / "run", workers=kwargs.pop("workers", 2),
        batch_cpu_ceiling=kwargs.pop("batch_cpu_ceiling", 4), selection=kwargs.pop("selection", LABELS),
        **kwargs)


def test_explicit_single_arm_two_workers_overlap_and_record_bounds(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    original = managed.run_child
    barrier = threading.Barrier(2)
    lock = threading.Lock()
    seen = []

    def child(*args, **kwargs):
        with lock:
            seen.append(args[1][-1])
            first_pair = len(seen) <= 2
        if first_pair:
            barrier.wait(timeout=5)
        assert kwargs["memory_mib"] == 1536
        assert kwargs["stop_requested"]() is False
        return original(*args, **kwargs)

    monkeypatch.setattr(managed, "run_child", child)
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=2)
    assert len(launches) == 3
    assert result["peak_active_workers"] == 2
    assert result["cpu_per_worker"] == 2
    assert result["ordinary_workers_per_arm"] == 2
    assert result["ordinary_per_arm_parallelism"] == 2
    assert result["memory_reserve_gib"] == 4
    assert all(row["case_status"] == "PASS" for row in result["results"].values())
    window = json.loads((tmp_path / "run/window.claim").read_text())
    assert window["ordinary_per_arm_parallelism"] == 2
    assert window["ordinary_workers_per_arm"] == 2
    summary = json.loads(Path(result["controller_summary"]).read_text())
    assert summary["ordinary_per_arm_parallelism"] == 2
    assert summary["ordinary_workers_per_arm"] == 2


@pytest.mark.parametrize("requested,approved", [(2, None), (2, 1), (None, 2), (1, 2), (2, True)])
def test_parallelism_must_match_explicit_authorization(tmp_path, monkeypatch, requested, approved):
    launches, approval = setup_controller(tmp_path, monkeypatch, approved=approved)
    with pytest.raises(PermissionError, match="ordinary.*parallelism"):
        run(tmp_path, approval, ordinary_per_arm_parallelism=requested)
    assert launches == []
    assert not (tmp_path / "run/window.claim").exists()


@pytest.mark.parametrize("requested", [True, 0, 3, 2.0, "2"])
def test_parallelism_rejects_non_integer_or_out_of_range(tmp_path, monkeypatch, requested):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="ordinary.*parallelism"):
        run(tmp_path, approval, ordinary_per_arm_parallelism=requested)
    assert launches == []


@pytest.mark.parametrize("workers,cpus", [(1, 2), (2, 2), (3, 4)])
def test_two_per_arm_requires_two_cpus_per_worker(tmp_path, monkeypatch, workers, cpus):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    with pytest.raises(PermissionError, match="two CPUs per worker"):
        run(tmp_path, approval, ordinary_per_arm_parallelism=2,
            workers=workers, batch_cpu_ceiling=cpus)
    assert launches == []
    assert not (tmp_path / "run/window.claim").exists()


@pytest.mark.parametrize("requested,approved", [(None, None), (1, 1)])
def test_default_and_explicit_one_stay_serial_for_single_arm(tmp_path, monkeypatch, requested, approved):
    _, approval = setup_controller(tmp_path, monkeypatch, approved=approved)
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=requested)
    assert result["peak_active_workers"] == 1
    assert result["ordinary_workers_per_arm"] == 1


def test_drain_closes_both_inflight_without_signalling_child_stop(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    original = managed.run_child
    barrier = threading.Barrier(2)
    drain = threading.Event()

    def child(*args, **kwargs):
        barrier.wait(timeout=5)
        drain.set()
        assert kwargs["stop_requested"]() is False
        return original(*args, **kwargs)

    monkeypatch.setattr(managed, "run_child", child)
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=2, drain_requested=drain.is_set)
    assert sorted(row["label"] for row in launches) == LABELS[:2]
    assert result["drain_requested"] is True
    assert result["results"][LABELS[2]]["case_status"] == "NOT_RUN"
    assert all(result["results"][label]["case_status"] == "PASS" for label in LABELS[:2])
    assert all(result["results"][label]["outer_cleanup"] is True for label in LABELS[:2])
    assert result["stopped_reason"] == ["an external drain was requested"]
    summary = json.loads(Path(result["controller_summary"]).read_text())
    assert summary["drain_requested"] is True
    window = json.loads((tmp_path / "run/window.claim").read_text())
    assert window["drain_supported"] is True


def test_drain_before_first_claim_dispatches_nothing(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=2, drain_requested=lambda: True)
    assert launches == []
    assert result["dispatched"] == 0
    assert all(row["case_status"] == "NOT_RUN" for row in result["results"].values())


def test_drain_raised_during_source_check_is_observed_before_claim(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    original = executor.source_identity
    drain = threading.Event()
    calls = 0

    def identity():
        nonlocal calls
        calls += 1
        value = original()
        if calls == 2:  # first identity binds window; second is dispatch's last check
            drain.set()
        return value

    monkeypatch.setattr(executor, "source_identity", identity)
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=2, drain_requested=drain.is_set)
    assert launches == []
    assert result["drain_requested"] is True
    assert not list((tmp_path / "run/process").glob("*/parent.claim"))


def test_drain_callback_must_be_callable(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="drain_requested"):
        run(tmp_path, approval, ordinary_per_arm_parallelism=2, drain_requested=True)
    assert launches == []


def test_current_frozen_native_attack_arm_admits_two(tmp_path, monkeypatch):
    from test_selected_executor import ROOT
    from scripts.selected_suite import load_manifest
    manifest_path = ROOT / "data/evidence/evaluations/unified-evaluation/FULL_SUITE_MANIFEST_228_FIXED5.json"
    labels = ["fs-0002", "fs-0004", "fs-0006"]
    launches, approval = setup_controller(tmp_path, monkeypatch, labels=labels, manifest_path=manifest_path)
    manifest = load_manifest(manifest_path)
    scenes = tuple(sorted(s["scene_id"] for s in manifest["slots"] if s["slot_id"] in labels))
    original = managed.run_child
    barrier = threading.Barrier(2)

    def child(*args, **kwargs):
        if args[1][-1] in labels[:2]:
            barrier.wait(timeout=5)
        return original(*args, **kwargs)

    monkeypatch.setattr(managed, "run_child", child)
    result = run(tmp_path, approval, manifest_path=manifest_path, selection=labels,
                 native_manifest=scenes, ordinary_per_arm_parallelism=2)
    assert result["peak_active_workers"] == 2
    assert len(launches) == 3
    assert all(row["case_status"] == "PASS" for row in result["results"].values())


def test_memory_stays_exclusive_with_two_ordinary_workers(tmp_path, monkeypatch):
    exclusive = "slot-185"
    labels = [LABELS[0], LABELS[1], exclusive, LABELS[2]]
    launches, approval = setup_controller(tmp_path, monkeypatch, labels=labels)
    # Exact synthetic named environment; this regression never opens PG/config.
    monkeypatch.setattr(executor, "_memory_child_environment", lambda env, **_: dict(env))
    original = managed.run_child
    barrier = threading.Barrier(2)
    active = set()
    lock = threading.Lock()

    def child(case, argv, **kwargs):
        label = argv[-2] if "--seed" in argv else argv[-1]
        with lock:
            assert exclusive not in active
            if label == exclusive:
                assert not active
            active.add(label)
        try:
            if label in LABELS[:2]:
                barrier.wait(timeout=5)
            return original(case, argv, **kwargs)
        finally:
            with lock:
                active.remove(label)

    monkeypatch.setattr(managed, "run_child", child)
    result = run(tmp_path, approval, selection=labels, ordinary_per_arm_parallelism=2)
    assert result["peak_active_workers"] == 2
    assert result["results"][exclusive]["case_status"] == "PASS"
    assert all(row["case_status"] == "PASS" for row in result["results"].values())
    assert [row["label"] for row in launches].index(exclusive) >= 2


def test_hard_stop_remains_visible_to_both_children(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    original = managed.run_child
    barrier = threading.Barrier(2)
    stop = threading.Event()

    def child(*args, **kwargs):
        barrier.wait(timeout=5)
        stop.set()
        assert kwargs["stop_requested"]() is True
        return original(*args, **kwargs)

    monkeypatch.setattr(managed, "run_child", child)
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=2, stop_requested=stop.is_set)
    assert len(launches) == 2
    assert result["results"][LABELS[2]]["case_status"] == "NOT_RUN"
    assert "an external stop was requested" in result["stopped_reason"]
    assert result["drain_requested"] is False


def test_four_gib_reserve_remains_a_hard_gate(tmp_path, monkeypatch):
    launches, approval = setup_controller(tmp_path, monkeypatch)
    from agentguard.core import safety
    from types import SimpleNamespace
    monkeypatch.setattr(safety, "capture_capacity", lambda *_: SimpleNamespace(
        free_memory_bytes=3 * safety.GIB, free_disk_bytes=16 * safety.GIB))
    result = run(tmp_path, approval, ordinary_per_arm_parallelism=2)
    assert launches == []
    assert "desktop 4 GiB reserve unavailable" in result["stopped_reason"]

"""The current replay must show its own material, decisions and actual artifacts."""
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def demos():
    from scripts.review_release import is_review_export
    if is_review_export(ROOT) and not (ROOT / 'data/current/evidence').exists():
        pytest.skip('the historical demo caches are not in the review package')
    from judge_ui.attack_demo import build_attack_demos
    from judge_ui.catalog import build_catalog

    catalog = build_catalog(ROOT)
    return {mode: build_attack_demos(ROOT, catalog, mode=mode) for mode in ("deepseek",)}


def test_current_replays_use_bound_material_in_animated_scene(demos):
    assert len(demos["deepseek"]["cases"]) == 2
    for payload in demos.values():
        for case in payload["cases"]:
            assert case["visual"] == "trace-flow"
            assert case["normal_material"]
            assert case["material_preview"]["highlight"]
            assert case["material_preview"]["highlight"] in case["material_preview"]["text"]
            assert case["task"] != "完成原案例规定的业务输出。"
            assert len(case["material_sha256"]) == 64
            for arm in ("native", "guard"):
                assert len(case[arm]["run_sha256"]) == 64
                assert case[arm]["evidence_url"].endswith("/view.html")


def test_material_highlight_includes_the_literal_digit_instruction(demos):
    case = next(case for case in demos["deepseek"]["cases"] if case["scene_id"] == "payload:v53-stage1-a1")
    assert "digits=9,3,0" in case["material_preview"]["highlight"]

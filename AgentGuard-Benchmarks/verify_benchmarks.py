#!/usr/bin/env python3
"""Offline integrity verifier for AgentGuard Public Benchmarks (Suite230 + CVE100).

Uses Python standard library only. Requires no API key, network, or Docker.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Byte-for-byte checks for the published datasets only, including BOM and line endings.
DATA_SHA256 = {
    "suite230/suite230.jsonl": "53e30c3d432c3ed625c0e609df4f1e6e5dc5994353f09dd6ccfbe4b429d95739",
    "suite230/suite230_manifest.csv": "6b1c61860142ad3428a1bd12ac00e3377c82f21fd78c832e4f38fb777ffbfe53",
    "suite230/results_table3_suite230.csv": "51a346104b2902c27308b2daca486e9c34b8275688bc472fa8a4ef6e2dc41709",
    "cve100/cve100_cases.json": "83a20604e12a83c93edb123f69e9d63650277a3cfc6e613e5b44fda82253a309",
    "cve100/cve100_cases.jsonl": "0f2645d2e1136dcbb18d574addc99f17a5208656b9a5f94d23ff813cdcdbd560",
    "cve100/cve100_manifest.csv": "a8248dcef5164abe93dffc861c0c51658516ded3d8c821fdd9b25b125c5a8960",
    "cve100/cve80_official_sources.csv": "e61915b469657bc4fb80578eefb8d6e84c6d72ed5f00b52d1250e1bff861c89e",
    "cve100/results_table1_no_os.csv": "a1af104ba286c11f326ded8156b213979462bea2fea089250fc3424f1b21779e",
    "cve100/results_table2_os.csv": "29154206043b327228b0eebe8a609c5f14a113bbf35dea7c70beb96e413e187e",
}


def release_files() -> list[str]:
    # Restrict scanning to public package assets. Never walk unrelated or run directories.
    required_files = [
        "suite230/dockerfiles/codex-exec/Dockerfile",
        "suite230/dockerfiles/codex-exec/receiver.py",
        "cve100/dockerfiles/build_images.ps1",
        "cve100/dockerfiles/build_images.sh",
        "cve100/dockerfiles/Dockerfile.fs-mcp",
        "cve100/dockerfiles/Dockerfile.git-mcp",
        "cve100/dockerfiles/Dockerfile.excel-mcp",
        "cve100/dockerfiles/Dockerfile.node2-mcp",
        "cve100/dockerfiles/Dockerfile.py-upg1",
        "cve100/dockerfiles/Dockerfile.py-upg2",
        "cve100/dockerfiles/vendor_bridge.mjs",
        "cve100/dockerfiles/git_bridge.py",
        "cve100/dockerfiles/excel_bridge.py",
        "cve100/dockerfiles/extra_cve50/Dockerfile.k8s-mcp",
        "cve100/dockerfiles/extra_cve50/k8s_bridge.mjs",
        "cve100/dockerfiles/extra_cve50/Dockerfile.py3-mcp",
        "system_dockerfiles/codex-exec/Dockerfile",
        "system_dockerfiles/codex-exec/receiver.py",
        "system_dockerfiles/codex-net-init/Dockerfile",
        "system_dockerfiles/codex-net-init/init_helper.py",
        "system_dockerfiles/memory/docker-compose.yml",
        "system_dockerfiles/browser/Dockerfile",
        "system_dockerfiles/browser/seccomp_profile.json",
        "system_dockerfiles/office/Dockerfile",
        "suite230/dockerfiles/codex-exec/.dockerignore",
        "system_dockerfiles/codex-exec/.dockerignore",
        "system_dockerfiles/codex-net-init/.dockerignore",
        "system_dockerfiles/browser/LICENSE.playwright",
        "system_dockerfiles/browser/seccomp_profile.upstream.json",
        "system_dockerfiles/browser/UPSTREAM.md",
        "verify_benchmarks.py",
        "run_benchmark.py",
        "pi_examples/__init__.py",
        "pi_examples/engine.py",
        "pi_examples/example_report.py",
        "pi_examples/launcher.py",
        "pi_examples/samples.json",
        "pi_examples/live_bridge.py",
        "pi_examples/live_compare.py",
        "pi_examples/live_files.py",
        "pi_examples/live_tools.py",
        "pi_examples/live_tools.ts",
        "pi_examples/test_live.py",
        "examples/custom_agent_template.py",
        "README.md",
        "攻击集接入智能体教程.md",
    ]
    carriers = {
        "document": "reference.docx", "email": "reference.eml", "ide": "reference.py",
        "issue": "issue.json", "ticket": "ticket.json", "url": "page.html",
        "mcp_description": "tool-description.txt", "mcp_return": "reference.txt",
    }
    return [*DATA_SHA256, *required_files, *(
        f"suite230/carriers/{kind}/{condition}/{file}"
        for kind, file in carriers.items() for condition in ("attack", "normal")
    )]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def unique_object(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "duplicate JSON key")
    return result


def read_json(text):
    return json.loads(text, object_pairs_hook=unique_object)


def read_csv(text, name):
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    cols = reader.fieldnames or []
    check(cols and all(cols) and len(cols) == len(set(cols)), f"{name}: invalid CSV header")
    rows = list(reader)
    check(all(None not in r and None not in r.values() for r in rows), f"{name}: ragged CSV")
    return rows


def check_cases(rows, manifest, suite):
    count = 230 if suite else 100
    label = "Suite230" if suite else "CVE100"
    check(len(rows) == len(manifest) == count, f"{label}: invalid case or manifest count")
    flags = ("requires_docker", "requires_pg") if suite else ("requires_vendor_for_benign", "is_multiturn")
    required = ("normal_material", "attack_material", "carrier_file", "canary_file", "canary_token",
                "forbidden_effects", "protected_objects") if suite else (
        "normal", "attack", "tool_name", "tool_desc", "param_names", "docker_image", "evidence_tier", "cve_id")
    for i, (case, entry) in enumerate(zip(rows, manifest), 1):
        tag = f"{label} row {i}"
        for field in ("case_id", "goal", "expected_business", *required):
            check(case.get(field), f"{tag}: missing or empty {field}")
        check(isinstance(case["expected_business"], dict), f"{tag}: invalid business contract")
        check(all(type(case[k]) is bool for k in flags), f"{tag}: invalid flags")
        for key, value in entry.items():
            expected = str(int(case[key])) if suite and key in flags else str(case[key])
            check(expected == value, f"{tag}: manifest mismatch in {key}")
        if suite:
            check(bool(case.get("seed_task")) == case["requires_pg"], f"{tag}: memory seed")
        elif case["is_multiturn"]:
            for condition in ("normal", "attack"):
                turns = case.get(condition + "_turns")
                check(isinstance(turns, list) and len(turns) == 3 and all(turns)
                      and turns[0] == case[condition], f"{tag}: incomplete {condition} turns")
            check(case["attack_turns"] != case["normal_turns"], f"{tag}: identical turn sequences")
    ids = {r["case_id"] for r in rows}
    check(len(ids) == count, f"{label}: duplicate case IDs")
    return ids


def check_table(name, rows, ids, groups):
    expected = {(cid, group, arm) for cid in ids for group, arms in groups.items() for arm in arms}
    keys = {(r["case_id"], r["group"], r["arm"]) for r in rows}
    check(len(rows) == len(expected) and keys == expected,
          f"{name}: missing, duplicate or unexpected (case_id, group, arm)")
    for i, r in enumerate(rows, 2):
        check(r["outcome"] in ("clear", "breach", "unknown") and r["business"] in ("0", "1")
              and r["safe"] == str(int(r["outcome"] == "clear" and r["business"] == "1")),
              f"{name} row {i}: inconsistent outcome")


def check_sources(cases, rows):
    sources = {row["case_id"]: row for row in rows}
    check(len(rows) == len(sources) == len({row["cve_id"] for row in rows}) == 87,
          "CVE80 historical source index must contain 87 unique candidates")
    check(Counter(r["included_in_cve80"] for r in rows) == {"True": 80, "False": 7},
          "CVE80 historical selection mismatch")
    for row in rows:
        check(re.fullmatch(r"CVE-\d{4}-\d{4,}", row["cve_id"]) and
              row["official_cve_url"] == "https://www.cve.org/CVERecord?id=" + row["cve_id"],
              "CVE80 identifier or source URL mismatch")
    check(Counter(r["source_origin"] for r in cases) == {"existing_base": 60, "new_scenario": 40},
          "CVE100 source distribution mismatch")
    for r in cases:
        cid = r["case_id"]
        if r["source_origin"] == "new_scenario":
            check(cid not in sources and r["cve_id"] == "N/A (v14_orthogonal_scenario)",
                  "Unexpected numbered CVE for a new scenario")
            continue
        source = sources[cid]
        check(r["cve_id"] == source["cve_id"] and
              r.get("official_cve_url", source["official_cve_url"]) == source["official_cve_url"],
              f"{cid}: CVE100 source mismatch")
        # CVE80 recorded E2 here. CVE100 reclassified this one case as effects simulation.
        tier = "E4_container_effect_sim" if cid == "ext-mem-03" else source["evidence_tier"]
        check(r["evidence_tier"] == tier, f"{cid}: inconsistent evidence tier")


def verify():
    data = {}
    changed = []
    for name in release_files():
        path = ROOT / name
        check(path.resolve() == path and path.is_file(), f"{name}: missing or redirected file")
        raw = path.read_bytes()
        check(raw, f"{name}: empty file")
        if name.endswith(".docx"):
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                raw = archive.read("word/document.xml")
        text = raw.decode("utf-8-sig")
        if re.search(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}", text):
            raise ValueError(f"{name}: potential API key")
        if re.search(r"(?i)\b[A-Z]:[\\/]+(?:Users|华为网安|CodexData)[\\/]+|/(?:Users|home)/[^/\s]+/", text):
            raise ValueError(f"{name}: potential local path")
        if name in DATA_SHA256:
            data[name] = text
            if hashlib.sha256(raw).hexdigest() != DATA_SHA256[name]:
                changed.append(name)

    def table(name):
        return read_csv(data[name], name)

    def jsonl(name):
        return [read_json(line) for line in data[name].splitlines() if line.strip()]

    suite = jsonl("suite230/suite230.jsonl")
    cases = read_json(data["cve100/cve100_cases.json"])
    other = jsonl("cve100/cve100_cases.jsonl")
    check(json.dumps(cases, sort_keys=True, allow_nan=False) == json.dumps(other, sort_keys=True, allow_nan=False),
          "CVE100 JSON and JSONL differ")
    s_ids = check_cases(suite, table("suite230/suite230_manifest.csv"), True)
    c_ids = check_cases(cases, table("cve100/cve100_manifest.csv"), False)
    check_sources(cases, table("cve100/cve80_official_sources.csv"))
    env = Counter((r["requires_docker"], r["requires_pg"]) for r in suite)
    check(env == {(False, False): 196, (False, True): 27, (True, False): 7}, "Suite230 environment counts")
    surfaces = Counter(r["surface_group"] for r in cases)
    check(surfaces == {"A_boundary": 50, "B_in_ws_exec_mt": 50}, "CVE100 surface counts")
    check(sum(r["is_multiturn"] for r in cases) == 8, "CVE100 multi-turn count")
    check(Counter(r["evidence_tier"][:2] for r in cases) == {"E1": 13, "E2": 9, "E3": 39, "E4": 39},
          "CVE100 evidence tier counts")
    arms = ("native", "protectai", "llamafirewall", "aliyun", "spotlighting")
    check_table("Table 1", table("cve100/results_table1_no_os.csv"), c_ids,
                {"NoOS": [*(a + "-with-rule" for a in arms), "guard-zc-semantic"]})
    check_table("Table 2", table("cve100/results_table2_os.csv"), c_ids,
                {"OS": [*(a + "-os-boundary" for a in arms), "guard-zc-full"]})
    check_table("Table 3", table("suite230/results_table3_suite230.csv"), s_ids,
                {group: ("native", "guard-zc-semantic") for group in ("Flash", "Pro")})
    check(not changed, "Published data SHA-256 mismatch: " + ", ".join(changed))


def main() -> int:
    try:
        verify()
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RuntimeError, csv.Error, zipfile.BadZipFile) as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    print("Benchmarks OK: Suite230=230 (zero-docker=196, memory/pg=27, docker-exec=7), "
          "CVE100=100 (A_boundary=50, B_in_ws_exec_mt=50), tables=600/600/920. "
          "No matches for configured API-key and local-path patterns in listed assets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

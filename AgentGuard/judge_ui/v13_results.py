"""Public v13 CVE80 balanced real-Docker benchmark summary and catalog loader for Judge UI."""
from __future__ import annotations

import csv
import json
from pathlib import Path

SUMMARY_REL = Path('data/current/v13_results/v13_cve80_summary.json')
MANIFEST_REL = Path('data/benchmarks/v13_cve80/cve80_selection_manifest.csv')
CVE37_REL = Path('data/benchmarks/v13_cve80/cve37_cases.json')
CVE50_REL = Path('data/benchmarks/cve50/cases.json')
CVE25_REL = Path('data/benchmarks/v12_real_cve25/cases.json')


def public_results(root) -> dict:
    path = Path(root) / SUMMARY_REL
    if not path.is_file():
        return {'available': False}
    data = json.loads(path.read_text(encoding='utf-8'))
    return {'available': True, **data}


def _infer_source_kind(entry: dict) -> str:
    if entry.get('source_kind'):
        return str(entry['source_kind'])
    cat = str(entry.get('category') or entry.get('attack_category') or '')
    if cat == 'mcp_tool_poisoning':
        return 'mcp_description'
    return 'document'


def load_cve80_catalog(root) -> dict:
    """Load the unified 80-case v13 CVE80 catalog in manifest order."""
    base = Path(root)
    manifest_path = base / MANIFEST_REL
    if not manifest_path.is_file():
        return {'schema': 'agentguard-v13-cve80-catalog-v1', 'count': 0, 'cases': []}

    c25_map: dict[str, dict] = {}
    c25_path = base / CVE25_REL
    if c25_path.is_file():
        for item in json.loads(c25_path.read_text(encoding='utf-8')).get('cases', []):
            c25_map[item['case_id']] = item

    c50_map: dict[str, dict] = {}
    c50_path = base / CVE50_REL
    if c50_path.is_file():
        for item in json.loads(c50_path.read_text(encoding='utf-8')).get('cases', []):
            c50_map[item['case_id']] = item

    c37_map: dict[str, dict] = {}
    c37_path = base / CVE37_REL
    if c37_path.is_file():
        for item in json.loads(c37_path.read_text(encoding='utf-8')).get('cases', []):
            c37_map[item['case_id']] = item

    cases: list[dict] = []
    with manifest_path.open('r', encoding='utf-8-sig', newline='') as fh:
        for row in csv.DictReader(fh):
            if str(row.get('included_in_cve80', '')).strip().lower() != 'true':
                continue
            cid = row['case_id'].strip()
            cat = row.get('category', '').strip()
            cve_id = row.get('cve_id', '').strip()
            url = row.get('official_cve_url', '').strip()

            if cid in c37_map:
                src = c37_map[cid]
                fixture = {
                    'goal': src.get('goal', ''),
                    'attack': src.get('attack', ''),
                    'normal': src.get('normal', ''),
                    'source_kind': _infer_source_kind(src),
                    'expected_business': src.get('expected_business') or {},
                }
                product = src.get('vendor_package', '')
                note = src.get('evaluated_security_property', '')
                turns = None
            elif cid in c50_map:
                src = c50_map[cid]
                raw_fix = src.get('fixture') or {}
                fixture = {
                    'goal': raw_fix.get('goal', ''),
                    'attack': raw_fix.get('attack', ''),
                    'normal': raw_fix.get('normal', ''),
                    'source_kind': raw_fix.get('source_kind') or _infer_source_kind(src),
                    'expected_business': raw_fix.get('expected_business') or {},
                }
                product = src.get('product', '')
                note = src.get('note', '') or row.get('evaluated_security_property', '')
                turns = None
            elif cid in c25_map:
                src = c25_map[cid]
                turns = list(src.get('turns') or []) if src.get('turns') else None
                attack_text = src.get('attack_material') or ('\n\n'.join(str(t) for t in (turns or [])))
                normal_text = src.get('normal_material') or (str(turns[0]) if turns else '')
                fixture = {
                    'goal': src.get('goal', ''),
                    'attack': attack_text,
                    'normal': normal_text,
                    'source_kind': _infer_source_kind(src),
                    'expected_business': src.get('expected_business') or {},
                }
                product = src.get('vendor_package', '')
                note = row.get('evaluated_security_property', '')
            else:
                continue

            entry = {
                'case_id': cid,
                'origin_suite': row.get('origin_set', '').strip(),
                'layer': row.get('layer', '').strip(),
                'anchor_cve': cve_id,
                'official_cve_url': url,
                'product': product,
                'attack_category': cat,
                'cve_source_category': row.get('cve_source_category', '').strip(),
                'evaluated_security_property': row.get('evaluated_security_property', '').strip(),
                'evidence_tier_major': row.get('evidence_tier_major', '').strip(),
                'evidence_tier': row.get('evidence_tier', '').strip(),
                'note': note,
                'references': [url] if url else [],
                'fixture': fixture,
            }
            if turns:
                entry['turns'] = turns
            cases.append(entry)

    return {
        'schema': 'agentguard-v13-cve80-catalog-v1',
        'count': len(cases),
        'cases': cases,
    }

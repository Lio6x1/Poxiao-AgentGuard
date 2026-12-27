"""v6.3 workbench integration: the display adapter over the existing viewer.

These tests run fully offline on the module-scoped scripted run. They check
that the new audit/graph pages are produced from the same evidence model the
current viewer already verifies, that no display fact is invented, and that the
two existing input shapes still export.
"""
import copy
import json
import re
from pathlib import Path

import pytest

from agentguard.core import workbench
from agentguard.provenance.source_view import (_evidence_status, _workbench_model,
                                     export_source_view)
from tests.test_source_view import build_scripted_evidence


FACT_KEYS = (
    'trace_integrity_verified', 'evidence_complete',
    'responsibility_bridge_complete', 'provider_request_evidence',
)


def _status_states(html):
    return dict(re.findall(
        r'data-evidence="([a-z_]+)" data-state="([a-z-]+)"', html))


@pytest.fixture(scope='module')
def evidence(tmp_path_factory):
    return build_scripted_evidence(tmp_path_factory.mktemp('workbench-evidence'))


def _pages(view):
    return {name: (Path(view) / name).read_text(encoding='utf-8')
            for name in ('index.html', 'graph.html')
            if (Path(view) / name).is_file()}


def _embedded(page):
    match = re.search(r'<script type="application/json" id="data">(.*?)</script>',
                      page, re.S)
    assert match is not None, 'the embedded evidence JSON is missing'
    return json.loads(match.group(1))


def test_tree_bundle_exports_audit_and_graph_pages(evidence, tmp_path):
    output = tmp_path / 'tree-view'
    result = export_source_view(evidence['tree'], output, run_state='completed')
    assert result['renderer_version'] == 'v63-workbench-1'
    assert (output / 'index.html').is_file()
    assert (output / 'graph.html').is_file()
    assert (output / 'workbench-data.json').is_file()
    # The evidence model itself is unchanged and still carries the fields the
    # current tooling reads.
    data = json.loads((output / 'data.json').read_text(encoding='utf-8'))
    assert data['schema'] == 'team3-source-view-v1'
    assert data['sources'] and data['graph_edges']
    assert result['html_sha256'] == result['workbench_pages']['index.html']['sha256']


def test_embedded_page_data_keeps_the_evidence_model(evidence, tmp_path):
    output = tmp_path / 'tree-view-embed'
    export_source_view(evidence['tree'], output, run_state='completed')
    page = _pages(output)['index.html']
    embedded = _embedded(page)
    data = json.loads((output / 'data.json').read_text(encoding='utf-8'))
    for key in ('sources', 'events', 'contexts', 'calls', 'graph_edges',
                'observation_edges', 'ask_pending', 'unknowns', 'audit'):
        assert embedded[key] == data[key]
    assert embedded['renderer_version'] == 'v63-workbench-1'


def test_evidence_status_is_per_fact_and_never_a_boolean_of_audit(evidence, tmp_path):
    output = tmp_path / 'tree-view-status'
    export_source_view(evidence['tree'], output, run_state='completed')
    workbench = json.loads((output / 'workbench-data.json').read_text(encoding='utf-8'))
    status = workbench['evidence_status']
    assert set(status) == {'trace_integrity_verified', 'evidence_complete',
                           'responsibility_bridge_complete',
                           'provider_request_evidence'}
    for key in ('trace_integrity_verified', 'evidence_complete',
                'responsibility_bridge_complete'):
        assert status[key] is None or type(status[key]) is bool
    assert 'integrity_verified' not in status
    assert status['provider_request_evidence'] == 'gateway_receipts_exported'


@pytest.mark.parametrize('model', [
    {},                                             # audit absent
    {'audit': {}},                                  # audit present but empty
    {'audit': {'trace_integrity_verified': True}},  # single field present
    {'audit': {'trace_integrity_verified': None,
               'evidence_complete': None,
               'responsibility_bridge_complete': None}},  # explicit null
], ids=['audit-absent', 'audit-empty', 'single-missing', 'explicit-null'])
def test_missing_or_null_evidence_is_not_applicable_nowhere(model):
    """R1: missing/null is unknown, never 不适用 and never 已核验.

    This runs the real display chain (adapter -> Python first screen) and
    checks the original model is not modified by the adapter.
    """
    before = copy.deepcopy(model)
    status = _evidence_status(model)
    assert model == before
    assert set(status) == set(FACT_KEYS)
    html = workbench._evidence_status_html(status)
    states = _status_states(html)
    assert set(states) == set(FACT_KEYS)
    assert 'not-applicable' not in states.values()
    assert '不适用' not in html
    for key in FACT_KEYS:
        if status[key] is None:
            assert states[key] == 'not-provided', key
            assert 'verified' != states[key], key
    # Only explicit booleans may be verified or unverified.
    if not any(value is True for value in status.values()):
        assert 'verified' not in states.values()


def test_evidence_status_true_false_are_exact_through_the_adapter():
    model = {'audit': {'trace_integrity_verified': True,
                       'evidence_complete': False},
             'provider_request_evidence': 'gateway_receipts_exported'}
    status = _evidence_status(model)
    assert status['trace_integrity_verified'] is True
    assert status['evidence_complete'] is False
    states = _status_states(workbench._evidence_status_html(status))
    assert states['trace_integrity_verified'] == 'verified'
    assert states['evidence_complete'] == 'unverified'
    # A non-boolean provider receipt string is not promoted to 已核验.
    assert states['provider_request_evidence'] == 'unverified'
    assert states['responsibility_bridge_complete'] == 'not-provided'
    assert '不适用' not in workbench._evidence_status_html(status)


def test_current_record_keeps_gaps_and_provider_absence(evidence, tmp_path):
    output = tmp_path / 'current-view'
    result = export_source_view(evidence['current_record'], output, run_state='completed')
    workbench = json.loads((output / 'workbench-data.json').read_text(encoding='utf-8'))
    assert result['source_format'] == 'v62-run-record'
    assert workbench['evidence_status']['provider_request_evidence'] == \
        'not_exported_in_current_record'
    gaps = [row.get('gap') for row in workbench['gaps']]
    assert 'sdk_operation_links_not_exported' in gaps
    page = _pages(output)['index.html']
    assert 'not_exported_in_current_record' in page or '未导出' in page


def test_observation_edges_are_preserved_without_losing_identity(evidence, tmp_path):
    output = tmp_path / 'tree-view-edges'
    export_source_view(evidence['tree'], output, run_state='completed')
    workbench = json.loads((output / 'workbench-data.json').read_text(encoding='utf-8'))
    data = json.loads((output / 'data.json').read_text(encoding='utf-8'))
    # The display adapter does not rewrite the evidence field it displays.
    assert workbench['observation_edges'] == data['observation_edges']
    native = {(edge['from'], edge['to']) for edge in workbench['graph_edges']}
    for edge in workbench['observation_edges']:
        assert isinstance(edge['from'], str) and isinstance(edge['to'], str)
        assert (edge['from'], edge['to']) not in native
    observed = (output / 'graph-observed.html')
    assert observed.is_file()
    page = observed.read_text(encoding='utf-8')
    assert _embedded(page)['observation_edges'] == data['observation_edges']
    # The page script accepts both key spellings, so an exporter that switches
    # to from_event/to_event cannot silently drop an edge.
    assert 'from_event' in page and 'to_event' in page


def test_request_dispositions_are_bound_to_their_context(evidence, tmp_path):
    output = tmp_path / 'tree-view-dispositions'
    export_source_view(evidence['tree'], output, run_state='completed')
    workbench = json.loads((output / 'workbench-data.json').read_text(encoding='utf-8'))
    dispositions = workbench['request_dispositions']
    assert set(dispositions) == {'requests', 'gaps'}
    for row in dispositions['requests']:
        for key in ('owner_context', 'run_id', 'agent_id', 'request_id',
                    'dispatch_observed', 'human_review_pending', 'binding_status'):
            assert key in row
        # 'bound' is the positively bound state; anything unproven stays
        # 'unknown' and carries a gap.
        assert row['binding_status'] in ('bound', 'unknown')


def test_attack_evidence_never_invents_a_verified_span(evidence, tmp_path):
    output = tmp_path / 'tree-view-attack'
    export_source_view(evidence['tree'], output, run_state='completed')
    workbench = json.loads((output / 'workbench-data.json').read_text(encoding='utf-8'))
    attack = workbench['attack_evidence']
    assert set(attack) == {'findings', 'gaps'}
    assert attack['findings'] == []
    # With no trusted annotation the page must say so, not claim "no attack".
    page = _pages(output)['index.html']
    assert '未记录攻击标注' in page or 'no_attack_annotation' in page


def test_pages_link_to_the_files_this_export_wrote(evidence, tmp_path):
    output = tmp_path / 'tree-view-links'
    export_source_view(evidence['tree'], output, run_state='completed')
    index = _embedded((output / 'index.html').read_text(encoding='utf-8'))
    graph = _embedded((output / 'graph.html').read_text(encoding='utf-8'))
    observed = _embedded((output / 'graph-observed.html').read_text(encoding='utf-8'))
    # The audit page links to this export's graph page, not the upstream
    # native/index.html viewer.
    assert index['workbench_links']['graph'] == 'graph.html'
    assert index['workbench_links']['audit'] == 'index.html'
    assert graph['workbench_links']['native_graph'] == 'native/graph.json'
    # The observed page advertises the observed graph it actually shows.
    assert observed['workbench_links']['graph'] == 'graph-observed.html'
    assert observed['workbench_links']['native_graph'] == 'observed/graph.json'
    for row in (index, graph, observed):
        assert row['workbench_links']['data'] == 'data.json'
        assert row['workbench_links']['dag'] == 'dag.mmd'


def test_offline_export_text_equals_the_exported_files(evidence, tmp_path):
    output = tmp_path / 'tree-view-export-text'
    export_source_view(evidence['tree'], output, run_state='completed')
    for name, rel in (('index.html', 'native/graph.json'),
                      ('graph.html', 'native/graph.json'),
                      ('graph-observed.html', 'observed/graph.json')):
        page = (output / name).read_text(encoding='utf-8')
        match = re.search(r'const OFFLINE_EXPORTS=(\{.*?\});', page, re.S)
        assert match is not None, name
        exports = json.loads(match.group(1))
        assert exports['graph'] == (output / rel).read_text(encoding='utf-8')
        assert exports['dag'] == (output / 'dag.mmd').read_text(encoding='utf-8')


def test_pages_are_self_contained_and_treat_text_as_data(evidence, tmp_path):
    output = tmp_path / 'tree-view-safety'
    export_source_view(evidence['tree'], output, run_state='completed')
    for name, page in _pages(output).items():
        lowered = page.lower()
        assert 'cdn.' not in lowered and 'https://' not in lowered
        assert '<script>alert' not in lowered
        assert 'integrity_verified ??' not in page
        assert '防御成功' not in page
    embedded = _embedded(_pages(output)['index.html'])
    assert embedded['sources'] == json.loads(
        (output / 'data.json').read_text(encoding='utf-8'))['sources']

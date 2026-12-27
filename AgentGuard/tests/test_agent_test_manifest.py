"""Every test node the capability manifest declares must resolve -- or be a recorded gap.

``data/v5_agent_test_manifest.json`` says of itself:

    F13 checks that pytest actually collects every declared node and that the
    junit XML reports zero failures for the contract class.

Nothing read the file, so that check had never run and the map had drifted
unnoticed. Measured before this module existed: of 34 declared rows, six named
four modules that do not exist, and one -- ``multi_mcp``'s
``test_two_same_named_mcp_tools_stay_distinct``, class ``contract``, stage F5 --
named a node that is not in a module that does. The property was covered; the
name was stale (it is ``test_two_mcp_servers_with_same_tool_name_stay_distinct``).

This module is that check, at the size the gap warrants. It does not demand the
missing work be done. It demands that the set of missing work stay exactly what
is written below, so the map cannot drift further in silence and the rows for
unbuilt capabilities are a ledger rather than a claim.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import re
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytestmark = pytest.mark.agent_full

MANIFEST = resource_path(ROOT, 'data', 'v5_agent_test_manifest.json')
CAPABILITIES = resource_path(ROOT, 'data', 'v5_agent_capabilities.json')

# The four modules the F10 and F11 rows name. They are the exec-observer and
# owned-network work, which no run has built; both capabilities say so
# themselves (``implemented: false``). Listed as file paths rather than rows so
# a capability gaining a second row against the same absent module does not
# require editing the ledger.
_ABSENT_MODULES = frozenset({
    'tests/test_v5_exec_trace_v2.py',
    'tests/test_v5_exec_effect_contract.py',
    'tests/test_v5_exec_owned_network.py',
    'tests/test_v5_exec_report_chain.py',
})


def _rows():
    document = json.loads(MANIFEST.read_text(encoding='utf-8'))
    for capability, rows in document['capabilities'].items():
        for row in rows:
            yield capability, row


# Exact historical modules renamed by 20164fd. Do not resolve arbitrary
# missing tests by filename similarity, or change the frozen manifest.
_RENAMED_MODULES = {
    f'tests/test_v5_{name}.py': f'tests/test_{name}.py' for name in (
        'algorithm_contract', 'algorithm_evidence', 'algorithm_registry',
        'api_model', 'embedding_provider', 'existing_algorithm_migration',
        'full_sdk_backend', 'full_sdk_context', 'full_sdk_delegation',
        'full_sdk_evidence', 'full_sdk_mcp', 'full_sdk_memory', 'full_sdk_model',
        'full_sdk_resume', 'full_sdk_runner', 'full_sdk_sources', 'full_sdk_tokens',
        'model_gateway', 'model_profiles',
    )
}


def _resolves(node_id):
    """Whether the declared node can be collected: the file, and the name in it."""
    path, _, name = node_id.partition('::')
    target = resource_path(ROOT, _RENAMED_MODULES.get(path, path))
    if not target.is_file():
        return False
    if not name:
        return True
    # A ``::name`` row claims a specific node. Its absence is a stale pointer,
    # which is what the multi_mcp row was, so it is checked rather than assumed.
    return re.search(r'^\s*def %s\b' % re.escape(name),
                     target.read_text(encoding='utf-8'), re.MULTILINE) is not None


def test_every_declared_node_resolves_except_the_recorded_gaps():
    """The ledger, and the drift alarm that keeps it honest.

    Asserting equality rather than a subset is the point: building one of these
    modules, or renaming a node again, makes this fail until the ledger is
    updated -- which is the one moment the change is worth a second look.
    """
    unresolved = sorted({node_id for _, row in _rows()
                         if not _resolves(node_id := row['node_id'])})
    expected = sorted({row['node_id'] for _, row in _rows()
                       if row['node_id'].partition('::')[0] in _ABSENT_MODULES})
    assert unresolved == expected, (
        'the manifest\'s declared nodes and the recorded gap no longer agree; '
        'either a declared module was built (remove it from _ABSENT_MODULES) or '
        'a node stopped resolving (fix the row): %r' % (unresolved,))


def test_the_recorded_gaps_belong_to_capabilities_that_deny_being_implemented():
    """A gap is only acceptable where the capability says it is not implemented.

    This is the cross-check that catches a false green: a row may be missing
    only if ``data/v5_agent_capabilities.json`` refuses the claim. A capability
    reporting ``implemented`` or ``contract_tested`` while a declared contract
    node of its own cannot be collected is the case this forbids.
    """
    capabilities = json.loads(CAPABILITIES.read_text(encoding='utf-8'))['capabilities']
    for capability, row in _rows():
        if _resolves(row['node_id']):
            continue
        declared = capabilities.get(capability)
        assert declared is not None, 'the manifest names an unknown capability: %r' % (capability,)
        assert declared['implemented'] is False, (
            '%s declares itself implemented while its contract node %r cannot be '
            'collected' % (capability, row['node_id']))
        assert declared['contract_tested'] is False, (
            '%s declares contract_tested while its contract node %r cannot be '
            'collected' % (capability, row['node_id']))

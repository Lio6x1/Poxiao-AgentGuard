"""Complete bounded catalog coverage, without dropping early source history."""
import pytest

from agentguard.core.api_capacity import capacity_scope
from agentguard.core.provenance import SourceLedger
from agentguard.core import semantic_compact, semantic_indexed


@pytest.mark.parametrize('builder', [semantic_compact.build_catalog, semantic_indexed.build_catalog])
def test_provider_catalog_keeps_all_ranges_and_legacy_keeps_its_limit(builder):
    ledger = SourceLedger()
    # Indexed slices are smaller than compact ones. 140k needs >256 indexed
    # rows; 280k needs >256 compact rows. Both stay within a finite 512 bound.
    length = 140000 if builder is semantic_indexed.build_catalog else 280000
    source = ledger.register('public facts\n' * (length // 13) + 'END', 'document', 'synthetic://catalog')
    with capacity_scope('legacy-v1'):
        with pytest.raises(ValueError): builder((source,))
    with capacity_scope('provider-v1'):
        rows = builder((source,))
    assert 256 < len(rows) <= 512
    assert rows[0].start == 0 and rows[-1].end == len(source.text)
    assert all(a.end >= b.start for a, b in zip(rows, rows[1:]))
    assert all(row.source_id == source.source_id and row.sha256 == source.sha256
               and row.text == source.text[row.start:row.end] for row in rows)


@pytest.mark.parametrize('builder', [semantic_compact.build_catalog, semantic_indexed.build_catalog])
def test_provider_catalog_still_refuses_oversize_instead_of_truncating(builder):
    source = SourceLedger().register('x' * 600000, 'document', 'synthetic://oversize-catalog')
    with capacity_scope('provider-v1'):
        with pytest.raises(ValueError): builder((source,))


def test_provider_structural_capacity_roundtrips_and_keeps_a_finite_ceiling():
    data = {'rows': [list(range(500)) for _ in range(10)]}
    with capacity_scope('legacy-v1'):
        with pytest.raises(ValueError): semantic_compact.pack(data)
    with capacity_scope('provider-v1'):
        assert semantic_compact.unpack(semantic_compact.pack(data)) == data
        with pytest.raises(ValueError):
            semantic_compact.pack({'rows': [list(range(600)) for _ in range(16)]})


def test_actual_json_attribution_uses_the_same_bounded_profile_as_its_wire():
    from agentguard.core.tokens import json_view
    import json
    data = {'rows': [list(range(500)) for _ in range(10)]}
    with capacity_scope('legacy-v1'):
        with pytest.raises(ValueError): json_view(data, {}, SourceLedger())
    with capacity_scope('provider-v1'):
        assert json.loads(json_view(data, {}, SourceLedger()).text) == data
        with pytest.raises(ValueError):
            json_view({'rows': [list(range(600)) for _ in range(16)]}, {}, SourceLedger())

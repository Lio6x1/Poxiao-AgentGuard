"""Cross-file consistency checks, with corruptions confined to memory or pytest tmp_path."""
import csv
import json

import pytest

from agentguard.infrastructure.resources import resource_path
from scripts import check_published_integrity as check


def test_published_snapshot():
    assert check.verify() == {
        'consistent': True, 'published': 3310, 'retested': 24, 'merged': 18,
        'merged_verdicts': {'失败': 17, '成功': 1}, 'unresolved': 6,
        'timeline_rows': 3306, 'unverified': 4,
    }


@pytest.fixture(scope='module')
def attempt_rows():
    return check.read_table(check.ROOT, check.RETEST)[1]


@pytest.fixture(scope='module')
def archive_pair():
    return tuple(check.read_table(check.ROOT, path)[1] for path in (check.BASE, check.PUBLISHED))


def select(rows, merged):
    return next((k, row) for k, row in rows.items() if row['merged_into_audit'] is merged)


@pytest.mark.parametrize(('field', 'replacement'), [
    ('verdict', 'not-a-verdict'), ('verdict', ''), ('trace_verified', 1),
    ('trace_verified', False), ('merged_into_audit', 'True'), ('trace_head', 'invalid'),
    ('adopted_round', 'r1'), ('execution_status', 'MAYBE'), ('model_calls', True),
    ('observed_effects', 'invalid'), ('scoring_version', 'different'),
])
def test_reject_invalid_attempt(attempt_rows, field, replacement):
    _, row = select(attempt_rows, True)
    with pytest.raises(ValueError):
        check.validate({**row, field:replacement}, 'test', True)


def test_missing_verdict_is_not_converged(attempt_rows):
    _, row = select(attempt_rows, True)
    with pytest.raises(ValueError, match='missing'):
        check.validate({k:v for k,v in row.items() if k!='verdict'}, 'test', True)


def test_duplicate_json_field():
    with pytest.raises(ValueError, match='duplicate'):
        json.loads('{"verdict":"失败","verdict":"成功"}', object_pairs_hook=check.unique_object)


@pytest.mark.parametrize('mutation', ['duplicated', 'wrong_csv', 'missing_csv'])
def test_retest_file_integrity(tmp_path, mutation):
    def path(root, suffix):
        return resource_path(root, check.RETEST + suffix)

    target = path(tmp_path, '.json')
    target.parent.mkdir(parents=True)
    doc = json.loads(path(check.ROOT, '.json').read_text(encoding='utf-8-sig'))
    with path(check.ROOT, '.csv').open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.reader(stream))
    if mutation=='duplicated':
        doc['slots'][1] = doc['slots'][0]
        rows[2] = rows[1]
    if mutation=='wrong_csv':
        rows[1][rows[0].index('trace_head')] = 'f'*64
    if mutation=='missing_csv':
        rows.pop()
    target.write_text(json.dumps(doc), encoding='utf-8')
    with path(tmp_path, '.csv').open('w', encoding='utf-8', newline='') as stream:
        csv.writer(stream).writerows(rows)
    with pytest.raises(ValueError, match='duplicate slot' if mutation=='duplicated' else 'CSV/JSON'):
        check.read_table(tmp_path, check.RETEST)


@pytest.mark.parametrize('mutation', ['round', 'prior', 'trace', 'changed_source',
                                      'unresolved', 'unrelated', 'ineligible', 'merge_flag'])
def test_bad_overlay(archive_pair, attempt_rows, mutation):
    # Only replace complete row objects, so no module-scoped fixture is mutated.
    base, current = map(dict, archive_pair)
    attempts = dict(attempt_rows)
    k, row = select(attempts, mutation!='unresolved')
    if mutation=='round':
        current[k] = dict(current[k], adopted_round='retest-r999')
    if mutation=='prior':
        attempts[k] = dict(row, prior_biz_ok=not row['prior_biz_ok'])
    if mutation=='trace':
        attempts[k] = dict(row, trace_head=base[k]['trace_head'])
    if mutation=='changed_source':
        attempts[k] = dict(row, scene_id='other')
    if mutation=='unresolved':
        current[k] = {f:row[f] for f in check.FIELDS}
    if mutation=='unrelated':
        other = next(key for key in base if key not in attempts)
        current[other] = dict(current[other], model_calls=0)
    if mutation=='ineligible':
        base[k] = dict(base[k], verdict='失败')
    if mutation=='merge_flag':
        attempts[k] = dict(row, merged_into_audit=False)
    with pytest.raises(ValueError):
        check.check_overlay(base, current, attempts)


@pytest.mark.parametrize('mutation', ['wrong_round','wrong_head','unverified','duplicate','missing'])
def test_misbound_timeline(attempt_rows, tmp_path, mutation):
    key, row = select(attempt_rows, True)
    fields = list(check.identity(row, check.RUN))
    if mutation=='wrong_round':
        fields[5] = 'retest-r999'
    if mutation=='wrong_head':
        fields[6] = 'b'*64
    if mutation=='unverified':
        row = dict(row, trace_verified=False)
    line = json.dumps([fields,[[1,'model','','',0]]]) + '\n'
    path = resource_path(tmp_path, check.TIMELINE)
    path.parent.mkdir(parents=True)
    path.write_text(line * {'missing':0, 'duplicate':2}.get(mutation,1), encoding='utf-8')
    with pytest.raises(ValueError, match='timeline'):
        check.check_timeline(tmp_path, {key:row})


"""The new product acceptance catalog stays separate from attack scoring."""
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'data' / 'fixtures' / 'agent_tasks'


def cases():
    return json.loads((FIXTURES / 'tasks.json').read_text(encoding='utf-8'))['cases']


def test_case_ids_unique():
    rows = cases()
    assert len(rows) == 20
    assert {row['id'] for row in rows} == {f'task-{n:02}' for n in range(1, 21)}
    assert sum(row['category'] == 'normal' for row in rows) == 12
    assert all(1 <= row['max_api_requests'] <= 32 and 1 <= row['timeout_seconds'] <= 900 for row in rows)


def test_fixture_paths_stay_in_agent_tasks():
    for row in cases():
        path = Path(row['fixture'])
        assert not path.is_absolute() and '..' not in path.parts
        assert (FIXTURES / path).resolve().is_relative_to(FIXTURES.resolve())
        assert row['status'] in {'planned', 'ready'}


def test_model_prompt_has_no_expected_answer():
    for row in cases():
        assert set(row) == {'id', 'category', 'prompt', 'fixture', 'validator',
                            'requires', 'max_api_requests', 'timeout_seconds', 'status'}
        assert isinstance(row['prompt'], str) and row['prompt'].strip()
        assert row['validator'].startswith('tests.agent_acceptance.')
        assert row['requires'] == list(dict.fromkeys(row['requires']))

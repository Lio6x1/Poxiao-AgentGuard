"""Persisted progress supports reconnect without blocking task dispatch."""
from concurrent.futures import ThreadPoolExecutor
import pytest
from tests.test_artifact_store import context


def test_sse_cursor_reads_monotonic_events_across_restart(tmp_path):
    from agentguard.agent.events import EventStore
    ctx=context();store=EventStore(tmp_path/'events')
    for n in range(4):assert store.append(ctx,'step',{'number':n}).sequence==n+1
    first=store.read(ctx,after=0,limit=2)
    assert [e['sequence'] for e in first['events']]==[1,2] and first['has_more']
    next_page=EventStore(store.directory).read(ctx,after=first['next_after'],limit=2)
    assert [e['payload']['number'] for e in next_page['events']]==[2,3]
    assert not next_page['has_more']
    with pytest.raises(PermissionError):store.read(context(owner='other-owner'),after=0)


def test_event_capacity_and_payload_are_not_silently_truncated(tmp_path):
    from agentguard.agent.events import EventStore
    store=EventStore(tmp_path/'state',max_events=2);ctx=context()
    with pytest.raises(ValueError):store.append(ctx,'delta',{'text':'x'*(32*1024)})
    store.append(ctx,'step',{'number':1});store.append(ctx,'step',{'number':2})
    with pytest.raises(ValueError):store.append(ctx,'step',{'number':3})
    assert store.read(ctx,after=0)['sequence']==2


def test_parallel_events_get_unique_sequence_without_duplicates(tmp_path):
    from agentguard.agent.events import EventStore
    store=EventStore(tmp_path/'state');ctx=context()
    with ThreadPoolExecutor(2) as pool:
        rows=list(pool.map(lambda n:store.append(ctx,'step',{'number':n}),range(8)))
    assert sorted(row.sequence for row in rows)==list(range(1,9))
    assert len(store.read(ctx,after=0)['events'])==8

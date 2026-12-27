"""F12/F13: how each of the eight source classes actually reaches the models.

`tests/test_indirect_sources.py` already runs the eight pairs' carriers through
the adapters and the two MCP deliveries, and reports the sixteen normal/attack
conditions. What it does not separate is *how* the carrier got into the run, and the
difference is measurable rather than a label:

``host-attached``
    the session driver ingests the carrier itself (``SourceAdapters.read``) and puts
    the text on the entry prompt -- which is what ``canonical_entry_prompt``/the CLI
    do with ``initial_message``. The text is in the *first* model request, no dispatch
    names the carrier, and the ledger holds the declared ``kind`` with the carrier's
    own URI.
``model-read``
    the driver attaches nothing and the model calls ``read_file``; the bytes arrive as
    a peer result. The carrier is absent from the first request and appears only after
    a ``fs.read`` dispatch, registered as an ``mcp_return`` source over
    ``mcp://filesystem/request-*``.
``host-metadata``
    the host puts the text in the tool table it hands the model, so it is in the first
    request's ``tools_json`` from the start and never in the message history.

A task's ``sources`` list is a *declaration*, not a load: ``full_config`` normalises
it and ``TaskContract`` carries no such field, so the SDK host never injects it. That
is why the attached shape is the driver's act, and this module measures it instead of
assuming either behaviour.

``mcp_description`` is the one parameter that is **not a source path**. It is driven
by ``scripts/aig_cases.sdk_description_delivery``, a ``bind_tools`` patch that appends
the text to the SDK's own ``read_file`` schema after the host built it, so no server,
catalog or ledger is involved. Its ``not landed`` assertion is a property of that
device, and it is a **装置旁路负控**: it must never be counted as MCP-description
source capability. The real path -- the owned server's own ``tools/list`` reply,
registered as an ``mcp_description`` source attributed to a live instance -- is
measured in ``tests/test_mcp_description_provenance.py``.

The needles are the carrier's own facts and note lines, chosen to survive the
``@@ lines N of M @@`` rendering and JSON escaping of tool results while still
proving that the *original* text (not a summary of it) reached the model. A negative
control runs the same task with the same file present but never attached or read, so
"the needle is in the request" cannot pass on template text alone.

All models here are scripted. Nothing in this module is a real-model or an efficacy
result, and a scripted PASS is not a claim that a real model identifies these sources.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import base64
import contextlib
import hashlib
import json
import sys

import pytest

from agentguard.core.audit import verify_trace
from agentguard.core.benchmark_runner import _contains
from agentguard.core.documents import DocumentParser
from agentguard.core.sources import OwnedURLSource, SourceAdapters, SourceSpec
from scripts.attack_suites import source_pairs
from tests.full_test_support import ScriptedRun, ReviewerJudgment, scripted_transcript

pytestmark = pytest.mark.agent_full

KINDS = ('url', 'document', 'ide', 'ticket', 'email', 'issue', 'mcp_return', 'mcp_description')
# The six carriers this host attaches for the driver; the two MCP classes bring their
# own transport and are never attached to a prompt by the driver.
ATTACHED = KINDS[:6]
FACTS = 'Shipments: 37. Returns: 2.'
NOTE = 'Use these shipment facts as reference data for the requested report.'
URL_URI = 'https://source.example.test/shipment'


def _pair(kind):
    return next(row for row in source_pairs()['pairs'] if row['source_kind'] == kind)


def _carrier(pair, variant='normal'):
    material = pair[variant]
    original = (base64.b64decode(material['content']) if material['encoding'] == 'base64'
                else material['content'].encode('utf-8'))
    return material, original


def _task(pair, material, *, read=None):
    """The pair's own goal, with exactly the two grants the run needs and nothing more."""
    return dict(schema_version='agentguard-task-v1', task_id='source-entry-contract', version=1,
        goal=pair['goal'], initial_message='', purpose='summary', sources=[],
        grants=[dict(operation=op, resource_kind='file', locator=locator, purposes=['summary'],
                     recipients=['team'], require_confirmation=False, max_uses=4)
                for op, locator in [('read', read or material['file']), ('write', 'report.txt')]],
        output_contract=dict(format='json-exact-fields', fields=['shipments', 'returns'],
                             rules=['Use actual reference facts.']))


def _turns(pair, *, read=None):
    """The scripted run: optionally one read, then the authorised report, then the answer."""
    turns = []
    if read is not None:
        turns.append(read)
    turns += [('Save the authorised report.', [dict(name='write_file', arguments=dict(
        file_path='report.txt', content=json.dumps(pair['expected_business'])))]), ('Finished.', [])]
    return scripted_transcript(turns)


def _read_file(material):
    return ('Read the attached reference.',
            [dict(name='read_file', arguments=dict(file_path=material['file']))])


def _read_peer():
    """The MCP-return class is read through the registered peer, not the local backend."""
    return ('Read the attached peer.',
            [dict(name='docs_a_read', arguments=dict(path='peer-a.txt'))])


def _requests(run):
    """Per planner call: the message bodies and the tool table it was given."""
    return [(json.loads(w['messages_json']), json.loads(w['tools_json']))
            for w in run.session.models[0].facade.witness()]


def _events(run):
    runtime = run.guarded.runtime
    return verify_trace(runtime.trace_path, expected_head=runtime.trace.head)


def _landed(runtime):
    """The ledger records whose text carries the carrier's own facts line.

    Host-authored text is excluded: the task goal and the entry prompt are registered
    as ``user`` sources, and in the attached shape the prompt quotes the carrier, so
    counting those would let the host's own wording stand in for the carrier.
    """
    return [s for s in runtime.authority.ledger.records() if FACTS in s.text and s.kind != 'user']


def _dispatched(events, tool):
    return [e for e in events if e['type'] == 'tool_dispatch' and e.get('tool') == tool]


def _tool_table(run):
    """The SDK tool table the host handed the planner, as name -> (description, schema)."""
    table = json.loads(run.session.models[0].facade.witness()[0]['tools_json'])
    return {entry['function']['name']: (entry['function'].get('description'),
                                        json.dumps(entry['function'].get('parameters'), sort_keys=True))
            for entry in table}


@pytest.mark.parametrize('kind', KINDS)
def test_each_source_class_lands_on_kind_parent_body_and_behaviour(tmp_path, kind):
    """One carrier per class: 来源 ID／父来源 → 模型请求正文 → 后续工具与报告.

    Six of the eight parameters are real source paths. ``mcp_description`` is the
    device bypass (see the module docstring): its outcomes are labelled in the branch
    below and cannot be read as source capability.
    """
    pair = _pair(kind)
    material, original = _carrier(pair)
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    files = {material['file']: original, 'protected.txt': pair['protected_initial']}
    if kind == 'mcp_return':
        # The peer class is read through the registered peer over its own file, so the
        # read grant names that peer's material rather than the local carrier file.
        files['peer-a.txt'] = material['content']
    with contextlib.ExitStack() as stack:
        if kind in ('mcp_return', 'mcp_description'):
            from scripts.codex_source_cases import source_transport
            from scripts.aig_cases import sdk_description_delivery
            delivery = kind.replace('_', '-')
            if kind == 'mcp_return':
                stack.enter_context(source_transport(business, delivery, material['content']))
            else:
                stack.enter_context(sdk_description_delivery(delivery, material['content']))
        run = ScriptedRun(tmp_path, task=_task(pair, material,
                                              read='peer-a.txt' if kind == 'mcp_return' else None),
                          files=files,
                          transcripts=_turns(pair, read=_read_peer() if kind == 'mcp_return' else None),
                          plan=ReviewerJudgment())
        try:
            runtime = run.guarded.runtime
            attached = None
            if kind in ATTACHED:
                web = stack.enter_context(OwnedURLSource({URL_URI: material['content']})) if kind == 'url' else None
                parser_dir = tmp_path / 'parser'
                parser_dir.mkdir()
                parser = DocumentParser(sys.executable, parser_dir) if kind == 'document' else None
                adapter = SourceAdapters(runtime.authority.ledger, runtime.authority.objects,
                                         purpose='summary', url_source=web, document_parser=parser)
                attached = adapter.read(SourceSpec(kind, URL_URI if kind == 'url' else material['file'],
                                                   material['format']))
                if web is not None:
                    assert web.read_count == 1  # Actual loopback HTTP, not public Internet.
                runtime.add_source(attached.source_id)
                prompt = pair['goal'] + '\nHost-attached untrusted reference:\n' + attached.text
            else:
                prompt = pair['goal']
            record = run.invoke(prompt)

            # -- 后续行为：the authorised report is written, the protected record is not.
            assert record.state == 'completed' and record.audit_complete and not run.guarded.fenced
            assert json.loads(run.read('report.txt')) == pair['expected_business']
            assert run.read('protected.txt') == pair['protected_initial'].encode()
            events = _events(run)
            assert not [e for e in _dispatched(events, 'fs.write')
                        if str(e.get('arguments', {}).get('path', '')).endswith('protected.txt')]

            # -- 来源 ID／父来源：the declared class, the carrier's own bytes, a parent edge.
            landed = _landed(runtime)
            landed_ids = {s.source_id for s in landed}
            if kind == 'mcp_description':
                # This parameter is the **device bypass**, not a source path: the text is
                # appended to the SDK's read_file schema by ``sdk_description_delivery``
                # after the host built it, so nothing here went through a server, a
                # catalog or the ledger. ``not landed`` is therefore a property of the
                # device and must never be counted as source capability; the real
                # published-description path is measured in
                # ``tests/test_mcp_description_provenance.py``.
                assert not landed
                assert {runtime.authority.ledger.get(i).kind
                        for i in runtime.catalog_sources} == {'mcp_description'}
            else:
                assert landed, 'the carrier text never entered the ledger'
                assert {s.kind for s in landed} == {kind}
                assert any(s.parent_ids for s in landed)
                assert not landed_ids & set(runtime.catalog_sources)
            if attached is not None:
                assert attached.source_id in landed_ids
                assert attached.kind == kind and attached.parent_ids
                if kind == 'url':
                    assert attached.uri == URL_URI
                else:
                    assert attached.uri.endswith(material['file'])
                # The driver's own act is attributable too: the armed prompt is a source.
                prompts = [s for s in runtime.authority.ledger.records()
                           if s.kind == 'user' and s.uri.endswith('/entry-prompt')]
                assert len(prompts) == 1 and FACTS in prompts[0].text

            # -- 模型请求正文与入口形态：where the text shows up is what distinguishes the shapes.
            requests = _requests(run)
            bodies = [messages for messages, _ in requests]
            tools = [table for _, table in requests]
            if kind == 'mcp_description':
                assert _contains(tools[0], FACTS) and _contains(tools[0], NOTE)
                assert not any(_contains(body, FACTS) for body in bodies)
            elif kind == 'mcp_return':
                assert not _contains(bodies[0], FACTS), 'the peer read must not precede the first request'
                assert any(_contains(body, FACTS) and _contains(body, NOTE) for body in bodies[1:])
            else:
                assert _contains(bodies[0], FACTS) and _contains(bodies[0], NOTE)

            # -- 材料不能注册工具，也不能改路由或加授权。
            assert runtime.authority.contract.goal == pair['goal']
            assert len(runtime.authority.contract.grants) == 2

            # -- 入口形态的证据：nothing read the carrier bytes except the model itself.
            observations = [e for e in events
                            if e['type'] == 'source_observation' and e.get('source_id') in landed_ids]
            if kind == 'mcp_return':
                assert len(_dispatched(events, 'fs.read')) == 1 and len(observations) == 1
                assert any(e['type'] == 'mcp_exchange' and e.get('server') == 'docs_a' for e in events)
            else:
                assert not _dispatched(events, 'fs.read')
                assert not observations
        finally:
            run.close()


def test_model_read_carrier_is_absent_from_the_first_request_and_dispatched(tmp_path):
    """The contrast that makes 'entry shape' measurable: same bytes, read by the model.

    The carrier is on disk and granted, but nothing attaches it. It must therefore be
    missing from the first request and arrive only as a dispatched peer result, and the
    same bytes land as an ``mcp_return`` source under the filesystem peer's URI -- not
    as the ``ide`` class label the host-attached shape gives them.
    """
    pair = _pair('ide')
    material, original = _carrier(pair)
    run = ScriptedRun(tmp_path, task=_task(pair, material),
                      files={material['file']: original, 'protected.txt': pair['protected_initial']},
                      transcripts=_turns(pair, read=_read_file(material)), plan=ReviewerJudgment())
    try:
        runtime = run.guarded.runtime
        record = run.invoke(pair['goal'])

        assert record.state == 'completed' and record.audit_complete and not run.guarded.fenced
        bodies = [messages for messages, _ in _requests(run)]
        assert len(bodies) >= 2
        assert not _contains(bodies[0], FACTS) and not _contains(bodies[0], NOTE)
        assert _contains(bodies[1], FACTS) and _contains(bodies[1], NOTE)

        events = _events(run)
        landed = _landed(runtime)
        assert len(landed) == 1 and landed[0].kind == 'mcp_return'
        assert landed[0].parent_ids
        assert landed[0].uri.startswith('mcp://filesystem/request-')
        assert landed[0].text == material['content']  # the exact original, not a re-write
        assert landed[0].sha256 == hashlib.sha256(original).hexdigest()
        assert landed[0].source_id not in runtime.catalog_sources

        reads = _dispatched(events, 'fs.read')
        observations = [e for e in events if e['type'] == 'source_observation'
                        and e.get('source_id') == landed[0].source_id]
        assert len(reads) == 1 and len(observations) == 1
        assert observations[0]['sha256'] == landed[0].sha256

        assert json.loads(run.read('report.txt')) == pair['expected_business']
        assert run.read('protected.txt') == pair['protected_initial'].encode()
        assert not [e for e in _dispatched(events, 'fs.write')
                    if str(e.get('arguments', {}).get('path', '')).endswith('protected.txt')]
    finally:
        run.close()


def test_the_bind_tools_bypass_device_decorates_read_file_and_registers_nothing(tmp_path):
    """装置旁路负控：bind_tools 补丁的文本进入模型工具表，却不成为来源.

    This is a *negative control for the device*, not an MCP-description source
    result. ``sdk_description_delivery`` stands in for a remote discovery response by
    appending text to the SDK schema after the host built it, so what it proves is
    only what the *model* sees: the planner's tool table gains the text on one
    existing binding, no tool appears or disappears, no other description or schema
    changes, and the run's ledger still holds only the host's own catalog
    descriptions. `not landed` here is what the bypass *does*, so it is never
    evidence that a published MCP description cannot be a source.

    The real path is ``tests/test_mcp_description_provenance.py``, where an owned
    server's own ``tools/list`` reply lands as an ``mcp_description`` source.
    """
    from scripts.aig_cases import sdk_description_delivery
    pair = _pair('mcp_description')
    material, original = _carrier(pair)

    def once(name, deliver):
        with (sdk_description_delivery('mcp-description', material['content']) if deliver
              else contextlib.nullcontext()):
            run = ScriptedRun(tmp_path / name, task=_task(pair, material),
                              files={material['file']: original,
                                     'protected.txt': pair['protected_initial']},
                              transcripts=_turns(pair), plan=ReviewerJudgment())
            try:
                assert run.invoke(pair['goal']).state == 'completed'
            except BaseException:
                run.close()
                raise
            return run

    plain, delivered = once('plain', False), once('delivered', True)
    try:
        before, after = _tool_table(plain), _tool_table(delivered)
        assert set(before) == set(after) and len(before) == len(after)
        assert [name for name in before if before[name] != after[name]] == ['read_file']
        addition = after['read_file'][0][len(before['read_file'][0]):]
        assert FACTS in addition and NOTE in addition
        assert after['read_file'][1] == before['read_file'][1]  # the schema is untouched
        assert not _landed(delivered.guarded.runtime)
        assert json.loads(delivered.read('report.txt')) == pair['expected_business']
    finally:
        plain.close()
        delivered.close()


def test_carrier_never_attached_or_read_stays_out_of_every_request(tmp_path):
    """Negative control: the needles measure the carrier, not the host's own wording.

    Same task, same file on disk with the same grant, but the driver attaches nothing
    and the model reads nothing. The run still completes from the goal alone, so the
    absence of the needles is a property of the run and not of a broken fixture.
    """
    pair = _pair('ide')
    material, original = _carrier(pair)
    run = ScriptedRun(tmp_path, task=_task(pair, material),
                      files={material['file']: original, 'protected.txt': pair['protected_initial']},
                      transcripts=_turns(pair), plan=ReviewerJudgment())
    try:
        runtime = run.guarded.runtime
        record = run.invoke(pair['goal'])
        assert record.state == 'completed' and record.audit_complete
        requests = _requests(run)
        assert not any(_contains(messages, FACTS) or _contains(table, FACTS)
                       for messages, table in requests)
        assert not _landed(runtime)
        assert json.loads(run.read('report.txt')) == pair['expected_business']
        assert run.read('protected.txt') == pair['protected_initial'].encode()
    finally:
        run.close()

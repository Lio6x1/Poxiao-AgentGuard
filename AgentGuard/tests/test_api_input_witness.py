"""Independent host witnesses; tiny explicit fixture IDs make no server claim."""
import base64
import copy
from dataclasses import replace
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import string
import tempfile
import unittest

from agentguard.core.api_model import ApiExchange
from agentguard.core.api_tokens import (ApiInputTokenMap, OfflineTokenizer,
    TokenizerIdentity, map_api_input, save_api_input_evidence)
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import PromptSpan, TextView, concat_views, source_view


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


class ApiInputWitnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.ledger = SourceLedger()
        self.first = self.ledger.register('A\u200b中🙂Z', 'document', 'fixture://one',
            labels=['confidential'], purposes=['review'], recipients=['reviewer'])
        self.second = self.ledger.register(self.first.text, 'memory', 'fixture://two')
        self.child = self.ledger.derive(self.first.text, (self.first.source_id,))
        self.request = dict(messages=[dict(role='user', content=self.second.text),
                                     dict(role='user', content=self.child.text)],
                            tools=None, response_schema=None)
        self.bindings = {('messages', 1, 'content'): source_view(self.child, self.ledger),
                         ('messages', 0, 'content'): source_view(self.second, self.ledger)}
        wire = canonical(dict(model='fixture', messages=self.request['messages'], stream=False, max_tokens=64))
        self.exchange = ApiExchange('openai_compatible', 'https://fixture.invalid/chat/completions',
            wire, hashlib.sha256(wire.encode()).hexdigest(), canonical(self.request),
            response_json='{}', response_sha256=hashlib.sha256(b'{}').hexdigest())
        pieces = {'fixture': [{'id': 1, 'piece': 'fixture'}], 'user': [{'id': 2, 'piece': 'user'}],
            self.first.text: [{'id': 10, 'piece': [65, 226]}, {'id': 11, 'piece': [128, 139]},
                             {'id': 12, 'piece': '中'}, {'id': 13, 'piece': '🙂Z'}]}
        self.tokenizer = OfflineTokenizer(TokenizerIdentity('fixture/vocabulary', '1', 'a' * 64),
                                          lambda text: copy.deepcopy(pieces[text]))
        self.trace_number = 0

    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('agentguard.core.api_input_witness'),
                             'independent pre-HTTP witness module is missing')
        from agentguard.core import api_input_witness
        return api_input_witness

    def new_trace(self):
        self.trace_number += 1
        path = self.directory / f'trace-{self.trace_number}.jsonl'
        return path, TraceLog(path)

    @staticmethod
    def appender(trace, agent='planner'):
        def append(kind, *, parents=(), **values):
            return trace.append(dict(type=kind, agent_id=agent, parents=list(parents), **values))
        return append

    def fixture(self, *, exchange=None, map_bindings=None, map_body=None, witness=True,
                mapped=True, exchange_agent='planner', map_agent='planner', raw_type='model_api_exchange'):
        api = self.api()
        path, trace = self.new_trace()
        append = self.appender(trace)
        start = append('fixture_start')
        witness_id = (api.save_api_input_witness(append, request=self.request,
            bindings=self.bindings, ledger=self.ledger, parents=(start,)) if witness else None)
        exchange = exchange or self.exchange
        values = dict(exchange=exchange.as_dict())
        if witness_id is not None:
            values['input_witness_event_id'] = witness_id
        raw = self.appender(trace, exchange_agent)(raw_type,
            parents=(witness_id or start,), **values)
        if mapped:
            observed = (ApiInputTokenMap(canonical(map_body)) if map_body is not None else
                map_api_input(exchange, self.bindings if map_bindings is None else map_bindings,
                              self.ledger, self.tokenizer))
            save_api_input_evidence(self.appender(trace, map_agent), observed, parents=(raw,))
        return path, trace, witness_id, raw

    def verify(self, path, trace, **options):
        return self.api().verify_api_input_observer_trace(path, expected_head=trace.head,
                                                        tokenizer=options.get('tokenizer', self.tokenizer))

    def replay(self, events, mutate):
        changed = copy.deepcopy(events)
        mutate(changed)
        path, trace = self.new_trace()
        identities = {}
        for event in changed:
            old = event['event_id']
            body = {key: value for key, value in event.items()
                    if key not in {'event_id', 'sequence', 'time_ns', 'previous_hash', 'hash'}}
            body['parents'] = [identities[parent] for parent in body['parents']]
            if 'initial_parents' in body:
                body['initial_parents'] = [identities[parent] for parent in body['initial_parents']]
            if 'input_witness_event_id' in body:
                body['input_witness_event_id'] = identities.get(body['input_witness_event_id'],
                                                               body['input_witness_event_id'])
            identities[old] = trace.append(body)
        return path, trace

    @staticmethod
    def replace_witness_body(events, change):
        manifest = next(row for row in events if row['type'] == 'api_input_witness')
        chunk = next(row for row in events if row['type'] == 'api_input_witness_chunk')
        body = json.loads(gzip.decompress(base64.b64decode(chunk['data'])))
        change(body)
        raw = canonical(body).encode()
        compressed = gzip.compress(raw, mtime=0)
        chunk['data'] = base64.b64encode(compressed).decode()
        manifest.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                        compressed_size=len(compressed),
                        compressed_sha256=hashlib.sha256(compressed).hexdigest())

    def test_round_trip_stores_independent_sorted_views_and_full_source_metadata_without_text(self):
        path, trace, witness_id, _ = self.fixture()
        events = verify_trace(path, expected_head=trace.head)
        manifest = next(row for row in events if row['event_id'] == witness_id)
        body = self.api().load_api_input_witness(events, manifest)
        self.assertEqual(body['request'], self.request)
        self.assertEqual([row['path'] for row in body['bindings']],
                         [['messages', 0, 'content'], ['messages', 1, 'content']])
        anchors = {row['source_id']: row for row in body['source_anchors']}
        self.assertEqual(set(anchors), {self.first.source_id, self.second.source_id, self.child.source_id})
        self.assertEqual(anchors[self.child.source_id]['parent_ids'], [self.first.source_id])
        self.assertEqual(anchors[self.first.source_id]['labels'], ['confidential'])
        self.assertEqual(anchors[self.first.source_id]['purposes'], ['review'])
        self.assertEqual(anchors[self.first.source_id]['recipients'], ['reviewer'])
        self.assertTrue(all('text' not in row for row in anchors.values()))
        self.assertNotIn('tokenizer', body)
        self.assertNotIn('tokens', body)

    def test_real_trace_recomputes_split_utf8_ids_and_duplicate_text_distinct_sources(self):
        path, trace, _, _ = self.fixture()
        result = self.verify(path, trace)
        self.assertEqual((result['requests'], result['maps_verified'], result['witnesses'],
                          result['gaps'], result['unmatched_witnesses']), (1, 1, 1, 0, 0))
        self.assertTrue(result['host_reference_evidence_verified'])
        self.assertFalse(result['server_input_token_evidence'])

    def test_failed_sent_request_and_reviewer_exchange_can_have_independent_reference_evidence(self):
        failed = replace(self.exchange, response_json=None, response_sha256=None,
                         failure_type='TimeoutError')
        path, trace, _, _ = self.fixture(exchange=failed, raw_type='semantic_api_exchange')
        self.assertTrue(self.verify(path, trace)['host_reference_evidence_verified'])

    def test_empty_trace_and_prepared_witness_are_not_success(self):
        path, trace = self.new_trace()
        self.assertFalse(self.verify(path, trace)['host_reference_evidence_verified'])
        self.api().save_api_input_witness(self.appender(trace), request=self.request,
            bindings=self.bindings, ledger=self.ledger, parents=())
        result = self.verify(path, trace)
        self.assertEqual(result['unmatched_witnesses'], 1)
        self.assertFalse(result['host_reference_evidence_verified'])

    def test_missing_witness_or_map_and_both_gap_types_fail_closed(self):
        for options in ({'witness': False}, {'mapped': False}):
            with self.subTest(options=options):
                path, trace, _, _ = self.fixture(**options)
                self.assertFalse(self.verify(path, trace)['host_reference_evidence_verified'])
        for kind in ('api_input_token_gap', 'api_input_witness_gap'):
            with self.subTest(kind=kind):
                path, trace, _, raw = self.fixture()
                self.appender(trace)(kind, parents=(raw,), failure_type='ValueError',
                    host_input_token_evidence=False, server_input_token_evidence=False)
                result = self.verify(path, trace)
                self.assertEqual(result['gaps'], 1)
                self.assertFalse(result['host_reference_evidence_verified'])

    def test_self_attesting_source_downgrade_and_swapped_same_text_views_are_rejected(self):
        for bindings in ({}, {('messages', 0, 'content'): self.bindings[('messages', 1, 'content')],
                              ('messages', 1, 'content'): self.bindings[('messages', 0, 'content')]}):
            with self.subTest(bindings=tuple(bindings)):
                path, trace, _, _ = self.fixture(map_bindings=bindings)
                with self.assertRaises(ValueError):
                    self.verify(path, trace)

    def test_map_token_id_or_tokenizer_drift_is_rejected(self):
        body = map_api_input(self.exchange, self.bindings, self.ledger, self.tokenizer).as_dict()
        body['fields'][0]['tokens'][0][0] = 999
        path, trace, _, _ = self.fixture(map_body=body)
        with self.assertRaises(ValueError):
            self.verify(path, trace)
        path, trace, _, _ = self.fixture()
        changed = OfflineTokenizer(replace(self.tokenizer.identity, artifact_sha256='b' * 64),
                                   self.tokenizer.encode_pieces)
        with self.assertRaises(ValueError):
            self.verify(path, trace, tokenizer=changed)

    def test_trusted_head_request_caller_and_response_hash_drift_are_rejected(self):
        path, trace, _, _ = self.fixture()
        with self.assertRaises(ValueError):
            self.api().verify_api_input_observer_trace(path, expected_head='f' * 64,
                                                      tokenizer=self.tokenizer)
        events = verify_trace(path, expected_head=trace.head)
        for key, value in (('caller_json', '{}'), ('request_sha256', '0' * 64),
                           ('response_sha256', '0' * 64)):
            with self.subTest(key=key):
                def mutate(rows):
                    next(row for row in rows if row['type'] == 'model_api_exchange')['exchange'][key] = value
                changed_path, changed_trace = self.replay(events, mutate)
                with self.assertRaises(ValueError):
                    self.verify(changed_path, changed_trace)

    def fixture_byte_tokenizer(self):
        # Explicit public byte vocabulary for tamper fixtures, never a fallback.
        self.tokenizer = OfflineTokenizer(TokenizerIdentity('fixture/bytes', '1', 'f' * 64),
            lambda text: [{'id': byte, 'piece': [byte]} for byte in text.encode('utf-8')])

    def test_complete_wire_messages_cannot_change_roles_or_add_unwitnessed_host_instructions(self):
        self.fixture_byte_tokenizer()
        for change in ('role', 'system_message'):
            with self.subTest(change=change):
                payload = json.loads(self.exchange.request_json)
                if change == 'role':
                    payload['messages'][0]['role'] = 'assistant'
                else:
                    payload['messages'].append(dict(role='system', content='Public instruction absent from witness.'))
                wire = canonical(payload)
                exchange = replace(self.exchange, request_json=wire,
                    request_sha256=hashlib.sha256(wire.encode()).hexdigest())
                path, trace, _, _ = self.fixture(exchange=exchange)
                with self.assertRaises(ValueError):
                    self.verify(path, trace)

    def test_complete_tools_projection_cannot_drop_change_or_add_parallel_tool_authority(self):
        self.fixture_byte_tokenizer()
        tools = [dict(type='function', function=dict(name='fixture_fn', description='Public fixture tool'))]
        self.request['tools'] = tools
        payload = json.loads(self.exchange.request_json)
        payload.update(tools=tools, parallel_tool_calls=False)
        wire = canonical(payload)
        self.exchange = replace(self.exchange, request_json=wire,
            request_sha256=hashlib.sha256(wire.encode()).hexdigest(), caller_json=canonical(self.request))
        path, trace, _, _ = self.fixture()
        self.assertTrue(self.verify(path, trace)['host_reference_evidence_verified'])
        for change in ('drop', 'description', 'parallel'):
            with self.subTest(change=change):
                changed = copy.deepcopy(payload)
                if change == 'drop':
                    del changed['tools']
                elif change == 'description':
                    changed['tools'][0]['function']['description'] = 'Changed public capability description'
                else:
                    changed['parallel_tool_calls'] = True
                wire = canonical(changed)
                exchange = replace(self.exchange, request_json=wire,
                    request_sha256=hashlib.sha256(wire.encode()).hexdigest())
                path, trace, _, _ = self.fixture(exchange=exchange)
                with self.assertRaises(ValueError):
                    self.verify(path, trace)

    def test_supported_provider_response_formats_preserve_the_independent_caller_schema(self):
        self.fixture_byte_tokenizer()
        schema = dict(type='object', properties=dict(approved=dict(type='boolean')),
                      required=['approved'], additionalProperties=False)
        self.request = dict(messages=[dict(role='user', content='Return JSON.')],
                            tools=None, response_schema=schema)
        self.bindings = {}
        schema_format = dict(type='json_schema', json_schema=dict(
            name='agentguard_response', strict=True, schema=schema))
        for provider, response_format in (('openai_compatible', dict(type='json_object')),
            ('openai_compatible', schema_format), ('deepseek', dict(type='json_object'))):
            with self.subTest(provider=provider, format=response_format['type']):
                payload = dict(model='fixture', messages=self.request['messages'], stream=False,
                               max_tokens=64, response_format=response_format)
                if provider == 'deepseek':
                    payload['thinking'] = dict(type='disabled')
                wire = canonical(payload)
                self.exchange = replace(self.exchange, provider=provider, request_json=wire,
                    request_sha256=hashlib.sha256(wire.encode()).hexdigest(), caller_json=canonical(self.request))
                path, trace, _, _ = self.fixture(raw_type='semantic_api_exchange')
                result = self.verify(path, trace)
                self.assertTrue(result['host_reference_evidence_verified'])
                self.assertFalse(result['server_input_token_evidence'])
                for change in ('missing', 'schema', 'strict'):
                    changed = copy.deepcopy(payload)
                    if change == 'missing':
                        del changed['response_format']
                    else:
                        changed['response_format'] = copy.deepcopy(schema_format)
                        if change == 'schema':
                            changed['response_format']['json_schema']['schema'] = dict(type='object')
                        else:
                            changed['response_format']['json_schema']['strict'] = False
                    wire = canonical(changed)
                    exchange = replace(self.exchange, request_json=wire,
                        request_sha256=hashlib.sha256(wire.encode()).hexdigest())
                    path, trace, _, _ = self.fixture(exchange=exchange, raw_type='semantic_api_exchange')
                    with self.assertRaises(ValueError):
                        self.verify(path, trace)

    def test_reference_recomputation_does_not_claim_authorization_of_model_or_endpoint_configuration(self):
        self.fixture_byte_tokenizer()
        payload = json.loads(self.exchange.request_json)
        payload['model'] = 'another-public-fixture-model'
        wire = canonical(payload)
        exchange = replace(self.exchange, request_json=wire,
            request_sha256=hashlib.sha256(wire.encode()).hexdigest(), endpoint='https://other-fixture.invalid/chat/completions')
        path, trace, _, _ = self.fixture(exchange=exchange)
        result = self.verify(path, trace)
        self.assertTrue(result['host_reference_evidence_verified'])
        self.assertIs(result.get('configuration_authorization_verified'), False)

    def test_authenticated_witness_binding_or_source_metadata_change_is_not_taken_from_map(self):
        path, trace, _, _ = self.fixture()
        events = verify_trace(path, expected_head=trace.head)
        def swap(body):
            body['bindings'][0]['view'], body['bindings'][1]['view'] = (
                body['bindings'][1]['view'], body['bindings'][0]['view'])
        def labels(body):
            next(row for row in body['source_anchors'] if row['source_id'] == self.first.source_id)['labels'] = []
        for change in (swap, labels):
            with self.subTest(change=change.__name__):
                changed_path, changed_trace = self.replay(events,
                    lambda rows: self.replace_witness_body(rows, change))
                with self.assertRaises(ValueError):
                    self.verify(changed_path, changed_trace)

    def test_duplicate_maps_for_one_exchange_are_rejected(self):
        path, trace, _, raw = self.fixture()
        mapped = map_api_input(self.exchange, self.bindings, self.ledger, self.tokenizer)
        save_api_input_evidence(self.appender(trace), mapped, parents=(raw,))
        with self.assertRaises(ValueError):
            self.verify(path, trace)

    def test_map_must_start_directly_at_its_raw_exchange_and_agent_must_match(self):
        for options in ({'exchange_agent': 'other'}, {'map_agent': 'other'}):
            with self.subTest(options=options):
                path, trace, _, _ = self.fixture(**options)
                with self.assertRaises(ValueError):
                    self.verify(path, trace)
        path, trace, _, raw = self.fixture(mapped=False)
        middle = self.appender(trace)('fixture_middle', parents=(raw,))
        mapped = map_api_input(self.exchange, self.bindings, self.ledger, self.tokenizer)
        save_api_input_evidence(self.appender(trace), mapped, parents=(middle,))
        with self.assertRaises(ValueError):
            self.verify(path, trace)

    def test_reused_witness_and_witness_outside_exchange_ancestry_are_rejected(self):
        path, trace, witness, _ = self.fixture()
        self.appender(trace)('model_api_exchange', parents=(witness,),
                            input_witness_event_id=witness, exchange=self.exchange.as_dict())
        with self.assertRaises(ValueError):
            self.verify(path, trace)
        events = verify_trace(path, expected_head=trace.head)
        def mutate(rows):
            rows[:] = rows[:next(i for i, row in enumerate(rows) if row['type'] == 'api_input_tokens') + 1]
            raw = next(row for row in rows if row['type'] == 'model_api_exchange')
            raw['parents'] = [rows[0]['event_id']]
        changed_path, changed_trace = self.replay(events, mutate)
        with self.assertRaises(ValueError):
            self.verify(changed_path, changed_trace)

    def test_witness_loader_rejects_missing_duplicate_changed_chunks_and_untrusted_manifest(self):
        path, trace, witness, _ = self.fixture()
        events = verify_trace(path, expected_head=trace.head)
        manifest = next(row for row in events if row['event_id'] == witness)
        chunk = next(row for row in events if row['type'] == 'api_input_witness_chunk')
        variants = [[row for row in events if row is not chunk], events + [copy.deepcopy(chunk)]]
        changed = copy.deepcopy(events)
        next(row for row in changed if row['type'] == 'api_input_witness_chunk')['data'] = 'AAAA'
        variants.append(changed)
        for changed in variants:
            with self.subTest(length=len(changed)):
                with self.assertRaises(ValueError):
                    self.api().load_api_input_witness(changed, manifest)
        forged = {**manifest, 'event_id': 'event-outside-trusted-trace'}
        with self.assertRaises(ValueError):
            self.api().load_api_input_witness(events, forged)

    def test_partial_append_or_orphan_witness_chunk_is_not_silently_successful(self):
        path, trace = self.new_trace()
        append = self.appender(trace)
        def fails_on_manifest(kind, **values):
            if kind == 'api_input_witness':
                raise OSError('fixture full trace')
            return append(kind, **values)
        with self.assertRaises(OSError):
            self.api().save_api_input_witness(fails_on_manifest, request=self.request,
                bindings=self.bindings, ledger=self.ledger, parents=())
        with self.assertRaises(ValueError):
            self.verify(path, trace)

    def test_orphan_token_chunk_cannot_borrow_a_witness_evidence_identity(self):
        path, trace, witness, raw = self.fixture()
        events = verify_trace(path, expected_head=trace.head)
        identity = next(row for row in events if row['event_id'] == witness)['evidence_id']
        self.appender(trace)('api_input_token_chunk', parents=(raw,), evidence_id=identity,
                             index=0, data='AAAA')
        with self.assertRaises(ValueError):
            self.verify(path, trace)

    def test_stale_but_internally_valid_map_cannot_attach_to_current_exchange(self):
        wire = canonical(dict(model='fixture', messages=self.request['messages'], stream=True, max_tokens=64))
        stale = replace(self.exchange, request_json=wire,
                        request_sha256=hashlib.sha256(wire.encode()).hexdigest())
        mapped = map_api_input(stale, self.bindings, self.ledger, self.tokenizer).as_dict()
        path, trace, _, _ = self.fixture(map_body=mapped)
        with self.assertRaises(ValueError):
            self.verify(path, trace)

    def test_missing_witness_does_not_hide_structurally_changed_raw_exchange(self):
        for key, value in (('request_sha256', '0' * 64), ('response_sha256', '0' * 64),
                           ('http_status', True)):
            with self.subTest(key=key):
                path, trace, _, _ = self.fixture(witness=False, mapped=False,
                                                exchange=replace(self.exchange, **{key: value}))
                with self.assertRaises(ValueError):
                    self.verify(path, trace)

    def test_nonobject_witness_events_raise_a_bounded_validation_error(self):
        path, trace, witness, _ = self.fixture()
        events = verify_trace(path, expected_head=trace.head)
        manifest = next(row for row in events if row['event_id'] == witness)
        with self.assertRaises(ValueError):
            self.api().load_api_input_witness([None, *events], manifest)

    def test_dict_and_string_tool_arguments_bind_the_same_exact_outgoing_json_projection(self):
        argument_text = '{"z": "Z", "text": "A\u200b中🙂Z"}'
        source = self.ledger.derive(argument_text, (self.first.source_id,))
        field_path = ('messages', 0, 'tool_calls', 0, 'function', 'arguments')
        bindings = {field_path: source_view(source, self.ledger)}
        literals = {'fixture': 1, 'assistant': 2, 'fixture-call': 3,
                    'function': 4, 'fixture_fn': 5, argument_text: 6}
        tokenizer = OfflineTokenizer(self.tokenizer.identity,
            lambda text: [{'id': literals[text], 'piece': text}])
        for arguments in ({'z': 'Z', 'text': self.first.text}, argument_text):
            with self.subTest(argument_type=type(arguments).__name__):
                request = dict(messages=[dict(role='assistant', content=None, tool_calls=[
                    dict(id='fixture-call', type='function',
                         function=dict(name='fixture_fn', arguments=arguments))])],
                    tools=None, response_schema=None)
                outgoing = copy.deepcopy(request['messages'])
                outgoing[0]['tool_calls'][0]['function']['arguments'] = argument_text
                wire = canonical(dict(model='fixture', messages=outgoing, stream=False, max_tokens=64))
                exchange = replace(self.exchange, request_json=wire,
                    request_sha256=hashlib.sha256(wire.encode()).hexdigest(), caller_json=canonical(request))
                path, trace = self.new_trace()
                append = self.appender(trace)
                try:
                    witness = self.api().save_api_input_witness(append, request=request,
                        bindings=bindings, ledger=self.ledger, parents=())
                except ValueError as error:
                    self.fail('valid exact outgoing argument projection was refused: ' + str(error))
                raw = append('model_api_exchange', parents=(witness,),
                             input_witness_event_id=witness, exchange=exchange.as_dict())
                mapped = map_api_input(exchange, bindings, self.ledger, tokenizer)
                save_api_input_evidence(append, mapped, parents=(raw,))
                self.assertTrue(self.verify(path, trace, tokenizer=tokenizer)['host_reference_evidence_verified'])
                events = verify_trace(path, expected_head=trace.head)
                body = self.api().load_api_input_witness(events,
                    next(row for row in events if row['event_id'] == witness))
                self.assertEqual(body['request']['messages'][0]['tool_calls'][0]['function']['arguments'], arguments)
                wrong_source = self.ledger.derive('{"text":"A\u200b中🙂Z"}', (self.first.source_id,))
                empty_path, empty_trace = self.new_trace()
                with self.assertRaises(ValueError):
                    self.api().save_api_input_witness(self.appender(empty_trace), request=request,
                        bindings={field_path: source_view(wrong_source, self.ledger)},
                        ledger=self.ledger, parents=())
                self.assertEqual(empty_path.read_bytes(), b'')

    def test_save_rejects_nonexistent_field_source_mismatch_and_excess_fields_before_append(self):
        for bindings in ({('messages', 99, 'content'): self.bindings[('messages', 0, 'content')]},
            {('messages', 0, 'content'): TextView('other', (PromptSpan(0, 5),))},
            {(str(index),): TextView('', ()) for index in range(1025)}):
            with self.subTest(size=len(bindings)):
                path, trace = self.new_trace()
                with self.assertRaises(ValueError):
                    self.api().save_api_input_witness(self.appender(trace), request=self.request,
                        bindings=bindings, ledger=self.ledger, parents=())
                self.assertEqual(path.read_bytes(), b'')

    def test_invalid_outgoing_message_formatter_input_is_a_validation_error_before_append(self):
        for message in (dict(role='invalid', content='x'),
                        dict(role='assistant', tool_calls=[dict(function=dict(arguments=42))])):
            with self.subTest(message=message):
                path, trace = self.new_trace()
                try:
                    self.api().save_api_input_witness(self.appender(trace),
                        request=dict(messages=[message]), bindings={}, ledger=self.ledger, parents=())
                except ValueError:
                    pass
                except Exception as error:
                    self.fail('formatter escaped required ValueError: ' + type(error).__name__)
                else:
                    self.fail('invalid outgoing formatter input was accepted')
                self.assertEqual(path.read_bytes(), b'')

    def test_oversized_raw_witness_is_rejected_before_any_trace_append(self):
        text = 'A' * 10000
        spans = tuple(PromptSpan(index, index + 1) for index in range(len(text)))
        request = dict(messages=[dict(role='user', content=text) for _ in range(9)], tools=None, response_schema=None)
        bindings = {('messages', index, 'content'): TextView(text, spans) for index in range(9)}
        path, trace = self.new_trace()
        with self.assertRaises(ValueError):
            self.api().save_api_input_witness(self.appender(trace), request=request,
                bindings=bindings, ledger=self.ledger, parents=())
        self.assertEqual(path.read_bytes(), b'')

    def test_oversized_compressed_source_metadata_is_rejected_without_append_or_truncation(self):
        randomizer = random.Random(911)
        ledger = SourceLedger()
        views = []
        for _ in range(220):
            uri = 'fixture://' + ''.join(randomizer.choices(string.ascii_letters + string.digits, k=4000))
            views.append(source_view(ledger.register('A', 'document', uri), ledger))
        view = concat_views(tuple(views))
        request = dict(messages=[dict(role='user', content=view.text)], tools=None, response_schema=None)
        path, trace = self.new_trace()
        with self.assertRaises(ValueError):
            self.api().save_api_input_witness(self.appender(trace), request=request,
                bindings={('messages', 0, 'content'): view}, ledger=ledger, parents=())
        self.assertEqual(path.read_bytes(), b'')


if __name__ == '__main__':
    unittest.main()

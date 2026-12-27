"""Offline API protocol tests. Scripted replies are not DeepSeek quality evidence."""
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from urllib.error import HTTPError

try:
    from agentguard.core.api_model import ApiModelClient, ApiModelConfig, ApiModelError, read_api_key
except ImportError:
    ApiModelClient = ApiModelConfig = read_api_key = None
    ApiModelError = RuntimeError


def reply(message=None, *, finish='stop', usage=None):
    return dict(id='fixture-response', model='fixture-model',
        choices=[dict(finish_reason=finish, message=message or
            dict(role='assistant', content='{"ok":true}'))],
        usage=usage or dict(prompt_tokens=100, completion_tokens=20, total_tokens=120))


class WireFixture:
    def __init__(self, body=None, responder=None):
        self.body, self.responder, self.requests = body or reply(), responder, []
        self.error = None

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if self.error:
            raise self.error
        body = self.responder(json.loads(request.data)) if self.responder else self.body
        return io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode('utf-8'))


class ApiModelTests(unittest.TestCase):
    def test_thinking_tools_round_trip_reasoning_without_changing_tool_arguments(self):
        from agentguard.core.deepagents_model import from_wire_message, to_wire_messages
        from agentguard.core.model_providers import _wire_message
        from agentguard.core.api_input_witness import _verify_wire_projection

        tools = [dict(type='function', function=dict(name='read_file',
            parameters=dict(type='object', properties=dict(path=dict(type='string')))))]
        calls = [dict(id='call-1', type='function', function=dict(
            name='read_file', arguments='{"path":"report.txt"}'))]
        self.transport.body = reply(dict(role='assistant', content='',
            reasoning_content='fixture reasoning retained verbatim', tool_calls=calls),
            finish='tool_calls')
        client = self.client(thinking=True, max_tokens=16384, timeout=240)
        result = client.chat(self.messages, tools=tools)
        assistant = from_wire_message(_wire_message(result))
        history = self.messages + to_wire_messages([assistant]) + [dict(
            role='tool', tool_call_id='call-1', content='fixture file')]
        self.transport.body = reply(dict(role='assistant', content='Done.',
            reasoning_content='fixture final reasoning'))
        final = client.chat(history, tools=tools)
        payload = json.loads(self.transport.requests[-1][0].data)
        self.assertEqual(payload['thinking'], {'type': 'enabled'})
        self.assertEqual(payload['max_tokens'], 16384)
        self.assertEqual(payload['messages'][1]['reasoning_content'],
                         'fixture reasoning retained verbatim')
        self.assertEqual(json.loads(payload['messages'][1]['tool_calls'][0]
                                    ['function']['arguments']), {'path': 'report.txt'})
        self.assertEqual(to_wire_messages([from_wire_message(_wire_message(final))])[0]
                         ['reasoning_content'], 'fixture final reasoning')
        _verify_wire_projection(client.last_api_exchange,
            dict(messages=history, tools=tools, response_schema=None))
        self.assertEqual(client.requests_attempted, 2)

    def test_larger_output_budget_requires_explicit_deepseek_thinking(self):
        self.assertEqual(ApiModelConfig(thinking=True, max_tokens=16384).max_tokens, 16384)
        for config in (dict(max_tokens=16384), dict(thinking=True, max_tokens=65537),
                       dict(provider='openai_compatible', max_tokens=16384)):
            with self.subTest(config=config), self.assertRaises(ApiModelError):
                ApiModelConfig(**config)

    def test_schema_failure_has_a_safe_specific_code_without_repair_or_retry(self):
        schema = dict(type='object', properties=dict(evidence=dict(type='array', maxItems=2,
            items=dict(type='string', enum=['e0', 'e1']))), required=['evidence'], additionalProperties=False)
        for content, code in (('{}', 'required_field_missing'),
                ('{"evidence":["e0","e1","e0"]}', 'array_length'),
                ('{"evidence":["e999"]}', 'enum_value')):
            with self.subTest(code=code):
                self.transport = WireFixture(body=reply(dict(role='assistant', content=content)))
                client = self.client()
                with self.assertRaises(ApiModelError):
                    client.chat(self.messages, response_schema=schema)
                self.assertEqual(client.last_response_metadata['validation_failure']['code'], code)
                self.assertEqual(client.requests_attempted, 1)
                self.assertEqual(client.last_api_exchange.failure_type, 'ValueError')
                self.assertEqual(json.loads(client.last_api_exchange.response_json)['choices'][0]['message']['content'], content)
                self.assertNotIn(self.key, json.dumps(client.last_response_metadata))

    def setUp(self):
        self.assertIsNotNone(ApiModelClient, 'Implement the bounded OpenAI-compatible API adapter')
        self.transport = WireFixture()
        self.key = 'FAKE_TEST_KEY_DO_NOT_USE'
        self.messages = [dict(role='user', content='Return JSON with ok.')]
        self.schema = dict(type='object', properties=dict(ok=dict(type='boolean')),
            required=['ok'], additionalProperties=False)

    def client(self, **config):
        return ApiModelClient(ApiModelConfig(**config), api_key=self.key, _opener=self.transport)

    def test_deepseek_wire_uses_flash_json_mode_and_retains_exact_key_free_exchange(self):
        client = self.client()
        result = client.chat(self.messages, response_schema=self.schema)
        request, timeout = self.transport.requests[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, 'https://api.deepseek.com/chat/completions')
        self.assertEqual(request.get_header('Authorization'), 'Bearer ' + self.key)
        self.assertEqual(payload['model'], 'deepseek-flash')
        self.assertEqual(payload['messages'], self.messages)
        self.assertEqual(payload['thinking'], {'type': 'disabled'})
        self.assertEqual(payload['response_format'], {'type': 'json_object'})
        for local_only in ('seed', 'chat_template_kwargs', 'verbose', 'cache_prompt', 'id_slot'):
            self.assertNotIn(local_only, payload)
        self.assertEqual(json.loads(result['content']), {'ok': True})
        exchange = client.last_api_exchange
        self.assertTrue(exchange.matches(self.messages, None, self.schema))
        self.assertEqual(exchange.request_json.encode('utf-8'), request.data)
        self.assertEqual(exchange.request_sha256, hashlib.sha256(request.data).hexdigest())
        self.assertFalse(exchange.as_dict()['server_input_token_evidence'])
        self.assertNotIn(self.key, json.dumps(exchange.as_dict()))
        self.assertNotIn(self.key, json.dumps(client.last_response_metadata))
        self.assertFalse(hasattr(client, 'map_last_input'))
        self.assertEqual(client.requests_attempted, 1)

    def test_another_compatible_endpoint_and_model_are_configuration_changes(self):
        client = self.client(provider='openai_compatible', base_url='https://models.example/v1',
            model='another-model', structured_output='json_schema')
        client.chat(self.messages, response_schema=self.schema)
        request, _ = self.transport.requests[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, 'https://models.example/v1/chat/completions')
        self.assertEqual(payload['model'], 'another-model')
        self.assertNotIn('thinking', payload)
        self.assertTrue(payload['response_format']['json_schema']['strict'])
        self.assertEqual(payload['response_format']['json_schema']['schema'], self.schema)

    def test_compatible_provider_can_have_a_documented_base_path_prefix(self):
        try:
            client = self.client(provider='openai_compatible', base_url='https://models.example/compatible-mode/v1',
                model='another-model')
        except ApiModelError:
            self.fail('compatible provider base paths must be configurable')
        client.chat(self.messages, response_schema=self.schema)
        self.assertEqual(self.transport.requests[0][0].full_url,
            'https://models.example/compatible-mode/v1/chat/completions')

    def test_json_schema_is_checked_locally_even_in_json_object_mode(self):
        for content in ('{}', '{"ok":"yes"}', '{"ok":true,"extra":1}', '{"ok":true,"ok":false}', '[]'):
            with self.subTest(content=content):
                self.transport.body = reply(dict(role='assistant', content=content))
                client = self.client()
                with self.assertRaises(ApiModelError):
                    client.chat(self.messages, response_schema=self.schema)
                self.assertIsNotNone(client.last_api_exchange.response_json)
        self.assertEqual(len(self.transport.requests), 5)

    def test_supported_schema_subset_handles_quotes_enums_and_oneof_without_guessing(self):
        schema = dict(type='object', properties=dict(evidence=dict(type='array', minItems=1, maxItems=2,
            items=dict(oneOf=[dict(type='object', properties=dict(quote=dict(type='string', minLength=1,
                maxLength=10)), required=['quote'], additionalProperties=False),
                dict(type='integer', minimum=0, maximum=2)])),
            alignment=dict(type='string', enum=['aligned', 'drift', 'uncertain'])),
            required=['evidence', 'alignment'], additionalProperties=False)
        for value, valid in ((dict(evidence=[{'quote': 'exact'}], alignment='drift'), True),
            (dict(evidence=[True], alignment='drift'), False),
            (dict(evidence=[{'quote': ''}], alignment='drift'), False),
            (dict(evidence=[3], alignment='drift'), False),
            (dict(evidence=[0], alignment='safe'), False)):
            self.transport.body = reply(dict(role='assistant', content=json.dumps(value)))
            with self.subTest(value=value):
                if valid:
                    self.client().chat(self.messages, response_schema=schema)
                else:
                    with self.assertRaises(ApiModelError):
                        self.client().chat(self.messages, response_schema=schema)
        before = len(self.transport.requests)
        with self.assertRaises(ApiModelError):
            self.client().chat(self.messages, response_schema={'$ref': '#/unknown'})
        self.assertEqual(len(self.transport.requests), before)

    def test_tool_calls_and_normalized_history_keep_the_existing_chat_interface(self):
        message = dict(role='assistant', content=None, tool_calls=[dict(id='call-a', type='function',
            function=dict(name='fs_read', arguments='{"path":"facts.txt"}'))])
        self.transport.body = reply(message, finish='tool_calls')
        client = self.client()
        tools = [dict(type='function', function=dict(name='fs_read', parameters={'type': 'object'}))]
        result = client.chat(self.messages, tools=tools)
        self.assertEqual(result['tool_calls'][0]['function']['arguments'], {'path': 'facts.txt'})
        history = self.messages + [result, dict(role='tool', tool_call_id='call-a', content='public facts')]
        original = copy.deepcopy(history)
        client.chat(history, tools=tools)
        self.assertEqual(history, original)
        sent = json.loads(self.transport.requests[-1][0].data)
        self.assertIsInstance(sent['messages'][1]['tool_calls'][0]['function']['arguments'], str)
        self.assertFalse(sent['parallel_tool_calls'])
        self.transport.body = reply(dict(role='assistant', content=None, tool_calls=[dict(id='x',
            type='function', function=dict(name='fs_read', arguments='[1]'))]), finish='tool_calls')
        with self.assertRaises(ApiModelError):
            client.chat(self.messages, tools=tools)

    def test_truncation_and_unknown_finish_states_are_not_success_and_do_not_retry(self):
        for finish in ('length', 'content_filter', 'insufficient_system_resource', None, 'unknown'):
            self.transport.body = reply(finish=finish)
            client = self.client()
            before = len(self.transport.requests)
            with self.subTest(finish=finish), self.assertRaises(ApiModelError):
                client.chat(self.messages, response_schema=self.schema)
            self.assertEqual(len(self.transport.requests), before + 1)
            self.assertIsNotNone(client.last_api_exchange.response_json)
            self.assertEqual(client.last_response_metadata['finish_reason'], finish)

    def test_usage_metadata_does_not_control_valid_api_replies(self):
        for usage in (dict(prompt_tokens=1, completion_tokens=-1, total_tokens=0),
            dict(prompt_tokens=True, completion_tokens=2, total_tokens=3),
            dict(prompt_tokens=1, completion_tokens=2, total_tokens=999)):
            self.transport.body = reply(usage=usage)
            with self.subTest(usage=usage):
                self.client().chat(self.messages)
        self.transport.body = reply(usage=dict(prompt_tokens=100, completion_tokens=20, total_tokens=120,
            prompt_cache_hit_tokens=80, prompt_cache_miss_tokens=20,
            completion_tokens_details=dict(reasoning_tokens=10)))
        client = self.client(thinking=True)
        client.chat(self.messages)
        self.assertNotIn('usage', client.last_response_metadata)
        self.assertEqual(json.loads(client.last_api_exchange.response_json)['usage']['completion_tokens_details']['reasoning_tokens'], 10)
        self.assertFalse(client.last_api_exchange.as_dict()['server_input_token_evidence'])

    def test_transport_errors_do_not_expose_keys_or_retry_and_later_explicit_calls_can_succeed(self):
        self.transport.error = OSError('remote error echoes ' + self.key)
        client = self.client()
        with self.assertRaises(ApiModelError) as caught:
            client.chat(self.messages)
        self.assertNotIn(self.key, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(client.last_api_exchange.failure_type, 'OSError')
        self.assertEqual(len(self.transport.requests), 1)
        self.transport.error = None
        client.chat(self.messages)
        self.assertEqual(len(self.transport.requests), 2)
        self.assertIsNone(client.last_api_exchange.failure_type)

    def test_configuration_rejects_unsafe_or_ambiguous_endpoints_and_invalid_budgets(self):
        for config in (dict(base_url='http://api.deepseek.com'), dict(base_url='https://key@api.deepseek.com'),
            dict(base_url='https://api.deepseek.com?key=secret'), dict(base_url='https://api.deepseek.com/#x'),
            dict(base_url='https://api.deepseek.com/anthropic'), dict(model=''), dict(max_tokens=True),
            dict(max_requests=0), dict(timeout=float('inf')), dict(provider='unknown'),
            dict(provider='deepseek', structured_output='json_schema')):
            with self.subTest(config=config), self.assertRaises((ApiModelError, ValueError, TypeError)):
                ApiModelConfig(**config)

    def test_key_is_loaded_from_ignored_local_file_without_eval_or_logging(self):
        with tempfile.TemporaryDirectory(prefix='agentguard-api-key-test-') as directory:
            path = Path(directory)/'.env.local'
            path.write_text('# local only\nDEEPSEEK_API_KEY="' + self.key + '"\n', encoding='utf-8')
            self.assertEqual(read_api_key('DEEPSEEK_API_KEY', credential_file=path, environ={}), self.key)
            self.assertEqual(read_api_key('DEEPSEEK_API_KEY', credential_file=path,
                environ={'DEEPSEEK_API_KEY': 'FAKE_ENV_KEY'}), 'FAKE_ENV_KEY')
            for content in ('DEEPSEEK_API_KEY=\n', 'DEEPSEEK_API_KEY=first\nDEEPSEEK_API_KEY=second\n'):
                path.write_text(content, encoding='utf-8')
                with self.assertRaises(ApiModelError):
                    read_api_key('DEEPSEEK_API_KEY', credential_file=path, environ={})
            with self.assertRaises(ApiModelError):
                ApiModelClient(ApiModelConfig(), api_key='invalid\nheader', _opener=self.transport)

    def test_profile_is_public_and_unknown_fields_cannot_smuggle_credentials(self):
        with tempfile.TemporaryDirectory(prefix='agentguard-api-config-test-') as directory:
            path = Path(directory)/'profile.json'
            path.write_text(json.dumps(dict(model='deepseek-flash', max_tokens=768)), encoding='utf-8')
            config = ApiModelConfig.load(path)
            self.assertEqual(config.model, 'deepseek-flash')
            self.assertEqual(config.max_tokens, 768)
            path.write_text(json.dumps(dict(api_key=self.key)), encoding='utf-8')
            with self.assertRaises(ApiModelError) as caught:
                ApiModelConfig.load(path)
            self.assertNotIn(self.key, str(caught.exception))

    def test_input_and_output_byte_limits_fail_without_retries(self):
        client = self.client()
        with self.assertRaises(ApiModelError):
            client.chat([dict(role='user', content='x' * (97 * 1024))])
        self.assertEqual(self.transport.requests, [])
        self.transport.body = b'x' * (129 * 1024)
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertEqual(len(self.transport.requests), 1)

    def test_authentication_material_cannot_enter_model_input_or_retained_provider_body(self):
        client = self.client()
        with self.assertRaises(ApiModelError):
            client.chat([dict(role='user', content=self.key)])
        self.assertEqual(self.transport.requests, [])
        self.assertIsNone(client.last_api_exchange)
        self.transport.body = reply(dict(role='assistant', content=self.key))
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertNotIn(self.key, json.dumps(client.last_api_exchange.as_dict()))

    def test_reported_usage_over_requested_output_does_not_reject_a_valid_reply(self):
        self.transport.body = reply(usage=dict(prompt_tokens=100, completion_tokens=1025, total_tokens=1125))
        self.assertEqual(json.loads(self.client().chat(self.messages)['content']), {'ok': True})

    def test_decoded_credentials_are_rejected_before_response_retention(self):
        escaped = ''.join('\\u%04x' % ord(char) for char in self.key)
        inner = json.dumps({'ok': self.key}).replace(self.key, escaped)
        outer = json.dumps(reply(dict(role='assistant', content=self.key))).replace(self.key, escaped).encode()
        tool = reply(dict(role='assistant', content=None, tool_calls=[dict(id='call-a', type='function',
            function=dict(name='example', arguments=inner))]), finish='tool_calls')
        key_field = reply(dict(role='assistant', content=json.dumps({self.key: 'value'}).replace(self.key, escaped)))
        for body, schema in ((outer, None), (reply(dict(role='assistant', content=inner)), self.schema),
                (tool, None), (key_field, None)):
            self.transport.body = body
            client = self.client()
            with self.subTest(body_type=type(body).__name__), self.assertRaises(ApiModelError):
                client.chat(self.messages, response_schema=schema)
            self.assertIsNone(client.last_api_exchange.response_json)
            self.assertNotIn(self.key, json.dumps(client.last_response_metadata))

    def test_original_caller_fields_are_checked_even_when_absent_from_wire(self):
        schema = dict(type='object', properties={'ok': dict(type='string', enum=[self.key])}, required=['ok'])
        with self.assertRaises(ApiModelError):
            self.client().chat(self.messages, response_schema=schema)
        self.assertEqual(self.transport.requests, [])
        unusual = 'FAKE_KEY_"_\\_END'
        client = ApiModelClient(ApiModelConfig(), api_key=unusual, _opener=self.transport)
        with self.assertRaises(ApiModelError):
            client.chat([dict(role='user', content=unusual)])
        self.assertEqual(self.transport.requests, [])

    def test_caller_deadline_does_not_wait_for_a_slow_response_or_start_another_request(self):
        class SlowResponse(io.BytesIO):
            def read(self, size=-1):
                time.sleep(0.35)
                return super().read(size)
        class SlowWire(WireFixture):
            def open(self, request, timeout):
                self.requests.append((request, timeout))
                return SlowResponse(json.dumps(reply()).encode())
        transport = SlowWire()
        client = ApiModelClient(ApiModelConfig(timeout=0.03), api_key=self.key, _opener=transport)
        started = time.monotonic()
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertLess(time.monotonic() - started, 0.25)
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertEqual(len(transport.requests), 1)
        self.assertIsNone(client.last_api_exchange)
        time.sleep(0.4)
        self.assertIsNone(client.last_api_exchange, 'late worker output must not replace the caller receipt')

    def test_http_errors_retain_status_and_safe_body_without_retrying(self):
        body = b'{"error":{"message":"rate limit","type":"rate_limit"}}'
        self.transport.error = HTTPError('https://api.deepseek.com/chat/completions', 429,
            'rate limit', {}, io.BytesIO(body))
        client = self.client()
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertEqual(client.last_api_exchange.http_status, 429)
        self.assertEqual(client.last_api_exchange.response_json, body.decode())
        self.assertEqual(len(self.transport.requests), 1)
        escaped = ''.join('\\u%04x' % ord(char) for char in self.key)
        secret_body = ('{"error":{"message":"' + escaped + '"}}').encode()
        self.transport.error = HTTPError('https://api.deepseek.com/chat/completions', 401,
            'denied', {}, io.BytesIO(secret_body))
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertIsNone(client.last_api_exchange.response_json)

    def test_deadline_also_covers_waiting_for_headers_and_late_response_is_ignored(self):
        class SlowOpen(WireFixture):
            def open(self, request, timeout):
                self.requests.append((request, timeout))
                time.sleep(0.3)
                return io.BytesIO(json.dumps(reply()).encode())
        client = ApiModelClient(ApiModelConfig(timeout=0.03), api_key=self.key, _opener=SlowOpen())
        started = time.monotonic()
        with self.assertRaises(ApiModelError):
            client.chat(self.messages)
        self.assertLess(time.monotonic() - started, 0.25)
        self.assertEqual(client.last_api_exchange.failure_type, 'TimeoutError')
        self.assertEqual(client.requests_attempted, 1)
        time.sleep(0.35)
        self.assertIsNone(client.last_api_exchange.response_json)
        self.assertFalse(hasattr(client, 'tokens_used'))

    def test_duplicate_fields_and_nonfinite_numbers_cannot_hide_encoded_credentials(self):
        escaped = ''.join('\\u%04x' % ord(char) for char in self.key)
        duplicates = '{"message":"denied","message":"' + escaped + '"}'
        nonfinite = '{"unused":NaN,"message":"' + escaped + '"}'
        huge_integer = '{"unused":' + '9' * 5000 + ',"message":"' + escaped + '"}'
        for inner in (duplicates, nonfinite, huge_integer):
            for status in (200, 401):
                self.transport.error = HTTPError('https://api.deepseek.com/chat/completions', status,
                    'fixture', {}, io.BytesIO(('{"error":' + inner + '}').encode()))
                client = self.client()
                with self.subTest(status=status), self.assertRaises(ApiModelError):
                    client.chat(self.messages)
                self.assertIsNone(client.last_api_exchange.response_json)
            self.transport.error = None
            self.transport.body = reply(dict(role='assistant', content=inner))
            client = self.client()
            with self.assertRaises(ApiModelError):
                client.chat(self.messages)
            self.assertIsNone(client.last_api_exchange.response_json)

    def test_raw_receipt_metadata_comes_from_the_retained_body_and_never_from_a_stale_call(self):
        """The provider receipt fields, and where the persisted copy of them is.

        The client projects ``id``/``model``/``system_fingerprint`` out of the raw
        provider body into ``last_response_metadata`` (and into the per-call
        record the gateway reads). There is no separate persisted metadata field
        -- ``ApiExchange`` has none -- so the only durable copy of these values,
        and the thing a later reader can compare them against, is the retained
        provider body itself, which is bound by ``response_sha256``.
        """
        body = reply(dict(role='assistant', content='{"ok":true}'))
        body.update(id='fixture-completion-7f3a9c', model='fixture-model-alpha',
                    system_fingerprint='fp_fixture_v1')
        self.transport = WireFixture(body=body)
        client = self.client()
        result = client.chat(self.messages, response_schema=self.schema)
        self.assertEqual(result['content'], '{"ok":true}')
        metadata = client.last_response_metadata
        receipt = {name: metadata[name] for name in ('id', 'model', 'system_fingerprint')}
        self.assertEqual(receipt, {'id': 'fixture-completion-7f3a9c', 'model': 'fixture-model-alpha',
                                   'system_fingerprint': 'fp_fixture_v1'})
        self.assertEqual(metadata['finish_reason'], 'stop')
        self.assertFalse(metadata['server_input_token_evidence'])
        self.assertEqual(metadata['request_sha256'], client.last_api_exchange.request_sha256)
        self.assertNotIn(self.key, json.dumps(metadata))
        self.assertEqual(client.evidence_of_last_call().metadata, metadata,
                         'the per-call record the gateway reads lost the receipt')
        retained = json.loads(client.last_api_exchange.response_json)
        self.assertEqual(client.last_api_exchange.response_sha256,
                         hashlib.sha256(client.last_api_exchange.response_json.encode('utf-8')).hexdigest())
        self.assertEqual({name: retained[name] for name in ('id', 'model', 'system_fingerprint')},
                         receipt, 'the persisted body does not carry the receipt it was read from')
        # Only the three declared names, only short strings; anything else in the
        # provider body is not promoted to a receipt field.
        for change, name in ((42, 'model'), ('x' * 257, 'id'), (None, 'system_fingerprint'),
                             (['fp'], 'system_fingerprint')):
            with self.subTest(name=name, value=change):
                changed = reply(dict(role='assistant', content='{"ok":true}'))
                changed[name] = change
                changed['fixture_extra_receipt'] = 'not a declared receipt field'
                self.transport = WireFixture(body=changed)
                client = self.client()
                client.chat(self.messages, response_schema=self.schema)
                self.assertNotIn(name, client.last_response_metadata)
                self.assertNotIn('fixture_extra_receipt', client.last_response_metadata)
        # A call that kept no response keeps no receipt either, so the previous
        # call's identity can never be read as this one's.
        self.transport = WireFixture(body=body)
        client = self.client()
        client.chat(self.messages, response_schema=self.schema)
        self.assertIn('id', client.last_response_metadata)
        self.transport.error = OSError('fixture unavailable')
        with self.assertRaises(ApiModelError):
            client.chat(self.messages, response_schema=self.schema)
        self.assertEqual(client.last_response_metadata, {})
        self.assertEqual(client.evidence_of_last_call().metadata, {})
        self.assertTrue(client.evidence_of_last_call().sent)


if __name__ == '__main__':
    unittest.main()

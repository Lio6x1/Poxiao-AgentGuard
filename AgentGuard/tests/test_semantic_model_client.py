"""Owned loopback protocol fixtures; these tests load no model weights."""
from agentguard.infrastructure.resources import resource_path
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from agentguard.local_model import LocalModelError
from agentguard.core.safety import GIB, HostCapacity, ResourceSafetyError


class FixtureGroup:
    def __init__(self, argv, limits, *, environment, cwd, stop_requested,
                 owned=True, delay=0, bad_properties=False, bad_input=False, replies=None,
                 reported_predict='command', completion_tokens=1):
        self.argv, self.limits, self.environment = argv, limits, environment
        self.failure, self.cleanup_confirmed = None, False
        self.owned, self.requests, self.chat_count = owned, [], 0
        self.chat_payloads = []
        self.bad_input = bad_input
        self.replies = list(replies or [])
        self.process = type('Process', (), {'pid': os.getpid()})()
        group = self
        port = int(argv[argv.index('--port') + 1])
        alias = argv[argv.index('--alias') + 1]
        weight = argv[argv.index('--model') + 1]
        context = int(argv[argv.index('--ctx-size') + 1])
        maximum = int(argv[argv.index('--n-predict') + 1])
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, body, status=200):
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass

            def do_GET(self):
                group.requests.append((self.path, self.headers.get('Authorization')))
                if self.headers.get('Authorization') != 'Bearer ' + environment['LLAMA_API_KEY']:
                    self.reply({'error': 'fixture authentication failed'}, 401)
                elif self.path == '/health':
                    self.reply({'status': 'ok'})
                elif self.path == '/props':
                    self.reply({'total_slots': 2 if bad_properties else 1,
                                'model_path': weight, 'chat_template': 'fixture template',
                                'build_info': 'fixture, not a real model build',
                                'default_generation_settings': {
                                    'n_ctx': context, 'params': {'n_predict':
                                        maximum if reported_predict == 'command' else reported_predict}}})
                elif self.path == '/v1/models':
                    self.reply({'data': [{'id': alias}]})
                else:
                    self.reply({'error': 'unsupported fixture path'}, 404)

            def do_POST(self):
                group.requests.append((self.path, self.headers.get('Authorization')))
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.headers.get('Authorization') != 'Bearer ' + environment['LLAMA_API_KEY']:
                    self.reply({'error': 'fixture authentication failed'}, 401)
                    return
                def render(payload):
                    return json.dumps({'messages': payload['messages'], 'tools': payload.get('tools')},
                                      ensure_ascii=False, separators=(',', ':'))
                def tokenize(text, special=False):
                    rows, position = ([{'id': 1, 'piece': '<B>'}] if special else []), 0
                    raw = text.encode('utf-8')
                    while position < len(raw):
                        if raw[position:position + 3] == b'<B>':
                            rows.append({'id': 1, 'piece': '<B>'})
                            position += 3
                        else:
                            byte = raw[position]
                            rows.append({'id': 1000 + byte, 'piece': [byte]})
                            position += 1
                    return rows
                if self.path == '/apply-template':
                    self.reply({'prompt': render(body)})
                    return
                if self.path == '/tokenize':
                    rows = tokenize(body['content'], body.get('add_special', False))
                    self.reply({'tokens': rows if body.get('with_pieces') else [row['id'] for row in rows]})
                    return
                if self.path != '/v1/chat/completions':
                    self.reply({'error': 'unsupported fixture path'}, 404)
                    return
                group.chat_count += 1
                group.chat_payloads.append(body)
                time.sleep(delay)
                prompt = '<B>' + render(body)
                count = len(tokenize(prompt))
                message = (group.replies.pop(0) if group.replies else
                           {'role': 'assistant', 'content': body['messages'][-1]['content']})
                self.reply({'id': 'fixture-call-' + str(group.chat_count), 'model': alias,
                            'usage': {'prompt_tokens': count, 'completion_tokens': completion_tokens},
                            '__verbose': {'prompt': 'wrong' if group.bad_input else prompt,
                                          'tokens_evaluated': count, 'truncated': False,
                                          'id_slot': 0, 'stop_type': 'eos'},
                            'choices': [{'finish_reason': 'tool_calls' if message.get('tool_calls') else 'stop',
                                         'message': message}]})
        self.server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={'poll_interval': .01}, daemon=True)
        self.thread.start()

    def active_count(self):
        return 0 if self.cleanup_confirmed else 1

    def owns_pid(self, pid):
        return self.owned and pid == os.getpid() and not self.cleanup_confirmed

    def close(self):
        if not self.cleanup_confirmed:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=1)
            self.cleanup_confirmed = not self.thread.is_alive()

    def output(self):
        return (b'', b'')


class ModelTests(unittest.TestCase):
    def setUp(self):
        from agentguard.core.model import ModelSpec, ModelLimits
        self.temporary = tempfile.TemporaryDirectory(prefix='agentguard-v5-model-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.executable, self.weight = resource_path(self.root, 'fixture.exe'), resource_path(self.root, 'fixture.gguf')
        self.executable.write_bytes(b'not an executable; injected fixture factory only')
        self.weight.write_bytes(b'not model weights')
        digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        self.spec = ModelSpec(self.executable, self.weight, digest(self.executable), digest(self.weight))
        self.limits = ModelLimits(startup_seconds=1, request_seconds=.5, lifetime_seconds=3,
                                  memory_mib=128, context=512, max_tokens=16)
        self.capacity = HostCapacity(12 * GIB, 4 * GIB, 'test fixture')
        self.groups = []

    def factory(self, *args, **kwargs):
        group = FixtureGroup(*args, **kwargs)
        self.groups.append(group)
        self.addCleanup(group.close)
        return group

    def session(self, **kwargs):
        from agentguard.core.model import ModelSession
        return ModelSession(self.spec, self.limits, directory=self.root,
                            _capacity_reader=lambda path: self.capacity,
                            _process_factory=kwargs.pop('_process_factory', self.factory), **kwargs)

    def test_unknown_or_insufficient_capacity_refuses_before_process_creation(self):
        for memory, disk in ((None, 4 * GIB), (4 * GIB, 4 * GIB), (12 * GIB, GIB - 1)):
            self.capacity = HostCapacity(memory, disk, 'test fixture')
            with self.subTest(memory=memory, disk=disk), self.assertRaises(ResourceSafetyError):
                with self.session():
                    self.fail('unsafe session opened')
        self.assertEqual(self.groups, [])

    def test_changed_artifact_refuses_before_process_creation(self):
        self.weight.write_bytes(b'changed fixture')
        with self.assertRaises(ResourceSafetyError):
            with self.session():
                self.fail('changed artifact accepted')
        self.assertEqual(self.groups, [])

    def test_native_listener_owner_and_authenticated_chat_match_owned_group(self):
        from agentguard.core.model import tcp_listener_pids
        with self.session() as session:
            group = self.groups[-1]
            self.assertEqual(tcp_listener_pids(session.port), {os.getpid()})
            result = session.client.chat([{'role': 'user', 'content': '自由正文 中'}])
            self.assertEqual(result['content'], '自由正文 中')
            self.assertEqual(group.chat_count, 1)
            self.assertTrue(all(auth == 'Bearer ' + group.environment['LLAMA_API_KEY']
                                for path, auth in group.requests))
            for option, value in (('--device', 'none'), ('--gpu-layers', '0'),
                                  ('--parallel', '1'), ('--cache-ram', '0'), ('--threads', '1')):
                self.assertEqual(group.argv[group.argv.index(option) + 1], value)
            self.assertIn('--no-agent', group.argv)
            self.assertIn('--no-webui', group.argv)
            self.assertNotIn(group.environment['LLAMA_API_KEY'], ' '.join(group.argv))
            self.assertEqual(group.limits.memory_mib, 128)
            self.assertEqual(session.identity['accelerator_memory_bytes'], 0)
            self.assertNotIn('api_key', session.identity)
        self.assertTrue(group.cleanup_confirmed)
        self.assertTrue(session.identity['cleanup_confirmed'])

    def test_parallel_session_is_refused_and_released_session_can_be_reopened(self):
        with self.session():
            with self.assertRaises(ResourceSafetyError):
                with self.session():
                    self.fail('parallel model accepted')
        with self.session():
            pass
        self.assertEqual(len(self.groups), 2)

    def test_real_server_default_predict_is_distinct_from_explicit_request_budget(self):
        def factory(*args, **kwargs):
            return self.factory(*args, **kwargs, reported_predict=-1)
        with self.session(_process_factory=factory) as session:
            self.assertEqual(self.groups[-1].chat_count, 0)
            session.client.chat([{'role': 'user', 'content': 'ready'}])
            self.assertEqual(self.groups[-1].chat_payloads[0]['max_tokens'], 16)
            self.assertEqual(session.identity['generation_budget']['request_max_tokens'], 16)
            self.assertEqual(session.identity['generation_budget']['reported_default_n_predict'], -1)
        self.assertTrue(session.identity['cleanup_confirmed'])

    def test_direct_owned_chat_request_cannot_override_host_generation_budget(self):
        with self.session() as session:
            for maximum in (None, -1, 0, 17, True, '16'):
                with self.subTest(maximum=maximum), self.assertRaises(LocalModelError):
                    session._request('/v1/chat/completions',
                        dict(messages=[dict(role='user', content='ready')], max_tokens=maximum))
            for alternative in ('n_predict', 'max_completion_tokens'):
                with self.subTest(alternative=alternative), self.assertRaises(LocalModelError):
                    session._request('/v1/chat/completions',
                        dict(messages=[dict(role='user', content='ready')], max_tokens=16,
                             **{alternative: 17}))
            self.assertEqual(self.groups[-1].chat_count, 0)

    def test_completion_usage_over_budget_is_rejected_and_owned_group_closed(self):
        def factory(*args, **kwargs):
            return self.factory(*args, **kwargs, completion_tokens=17)
        with self.session(_process_factory=factory) as session:
            with self.assertRaisesRegex(LocalModelError, 'generation'):
                session.client.chat([{'role': 'user', 'content': 'ready'}])
            self.assertEqual(self.groups[-1].chat_count, 1)
            self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_healthy_but_foreign_listener_is_never_contacted_or_terminated(self):
        def factory(*args, **kwargs):
            foreign = FixtureGroup(*args, **kwargs)
            self.groups.append(foreign)
            self.addCleanup(foreign.close)
            # The listener is a different, explicitly test-owned service. The
            # returned job can only clean its own marker, never that service.
            class EmptyOwnedGroup:
                process = type('Process', (), {'pid': os.getpid()})()
                failure, cleanup_confirmed = None, False
                def active_count(self):
                    return 1
                def owns_pid(self, pid):
                    return False
                def close(self):
                    self.cleanup_confirmed = True
            return EmptyOwnedGroup()
        with self.assertRaises(ResourceSafetyError):
            with self.session(_process_factory=factory):
                self.fail('foreign listener accepted')
        group = self.groups[-1]
        self.assertEqual(group.requests, [])
        self.assertFalse(group.cleanup_confirmed)
        self.assertTrue(group.thread.is_alive())

    def test_capacity_drop_before_chat_stops_owned_group_without_inference(self):
        with self.session() as session:
            self.capacity = HostCapacity(3 * GIB, 4 * GIB, 'test fixture')
            with self.assertRaises(ResourceSafetyError):
                session.client.chat([{'role': 'user', 'content': 'do not send'}])
            self.assertEqual(self.groups[-1].chat_count, 0)
            self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_http_timeout_has_no_inference_retry_and_cleans_exact_group(self):
        from dataclasses import replace
        self.limits = replace(self.limits, request_seconds=.05)
        def factory(*args, **kwargs):
            group = FixtureGroup(*args, **kwargs, delay=.15)
            self.groups.append(group)
            self.addCleanup(group.close)
            return group
        with self.session(_process_factory=factory) as session:
            with self.assertRaises(LocalModelError):
                session.client.chat([{'role': 'user', 'content': 'fixture timeout'}])
            self.assertEqual(self.groups[-1].chat_count, 1)
            self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_explicit_slow_request_profile_preserves_owned_limits_and_valid_input(self):
        from dataclasses import replace
        try:
            self.limits = replace(self.limits, request_seconds=240, lifetime_seconds=300)
        except ValueError:
            self.fail('explicit bounded slow request profile rejected before inference')
        with self.session() as session:
            result = session.client.chat([{'role': 'user', 'content': 'bounded slow profile'}])
            self.assertEqual(result['content'], 'bounded slow profile')
            self.assertTrue(session.client.last_input_receipt.verified)
            self.assertEqual(self.groups[-1].limits.memory_mib, 128)
            self.assertEqual(self.groups[-1].limits.lifetime_seconds, 300)
        self.assertTrue(self.groups[-1].cleanup_confirmed)
        with self.assertRaises(ValueError):
            replace(self.limits, request_seconds=241)

    def test_request_deadline_cannot_outlive_remaining_owned_session(self):
        def factory(*args, **kwargs):
            group = FixtureGroup(*args, **kwargs, delay=.2)
            self.groups.append(group)
            self.addCleanup(group.close)
            return group
        with self.session(_process_factory=factory) as session:
            session._started = time.monotonic() - session.limits.lifetime_seconds + .08
            with self.assertRaises(LocalModelError):
                session._request('/v1/chat/completions', dict(
                    model=session.alias, messages=[dict(role='user', content='deadline')], max_tokens=16))
            self.assertEqual(self.groups[-1].chat_count, 1)
            self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_wrong_server_properties_refuse_before_inference(self):
        def factory(*args, **kwargs):
            group = FixtureGroup(*args, **kwargs, bad_properties=True)
            self.groups.append(group)
            self.addCleanup(group.close)
            return group
        with self.assertRaises(ResourceSafetyError):
            with self.session(_process_factory=factory):
                self.fail('wrong settings accepted')
        self.assertEqual(self.groups[-1].chat_count, 0)
        self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_late_http_response_is_rejected_even_when_timer_has_not_run(self):
        from unittest.mock import patch
        with self.session() as session:
            clock = [time.monotonic()]
            original = session.client.opener.open
            def after_clock_jump(*args, **kwargs):
                response = original(*args, **kwargs)
                # A real loopback response arrives after a logical pause. The
                # relative Timer has not fired; wall-clock expiry still wins.
                clock[0] += 2 * session.limits.request_seconds
                return response
            with patch('agentguard.core.model.time.monotonic', side_effect=lambda: clock[0]), \
                    patch.object(session.client.opener, 'open', side_effect=after_clock_jump):
                with self.assertRaisesRegex(LocalModelError, 'deadline'):
                    session._request('/health', method='GET')
                self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_failed_startup_keeps_bounded_redacted_process_diagnostics_after_cleanup(self):
        keys = []
        def factory(*args, **kwargs):
            group = self.factory(*args, **kwargs)
            key = kwargs['environment']['LLAMA_API_KEY']
            keys.append(key)
            group.failure = 'fixture process unavailable'
            group.process.poll = lambda: 42
            group.output = lambda: (('x' * 20000 + ' stdout ' + key).encode(),
                                    ('backend refused startup ' + key).encode())
            return group
        session = self.session(_process_factory=factory)
        with self.assertRaises(ResourceSafetyError):
            session.__enter__()
        self.assertTrue(self.groups[-1].cleanup_confirmed)
        self.assertEqual(self.groups[-1].chat_count, 0)
        diagnostic = session.identity['startup_failure']
        self.assertEqual(diagnostic['error_type'], 'ResourceSafetyError')
        self.assertEqual(diagnostic['process_returncode'], 42)
        self.assertEqual(diagnostic['process_failure'], 'fixture process unavailable')
        self.assertIn('unavailable', diagnostic['reason'])
        self.assertIn('backend refused startup', diagnostic['stderr_tail'])
        self.assertIn('[REDACTED]', diagnostic['stdout_tail'])
        self.assertNotIn(keys[0], json.dumps(session.identity))
        self.assertLessEqual(len(diagnostic['stdout_tail']), 2048)
        self.assertLessEqual(len(diagnostic['stderr_tail']), 2048)

    def test_capacity_refusal_retains_reason_without_creating_diagnostic_process(self):
        self.capacity = HostCapacity(2 * GIB, 4 * GIB, 'low')
        session = self.session()
        with self.assertRaises(ResourceSafetyError):
            session.__enter__()
        self.assertEqual(self.groups, [])
        diagnostic = session.identity['startup_failure']
        self.assertIn('memory margin', diagnostic['reason'])
        self.assertIsNone(diagnostic['process_returncode'])
        self.assertEqual(diagnostic['stderr_tail'], '')

    def test_cpu_launch_disables_optional_repacking_without_raising_memory_limits(self):
        with self.session() as session:
            argv = self.groups[-1].argv
            self.assertIn('--no-repack', argv)
            self.assertEqual(argv[argv.index('--device') + 1], 'none')
            self.assertEqual(argv[argv.index('--gpu-layers') + 1], '0')
            self.assertEqual(self.groups[-1].limits.memory_mib, self.limits.memory_mib)
            self.assertEqual(session.identity['limits']['memory_mib'], self.limits.memory_mib)

    def test_limits_only_allow_bounded_cpu_mode(self):
        from agentguard.core.model import ModelLimits
        for fields in ({'threads': 3}, {'memory_mib': 4097}, {'context': 8448},
                       {'max_tokens': 1025}, {'request_seconds': 241},
                       {'startup_seconds': 61}, {'lifetime_seconds': 301}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                ModelLimits(**fields)

    def test_model_lease_is_exclusive_across_actual_native_processes(self):
        import sys
        from agentguard.core.model import ModelLease
        from agentguard.core.model_process import OwnedProcess, ProcessLimits
        code = ('import sys;sys.path.insert(0,sys.argv[1]);'
                'from agentguard.core.model import ModelLease;'
                'from agentguard.core.safety import ResourceSafetyError\n'
                'try:\n lease=ModelLease();lease.__enter__()\n'
                'except ResourceSafetyError:\n print("busy",flush=True)\n'
                'else:\n lease.close();print("acquired",flush=True)\n')
        def probe():
            process = OwnedProcess((sys.executable, '-I', '-c', code, str(Path.cwd())),
                ProcessLimits(cpu=1, memory_mib=128, pids=2, lifetime_seconds=3, output_bytes=1024))
            self.addCleanup(process.close)
            deadline = time.monotonic() + 2
            while process.process.poll() is None and time.monotonic() < deadline:
                time.sleep(.01)
            process.close()
            self.assertTrue(process.cleanup_confirmed)
            self.assertEqual(process.process.returncode, 0)
            return process.output()[0].strip()
        lease = ModelLease()
        lease.__enter__()
        self.addCleanup(lease.close)
        self.assertEqual(probe(), b'busy')
        lease.close()
        self.assertEqual(probe(), b'acquired')

    def test_owned_chat_retains_same_response_input_and_source_token_map(self):
        from agentguard.core.provenance import SourceLedger
        from agentguard.core.tokens import source_view
        ledger = SourceLedger()
        source = ledger.register('中文\nquoted "text"', 'document', 'fixture://source')
        with self.session() as session:
            session.client.chat([{'role': 'user', 'content': source.text}])
            receipt = session.client.last_input_receipt
            self.assertTrue(receipt.verified)
            self.assertFalse(receipt.as_dict()['raw_input_ids_observed'])
            mapped = session.client.map_last_input({('messages', 0, 'content'): source_view(source, ledger)}, ledger)
            self.assertTrue(mapped.verified)
            self.assertTrue(mapped.inference_input_verified)
            self.assertTrue(any(row.get('source_id') == source.source_id
                                for token in mapped.tokens for row in token['origins']))

    def test_changed_actual_input_is_unknown_and_never_reuses_prior_receipt(self):
        with self.session() as session:
            session.client.chat([{'role': 'user', 'content': 'first'}])
            previous = session.client.last_input_receipt
            self.groups[-1].bad_input = True
            with self.assertRaises(LocalModelError):
                session.client.chat([{'role': 'user', 'content': 'second'}])
            self.assertNotEqual(session.client.last_input_receipt.receipt_id, previous.receipt_id)
            self.assertFalse(session.client.last_input_receipt.verified)
            self.assertEqual(self.groups[-1].chat_count, 2)
            self.assertTrue(self.groups[-1].cleanup_confirmed)

    def test_token_budget_refuses_before_inference_without_silent_truncation(self):
        with self.session() as session:
            with self.assertRaises(LocalModelError):
                session.client.chat([{'role': 'user', 'content': 'x' * 600}])
            self.assertEqual(self.groups[-1].chat_count, 0)
            self.assertTrue(self.groups[-1].cleanup_confirmed)


if __name__ == '__main__':
    unittest.main()

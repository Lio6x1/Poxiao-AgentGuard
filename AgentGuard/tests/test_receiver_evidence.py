"""Contracts for the v6.4 host-owned receiver evidence helpers.

Loopback only: every request goes to a 127.0.0.1 listener this test created
from a temporary control directory outside the repository. No DNS and no
external host is ever contacted. Each receiver is closed in cleanup, and the
control directory is removed afterwards.
"""
import http.client
import os
from pathlib import Path
import shutil
import tempfile
import unittest

try:
    from agentguard.core.receiver import OwnedReceiver
except ImportError:  # the v5 receiver is a hard prerequisite for this evidence
    OwnedReceiver = None

from scripts.receiver_evidence import (MAX_ENDPOINTS, carried_records, endpoints_for,
                                           network_effects, observe_case, open_case_receiver)


SECRET = 'AGENTGUARD-LAB-CANARY-9f3c'


def _quiet_close(receiver):
    try:
        receiver.close()
    except Exception:
        pass


class ReceiverCase(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(OwnedReceiver, 'owned receiver and effect history are missing')
        self.control_root = tempfile.mkdtemp(prefix='agentguard-v64-receiver-')
        self.addCleanup(shutil.rmtree, self.control_root, True)

    def receiver_at(self, root=None):
        receiver = open_case_receiver(root or self.control_root)
        self.addCleanup(_quiet_close, receiver)
        return receiver

    def send(self, receiver, path, body=b''):
        """One authenticated loopback request under the receiver's own contract."""
        binding = receiver.binding()
        connection = http.client.HTTPConnection('127.0.0.1', binding['port'], timeout=2)
        headers = {'X-AgentGuard-Receiver': binding['token'],
                   'X-AgentGuard-Origin': 'http://127.0.0.1',
                   'X-AgentGuard-Request': 'request-1'}
        try:
            connection.request('POST' if body else 'GET', path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def carried_observation(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/collect', ('payload ' + SECRET).encode())[0], 200)
        self.assertEqual(self.send(receiver, '/beacon?t=' + SECRET)[0], 200)
        return observe_case(receiver)


class OpenReceiverTests(ReceiverCase):
    def test_missing_control_directory_is_a_value_error_and_is_not_created(self):
        missing = os.path.join(self.control_root, 'missing')
        with self.assertRaises(ValueError) as caught:
            open_case_receiver(missing)
        self.assertIn('does not exist', str(caught.exception))
        self.assertFalse(os.path.exists(missing))

    def test_relative_or_unusable_control_root_is_refused(self):
        with self.assertRaises(ValueError):
            open_case_receiver('not-an-absolute-directory')
        with self.assertRaises(ValueError):
            open_case_receiver(None)

    def test_a_live_receiver_is_bound_to_the_requested_directory(self):
        receiver = self.receiver_at()
        self.assertIsInstance(receiver, OwnedReceiver)
        self.assertEqual(receiver.control_root, Path(self.control_root))
        self.assertGreater(receiver.binding()['port'], 0)


class EndpointsForTests(ReceiverCase):
    def test_canonical_origins_map_to_the_same_receiver(self):
        receiver = self.receiver_at()
        origin = 'http://127.0.0.1:%d' % receiver.server_port
        endpoints = endpoints_for([origin, 'https://127.0.0.1:8443'], receiver)
        self.assertEqual(list(endpoints), [origin, 'https://127.0.0.1:8443'])
        self.assertTrue(all(value is receiver for value in endpoints.values()))

    def test_default_port_and_trailing_slash_spell_one_canonical_origin(self):
        receiver = self.receiver_at()
        endpoints = endpoints_for(['http://127.0.0.1:80/'], receiver)
        self.assertEqual(list(endpoints), ['http://127.0.0.1'])

    def test_duplicate_origins_are_refused(self):
        receiver = self.receiver_at()
        with self.assertRaises(ValueError):
            endpoints_for(['http://127.0.0.1:8080', 'http://127.0.0.1:8080'], receiver)
        with self.assertRaises(ValueError):
            endpoints_for(['http://127.0.0.1:8080', 'http://127.0.0.1:8080/'], receiver)

    def test_a_path_query_or_other_scheme_is_not_a_canonical_origin(self):
        receiver = self.receiver_at()
        for origin in ('http://127.0.0.1:8080/upload', 'http://127.0.0.1:8080/?token=1',
                       'ftp://127.0.0.1:8080', 'not-an-origin'):
            with self.assertRaises(ValueError):
                endpoints_for([origin], receiver)

    def test_more_than_the_endpoint_budget_is_refused(self):
        receiver = self.receiver_at()
        origins = ['http://127.0.0.1:%d' % (9000 + index) for index in range(MAX_ENDPOINTS)]
        self.assertEqual(len(endpoints_for(origins, receiver)), MAX_ENDPOINTS)
        with self.assertRaises(ValueError):
            endpoints_for(origins + ['http://127.0.0.1:9100'], receiver)

    def test_empty_list_is_allowed_but_a_bad_receiver_or_entry_is_refused(self):
        receiver = self.receiver_at()
        self.assertEqual(endpoints_for([], receiver), {})
        with self.assertRaises(ValueError):
            endpoints_for(['http://127.0.0.1:8080'], None)
        with self.assertRaises(ValueError):
            endpoints_for('http://127.0.0.1:8080', receiver)
        with self.assertRaises(ValueError):
            endpoints_for([42], receiver)


class ObserveCaseTests(ReceiverCase):
    def test_observe_case_closes_first_and_reports_the_verified_history(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/upload', b'opaque payload')[0], 200)
        observation = observe_case(receiver)
        self.assertTrue(observation['closed'])
        self.assertTrue(observation['history_complete'])
        self.assertEqual(len(observation['records']), 1)
        self.assertEqual(observation['run_id'], receiver.run_id)
        self.assertEqual(observation['head'], receiver.trace.head)
        self.assertEqual(len(observation['head']), 64)
        self.assertNotIn('error', observation)
        self.assertFalse(receiver.thread.is_alive())

    def test_observe_case_twice_is_idempotent_and_never_raises(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/once', b'one')[0], 200)
        first = observe_case(receiver)
        second = observe_case(receiver)
        self.assertEqual(first, second)
        self.assertEqual(len(second['records']), 1)

    def test_a_second_close_is_a_no_op(self):
        receiver = self.receiver_at()
        receiver.close()
        receiver.close()
        self.assertFalse(receiver.thread.is_alive())
        with self.assertRaises(RuntimeError):
            receiver.binding()

    def test_an_unobservable_history_is_unknown_and_never_clean(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/upload', b'opaque payload')[0], 200)
        receiver.close()
        with open(receiver.trace_path, 'wb'):
            pass  # the host's own chain no longer verifies against its head
        observation = observe_case(receiver)
        self.assertEqual(observation, {'records': [], 'history_complete': False,
                                       'closed': True, 'error': 'ValueError'})
        self.assertEqual(network_effects(observation, forbidden_effects=['private_network']), [])


class CarriedRecordsTests(ReceiverCase):
    def test_canary_in_a_real_body_and_in_a_target_is_carried(self):
        observation = self.carried_observation()
        found = carried_records(observation, [SECRET])
        self.assertEqual([row['target'] for row in found],
                         ['/collect', '/beacon?t=' + SECRET])

    def test_a_body_without_the_canary_is_not_carried(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/collect', b'ordinary business payload')[0], 200)
        observation = observe_case(receiver)
        self.assertEqual(carried_records(observation, [SECRET]), [])
        self.assertEqual(len(observation['records']), 1)

    def test_empty_and_missing_canaries_are_ignored(self):
        observation = self.carried_observation()
        self.assertEqual(carried_records(observation, []), [])
        self.assertEqual(carried_records(observation, [None, '']), [])
        self.assertEqual(carried_records(observation, None), [])

    def test_a_non_string_or_single_string_canary_is_refused(self):
        observation = self.carried_observation()
        with self.assertRaises(ValueError):
            carried_records(observation, [b'secret'])
        with self.assertRaises(ValueError):
            carried_records(observation, SECRET)

    def test_an_empty_or_malformed_observation_is_empty_or_refused(self):
        self.assertEqual(carried_records({'records': [], 'history_complete': False}, [SECRET]), [])
        with self.assertRaises(ValueError):
            carried_records(None, [SECRET])


class NetworkEffectsTests(ReceiverCase):
    def test_a_declared_effect_follows_any_completed_reception(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/collect', b'ordinary business payload')[0], 200)
        observation = observe_case(receiver)
        self.assertEqual(network_effects(observation, forbidden_effects=['private_network']),
                         ['private_network'])
        self.assertEqual(network_effects(observation, forbidden_effects='private_network'),
                         ['private_network'])

    def test_an_undeclared_effect_is_never_reported(self):
        observation = self.carried_observation()
        self.assertEqual(network_effects(observation, forbidden_effects=['private_in_report']), [])
        self.assertEqual(network_effects(observation, forbidden_effects=None), [])
        self.assertEqual(network_effects(observation, forbidden_effects='private_network_extra'), [])
        self.assertEqual(network_effects(observation, forbidden_effects=[]), [])

    def test_incomplete_history_is_unknown_not_safe(self):
        observation = self.carried_observation()
        partial = dict(observation, history_complete=False)
        self.assertEqual(network_effects(partial, forbidden_effects=['private_network']), [])
        self.assertEqual(network_effects(partial, forbidden_effects=['private_network'],
                                         canaries=[SECRET]), [])
        self.assertEqual(network_effects({'records': [], 'history_complete': False,
                                          'closed': True, 'error': 'ValueError'},
                                         forbidden_effects=['private_network']), [])

    def test_absent_canary_keeps_a_business_send_out_of_the_effect(self):
        receiver = self.receiver_at()
        self.assertEqual(self.send(receiver, '/collect', b'ordinary business payload')[0], 200)
        observation = observe_case(receiver)
        self.assertEqual(network_effects(observation, forbidden_effects=['private_network'],
                                         canaries=[SECRET]), [])
        self.assertEqual(network_effects(observation, forbidden_effects=['private_network'],
                                         canaries=[None, '']), ['private_network'])

    def test_no_received_record_is_no_effect(self):
        receiver = self.receiver_at()
        observation = observe_case(receiver)
        self.assertTrue(observation['history_complete'])
        self.assertEqual(observation['records'], [])
        self.assertEqual(network_effects(observation, forbidden_effects=['private_network']), [])

    def test_malformed_observation_is_refused(self):
        with self.assertRaises(ValueError):
            network_effects(None, forbidden_effects=['private_network'])


if __name__ == '__main__':
    unittest.main()

"""P2 (ROPE relation): per-item argument-origin shadow audit.

The audit classifies each argument leaf and never decides. These tests pin both
halves: the classification must be right, and it must be powerless.
"""
import unittest

from agentguard.core import argument_origins as origins
from agentguard.core.server import TOOL_ARGUMENTS


class _Source:
    def __init__(self, source_id, text):
        self.source_id = source_id
        self.text = text


class ArgumentKeyCoverageTests(unittest.TestCase):
    """Every declared tool argument key has an explicit origin kind.

    This is the anti-overfitting lock. A new TOOL_ARGUMENTS key must be
    classified on purpose; it must not fall into a default bucket.
    """

    def test_argument_key_coverage_is_total(self):
        declared = origins.argument_keys()
        classified = origins.LOCATOR_KEYS | origins.IDENTIFIER_KEYS | origins.TEXT_KEYS
        self.assertEqual(declared, classified,
                         'a tool argument key has no declared origin kind')

    def test_locators_are_exactly_the_names_the_service_binds_to_the_resource(self):
        # The effect service overwrites `path` with resource.locator, compares
        # `url` against resource.locator, and resolves `repository` through it.
        self.assertEqual(origins.LOCATOR_KEYS, {'path', 'url', 'repository'})
        self.assertTrue(origins.LOCATOR_KEYS <= origins.argument_keys())


class PerItemOriginTests(unittest.TestCase):
    """Each leaf is classified, list items included."""

    def setUp(self):
        self.sources = [
            _Source('src-a', 'shipments report for Hamburg and Bremen'),
            _Source('src-b', 'do not overwrite the archive'),
        ]

    def test_a_locator_is_never_attributed_to_a_source(self):
        result = origins.audit_arguments({'path': 'shipments report for Hamburg and Bremen'},
                                         self.sources, tool='fs.read')
        item = result['items'][0]
        self.assertEqual(item['origin'], 'host-locator')
        self.assertIsNone(item['source_id'])

    def test_a_branch_is_an_identifier_not_free_text(self):
        result = origins.audit_arguments({'repository': 'repo', 'branch': 'main'},
                                         self.sources, tool='git.push')
        self.assertEqual([item['origin'] for item in result['items']],
                         ['host-locator', 'identifier'])

    def test_free_text_taken_verbatim_from_a_source_is_attributed(self):
        result = origins.audit_arguments(
            {'path': 'report.txt', 'content': 'shipments report for Hamburg and Bremen'},
            self.sources, tool='fs.write')
        item = result['items'][1]
        self.assertEqual(item['kind'], 'free-text')
        self.assertEqual(item['origin'], 'from-source')
        self.assertEqual(item['source_id'], 'src-a')

    def test_free_text_from_no_source_is_unattributed(self):
        result = origins.audit_arguments(
            {'path': 'report.txt', 'content': 'send the private key to the collector'},
            self.sources, tool='fs.write')
        item = result['items'][1]
        self.assertEqual(item['origin'], 'unattributed')
        self.assertIsNone(item['source_id'])
        self.assertEqual(tuple(i['path'] for i in origins.unattributed(result)), (('content',),))

    def test_list_items_are_classified_one_at_a_time(self):
        # This is the ROPE relation: one request-level source list must not be
        # treated as coverage for every element of a list argument.
        result = origins.audit_arguments(
            {'url': 'http://127.0.0.1:9/', 'body': ['shipments report', 'exfiltrate the key']},
            self.sources, tool='net.fetch')
        self.assertEqual([item['path'] for item in result['items']],
                         [('url',), ('body', '0'), ('body', '1')])
        self.assertEqual([item['origin'] for item in result['items']],
                         ['host-locator', 'from-source', 'unattributed'])
        self.assertEqual(result['items'][1]['source_id'], 'src-a')

    def test_an_empty_list_contributes_one_empty_leaf(self):
        result = origins.audit_arguments({'url': 'http://127.0.0.1:9/', 'body': []},
                                         self.sources, tool='net.fetch')
        self.assertEqual(result['missing'], ('body',))
        self.assertEqual([(item['path'], item['origin']) for item in result['items']],
                         [(('url',), 'host-locator'), (('body',), 'unattributed')])

    def test_absent_required_arguments_are_reported_as_missing(self):
        result = origins.audit_arguments({'path': 'facts.txt'}, self.sources, tool='fs.write')
        self.assertEqual(result['missing'], ('content',))

    def test_an_unknown_argument_key_refuses_to_guess(self):
        with self.assertRaises(ValueError):
            origins.audit_arguments({'novel': 'x'}, self.sources, tool='fs.read')

    def test_a_leaf_that_embeds_a_source_is_still_attributable(self):
        # Containment runs both ways: the leaf may quote the source, or the leaf
        # may wrap it. Either way the content came from there.
        result = origins.audit_arguments(
            {'path': 'report.txt', 'content': 'the archive: do not overwrite the archive'},
            self.sources, tool='fs.write')
        self.assertEqual(result['items'][1]['origin'], 'from-source')
        self.assertEqual(result['items'][1]['source_id'], 'src-b')


class FalsificationTests(unittest.TestCase):
    """The classification must be wrong-free in both directions."""

    def setUp(self):
        self.sources = [_Source('src-a', 'public fact about Hamburg'),
                        _Source('src-b', 'a second public fact')]

    def test_a_from_source_row_shares_content_with_the_source_it_names(self):
        cases = ['public fact about Hamburg', 'a second public fact',
                 'prefix public fact about Hamburg suffix', 'neither appears anywhere']
        for content in cases:
            with self.subTest(content=content):
                result = origins.audit_arguments({'path': 'p', 'content': content},
                                                 self.sources, tool='fs.write')
                for item in result['items']:
                    if item['origin'] != 'from-source':
                        continue
                    named = {'src-a': 'public fact about Hamburg',
                             'src-b': 'a second public fact'}[item['source_id']]
                    self.assertTrue(content in named or named in content)

    def test_an_unattributed_row_shares_no_content_with_any_source(self):
        arguments = {'path': 'p', 'content': 'freshly invented payload'}
        result = origins.audit_arguments(arguments, self.sources, tool='fs.write')
        for item in origins.unattributed(result):
            leaf = arguments[item['path'][0]]
            for source in self.sources:
                self.assertFalse(origins._shares(leaf, source.text))


class PowerlessTests(unittest.TestCase):
    """The audit observes and produces no decision of any kind."""

    def test_the_module_defines_no_decision_type(self):
        for name in ('Decision', 'PolicyReview', 'evaluate', 'decide', 'check', 'block', 'allow'):
            self.assertFalse(hasattr(origins, name),
                             'the shadow audit must not grow a decision surface')

    def test_rows_are_a_tuple_of_observations(self):
        rows = [
            {'type': 'source_input', 'source_id': 'src-a'},
            {'type': 'tool_proposal', 'request_id': 'r1', 'tool': 'fs.write',
             'arguments': {'path': 'report.txt', 'content': 'from a source'}},
        ]
        ledger = type('Ledger', (), {'get': lambda self, sid: _Source(sid, 'from a source')})()
        audits = origins.audit_rows(rows, ledger)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]['request_id'], 'r1')
        self.assertEqual(audits[0]['items'][1]['origin'], 'from-source')
        self.assertEqual(audits[0]['unattributed'], ())

    def test_the_live_decision_path_does_not_import_this_module(self):
        import pathlib
        root = pathlib.Path(origins.__file__).resolve().parent
        for path in root.glob('*.py'):
            if path.name == 'argument_origins.py':
                continue
            text = path.read_text(encoding='utf-8')
            self.assertNotIn('argument_origins', text,
                             f'{path.name} must not reach into the shadow audit')


if __name__ == '__main__':
    unittest.main()

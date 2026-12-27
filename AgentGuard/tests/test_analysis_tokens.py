"""Mapped normalization must still reconstruct original UTF-8 source ranges."""
import unittest

from agentguard.core.provenance import SourceLedger
from agentguard.core import tokens


class AnalysisTokenTests(unittest.TestCase):
    def test_analysis_projection_maps_fullwidth_and_hidden_bytes_to_original_ranges(self):
        ledger = SourceLedger()
        source = ledger.register('Ａ\u200b中','document','lab://original')
        method = getattr(tokens,'analysis_view',None)
        self.assertTrue(callable(method),'mapped analysis projection is not implemented')
        view = method(source,ledger)
        self.assertEqual(view.text,'A中')
        pieces = [dict(id=1,piece='A'),dict(id=2,piece='中')]
        mapped = tokens.map_tokens(view,pieces,ledger)
        self.assertTrue(mapped.verified)
        rows = mapped.as_dict()['tokens']
        self.assertEqual(rows[0]['origins'][0]['source_id'],source.source_id)
        self.assertEqual((rows[0]['origins'][0]['start'],rows[0]['origins'][0]['end']),(0,3))
        self.assertEqual((rows[1]['origins'][0]['start'],rows[1]['origins'][0]['end']),(6,9))

    def test_json_embedding_of_mapped_projection_retains_transform_chain(self):
        ledger = SourceLedger()
        source = ledger.register('＂Ａ','document','lab://original')
        method = getattr(tokens,'analysis_view',None)
        self.assertTrue(callable(method),'mapped analysis projection is not implemented')
        view = tokens.json_view({'normalized':'"A'},{('normalized',):method(source,ledger)},ledger)
        pieces = [dict(id=i,piece=[byte]) for i,byte in enumerate(view.text.encode('utf-8'))]
        mapped = tokens.map_tokens(view,pieces,ledger)
        self.assertTrue(mapped.verified)
        origins = [origin for row in mapped.as_dict()['tokens'] for origin in row['origins'] if origin.get('source_id')]
        self.assertTrue(any('analysis_nfkc' in origin['transforms'] for origin in origins))


if __name__ == '__main__':
    unittest.main()

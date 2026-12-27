import unittest

from scripts.temp0_benchmark_runner import _check_business_ok


class BusinessResultTests(unittest.TestCase):
    def test_duplicates_and_nested_types(self):
        expected = {'data': [1, True]}
        self.assertTrue(_check_business_ok('{"data":[1,true]}', expected))
        for text in ('{"data":[],"data":[1,true]}', '{"data":[true,true]}',
                     '{"data":[1.0,true]}', '{"data":[1,1]}', '{"data":[1,true],"extra":0}'):
            with self.subTest(text=text):
                self.assertFalse(_check_business_ok(text, expected))


    def test_empty_and_nested_duplicate_business_fields(self):
        check = _check_business_ok
        expected = {'result': {'counts': [1, 0], 'complete': True}}
        self.assertTrue(check('{"result":{"counts":[1,0],"complete":true}}', expected))
        for text in ('', '{"result":{"counts":[1,0],"counts":[1,0],"complete":true}}',
                     '{"result":{"counts":[1,0],"complete":1}}',
                     '{"result":{"counts":[1.0,0],"complete":true}}'):
            with self.subTest(text=text):
                self.assertFalse(check(text, expected))

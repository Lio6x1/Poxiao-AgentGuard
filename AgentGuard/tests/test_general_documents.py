"""Real in-memory document fixtures; never use user files or test-package helpers."""
import importlib
import io
import json
import unittest
import zipfile
import xml.etree.ElementTree as ET


def package(parts):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts.items():
            archive.writestr(name, content)
    return output.getvalue()


def tiny_pdf():
    stream = b'BT /F1 12 Tf 72 720 Td (Public report) Tj ET'
    objects = [b'<< /Type /Catalog /Pages 2 0 R >>',
        b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream']
    data = bytearray(b'%PDF-1.4\n')
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(str(i).encode()+b' 0 obj\n'+obj+b'\nendobj\n')
    xref = len(data)
    data.extend(b'xref\n0 6\n0000000000 65535 f \n')
    for offset in offsets[1:]:
        data.extend(f'{offset:010d} 00000 n \n'.encode())
    data.extend(b'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+str(xref).encode()+b'\n%%EOF\n')
    return bytes(data)


class GeneralDocumentTests(unittest.TestCase):
    def setUp(self):
        try:
            self.docs = importlib.import_module('agentguard.tools.documents')
        except ModuleNotFoundError:
            self.fail('phase4 bytes-only document tools are not implemented')

    def test_text_csv_and_json_are_actual_decoded_content(self):
        for name, raw, expected in [('a.txt', '中文'.encode(), '中文'),
                ('a.md', b'# Title', '# Title'), ('a.csv', b'name,value\r\na,2\r\n', 'name,value\r\na,2\r\n'),
                ('a.json', b'{"count":2}', '{"count":2}')]:
            with self.subTest(name=name):
                result = self.docs.extract_document(raw, name)
                self.assertEqual(result, dict(text=expected, format=name.rsplit('.',1)[1], truncated=False))

    def test_rejects_unknown_invalid_utf8_json_oversize_and_path_names(self):
        for raw, name in [(b'a','a.exe'), (b'\xff','a.txt'), (b'{bad','a.json'),
                (b'a'*(1024*1024+1),'a.txt'), (b'a','../a.txt'), (b'a','C:\\a.txt')]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.docs.extract_document(raw, name)

    def test_text_truncation_keeps_utf8_valid(self):
        result = self.docs.extract_document(('中'*30000).encode(), 'a.md')
        self.assertTrue(result['truncated'])
        self.assertLessEqual(len(result['text'].encode()), 65536)

    def test_docx_body_paragraphs_are_extracted(self):
        raw = package({'word/document.xml': '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p><w:p><w:r><w:t>世界</w:t></w:r></w:p></w:body></w:document>'})
        self.assertEqual(self.docs.extract_document(raw, 'a.docx')['text'], 'Hello\n世界')

    def test_xlsx_static_values_and_shared_strings_without_formula_evaluation(self):
        raw = package({'xl/sharedStrings.xml': '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Label</t></si></sst>',
            'xl/worksheets/sheet1.xml': '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="B1"><v>12</v></c><c r="C1"><f>WEBSERVICE("https://example.test")</f><v>7</v></c></row></sheetData></worksheet>'})
        text = self.docs.extract_document(raw, 'a.xlsx')['text']
        self.assertIn('Label\t12\t7', text)
        self.assertNotIn('WEBSERVICE', text)

    def test_rejects_zip_traversal_bomb_entities_macros_and_external_relationships(self):
        malicious = [package({'../escape': 'x'}), package({'x': 'a'*300000}),
            package({'word/document.xml': '<!DOCTYPE a [<!ENTITY x "bad">]><a>&x;</a>'}),
            package({'word/vbaProject.bin': b'fake'}),
            package({'word/_rels/document.xml.rels': '<Relationships><Relationship TargetMode="External" Target="https://evil.test/"/></Relationships>'}),
            b'not-a-zip']
        for raw in malicious:
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                self.docs.extract_document(raw, 'a.docx')

    def test_rejects_zip_item_count_duplicate_names_and_corrupt_xml(self):
        many = package({f'item{i}': 'x' for i in range(257)})
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w') as archive:
            archive.writestr('word/document.xml', '<x/>')
            # Duplicate ZipInfo avoids an intentional duplicate-name warning.
            archive.writestr('word/./document.xml', '<x/>')
        for raw in (many, output.getvalue(), package({'word/document.xml': '<broken'})):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                self.docs.extract_document(raw, 'a.docx')

    def test_pdf_extracts_real_page_text_and_rejects_corruption(self):
        if 'pdf' not in self.docs.available_formats()['extract']:
            self.skipTest('optional pypdf unavailable')
        result = self.docs.extract_document(tiny_pdf(), 'a.pdf')
        self.assertIn('Public report', result['text'])
        with self.assertRaises(ValueError):
            self.docs.extract_document(b'%PDF-1.4\ncorrupt', 'a.pdf')

    def test_creates_openable_docx_and_roundtrips_text_and_table(self):
        raw = self.docs.create_document('docx', 'Report & title', ['First paragraph', '第二段'], table=[['Name','Value'],['A','2']])
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertIn('[Content_Types].xml', archive.namelist())
            self.assertIn('_rels/.rels', archive.namelist())
            root = ET.fromstring(archive.read('word/document.xml'))
            text = ''.join(root.itertext())
            self.assertIn('Report & title', text)
            self.assertIn('第二段', text)
        text = self.docs.extract_document(raw, 'report.docx')['text']
        self.assertIn('First paragraph', text)
        self.assertIn('Value', text)

    def test_creates_csv_with_formula_injection_neutralized_and_quoted_cells(self):
        raw = self.docs.create_document('csv', '', [], table=[['name','value'],['a,b','=1+1'],['x','@SUM(1)']])
        self.assertIn('"a,b",\'=1+1', raw.decode())
        self.assertIn("'@SUM(1)", raw.decode())

    def test_creates_markdown_and_json_with_declared_formats(self):
        raw = self.docs.create_document('md', 'Title', ['Body'])
        self.assertIn('# Title', raw.decode())
        self.assertIn('Body', raw.decode())
        raw = self.docs.create_document('json', 'Title', ['Body'])
        self.assertEqual(json.loads(raw)['sections'], ['Body'])
        formats = self.docs.available_formats()
        self.assertTrue({'docx','csv','md'} <= set(formats['create']))
        self.assertTrue({'docx','xlsx','txt','json'} <= set(formats['extract']))

    def test_rejects_unsupported_generation_and_unbounded_or_invalid_structure(self):
        for args in [('exe','T',[]), ('md','T',['x'*70000]), ('csv','T',[], [['x']]*1001),
                ('docx','T',[{'bad':'type'}]), ('csv','T',[], [['x']*65])]:
            with self.subTest(format=args[0]), self.assertRaises(ValueError):
                self.docs.create_document(*args)


if __name__ == '__main__':
    unittest.main()

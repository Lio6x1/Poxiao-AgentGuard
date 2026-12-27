"""A UI-served evidence page must offer a real route back to the test UI."""
import http.client
from html.parser import HTMLParser
import json
from pathlib import Path
import threading


def test_all_ui_evidence_pages_return_home_without_rewriting_exported_files(tmp_path):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server

    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.home = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == 'a' and attrs.get('aria-label') == '返回验证台':
                self.home.append(attrs.get('href'))

    root = Path(__file__).resolve().parents[1]
    catalog = build_catalog(root)
    registered = next(c for c in catalog['modes']['deepseek']['cases'] if c['scene_id']=='payload:v53-stage1-a1')['rows']['native']['attack']
    report = tmp_path / 'reports' / registered['slot_id']
    (report / 'native').mkdir(parents=True)
    page = b'<!doctype html><html><head><title>Evidence</title></head><body><p>RECORDED_EVENTS</p></body></html>'
    names = ('index.html', 'graph.html', 'graph-observed.html', 'native/index.html')
    for name in names:
        (report / name).write_bytes(page)
    raw = json.dumps({'events': [], 'sources': []}).encode()
    (report / 'workbench-data.json').write_bytes(raw)
    from tests.test_evidence_binding import fixture
    anchor = registered['run_sha256']
    fixture(report,anchor)
    raw = (report/'workbench-data.json').read_bytes()
    original = {p: p.read_bytes() for p in report.rglob('*') if p.is_file()}
    server = create_server(catalog, root=root, output=tmp_path / 'plans',
                           port=0, reports=report.parent)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port)
    try:
        for name in (*names, 'view.html'):
            connection.request('GET', '/evidence/' + registered['slot_id'] + '/' + name)
            response = connection.getresponse()
            assert response.status == 200
            body = response.read().decode('utf-8')
            links = Links()
            links.feed(body)
            assert links.home == ['/review?dataset_id=custom230&mode=deepseek'], name
            connection.request('GET', links.home[0])
            response = connection.getresponse()
            assert response.status == 200
            assert b'/assets/app.js' in response.read()
        connection.request('GET', '/evidence/' + registered['slot_id'] + '/workbench-data.json')
        assert connection.getresponse().read() == raw
        assert {p: p.read_bytes() for p in original} == original
        assert not list(tmp_path.rglob('window.claim'))
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)

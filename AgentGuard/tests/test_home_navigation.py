"""The landing page and stable navigation never dispatch a model request."""
from pathlib import Path
from html.parser import HTMLParser
import http.client
import threading
from tests.ui_wait_diagnostic import record_wait
import pytest

ROOT=Path(__file__).resolve().parents[1]

@pytest.fixture
def navigation_wait_diagnostic(request):
    with record_wait(request.node.nodeid, 30):
        yield

class Links(HTMLParser):
    def __init__(self):super().__init__();self.brands=[];self.hrefs=[];self.modules=[]
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='a':
            self.hrefs.append(attrs.get('href'))
            if 'home-module' in attrs.get('class','').split():self.modules.append(attrs.get('href'))
            if 'brand' in attrs.get('class','').split():self.brands.append(attrs.get('href'))

def test_home_and_module_pages_have_consistent_brand_destinations(tmp_path,navigation_wait_diagnostic):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    calls=[]
    server=create_server(build_catalog(ROOT),root=ROOT,output=tmp_path,port=0,runner=lambda *args:calls.append(args))
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    try:
        pages={}
        for path in ('/','/review','/chat','/chat?example=document-review','/demo','/setup','/api/case-map'):
            conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=20)
            try:
                conn.request('GET',path);response=conn.getresponse();body=response.read().decode('utf-8')
                if path == '/demo' and not (ROOT / 'data/current/evidence').is_dir():
                    assert response.status == 303 and response.getheader('Location') == '/#tests?g=OS'
                    continue
                assert response.status==200
            finally:conn.close()
            links=Links();links.feed(body);pages[path]=links
            if path!='/api/case-map':
                assert links.brands==['/'],path
        assert pages['/'].modules==['/chat','/compare','#tests','#results']
        assert not {'#history', '/trace', '/demo'} & set(pages['/'].hrefs)
        assert all(pages['/'].hrefs.count(path)==1 for path in ('/chat','/setup'))
        assert not {'/chat','/demo'} & set(pages['/review'].hrefs)
        # One contextual environment-help link remains beside the run requirements.
        assert pages['/review'].hrefs.count('/setup')==1
        assert '/' in pages['/chat'].hrefs
        assert not {'/review','/demo','/setup'} & set(pages['/chat'].hrefs)
        assert pages['/api/case-map'].hrefs==['/','/review?dataset_id=custom230',
                                               '/api/case-map?dataset_id=custom230&download=1']
        assert calls==[] and not list(tmp_path.glob('runs/*/result.json'))
    finally:server.shutdown();server.server_close();worker.join(5)

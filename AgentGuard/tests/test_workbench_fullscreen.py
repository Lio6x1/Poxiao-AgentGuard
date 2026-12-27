"""Only dedicated, same-origin presentation views can be embedded in the workbench."""
from pathlib import Path
from threading import Thread
from urllib.request import ProxyHandler, build_opener

from judge_ui.server import create_server


def test_fullscreen_frame_boundaries(tmp_path):
    root = Path(__file__).resolve().parents[1]
    opener = build_opener(ProxyHandler({}))
    with create_server(None, root=root, output=tmp_path / 'out', offline=True, port=0) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f'http://127.0.0.1:{server.server_port}'
            for path in ('/', '/chat', '/compare', '/setup?presentation=1',
                         '/chat?presentation=0', '/assets/chat.html?presentation=1',
                         '/chat?presentation=1', '/compare?presentation=1'):
                embedded = path in ('/chat?presentation=1', '/compare?presentation=1')
                with opener.open(base + path, timeout=5) as response:
                    csp = response.headers['Content-Security-Policy']
                    assert response.headers['X-Frame-Options'] == ('SAMEORIGIN' if embedded else 'DENY'), path
                    assert ("frame-ancestors 'self'" if embedded else "frame-ancestors 'none'") in csp, path
                    assert ("frame-src 'self'" in csp) == (path in ('/', '/compare', '/compare?presentation=1'))
                    if path == '/':
                        assert b'data-presentation="true"' in response.read()
        finally:
            server.shutdown()
            worker.join(timeout=5)

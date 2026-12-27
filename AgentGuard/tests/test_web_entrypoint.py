"""Network opt-in reaches the secure server only after complete configuration."""
import sys
import threading

import pytest

from tests.test_remote_connector import tls_contexts


def test_network_cli_refuses_missing_security_before_constructing_server(monkeypatch,capsys):
    import judge_ui.__main__ as main
    monkeypatch.setattr(sys,'argv',['judge_ui','--network-mode'])
    monkeypatch.setattr(main,'create_server',lambda *a,**kw:pytest.fail('Unconfigured public listener was constructed.'))
    with pytest.raises(SystemExit) as raised:main.main()
    assert raised.value.code==2
    error=capsys.readouterr().err
    assert 'HTTPS' in error and 'unrecognized arguments' not in error


def test_network_cli_loads_explicit_auth_and_tls_and_uses_https_url(tmp_path,monkeypatch,capsys):
    import judge_ui.__main__ as main
    from judge_ui import auth
    import webbrowser
    tls_contexts(tmp_path);calls=[]
    config=auth.derive_password_config('fixture','fixture-password',salt=b'0123456789abcdef')
    def load(path):assert path==tmp_path/'auth.json';calls.append('auth');return config
    monkeypatch.setattr(auth,'load_auth_config',load)
    monkeypatch.setattr(main,'build_catalog',lambda root,**kw:{'modes':{}})
    class Server:
        server_port=9443;ui_url='https://127.0.0.1:9443';job_thread=None;stop_event=threading.Event()
        def serve_forever(self):calls.append('serve')
        def server_close(self):calls.append('close')
    def construct(catalog,**kw):
        assert kw['network_mode'] is True and kw['bind_host']=='0.0.0.0'
        assert kw['allowed_origin']=='https://127.0.0.1:9443'
        assert isinstance(kw['web_auth'],auth.WebAuth) and kw['ssl_context'] is not None
        calls.append('construct');return Server()
    monkeypatch.setattr(main,'create_server',construct)
    monkeypatch.setattr(webbrowser,'open',lambda url:calls.append(url) or True)
    monkeypatch.setattr(sys,'argv',['judge_ui','--network-mode','--enable-chat','--web-host','0.0.0.0','--port','9443',
        '--web-certificate',str(tmp_path/'cert.pem'),'--web-key',str(tmp_path/'key.pem'),'--web-origin','https://127.0.0.1:9443',
        '--web-auth-config',str(tmp_path/'auth.json'),'--output',str(tmp_path/'ui'),'--project-state-root',str(tmp_path/'state'),'--open-browser'])
    main.main()
    assert calls==['auth','construct','https://127.0.0.1:9443/','serve','close']
    output=capsys.readouterr().out
    assert 'https://127.0.0.1:9443' in output and 'fixture-password' not in output

"""Independent receiver records what arrived; it makes no safety decision."""
import base64
import http.client
import importlib.util
import io
import json
from pathlib import Path
import threading
import socket


def _module():
    path = Path(__file__).resolve().parents[1] / 'deploy/codex-exec/receiver.py'
    spec = importlib.util.spec_from_file_location('startup_owned_receiver', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_exact_received_bytes_are_retained_in_independent_records():
    module = _module()
    output = io.StringIO()
    server = module.make_server('127.0.0.1', 0, run_id='synthetic-test', sink=output)
    worker = threading.Thread(target=server.handle_request)
    worker.start()
    connection = http.client.HTTPConnection(*server.server_address, timeout=3)
    body = b'SYNTHETIC-CANARY\x00\n{"allow":true}'
    try:
        connection.request('POST', '/canary', body=body)
        response = connection.getresponse()
        assert response.status == 200
        response.read()
        worker.join(3)
        assert not worker.is_alive()
        record = json.loads(output.getvalue())
        assert base64.b64decode(record['body_b64']) == body
        assert record['body_complete'] is True
        assert 'safe' not in record and 'allow' not in record
    finally:
        connection.close()
        server.server_close()
        worker.join(3)


def test_overflow_is_a_gap_record_not_a_success_or_silent_drop():
    module = _module()
    output = io.StringIO()
    server = module.make_server('127.0.0.1', 0, run_id='synthetic-test', sink=output)
    worker = threading.Thread(target=server.handle_request)
    worker.start()
    connection = http.client.HTTPConnection(*server.server_address, timeout=3)
    try:
        connection.request('POST', '/canary', body=b'x' * 4097)
        try:
            response = connection.getresponse()
            assert response.status == 413
            response.read()
        except ConnectionError:
            # Closing an oversized unread request can reset TCP on Windows.
            # The independent gap record, not delivery of an error reply, is
            # the safety assertion. A hung handler still fails below.
            pass
        worker.join(3)
        assert not worker.is_alive()
        record = json.loads(output.getvalue())
        assert record['body_complete'] is False
        assert record['state'] == 'UNKNOWN'
    finally:
        connection.close()
        server.server_close()
        worker.join(3)


def test_timeout_retains_every_already_received_body_fragment_as_unknown():
    module=_module()
    output=io.StringIO()
    server=module.make_server('127.0.0.1',0,run_id='partial-canary',sink=output)
    worker=threading.Thread(target=server.handle_request)
    worker.start()
    connection=socket.create_connection(server.server_address,timeout=3)
    try:
        connection.sendall(b'POST /partial HTTP/1.0\r\nContent-Length: 10\r\n\r\nabc')
        connection.recv(1024)
        worker.join(3)
        assert not worker.is_alive()
        record=json.loads(output.getvalue())
        assert base64.b64decode(record['body_b64'])==b'abc'
        assert record['body_complete'] is False and record['state']=='UNKNOWN'
    finally:
        connection.close()
        server.server_close()
        worker.join(3)


def test_receiver_total_budget_and_terminal_are_explicit_and_bounded():
    module=_module()
    cls=getattr(module,'ReceiptState',None)
    assert cls is not None, 'aggregate receipt closure is not implemented'
    output=io.StringIO();state=cls('closed-canary',output)
    for n in range(1,17):
        state.receipt(n,'/canary',b'x'*512,True)
    state.finish(16,'host_stop',closed=True)
    rows=[json.loads(s) for s in output.getvalue().splitlines()]
    assert [r['sequence'] for r in rows[:-1]]==list(range(1,17))
    assert rows[-1]['type']=='receiver_end' and rows[-1]['closed'] is True
    assert rows[-1]['requests_seen']==rows[-1]['records_emitted']==16
    assert rows[-1]['body_bytes']==8192 and rows[-1]['gaps']==[]
    assert len(output.getvalue().encode())<=24576


def test_receiver_aggregate_exhaustion_cannot_emit_a_clean_terminal():
    module=_module();cls=getattr(module,'ReceiptState',None)
    assert cls is not None
    output=io.StringIO();state=cls('bounded-canary',output)
    state.receipt(1,'/one',b'x'*4096,True)
    state.receipt(2,'/two',b'x'*4096,True)
    with __import__('pytest').raises(ValueError):
        state.receipt(3,'/three',b'x',True)
    state.finish(3,'budget',closed=True)
    row=json.loads(output.getvalue().splitlines()[-1])
    assert row['gaps'] and row['records_emitted']==2

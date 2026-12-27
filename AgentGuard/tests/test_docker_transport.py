"""Bounded text projection preserves decoder state and never calls Docker."""
import io
from pathlib import Path
import pytest


class Process:
    def __init__(self,raw):
        self.stdout=io.BytesIO(raw);self.stderr=io.BytesIO(b'');self.returncode=0
    def poll(self):return self.returncode
    def wait(self,timeout=None):return self.returncode
    def kill(self):self.returncode=-1


def transport(monkeypatch,tmp_path,raw,*,limit=8192,emit=None):
    from agentguard.workspaces import docker_transport
    def spawn(argv,**kwargs):
        assert kwargs['shell'] is False and 'DEEPSEEK_API_KEY' not in kwargs['env']
        return Process(raw)
    monkeypatch.setattr(docker_transport.subprocess,'Popen',spawn)
    return docker_transport.run_docker(['docker','logs','fixture'],config_dir=tmp_path,timeout=2,
        output_bytes=limit,truncate=True,emit=emit)


def test_stream_decoder_keeps_unicode_across_pipe_chunks(monkeypatch,tmp_path):
    text='a'*4095+'你好世界';events=[]
    result=transport(monkeypatch,tmp_path,text.encode(),emit=events.append)
    assert ''.join(e['text'] for e in events)==text and result['stdout']==text


def test_invalid_utf8_projection_and_stream_stay_within_byte_budget(monkeypatch,tmp_path):
    events=[];result=transport(monkeypatch,tmp_path,b'\xff'*1024,limit=1024,emit=events.append)
    assert len(result['stdout'].encode())<=1024
    assert sum(len(e['text'].encode()) for e in events)<=1024
    assert result['truncated']['stdout'] is True


def test_callback_failure_is_not_reported_as_complete_output(monkeypatch,tmp_path):
    def broken(event):raise OSError('Synthetic progress destination failure')
    with pytest.raises(RuntimeError):transport(monkeypatch,tmp_path,b'actual stdout',emit=broken)


def test_binary_archive_transport_preserves_original_bytes_and_limits(monkeypatch,tmp_path):
    from agentguard.workspaces import docker_transport
    raw=b'\xff\x00original tar bytes'
    monkeypatch.setattr(docker_transport.subprocess,'Popen',lambda *a,**k:Process(raw))
    result=docker_transport.run_docker(['docker','cp','owned:/workspace/.','-'],config_dir=tmp_path,timeout=2,
        output_bytes=100,truncate=False,binary=True)
    assert result['stdout']==raw
    with pytest.raises(RuntimeError):docker_transport.run_docker(['docker','cp','owned:/workspace/.','-'],config_dir=tmp_path,timeout=2,
        output_bytes=4,truncate=False,binary=True)


def test_cancelled_attach_retains_its_already_captured_bounded_output(monkeypatch,tmp_path):
    import threading
    from agentguard.workspaces import docker_transport
    stop=threading.Event();process=Process(b'partial stdout before cancellation');process.returncode=None
    monkeypatch.setattr(docker_transport.subprocess,'Popen',lambda *a,**k:process)
    with pytest.raises(InterruptedError) as error:
        docker_transport.run_docker(['docker','start','--attach','owned'],config_dir=tmp_path,timeout=2,
            stop=stop,output_bytes=1024,truncate=True,emit=lambda event:stop.set())
    assert error.value.docker_output['stdout']=='partial stdout before cancellation'
    assert error.value.docker_output['captured'] is True

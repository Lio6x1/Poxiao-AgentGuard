"""Console approval polling must stop without an input thread or child process."""
import importlib.util
import threading
import time

import pytest


def api():
    assert importlib.util.find_spec('agentguard.remote.approval') is not None,'cancellable device approval missing'
    from agentguard.remote.approval import confirm_local
    return confirm_local


def test_exact_digest_only_and_refusal_never_authorizes():
    confirm=api();preview={'digest':'a'*64,'path':'note.txt','content':'exact bytes'}
    for entered,want in [('a'*64+'\r',True),('b'*64+'\n',False),('\n',False),('中\n',False)]:
        chars=iter(entered);shown=[]
        assert confirm(preview,threading.Event(),time.time()+5,read_char=lambda:next(chars,None),write=shown.append)==want
        assert 'exact bytes' in ''.join(shown)


def test_stop_while_waiting_returns_without_new_threads_or_late_approval():
    confirm=api();stop=threading.Event();polls=[]
    def read():polls.append(1);stop.set();return 'a'
    before=set(threading.enumerate());started=time.monotonic()
    assert confirm({'digest':'a'*64},stop,time.time()+60,read_char=read,write=lambda t:None) is False
    assert time.monotonic()-started<1 and set(threading.enumerate())==before and len(polls)==1


def test_expired_or_stopped_approval_does_not_read_input():
    confirm=api();stop=threading.Event()
    def forbidden():pytest.fail('Stopped or expired approval touched input.')
    assert confirm({'digest':'a'*64},stop,time.time()-1,read_char=forbidden,write=lambda t:None) is False
    stop.set()
    assert confirm({'digest':'a'*64},stop,time.time()+60,read_char=forbidden,write=lambda t:None) is False

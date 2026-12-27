"""Local synthetic stream measurement and integrity; never call a provider API."""
import http.client
import json
import secrets
import threading
import time
from pathlib import Path


def test_synthetic_provider_stream_keeps_all_text_and_records_callback_cost(tmp_path):
    from judge_ui.chat import ChatManager
    callback=[];started=[];finished=[]
    def provider(mode,messages,stop,emit):
        started.append(time.monotonic())
        for index in range(80):
            begin=time.monotonic();emit('x');callback.append(time.monotonic()-begin)
            if stop.wait(.02):break
        finished.append(time.monotonic());return {}
    manager=ChatManager(tmp_path/'chat',provider=provider)
    try:
        sid=manager.create()['id'];manager.send(sid,'local synthetic timing probe','synthetic-probe')
        snapshots=[];cursor=-1
        while True:
            snapshot=manager.progress(sid,cursor,timeout=5);cursor=snapshot['sequence']
            snapshots.append((time.monotonic(),len(snapshot['turn']['assistant'])))
            if snapshot['state'] not in ('running','stopping'):break
        manager.thread.join(20)
        assert manager.read(sid)['state']=='completed'
        assert manager.read(sid)['turns'][-1]['assistant']=='x'*80
        assert any(0<count<80 for _,count in snapshots)
        report={'scope':'synthetic provider, actual task/event/chat disk storage; no paid API',
            'chunks':len(callback),'duration_seconds':finished[0]-started[0],
            'callback_total_seconds':sum(callback),'callback_max_seconds':max(callback),
            'callbacks_over_100ms':sum(value>.1 for value in callback),
            'live_snapshot_count':len(snapshots),'inter_snapshot_max_seconds':max((b[0]-a[0] for a,b in zip(snapshots,snapshots[1:])),default=0)}
        output=Path(__file__).resolve().parents[1]/'.tmp'/('stream-timing-'+secrets.token_hex(4)+'.json')
        output.write_text(json.dumps(report,indent=2),encoding='utf-8')
    finally:manager.close()

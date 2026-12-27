import http.client
import json
from pathlib import Path
import threading

ROOT=Path(__file__).resolve().parents[1]

def test_answer_requires_token_active_run_and_exact_request_fields(tmp_path):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    ready=threading.Event();finish=threading.Event();calls=[]
    class Runner:
        repeatable=True
        def __call__(self,plan,stop):
            ready.set();finish.wait(20)
            return {'results':{},'dispatched':0}
        def answer_ask(self,**data):calls.append(data);return {'accepted':True}
    catalog=build_catalog(ROOT);server=create_server(catalog,root=ROOT,output=tmp_path,port=0,runner=Runner())
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    def call(path,payload=None,headers=None):
        # Rejected requests deliberately close their connection without reading
        # an unauthorised body. Each browser fetch may use a fresh connection.
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=15)
        try:
            conn.request('GET' if payload is None else 'POST',path,None if payload is None else json.dumps(payload),headers or {})
            res=conn.getresponse();body=res.read();return res.status,json.loads(body)
        finally:conn.close()
    try:
        _,bootstrap=call('/api/bootstrap');headers={'Content-Type':'application/json','X-Judge-Token':bootstrap['token'],'Origin':f'http://127.0.0.1:{server.server_port}'}
        payload={'run_id':'not-running','slot_id':'fs-0010','request_id':'request-a','binding_sha256':'a'*64,'decision':'reject'}
        assert call('/api/ask/answer',payload,headers)[0]==409
        first=catalog['modes']['deepseek']['cases'][0]
        status,plan=call('/api/plan',dict(mode='deepseek',category=first['category'],scope='case',case_id=first['id']),headers)
        assert status==200 and plan['ask_policy']=='simulate-human'
        status,job=call('/api/run',{'plan_id':plan['plan_id']},headers);assert status==202 and ready.wait(5)
        payload['run_id']=job['run_id']
        assert call('/api/ask/answer',payload,{'Content-Type':'application/json'})[0]==403
        assert call('/api/ask/answer',{**payload,'path':'outside'},headers)[0]==400
        assert call('/api/ask/answer',payload,headers)[0]==200
        assert calls==[{k:v for k,v in payload.items() if k!='run_id'}]
    finally:
        finish.set();server.shutdown();server.server_close();thread.join(5)

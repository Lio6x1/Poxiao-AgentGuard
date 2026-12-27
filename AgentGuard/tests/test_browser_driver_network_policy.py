"""Trusted policy refusal is an observed resource block, not a server reply."""
from tests.test_browser_driver import driver
from tests.test_browser_worker import PAGE


def test_trusted_policy_refusal_aborts_resource_and_records_safe_request_summary(tmp_path,monkeypatch):
    instance,runtime,_=driver(tmp_path,monkeypatch)
    class Route:
        def __init__(self):
            self.request=type('Request',(),dict(url='https://example.com/extra.css?hidden=PRIVATE_TOKEN',method='GET',
                resource_type='stylesheet',post_data_buffer=None,
                frame=type('Frame',(),{'page':runtime.context.pages[0]})()))()
            self.fulfilled=None;self.aborted=False
        def fulfill(self,**kw):self.fulfilled=kw
        def abort(self,*args):self.aborted=True
    try:
        instance.open(PAGE,'https://example.com/a')
        instance.network=lambda request:dict(url=request['url'],status=599,
            headers={'x-agentguard-policy-blocked':'1','x-agentguard-policy-request-id':'net-'+'a'*24},body=b'')
        route=Route();instance._route(route)
        assert route.aborted and route.fulfilled is None
        view=instance.snapshot(PAGE)
        assert view['network_complete'] is False and view['blocked_resources']==1
        assert view['blocked_requests']==[{'request_id':'net-'+'a'*24,'url':'https://example.com/extra.css','method':'GET'}]
        assert 'PRIVATE_TOKEN' not in str(view)
        assert not instance._closed
    finally:instance.close()

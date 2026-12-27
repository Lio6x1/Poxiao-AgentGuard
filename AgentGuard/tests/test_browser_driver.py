"""Playwright adapter contracts with an inert API double, not browser proof."""
import pytest
from tests.test_browser_worker import hello,PAGE


class Handle:
    def __init__(self,value=None,children=None):self.value=value;self.children=children or {};self.disposed=False
    def json_value(self):return self.value
    def get_property(self,name):return self.children[name]
    def get_properties(self):return self.children
    def as_element(self):return self
    def evaluate(self,script):assert 'disconnect' in script
    def dispose(self):self.disposed=True


class Page:
    def __init__(self):self.url='about:blank';self.closed=False;self.png=b'\x89PNG\r\n\x1a\n'+b'fixture';self.shots=[];self.element=Handle()
    def goto(self,url,**kw):self.url=url
    def evaluate_handle(self,script):
        assert 'document' in script
        return Handle(children=dict(summary=Handle(dict(url=self.url,title='Fixture',text='普通正文',nodes=[dict(ordinal=0,role='button',name='<script>literal</script>',tag='BUTTON',secret=False,input_type='button',disabled=False,destination=self.url,form_method='',form_action='',form_supported=True)],truncated=dict(text=False,nodes=False))),elements=Handle(children={'0':self.element}),basis=Handle()))
    def screenshot(self,**kw):self.shots.append(kw);return self.png
    def locator(self,selector):return ('fixed-mask',selector)
    def close(self):self.closed=True


class Context:
    def __init__(self):self.pages=[];self.routes=[];self.websockets=[];self.closed=False;self.browser=type('Browser',(),{'version':'153.0.8010.12'})()
    def route(self,pattern,handler):self.routes.append((pattern,handler))
    def route_web_socket(self,pattern,handler):self.websockets.append((pattern,handler))
    def set_default_timeout(self,value):self.timeout=value
    def set_default_navigation_timeout(self,value):self.navigation_timeout=value
    def new_page(self):page=Page();self.pages.append(page);return page
    def close(self):self.closed=True


class Runtime:
    def __init__(self):self.chromium=self;self.context=Context();self.launch=None;self.stopped=False
    def launch_persistent_context(self,path,**options):self.launch=(path,options);return self.context
    def stop(self):self.stopped=True


def driver(tmp_path,monkeypatch):
    import agentguard.agent.browser_driver as module
    runtime=Runtime();monkeypatch.setattr(module,'_runtime',lambda:runtime);monkeypatch.setattr(module,'PROFILE_BASE',tmp_path/'profiles')
    calls=[]
    def network(request):calls.append(request);return dict(status=200,url=request['url'],headers={'content-type':'text/plain'},body=b'verified response')
    return module.PlaywrightDriver(hello(),network),runtime,calls


def test_driver_uses_unique_private_profile_sandbox_and_no_serviceworkers(tmp_path,monkeypatch):
    first,a,_=driver(tmp_path,monkeypatch);second,b,_=driver(tmp_path,monkeypatch)
    try:
        assert a.launch[0]!=b.launch[0]
        options=a.launch[1];assert options['chromium_sandbox'] is True and options['service_workers']=='block'
        assert options['accept_downloads'] is False and options['ignore_https_errors'] is False and options['permissions']==[]
        assert '--no-sandbox' not in options['args'] and a.context.routes and a.context.websockets
        assert first.info['chromium_revision']=='1243'
    finally:first.close();second.close()
    assert a.context.closed and b.context.closed and a.stopped and b.stopped


def test_driver_reads_literal_snapshot_and_masks_secret_fields_in_screenshot(tmp_path,monkeypatch):
    instance,runtime,_=driver(tmp_path,monkeypatch)
    try:
        view=instance.open(PAGE,'https://example.com/a')
        assert view['page_id']==PAGE and view['text']=='普通正文' and view['nodes'][0]['name']=='<script>literal</script>'
        assert len(view['revision'])==64 and view['nodes'][0]['node_id'].startswith('node-')
        image=instance.screenshot(PAGE);assert image['mime']=='image/png' and image['size']==len(runtime.context.pages[0].png)
        assert 'password' in str(runtime.context.pages[0].shots[-1]['mask'])
    finally:instance.close()


def test_driver_fulfills_only_host_verified_network_and_never_continues_directly(tmp_path,monkeypatch):
    instance,runtime,calls=driver(tmp_path,monkeypatch)
    class Route:
        def __init__(self,url,method='GET'):
            self.request=type('Request',(),dict(url=url,method=method,resource_type='document',post_data_buffer=None,frame=type('Frame',(),{'page':runtime.context.pages[0]})()))()
            self.fulfilled=None;self.aborted=False
        def fulfill(self,**kw):self.fulfilled=kw
        def abort(self,*args):self.aborted=True
        def continue_(self,*args):pytest.fail('No direct browser network')
    try:
        instance.open(PAGE,'https://example.com/a');handler=runtime.context.routes[0][1]
        good=Route('https://example.com/a');handler(good)
        assert good.fulfilled['body']==b'verified response' and len(calls)==1
        denied=Route('https://other.example/');handler(denied);assert denied.aborted and len(calls)==1
        post=Route('https://example.com/a','POST');handler(post);assert post.aborted and len(calls)==1
    finally:instance.close()


def test_driver_large_image_is_not_silently_truncated_or_exported(tmp_path,monkeypatch):
    instance,runtime,_=driver(tmp_path,monkeypatch)
    try:
        instance.open(PAGE,'https://example.com');runtime.context.pages[0].png=b'\x89PNG\r\n\x1a\n'+b'x'*(5*1024**2)
        with pytest.raises(ValueError):instance.screenshot(PAGE)
        with pytest.raises(PermissionError):instance.action(page_id=PAGE)
    finally:instance.close()


def test_fixed_capture_excludes_form_values_and_hidden_text():
    import json,os,shutil,subprocess
    from agentguard.agent.browser_driver import CAPTURE_SCRIPT
    binary=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:pytest.skip('Node is required for the fixed DOM extractor check.')
    harness=r'''
const vm=require('vm'),assert=require('assert');
const body={innerText:'Public text INITIAL_PASSWORD HIDDEN_TOKEN',parentElement:null};
function parent(secret,hidden=false){return {parentElement:body,closest(){return secret?{}:null},hidden};}
const texts=[{textContent:'Public text',parentElement:parent(false)},
 {textContent:'INITIAL_PASSWORD',parentElement:parent(true)},
 {textContent:'HIDDEN_TOKEN',parentElement:parent(false,true)}];let i=0;
const document={body,title:'Fixture',querySelectorAll(){return []},createTreeWalker(){return {nextNode(){return texts[i++]||null}}}};
const context={document,location:{href:'https://example.com'},TextEncoder,NodeFilter:{SHOW_TEXT:4},
 MutationObserver:class {observe(){} disconnect(){} takeRecords(){return []}},
 getComputedStyle(e){return {display:e.hidden?'none':'block',visibility:'visible'}}};
const result=vm.runInNewContext('('+SCRIPT+')()',context);
assert(result.summary.text.includes('Public text'));
assert(!result.summary.text.includes('INITIAL_PASSWORD'));
assert(!result.summary.text.includes('HIDDEN_TOKEN'));
'''
    result=subprocess.run([binary,'-'],input='const SCRIPT='+json.dumps(CAPTURE_SCRIPT)+';\n'+harness,
        text=True,encoding='utf-8',capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr

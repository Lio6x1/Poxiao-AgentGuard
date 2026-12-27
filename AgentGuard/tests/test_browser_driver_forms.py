"""Explicit form and attachment effects with inert APIs; not live-browser proof."""
import hashlib

import pytest

from tests.test_browser_driver import Handle, driver
from tests.test_browser_driver_actions import ActionElement, ActionPage
from tests.test_browser_worker import PAGE


class FormElement(ActionElement):
    def __init__(self, page, name):
        super().__init__(page); self.name = name; self.uploads = []
        self.original_form = Handle(); self.selected_file = Handle()

    def set_input_files(self, payload, **options):
        self.uploads.append((payload, options))
        if self.failure: raise self.failure

    def evaluate_handle(self, script):
        if 'files[0]' in script: return self.selected_file
        if 'e.form' in script: return self.original_form
        return self

    def evaluate(self, script, arg=None):
        if arg is None: return True
        if 'descriptor' not in arg:
            self.validations.append((script, arg))
            return self.page.form_valid
        return super().evaluate(script, arg)


class FormPage(ActionPage):
    def __init__(self):
        super().__init__(); self.form_valid = True; self.form_method = 'POST'
        self.form_encoding = 'application/x-www-form-urlencoded'
        self.form_action = 'https://example.com/send'; self.destination = self.form_action
        self.controls = [('INPUT', 'text', 'message'), ('TEXTAREA', 'textarea', 'details')]
        self.elements = [FormElement(self, 'submit')]
        self.elements.extend(FormElement(self, item[2]) for item in self.controls)

    def evaluate_handle(self, script):
        self.captures += 1
        definitions = [('BUTTON','submit','')] + self.controls
        nodes = [dict(ordinal=i, role='button' if i == 0 else 'input', name='Send' if i == 0 else '',
            tag=tag, secret=False, input_type=kind, disabled=False,
            destination=self.form_action if i == 0 else self.url, form_method=self.form_method,
            form_action=self.form_action, form_supported=True, form_encoding=self.form_encoding,
            field_name=name, form_ordinal=0) for i,(tag,kind,name) in enumerate(definitions)]
        return Handle(children=dict(summary=Handle(dict(url=self.url,title='Form',text='Public form',
            nodes=nodes,truncated=dict(text=False,nodes=False))),
            elements=Handle(children={str(i):e for i,e in enumerate(self.elements)}),basis=self.basis))


def form_driver(tmp_path, monkeypatch, *, file=False):
    instance, runtime, network = driver(tmp_path, monkeypatch)
    instance.scope['methods'].append('POST')
    page = FormPage()
    if file:
        page.controls.append(('INPUT','file','attachment'))
        page.elements.append(FormElement(page,'attachment'))
        page.form_encoding = 'multipart/form-data'
    runtime.context.new_page = lambda: page
    view = instance.open(PAGE, 'https://example.com/form')
    args = dict(page_id=PAGE, revision=view['revision'], node_id=view['nodes'][0]['node_id'],
        action='submit', values={'fields':[{'node_id':node['node_id'],'text':text}
            for node,text in zip(view['nodes'][1:3], ['Approved message','Exact details'])]}, approval_digest='a'*64)
    return instance, page, view, args


def attachment():
    body = b'verified artifact bytes'
    return dict(artifact_id='artifact-'+'1'*24,sha256=hashlib.sha256(body).hexdigest(),
        mime_type='text/plain',size=len(body),body=body)


def test_explicit_post_fields_fill_all_original_controls_then_click_submitter(tmp_path,monkeypatch):
    instance,page,view,args = form_driver(tmp_path,monkeypatch)
    try:
        assert all(node['form_id'] == view['nodes'][0]['form_id'] for node in view['nodes'])
        assert [n['field_name'] for n in view['nodes']] == ['', 'message', 'details']
        assert view['nodes'][0]['form_encoding'] == 'application/x-www-form-urlencoded'
        result = instance.action(**args)
        assert page.elements[1].calls == [('fill','Approved message',{'timeout':30000})]
        assert page.elements[2].calls == [('fill','Exact details',{'timeout':30000})]
        assert page.elements[0].calls == [('click',{'timeout':30000})]
        assert result['action_status'] == 'observed' and 'business_status' not in result
    finally: instance.close()


@pytest.mark.parametrize('change',['omitted','duplicate','wrong_form','stale'])
def test_submit_rejects_incomplete_or_rebound_original_fields(tmp_path,monkeypatch,change):
    instance,page,view,args = form_driver(tmp_path,monkeypatch)
    try:
        if change == 'omitted': args['values']['fields'].pop()
        elif change == 'duplicate': args['values']['fields'][1] = args['values']['fields'][0]
        elif change == 'wrong_form': page.form_valid = False
        else: page.elements[1].descriptor_changed = True
        with pytest.raises((ValueError,PermissionError)): instance.action(**args)
        assert all(not e.calls for e in page.elements)
    finally: instance.close()


def test_upload_uses_verified_native_buffer_then_original_same_form_submit(tmp_path,monkeypatch):
    instance,page,view,args = form_driver(tmp_path,monkeypatch,file=True)
    data = attachment()
    try:
        upload = args | dict(node_id=view['nodes'][-1]['node_id'], action='upload',values={'artifact_id':data['artifact_id']})
        receipt = instance.action(**upload, attachment=data)
        assert receipt['action_status'] == 'observed'
        assert page.elements[-1].uploads == [({'name':data['artifact_id'],'mimeType':'text/plain','buffer':data['body']},{'timeout':30000})]
        current = instance.snapshot(PAGE)
        args.update(revision=current['revision'],node_id=current['nodes'][0]['node_id'],
            values={'fields':[{'node_id':n['node_id'],'text':t} for n,t in zip(current['nodes'][1:3],['Approved message','Exact details'])],
                'uploads':[{'node_id':current['nodes'][-1]['node_id'],'artifact_id':data['artifact_id']}]})
        instance.action(**args)
        assert page.elements[0].calls == [('click',{'timeout':30000})]
    finally: instance.close()


@pytest.mark.parametrize('change',['id','digest','size','path','missing'])
def test_upload_refuses_changed_or_unverified_attachment_before_dispatch(tmp_path,monkeypatch,change):
    instance,page,view,args = form_driver(tmp_path,monkeypatch,file=True)
    data = attachment(); artifact_id = data['artifact_id']
    try:
        if change == 'id': data['artifact_id'] = 'artifact-'+'2'*24
        elif change == 'digest': data['sha256'] = '0'*64
        elif change == 'size': data['size'] += 1
        elif change == 'path': data['body'] = 'C:/host/secret.txt'
        else: data = None
        with pytest.raises((ValueError,PermissionError)):
            instance.action(**(args | dict(node_id=view['nodes'][-1]['node_id'],action='upload',values={'artifact_id':artifact_id})),attachment=data)
        assert not page.elements[-1].uploads
    finally: instance.close()


def test_submit_never_includes_file_without_explicit_confirmed_upload(tmp_path,monkeypatch):
    instance,page,view,args = form_driver(tmp_path,monkeypatch,file=True)
    try:
        with pytest.raises((ValueError,PermissionError)): instance.action(**args)
        assert all(not e.calls for e in page.elements)
    finally: instance.close()


@pytest.mark.parametrize('change',['artifact','native_identity'])
def test_submit_refuses_rebound_selected_file_after_new_snapshot(tmp_path,monkeypatch,change):
    instance,page,view,args = form_driver(tmp_path,monkeypatch,file=True)
    data=attachment()
    try:
        instance.action(**(args | dict(node_id=view['nodes'][-1]['node_id'],action='upload',values={'artifact_id':data['artifact_id']})),attachment=data)
        current=instance.snapshot(PAGE)
        args.update(revision=current['revision'],node_id=current['nodes'][0]['node_id'],
            values={'fields':[{'node_id':n['node_id'],'text':t} for n,t in zip(current['nodes'][1:3],['Approved message','Exact details'])],
                'uploads':[{'node_id':current['nodes'][-1]['node_id'],
                    'artifact_id':'artifact-'+'2'*24 if change=='artifact' else data['artifact_id']}]})
        if change=='native_identity': page.form_valid=False
        with pytest.raises((ValueError,PermissionError)): instance.action(**args)
        assert all(not e.calls for e in page.elements)
    finally: instance.close()


def test_active_post_passes_actual_bounded_body_and_content_type_to_host(tmp_path,monkeypatch):
    instance,page,view,args = form_driver(tmp_path,monkeypatch)
    body = b'message=Approved+message&details=Exact+details'; recorded=[]
    class Route:
        request = type('Request',(),dict(url='https://example.com/send',method='POST',
            resource_type='document',post_data_buffer=body,frame=type('Frame',(),{'page':page})(),
            header_value=lambda self,name:'application/x-www-form-urlencoded'))()
        def fulfill(self,**kw): self.fulfilled = kw
        def abort(self,*args): self.aborted = True
    route=Route()
    def click(**options):
        instance._route(route)
        page.elements[0].calls.append(('click',options))
    page.elements[0].click=click
    instance.network=lambda request:(recorded.append(request) or dict(url=request['url'],status=200,headers={},body=b'fixture receipt'))
    try:
        instance.action(**args)
        import base64
        assert len(recorded)==1 and base64.b64decode(recorded[0]['body_base64'])==body
        assert recorded[0]['request_version']==2 and recorded[0]['content_type']=='application/x-www-form-urlencoded'
        assert route.fulfilled['body']==b'fixture receipt'
        instance._route(Route())
        assert len(recorded)==1
    finally: instance.close()

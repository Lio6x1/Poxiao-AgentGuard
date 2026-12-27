"""Original-object action contracts; inert Playwright doubles, no browser proof."""
import pytest

from tests.test_browser_driver import Handle, Page, driver
from tests.test_browser_worker import PAGE


class ActionElement(Handle):
    def __init__(self, page):
        super().__init__(); self.page = page; self.calls = []; self.validations = []
        self.connected = True; self.visible = True; self.disabled = False
        self.secret = False; self.descriptor_changed = False; self.failure = None

    def evaluate(self, script, arg=None):
        self.validations.append((script, arg))
        assert arg['basis'] is self.page.basis
        return (self.connected and self.visible and not self.disabled and not self.secret
                and not self.descriptor_changed and not self.page.mutated
                and not self.page.new_document)

    def click(self, **options):
        self.calls.append(('click', options))
        if self.failure: raise self.failure

    def fill(self, value, **options):
        self.calls.append(('fill', value, options))
        if self.failure: raise self.failure


class ActionPage(Page):
    def __init__(self):
        super().__init__(); self.basis = Handle(); self.element = ActionElement(self)
        self.mutated = False; self.new_document = False; self.captures = 0
        self.tag = 'BUTTON'; self.input_type = 'button'; self.form_method = ''
        self.form_action = ''; self.destination = self.url
        self.form_supported = True

    def evaluate_handle(self, script):
        self.captures += 1
        node = dict(ordinal=0, role='button', name='Confirm', tag=self.tag,
                    secret=False, input_type=self.input_type, disabled=False,
                    destination=self.destination, form_method=self.form_method,
                    form_action=self.form_action, form_supported=self.form_supported)
        return Handle(children=dict(summary=Handle(dict(url=self.url, title='Fixture',
            text='Public text', nodes=[node], truncated=dict(text=False, nodes=False))),
            elements=Handle(children={'0':self.element}), basis=self.basis))


def prepared(tmp_path, monkeypatch, **metadata):
    instance, runtime, network = driver(tmp_path, monkeypatch)
    page = ActionPage()
    for name, value in metadata.items(): setattr(page, name, value)
    runtime.context.new_page = lambda: page
    view = instance.open(PAGE, 'https://example.com/a')
    args = dict(page_id=PAGE, revision=view['revision'], node_id=view['nodes'][0]['node_id'],
                action='click', values={}, approval_digest='a'*64)
    return instance, page, view, args


def test_click_uses_original_handle_and_returns_only_observed_receipt(tmp_path, monkeypatch):
    instance, page, view, args = prepared(tmp_path, monkeypatch)
    try:
        result = instance.action(**args)
        assert page.captures == 1 and page.element.validations
        assert page.element.calls == [('click', {'timeout':30000})]
        assert result == dict(page_id=PAGE, before_revision=view['revision'],
            node_id=args['node_id'], action='click', approval_digest='a'*64,
            action_status='observed', observed_at=result['observed_at'],
            network_complete=True, blocked_resources=0)
        assert type(result['observed_at']) is int
        with pytest.raises(PermissionError): instance.action(**args)
        assert len(page.element.calls) == 1
    finally: instance.close()


@pytest.mark.parametrize('change', ['mutated','new_document','connected','visible','disabled','secret','descriptor_changed'])
def test_stale_or_unsafe_original_object_is_never_retargeted(tmp_path, monkeypatch, change):
    instance, page, _, args = prepared(tmp_path, monkeypatch)
    try:
        target = page if change in ('mutated','new_document') else page.element
        setattr(target, change, change not in ('connected','visible'))
        with pytest.raises(PermissionError): instance.action(**args)
        assert not page.element.calls and page.captures == 1
    finally: instance.close()


def test_new_snapshot_revokes_old_node_even_if_page_text_is_unchanged(tmp_path, monkeypatch):
    instance, page, old, args = prepared(tmp_path, monkeypatch)
    try:
        current = instance.snapshot(PAGE)
        assert current['revision'] != old['revision']
        with pytest.raises(PermissionError): instance.action(**args)
        args.update(revision=current['revision'], node_id=current['nodes'][0]['node_id'])
        instance.action(**args)
        assert len(page.element.calls) == 1
    finally: instance.close()


def test_cross_page_and_wrong_node_are_denied_without_dispatch(tmp_path, monkeypatch):
    instance, page, _, args = prepared(tmp_path, monkeypatch)
    try:
        for override in ({'page_id':'page-'+'f'*24}, {'node_id':'node-'+'f'*24}, {'revision':'b'*64}):
            with pytest.raises(PermissionError): instance.action(**(args | override))
        assert not page.element.calls
    finally: instance.close()


def test_fill_uses_exact_confirmed_text_without_echoing_values(tmp_path, monkeypatch):
    instance, page, _, args = prepared(tmp_path, monkeypatch, tag='INPUT', input_type='text')
    try:
        text = 'Exact confirmed draft <literal>'
        result = instance.action(**(args | dict(action='fill', values={'text':text})))
        assert page.element.calls == [('fill', text, {'timeout':30000})]
        assert text not in str(result)
    finally: instance.close()


@pytest.mark.parametrize('kind', ['password','hidden','file'])
def test_secret_and_upload_controls_are_refused(tmp_path, monkeypatch, kind):
    instance, page, _, args = prepared(tmp_path, monkeypatch, tag='INPUT', input_type=kind)
    try:
        with pytest.raises(PermissionError): instance.action(**(args | dict(action='fill', values={'text':'never'})))
        assert not page.element.calls
    finally: instance.close()


def test_submit_clicks_only_original_visible_get_submitter(tmp_path, monkeypatch):
    instance, page, _, args = prepared(tmp_path, monkeypatch, input_type='submit',
        form_method='GET', form_action='https://example.com/search',
        destination='https://example.com/search?q=public')
    try:
        instance.action(**(args | {'action':'submit'}))
        assert page.element.calls == [('click', {'timeout':30000})]
    finally: instance.close()


def test_post_form_and_upload_remain_explicitly_unsupported(tmp_path, monkeypatch):
    instance, page, _, args = prepared(tmp_path, monkeypatch, input_type='submit',
        form_method='POST', form_action='https://example.com/post')
    try:
        with pytest.raises(PermissionError): instance.action(**(args | {'action':'submit'}))
        with pytest.raises(PermissionError): instance.action(**(args | dict(action='upload', values={'artifact_id':'artifact-'+'0'*24})))
        assert not page.element.calls
    finally: instance.close()


@pytest.mark.parametrize('action', ['click', 'submit'])
@pytest.mark.parametrize('metadata', [dict(form_method='POST'), dict(form_supported=False)])
def test_click_cannot_bypass_the_form_submission_guard(tmp_path, monkeypatch, action, metadata):
    instance, page, _, args = prepared(tmp_path, monkeypatch, input_type='submit',
        form_action='https://example.com/search', **({'form_method':'GET'} | metadata))
    try:
        with pytest.raises(PermissionError): instance.action(**(args | {'action':action}))
        assert not page.element.calls
    finally: instance.close()


def test_snapshot_projects_bounded_action_metadata_without_control_values(tmp_path, monkeypatch):
    instance, page, view, args = prepared(tmp_path, monkeypatch, input_type='submit',
        form_method='GET', form_action='https://example.com/search')
    try:
        node = view['nodes'][0]
        assert node['input_type'] == 'submit' and node['disabled'] is False
        assert node['form_method'] == 'GET' and node['form_supported'] is True
        assert node['form_action'] == 'https://example.com/search'
        assert 'value' not in node and 'ordinal' not in node
    finally: instance.close()


def test_unknown_native_outcome_consumes_revision_and_is_never_replayed(tmp_path, monkeypatch):
    instance, page, _, args = prepared(tmp_path, monkeypatch)
    try:
        page.element.failure = TimeoutError('native outcome unknown')
        with pytest.raises(TimeoutError): instance.action(**args)
        with pytest.raises(PermissionError): instance.action(**args)
        assert len(page.element.calls) == 1
    finally: instance.close()

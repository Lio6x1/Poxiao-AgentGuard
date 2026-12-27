"""Private login driver contracts with a synthetic same-origin browser fixture."""
import base64
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest


ORIGIN = 'https://signin.example.test'
PAGE = 'private-page-' + 'a'*24
LOGIN, ACTION, ACCOUNT = (ORIGIN+path for path in ('/login', '/submit', '/account'))


class Element:
    def __init__(self):
        self.value = None

    def as_element(self):
        return self

    def fill(self, value, **_):
        self.value = value

    def dispose(self):
        pass


class FakeForm:
    def __init__(self, page):
        self.page = page
        self.controls = [Element(), Element(), Element()]
        self.summary = dict(action=ACTION, method='post', encoding='application/x-www-form-urlencoded',
                            target='', fields=[
            dict(index=0, name='account', kind='text', label='Account', eligible=True, value=None),
            dict(index=1, name='passcode', kind='password', label='Passcode', eligible=True, value=None),
            dict(index=2, name='csrf', kind='hidden', label='', eligible=True, value='private-form-token'),
        ])

    def evaluate(self, expression):
        if 'requestSubmit' in expression:
            account, password, _ = self.controls
            data = urlencode({'account': account.value, 'passcode': password.value,
                              'csrf': self.summary['fields'][2]['value']}).encode('utf-8')
            self.page.request(self.summary['action'], 'POST', data)
        else:
            return self.summary

    def evaluate_handle(self, _expression, index):
        return self.controls[index]

    def dispose(self):
        pass


class FakeRoute:
    def __init__(self, request):
        self.request = request
        self.result = None
        self.blocked = False

    def fulfill(self, **result):
        self.result = result

    def abort(self, *_):
        self.blocked = True


class FakePage:
    def __init__(self, context):
        self.context = context
        self.url = 'about:blank'
        self.form = FakeForm(self)
        self.observations = []

    def request(self, target, method='GET', body=b'', *, resource_type='document'):
        request = SimpleNamespace(url=target, method=method, resource_type=resource_type,
                                  post_data_buffer=body, frame=SimpleNamespace(page=self))
        request.header_value = lambda _: 'application/x-www-form-urlencoded'
        route = FakeRoute(request)
        self.context.route_handler(route)
        self.observations.append((target, method, route))
        if not route.blocked:
            self.url = target
        return route

    def goto(self, url, **_):
        route = self.request(url)
        if route.blocked:
            raise RuntimeError('fixture request blocked')

    def locator(self, _selector):
        forms = [self.form] if self.url == LOGIN else []
        return SimpleNamespace(count=lambda:len(forms), element_handles=lambda:forms)

    def evaluate(self, _expression):
        return dict(title='Private fixture', document_text=
                    'Order total 42 for synthetic-user / synthetic-password / private-form-token' if self.url == ACCOUNT
                    else 'Please sign in / private-form-token')

    @contextmanager
    def expect_navigation(self, **_):
        yield


class FakeContext:
    def __init__(self):
        self.page = FakePage(self)
        self.closed = False

    def route(self, _rule, handler):
        self.route_handler = handler

    def route_web_socket(self, _rule, handler):
        self.web_socket_handler = handler

    def new_page(self):
        return self.page

    def close(self):
        self.closed = True


class FakeBrowser:
    def __init__(self):
        self.context = FakeContext()

    def new_context(self, **options):
        self.options = options
        return self.context


def fixture_driver(*, redirect='/account', redirect_status=303):
    from agentguard.agent.browser_login_driver import BrowserLoginDriver
    browser = FakeBrowser()
    requests = []

    def network(request):
        requests.append(request)
        if request['method'] == 'POST':
            return dict(url=ACTION, status=redirect_status, headers={'location': redirect}, body=b'')
        return dict(url=request['url'], status=200, headers={'content-type': 'text/html'}, body=b'fixture')

    return BrowserLoginDriver(browser, network, origin=ORIGIN, page_id=PAGE), browser, requests


def values(view):
    return [{'id':field['id'], 'text':{
        'username':'synthetic-user', 'password':'synthetic-password'}[field['kind']]}
        for field in view['form']['fields']]


@pytest.mark.parametrize('redirect_status', [302,303])
def test_private_form_posts_native_fields_then_intercepts_a_new_same_origin_get(redirect_status):
    driver, browser, requests = fixture_driver(redirect_status=redirect_status)
    try:
        view = driver.open(LOGIN)
        assert browser.options['java_script_enabled'] is False
        assert browser.options['service_workers'] == 'block' and not browser.options['accept_downloads']
        assert set(view) == {'revision', 'title', 'document_text', 'form'} and view['form']['action_url'] == ACTION
        assert {field['kind'] for field in view['form']['fields']} == {'username', 'password'}
        assert 'private-form-token' not in str(view)
        result = driver.submit(view['form']['id'], view['revision'], values(view))
        assert result['form'] is None and result['document_text'].startswith('Order total 42')
        assert 'synthetic-password' not in str(result) and 'synthetic-user' not in str(result)
        assert 'private-form-token' not in str(result)
        assert [(row['method'],row['url'],row['resource_type']) for row in requests] == [
            ('GET',LOGIN,'document'), ('POST',ACTION,'document'), ('GET',ACCOUNT,'document')]
        assert base64.b64decode(requests[1]['body_base64']) == (
            b'account=synthetic-user&passcode=synthetic-password&csrf=private-form-token')
        assert requests[1]['request_version'] == 2
        assert requests[1]['content_type'] == 'application/x-www-form-urlencoded'
        assert browser.context.page.observations[1][2].result['status'] == 200
        with pytest.raises(PermissionError):
            driver.submit(view['form']['id'], view['revision'], values(view))
    finally:
        driver.close()
    assert browser.context.closed


def test_changed_form_or_non_document_never_reaches_private_exchange():
    driver, browser, requests = fixture_driver()
    try:
        view = driver.open(LOGIN)
        assert browser.context.page.request(ACTION, resource_type='script').blocked
        form = browser.context.page.form
        form.summary['fields'][2]['value'] = 'changed'
        with pytest.raises(PermissionError):
            driver.submit(view['form']['id'], view['revision'], values(view))
        assert len(requests) == 1 and all(item.value is None for item in form.controls)
    finally:
        driver.close()


def test_over_budget_native_encoding_never_reaches_private_exchange():
    driver, browser, requests = fixture_driver()
    try:
        view = driver.open(LOGIN)
        actual_request = browser.context.page.request

        def oversized_request(target, method='GET', body=b'', **options):
            return actual_request(target, method, b'x'*8193 if method=='POST' else body, **options)

        browser.context.page.request = oversized_request
        with pytest.raises(PermissionError):
            driver.submit(view['form']['id'], view['revision'], values(view))
        assert [request['method'] for request in requests] == ['GET']
    finally:
        driver.close()


@pytest.mark.parametrize('redirect', ['https://other.example.test/', '/account?session=fixture', '/account#state'])
def test_bad_redirect_is_never_followed_or_exposed(redirect):
    driver, browser, requests = fixture_driver(redirect=redirect)
    try:
        view = driver.open(LOGIN)
        with pytest.raises((PermissionError, RuntimeError)):
            driver.submit(view['form']['id'], view['revision'], values(view))
        assert [row['url'] for row in requests] == [LOGIN, ACTION]
    finally:
        driver.close()

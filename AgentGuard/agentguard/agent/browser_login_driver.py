"""Owner-only native form navigation in a disposable Chromium context."""
from __future__ import annotations

import base64
import copy
import re
import secrets
from urllib.parse import quote, quote_plus, urljoin

from agentguard.tools.public_https import MAX_BYTES, public_url
from .browser_protocol import exact_origin


_CONTENT_TYPE = 'application/x-www-form-urlencoded'
_MAX_FORM_BYTES = 8 * 1024
_NAVIGATION_TIMEOUT_MS = 15000

_FORM_ELEMENTS = """Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements').get.call(form)"""
_FORM_SNAPSHOT = """
(form) => {
  if (!form.isConnected) return null;
  const controls = FORM_ELEMENTS;
  if (controls.length > 12) return null;
  const fields = [];
  for (let index = 0; index < controls.length; ++index) {
    const element = controls[index];
    if (element.matches(':disabled')) continue;
    const kind = element instanceof HTMLInputElement ? element.type
      : element instanceof HTMLButtonElement && element.type === 'submit' ? 'submit' : '';
    if (kind === 'submit') {
      if (['formaction', 'formmethod', 'formenctype', 'formtarget'].some(name => element.hasAttribute(name))) return null;
      continue;
    }
    const label = Array.from(element.labels || [], node => node.innerText).join(' ').slice(0, 120);
    fields.push({index, kind, label, name: element.getAttribute('name') || '',
      eligible: kind === 'hidden' || (!element.readOnly && element.getClientRects().length > 0
        && getComputedStyle(element).visibility === 'visible'),
      value: kind === 'hidden' ? element.value : null});
  }
  return {action: new URL(form.getAttribute('action') || location.href, document.baseURI).href,
    method: (form.getAttribute('method') || 'get').toLowerCase(),
    encoding: (form.getAttribute('enctype') || 'application/x-www-form-urlencoded').toLowerCase(),
    target: form.getAttribute('target') || '', fields};
}
""".replace('FORM_ELEMENTS', _FORM_ELEMENTS)
_FORM_CONTROL = "(form, index) => FORM_ELEMENTS[index]".replace('FORM_ELEMENTS', _FORM_ELEMENTS)
_FORM_SUBMIT = "(form) => HTMLFormElement.prototype.requestSubmit.call(form)"

_DOCUMENT_TEXT = """
() => {
  const lines = [];
  let size = 0;
  if (document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let i = 0; i < 4096 && size < 16384; ++i) {
      const node = walker.nextNode();
      if (!node) break;
      const parent = node.parentElement;
      if (!parent || parent.closest('input,textarea,select,button,script,style,noscript,template,[hidden]')
          || !parent.getClientRects().length || getComputedStyle(parent).visibility !== 'visible') continue;
      const value = node.nodeValue.trim().slice(0, 16384 - size);
      if (value) { lines.push(value); size += value.length + 1; }
    }
  }
  return {title: document.title.slice(0, 1024), document_text: lines.join('\\n')};
}
"""


def _text(value, limit, *, lines=False):
    if type(value) is not str:
        raise ValueError('Private browser text observation is invalid.')
    allowed_controls = '\t\r\n' if lines else ''
    value = ''.join(c for c in value if (ord(c) >= 32 and ord(c) != 127) or c in allowed_controls)
    return value.encode('utf-8', errors='replace')[:limit].decode('utf-8', errors='ignore')


class BrowserLoginDriver:
    def __init__(self, browser, network, *, origin, page_id):
        self._origin = exact_origin(origin)
        if not callable(network) or type(page_id) is not str or re.fullmatch(r'(?:private-)?page-[0-9a-f]{24}', page_id) is None:
            raise ValueError('Original private browser network callback and page required.')
        self._network = network
        self._page_id = page_id
        self._form = self._revision = None
        self._expected = self._redirect = None
        self._opened = self._closed = self._failed = False
        self._context = browser.new_context(java_script_enabled=False, service_workers='block',
                                            accept_downloads=False, permissions=[])
        try:
            self._context.route('**/*', self._route)
            self._context.route_web_socket('**/*', lambda socket: socket.close())
            self._page = self._context.new_page()
        except Exception:
            self.close()
            raise RuntimeError('Private browser could not open its isolated context.') from None

    def _url(self, value):
        checked, host = public_url(value)
        if checked != value or 'https://'+host != self._origin or '?' in value:
            raise PermissionError('Private login requires its exact HTTPS origin and a query-free URL.')
        return checked

    def _route(self, route):
        request = route.request
        try:
            owned = (request.resource_type == 'document' and self._expected == (request.method, request.url)
                     and request.frame.page is self._page)
        except Exception:
            owned = False
        if not owned:
            route.abort('blockedbyclient')
            return
        method, url = self._expected
        self._expected = None
        try:
            body = request.post_data_buffer or b''
            if type(body) is not bytes or len(body) > _MAX_FORM_BYTES or method == 'GET' and body:
                raise ValueError('Invalid bounded native form body.')
            payload = dict(page_id=self._page_id, url=url, method=method, resource_type='document',
                           body_base64=base64.b64encode(body).decode('ascii'))
            if method == 'POST':
                if not body or request.header_value('content-type') != _CONTENT_TYPE:
                    raise ValueError('Original URL-encoded form body required.')
                payload.update(request_version=2, content_type=_CONTENT_TYPE)
            reply = self._network(payload)
            status, headers, body = reply['status'], reply['headers'], reply['body']
            if (reply['url'] != url or type(status) is not int or not 200 <= status <= 599
                    or type(body) is not bytes or len(body) > MAX_BYTES or type(headers) is not dict):
                raise ValueError('Bounded private login response required.')
            if 300 <= status < 400:
                location = headers.get('location')
                if (method != 'POST' or status not in (302, 303) or type(location) is not str or not location
                        or len(location) > 4096 or '\\' in location or any(ord(c) < 33 or ord(c) == 127 for c in location)):
                    raise PermissionError('Private login redirect was not admitted.')
                self._redirect = self._url(urljoin(url, location))
                # Make the follow-up an independent, intercepted GET. Do not
                # hand a browser-native redirect chain a chance to bypass routing.
                route.fulfill(status=200, headers={'content-type':'text/plain'}, body=b'')
            else:
                mime = headers.get('content-type', 'text/plain')
                if (type(mime) is not str or len(mime) > 256 or any(ord(c) < 32 or ord(c) > 126 for c in mime)):
                    raise ValueError('Invalid private response content type.')
                route.fulfill(status=status, headers={'content-type':mime}, body=body)
        except Exception:
            self._failed = True
            route.abort('blockedbyclient')

    def _navigate(self, url):
        self._expected = ('GET', url)
        try:
            self._page.goto(url, wait_until='domcontentloaded', timeout=_NAVIGATION_TIMEOUT_MS)
        except Exception:
            raise RuntimeError('Private browser navigation failed.') from None
        if self._failed or self._expected is not None or self._page.url != url:
            raise PermissionError('The original private navigation was not observed.')

    def _inspect_form(self):
        forms = self._page.locator('form')
        if forms.count() != 1:
            return None
        handle, = forms.element_handles()
        saved = False
        try:
            form = handle.evaluate(_FORM_SNAPSHOT)
            if (not form or form['method'] != 'post' or form['encoding'] != _CONTENT_TYPE
                    or form['target'] not in ('', '_self')):
                return None
            try:
                action = self._url(form['action'])
            except (PermissionError, ValueError):
                return None
            public_fields = []
            native = {}
            seen_names = set()
            kinds = []
            for field in form['fields']:
                kind, name = field['kind'], field['name']
                if (not field['eligible'] or not name or len(name.encode('utf-8')) > 128
                        or name in seen_names or any(ord(c) < 32 or ord(c) == 127 for c in name)):
                    return None
                seen_names.add(name)
                if kind == 'hidden':
                    if len(field['value'].encode('utf-8')) > 1024 or len(seen_names) > 3:
                        return None
                    continue
                if kind not in ('text', 'email', 'password'):
                    return None
                role = 'password' if kind == 'password' else 'username'
                identifier = 'field-'+secrets.token_hex(12)
                public_fields.append(dict(id=identifier, label=_text(field['label'], 256)
                                          or ('密码' if role == 'password' else '账号'), kind=role))
                native[identifier] = field['index']
                kinds.append(role)
            if sorted(kinds) != ['password', 'username'] or len(seen_names) > 3:
                return None
            descriptor = dict(id='form-'+secrets.token_hex(12), action_url=action, fields=public_fields)
            self._form = handle, copy.deepcopy(form), native, descriptor
            saved = True
            return copy.deepcopy(descriptor)
        finally:
            if not saved:
                handle.dispose()

    def _view(self, form, *, credentials=()):
        original = self._page.evaluate(_DOCUMENT_TEXT)
        visible = {key: original[key] for key in ('title', 'document_text')}
        omitted = sorted({item for value in credentials if value
                          for item in (value, quote(value, safe=''), quote_plus(value))},
                         key=len, reverse=True)
        for key, value in visible.items():
            for credential in omitted:
                value = value.replace(credential, '[已隐藏]')
            visible[key] = _text(value, 1024 if key == 'title' else 16*1024, lines=key == 'document_text')
        self._revision = secrets.token_hex(32)
        return dict(revision=self._revision, **visible, form=form)

    @staticmethod
    def _hidden_values(observation):
        return tuple(field['value'] for field in observation['fields'] if field['kind'] == 'hidden')

    def open(self, url):
        if self._closed or self._opened:
            raise PermissionError('The private login page is single use.')
        checked = self._url(url)
        self._opened = True
        try:
            self._navigate(checked)
            form = self._inspect_form()
            hidden = self._hidden_values(self._form[1]) if self._form is not None else ()
            return self._view(form, credentials=hidden)
        except Exception:
            self.close()
            raise RuntimeError('Private browser could not open the approved login page.') from None

    def submit(self, form_id, revision, values):
        if self._closed or self._form is None or revision != self._revision:
            raise PermissionError('The original private login form is unavailable.')
        handle, original, native, descriptor = self._form
        if (form_id != descriptor['id'] or type(values) is not list or len(values) != 2
                or any(type(row) is not dict or set(row) != {'id','text'} or type(row['id']) is not str
                       or type(row['text']) is not str or not row['text'] or len(row['text'].encode('utf-8')) > 1024
                       or any(ord(char) < 32 or ord(char) == 127 for char in row['text']) for row in values)
                or {row['id'] for row in values} != set(native)):
            raise PermissionError('Two original private login fields are required.')
        self._form = None
        action = descriptor['action_url']
        try:
            if handle.evaluate(_FORM_SNAPSHOT) != original:
                raise PermissionError('The original private login form changed.')
            for row in values:
                control = handle.evaluate_handle(_FORM_CONTROL, native[row['id']])
                try:
                    element = control.as_element()
                    if element is None:
                        raise PermissionError('Original private login control disappeared.')
                    element.fill(row['text'], timeout=_NAVIGATION_TIMEOUT_MS)
                finally:
                    control.dispose()
            if handle.evaluate(_FORM_SNAPSHOT) != original:
                raise PermissionError('The original private login form changed.')
            self._expected = ('POST', action)
            with self._page.expect_navigation(url=action, wait_until='domcontentloaded', timeout=_NAVIGATION_TIMEOUT_MS):
                handle.evaluate(_FORM_SUBMIT)
            if self._failed or self._expected is not None or self._page.url != action:
                raise PermissionError('The original private form submission was not observed.')
            if self._redirect is not None:
                self._navigate(self._redirect)
            credentials = tuple(row['text'] for row in values) + self._hidden_values(original)
            return self._view(None, credentials=credentials)
        except Exception:
            self.close()
            raise PermissionError('Private login was not confirmed.') from None
        finally:
            handle.dispose()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._expected = self._redirect = None
        try:
            if self._form is not None:
                self._form[0].dispose()
        finally:
            self._form = None
            self._context.close()

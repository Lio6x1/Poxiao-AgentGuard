"""Private, optional Playwright adapter inside the isolated worker.

Only the host gateway supplies HTTP bytes. This adapter's observations do not
prove container isolation, grant network scope, or establish business success.
"""
from __future__ import annotations
import base64
import hashlib
import importlib.metadata
import json
import os
import re
from pathlib import Path
import secrets
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit

from .browser_protocol import validate_request
from agentguard.tools.browser import PLAYWRIGHT_VERSION, CHROMIUM_REVISION
from agentguard.tools.web import _host

PROFILE_BASE = Path('/tmp/agentguard-browser')
MAX_IMAGE_BYTES = 5 * 1024 * 1024
MASK_SELECTOR = 'input, textarea, select, [contenteditable], [type="password"]'

# Fixed worker code, never supplied by a model or by page content. Element
# handles are retained privately; the public snapshot contains opaque IDs only.
FORM_HELPERS = r"""
  const textTypes = ['text','search','email','url','tel','number','textarea'];
  const visible = e => {
    const r = e.getBoundingClientRect();
    if (!e.isConnected || !r.width || !r.height) return false;
    for (let p = e, n = 0; p; p = p.parentElement) {
      const s = getComputedStyle(p);
      if (++n > 64 || p.hidden || p.getAttribute('aria-hidden') === 'true' ||
          s.display === 'none' || s.visibility === 'hidden') return false;
    }
    return true;
  };
  const enabled = e => !e.disabled && !e.matches(':disabled');
  const dataControls = f => Array.from(f.elements).filter(c => enabled(c) && c.name &&
    !['button','submit','reset'].includes(String(c.type).toLowerCase()));
  const formInfo = e => {
    const f = e.form;
    if (!f) return {method:'',action:'',encoding:'',supported:true};
    const method = String(e.hasAttribute('formmethod') ? e.formMethod : f.method || 'get').toUpperCase();
    const action = String(e.hasAttribute('formaction') ? e.formAction : f.action || location.href);
    const encoding = String(e.hasAttribute('formenctype') ? e.formEnctype : f.enctype || 'application/x-www-form-urlencoded').toLowerCase();
    const target = String(e.hasAttribute('formtarget') ? e.formTarget : f.target || '');
    const controls = dataControls(f), names = new Set(); let files = 0;
    const supported = ['GET','POST'].includes(method) &&
      ['application/x-www-form-urlencoded','text/plain','multipart/form-data'].includes(encoding) &&
      ['', '_self'].includes(target) && !(e.name && ['submit','image'].includes(e.type)) &&
      String(e.type).toLowerCase() !== 'image' && controls.length <= 200 && controls.every(c => {
        if (!visible(c) || names.has(c.name) || new TextEncoder().encode(c.name).length > 256) return false;
        names.add(c.name);
        const type = String(c.type).toLowerCase();
        if (c.tagName === 'INPUT' && type === 'file') { files++; return method === 'POST' && encoding === 'multipart/form-data'; }
        return (c.tagName === 'INPUT' || c.tagName === 'TEXTAREA') && textTypes.includes(type);
      }) && files <= 1;
    return {method,action,encoding,supported};
  };
"""

CAPTURE_SCRIPT = r"""() => {
  /* FORM_HELPERS */
  const basis = {document, root:document.documentElement, dirty:false, forms:[]};
  basis.observer = new MutationObserver(() => { basis.dirty = true; });
  basis.observer.observe(document, {subtree:true,childList:true,attributes:true,characterData:true});
  const bounded = (s, n) => {
    s = String(s || ''); const encoder = new TextEncoder();
    if (encoder.encode(s).length <= n) return s;
    let result = '', size = 0;
    for (const c of s) { const count = encoder.encode(c).length;
      if (size + count > n) break; result += c; size += count; }
    return result;
  };
  let text = '', textSize = 0, textTruncated = false, visited = 0;
  if (document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let current;
    while ((current = walker.nextNode())) {
      if (++visited > 20000) { textTruncated = true; break; }
      const parent = current.parentElement;
      if (!parent || parent.closest('input,textarea,select,[contenteditable],script,style,noscript,template,[hidden],[aria-hidden="true"]')) continue;
      let visible = true, depth = 0;
      for (let e = parent; e; e = e.parentElement) {
        const style = getComputedStyle(e);
        if (++depth > 64 || style.display === 'none' || style.visibility === 'hidden') { visible = false; break; }
      }
      if (!visible) continue;
      const raw = String(current.textContent || '').replace(/\s+/g, ' ').trim();
      if (!raw) continue;
      const remaining = 32768 - textSize, original = (text ? '\n' : '') + raw;
      const part = bounded(original, remaining);
      text += part; textSize += new TextEncoder().encode(part).length;
      if (part !== original) {
        textTruncated = true; break;
      }
    }
  }
  const elements = [], nodes = [];
  const candidates = document.querySelectorAll(
    'a[href],button,input:not([type="hidden"]),textarea,select,[role="button"],[role="link"],[contenteditable="true"]');
  for (let i = 0; i < Math.min(candidates.length, 5000); i++) {
    const e = candidates[i], rect = e.getBoundingClientRect();
    const style = getComputedStyle(e);
    if (!visible(e)) continue;
    if (nodes.length === 200) break;
    const control = ['INPUT','TEXTAREA','SELECT'].includes(e.tagName) || e.isContentEditable;
    const input_type = bounded(e.type || '', 32).toLowerCase();
    if (input_type === 'password' || input_type === 'hidden') continue;
    const secret = input_type === 'password' || input_type === 'hidden';
    const role = bounded(e.getAttribute('role') || (e.tagName === 'A' ? 'link' : e.tagName.toLowerCase()), 64);
    const form = e.form, submitter = form && (input_type === 'submit' || input_type === 'image');
    const info = formInfo(e);
    if (form && !basis.forms.includes(form)) basis.forms.push(form);
    nodes.push({ordinal: elements.length, tag:e.tagName, role, secret,
      name: control ? '' : bounded(e.getAttribute('aria-label') || e.innerText || '', 512),
      input_type, disabled:!!(e.disabled || e.matches(':disabled') || e.getAttribute('aria-disabled') === 'true'),
      destination:bounded(submitter ? info.action : (e.href || location.href),4096),
      form_method:info.method, form_action:bounded(info.action,4096), form_supported:info.supported,
      form_encoding:info.encoding,field_name:bounded(e.name || '',256),
      form_ordinal:form ? basis.forms.indexOf(form) : -1});
    elements.push(e);
  }
  return {summary:{url:location.href,title:bounded(document.title,1024),text,nodes,
    truncated:{text:textTruncated,nodes:candidates.length > nodes.length}},elements,basis};
}""".replace('/* FORM_HELPERS */', FORM_HELPERS)

# Only this fixed function can validate an original element. No caller supplies
# selectors or executable text. The mutation record queue is checked as well as
# the observer callback so changes cannot hide until the next JS microtask.
VALIDATE_ELEMENT_SCRIPT = r"""(e, arg) => {
  /* FORM_HELPERS */
  const b = arg.basis, expected = arg.descriptor;
  if (b.observer.takeRecords().length) b.dirty = true;
  if (b.document !== document || b.root !== document.documentElement || b.dirty ||
      e.ownerDocument !== document || !e.isConnected) return false;
  for (let p = e, depth = 0; p; p = p.parentElement) {
    const s = getComputedStyle(p);
    if (++depth > 64 || p.hidden || p.getAttribute('aria-hidden') === 'true' ||
        s.display === 'none' || s.visibility === 'hidden') return false;
  }
  const rect = e.getBoundingClientRect();
  if (!rect.width || !rect.height || e.disabled || e.matches(':disabled') || e.getAttribute('aria-disabled') === 'true') return false;
  const type = String(e.type || '').toLowerCase(), form = e.form;
  const control = ['INPUT','TEXTAREA','SELECT'].includes(e.tagName) || e.isContentEditable;
  if (type === 'password' || type === 'hidden') return false;
  const info = formInfo(e);
  if ((arg.form_index < 0 && form) || (arg.form_index >= 0 && form !== b.forms[arg.form_index])) return false;
  const actual = {tag:e.tagName,
    role:e.getAttribute('role') || (e.tagName === 'A' ? 'link' : e.tagName.toLowerCase()),
    name:control ? '' : (e.getAttribute('aria-label') || e.innerText || ''),
    secret:false,input_type:type,disabled:false,
    destination:form && ['submit','image'].includes(type) ? info.action : (e.href || location.href),
    form_method:info.method,form_action:info.action,form_supported:info.supported,
    form_encoding:info.encoding,field_name:e.name || ''};
  return Object.keys(expected).every(key => actual[key] === expected[key]);
}""".replace('/* FORM_HELPERS */', FORM_HELPERS)

VALIDATE_FORM_SCRIPT = r"""(e, arg) => {
  /* FORM_HELPERS */
  const b = arg.basis;
  if (b.observer.takeRecords().length) b.dirty = true;
  if (b.document !== document || b.root !== document.documentElement || b.dirty ||
      !visible(e) || !enabled(e) || !e.form || !formInfo(e).supported) return false;
  const controls = dataControls(e.form), supplied = [...arg.fields, ...arg.uploads];
  if (controls.length !== supplied.length ||
      !controls.every(c => supplied.some(item => item.element === c))) return false;
  if (!supplied.every(item => item.element.ownerDocument === document &&
      item.element.form === e.form && visible(item.element) && enabled(item.element))) return false;
  return arg.uploads.every(item => item.element === item.original &&
    item.form === e.form && item.element.files.length === 1 && item.element.files[0] === item.file);
}""".replace('/* FORM_HELPERS */', FORM_HELPERS)


def _runtime():
    if os.name != 'posix' or os.getuid() != 10001:
        raise PermissionError('Browser driver requires its isolated non-root worker.')
    if importlib.metadata.version('playwright') != PLAYWRIGHT_VERSION:
        raise ModuleNotFoundError('Matching Playwright package is required.')
    from playwright.sync_api import sync_playwright
    runtime = sync_playwright().start()
    # The installed package selects its bundled browser. No arbitrary executable
    # or remote CDP connection is accepted from a caller.
    executable = Path(runtime.chromium.executable_path)
    if not any(part.endswith('-' + CHROMIUM_REVISION) for part in executable.parts):
        runtime.stop()
        raise PermissionError('Browser revision does not match the worker contract.')
    return runtime


class PlaywrightDriver:
    def __init__(self, scope, network):
        validate_request(dict(operation='hello', arguments=scope))
        self.scope = dict(scope); self.network = network
        self._pages = {}; self._handles = {}; self._views = {}; self._bases = {}; self._node_forms = {}
        self._uploads = {}; self._active_action = None; self._closed = False
        self._blocked_requests = {}
        self._gaps = 0; self._manager = None; self._context = None; self._profile = None
        try:
            PROFILE_BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
            if PROFILE_BASE.is_symlink():
                raise PermissionError('Private profile root must not be a symlink.')
            self._profile = tempfile.TemporaryDirectory(prefix='profile-', dir=PROFILE_BASE)
            os.chmod(self._profile.name, 0o700)
            self._manager = _runtime()
            self._context = self._manager.chromium.launch_persistent_context(
                self._profile.name, headless=True, chromium_sandbox=True,
                service_workers='block', accept_downloads=False,
                ignore_https_errors=False, permissions=[], viewport=dict(width=1280, height=720),
                args=['--disable-quic', '--disable-background-networking',
                      '--disable-component-update', '--disable-sync', '--disable-default-apps',
                      '--no-first-run', '--disable-dev-shm-usage'])
            self._context.set_default_timeout(30000)
            self._context.set_default_navigation_timeout(30000)
            self._context.route('**/*', self._route)
            self._context.route_web_socket('**/*', lambda socket: socket.close())
            for page in list(self._context.pages): page.close()
            self.info = dict(playwright_version=PLAYWRIGHT_VERSION,
                chromium_revision=CHROMIUM_REVISION, browser_version=self._context.browser.version,
                sandbox_requested=True)
        except Exception:
            self.close()
            raise

    def _page(self, page_id):
        if self._closed or page_id not in self._pages:
            raise PermissionError('Page is not owned by this browser worker.')
        return self._pages[page_id]

    def _allowed(self, url, method):
        validate_request(dict(operation='open', arguments=dict(page_id='page-'+'0'*24, url=url)))
        return method in self.scope['methods'] and 'https://' + _host(urlsplit(url).hostname or '') in self.scope['origins']

    def _route(self, route):
        try:
            request = route.request
            page_id = next((key for key, page in self._pages.items() if request.frame.page is page), None)
            body = request.post_data_buffer or b''
            content_type = (request.header_value('content-type') or '') if request.method == 'POST' else ''
            multipart = content_type.lower().startswith('multipart/form-data;')
            if (page_id is None or not self._allowed(request.url, request.method)
                    or request.method == 'POST' and self._active_action != page_id
                    or request.method != 'POST' and body
                    or type(body) is not bytes or len(body) > MAX_IMAGE_BYTES + (65536 if multipart else 0)
                    or type(content_type) is not str or len(content_type) > 512
                    or any(ord(c) < 32 or ord(c) == 127 for c in content_type)):
                raise PermissionError('Request is outside the original action scope.')
            payload = dict(page_id=page_id, url=request.url, method=request.method,
                resource_type=request.resource_type, body_base64=base64.b64encode(body).decode('ascii'))
            if request.method == 'POST': payload.update(request_version=2, content_type=content_type)
            response = self.network(payload)
            if (type(response) is not dict or response.get('url') != request.url
                    or type(response.get('status')) is not int or not 200 <= response['status'] <= 599
                    or type(response.get('body')) is not bytes or len(response['body']) > MAX_IMAGE_BYTES
                    or type(response.get('headers')) is not dict):
                raise ValueError('Host network response is incomplete.')
            if response['headers'].get('x-agentguard-policy-blocked') == '1':
                if response['status'] != 599 or response['body'] != b'':
                    raise ValueError('Malformed trusted policy response.')
                self._gaps += 1
                identifier = response['headers'].get('x-agentguard-policy-request-id')
                if type(identifier) is str and re.fullmatch(r'net-[0-9a-f]{24}',identifier):
                    blocked = self._blocked_requests.setdefault(page_id,[])
                    if len(blocked) < 128:
                        parts = urlsplit(request.url)
                        # Full URL remains in the original host receipt. Query
                        # values may contain undisclosed page state or tokens.
                        blocked.append(dict(request_id=identifier,
                            url=urlunsplit((parts.scheme,parts.netloc,parts.path,'','')),
                            method=request.method))
                route.abort('blockedbyclient')
                return
            route.fulfill(status=response['status'], headers=response['headers'], body=response['body'])
        except Exception:
            self._gaps += 1
            route.abort('blockedbyclient')

    def open(self, page_id, url):
        validate_request(dict(operation='open', arguments=dict(page_id=page_id, url=url)))
        if self._closed or not self._allowed(url, 'GET') or page_id not in self._pages and len(self._pages) >= 3:
            raise PermissionError('Page is outside the original scope.')
        if page_id not in self._pages: self._pages[page_id] = self._context.new_page()
        self._pages[page_id].goto(url, wait_until='domcontentloaded', timeout=30000)
        return self.snapshot(page_id)

    def _dispose_handles(self, page_id):
        for handle in self._handles.pop(page_id, {}).values(): handle.dispose()
        self._node_forms.pop(page_id, None)
        basis = self._bases.pop(page_id, None)
        if basis is not None:
            try:
                try: basis.evaluate('(b) => b.observer.disconnect()')
                except Exception:
                    # Navigation destroys the old execution context and its
                    # observer; releasing the original handle remains required.
                    pass
            finally: basis.dispose()

    def snapshot(self, page_id):
        page = self._page(page_id)
        root = page.evaluate_handle(CAPTURE_SCRIPT)
        summary_handle = None; elements_handle = None; basis = None; new_handles = {}
        try:
            summary_handle = root.get_property('summary'); value = summary_handle.json_value()
            elements_handle = root.get_property('elements'); elements = elements_handle.get_properties()
            basis = root.get_property('basis')
            if (type(value) is not dict or type(value.get('text')) is not str
                    or len(value['text'].encode('utf-8')) > 32768
                    or type(value.get('nodes')) is not list or len(value['nodes']) > 200):
                raise ValueError('Browser snapshot exceeds its bounded projection.')
            nodes = []; forms = {}; node_forms = {}
            for node in value['nodes']:
                ordinal = node['ordinal']; handle = elements[str(ordinal)].as_element()
                if handle is None: raise ValueError('Snapshot element disappeared.')
                identifier = 'node-' + secrets.token_hex(12); new_handles[identifier] = handle
                form_index = node.get('form_ordinal', -1)
                if type(form_index) is not int or not -1 <= form_index < 200:
                    raise ValueError('Invalid original form observation.')
                node_forms[identifier] = form_index
                if form_index >= 0 and form_index not in forms: forms[form_index] = 'form-' + secrets.token_hex(12)
                nodes.append(dict(node_id=identifier, role=node['role'], name=node['name'],
                    tag=node['tag'], secret=node['secret'], input_type=node['input_type'],
                    disabled=node['disabled'], destination=node['destination'],
                    form_method=node['form_method'], form_action=node['form_action'],
                    form_supported=node['form_supported'],field_name=node.get('field_name',''),
                    form_encoding=node.get('form_encoding',''),form_id=forms.get(form_index,'')))
            projection = dict(page_id=page_id, url=value['url'], title=value['title'],
                text=value['text'], nodes=nodes, truncated=value['truncated'],
                network_complete=self._gaps == 0, blocked_resources=self._gaps,
                blocked_requests=[dict(row) for row in self._blocked_requests.get(page_id,[])])
            projection['revision'] = hashlib.sha256(secrets.token_bytes(16) + json.dumps(projection, ensure_ascii=False,
                sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
            self._dispose_handles(page_id); self._handles[page_id] = new_handles
            self._node_forms[page_id] = node_forms
            self._bases[page_id] = basis; basis = None
            self._views[page_id] = projection
            return projection
        except Exception:
            for handle in new_handles.values(): handle.dispose()
            raise
        finally:
            if summary_handle is not None: summary_handle.dispose()
            if elements_handle is not None: elements_handle.dispose()
            if basis is not None:
                try: basis.evaluate('(b) => b.observer.disconnect()')
                finally: basis.dispose()
            root.dispose()

    def screenshot(self, page_id):
        page = self._page(page_id)
        if page_id not in self._views: raise PermissionError('Capture a page snapshot first.')
        raw = page.screenshot(type='png', full_page=False, mask=[page.locator(MASK_SELECTOR)], timeout=30000)
        if type(raw) is not bytes or not raw.startswith(b'\x89PNG\r\n\x1a\n') or len(raw) > MAX_IMAGE_BYTES:
            raise ValueError('Screenshot is not a bounded PNG original.')
        return dict(page_id=page_id, revision=self._views[page_id]['revision'], mime='image/png',
            content_base64=base64.b64encode(raw).decode('ascii'), size=len(raw), sha256=hashlib.sha256(raw).hexdigest())

    def _validate_native(self, page_id, node):
        descriptor = {key:value for key,value in node.items() if key not in ('node_id','form_id')}
        handle = self._handles[page_id][node['node_id']]
        if not handle.evaluate(VALIDATE_ELEMENT_SCRIPT, dict(basis=self._bases[page_id],
                descriptor=descriptor, form_index=self._node_forms[page_id][node['node_id']])):
            raise PermissionError('Original browser object changed after observation.')
        return handle

    def _attachment(self, attachment, artifact_id):
        if (type(attachment) is not dict or set(attachment) != {'artifact_id','sha256','mime_type','size','body'}
                or attachment['artifact_id'] != artifact_id or type(attachment['body']) is not bytes
                or type(attachment['size']) is not int or not 0 <= attachment['size'] <= MAX_IMAGE_BYTES
                or len(attachment['body']) != attachment['size']
                or type(attachment['sha256']) is not str
                or hashlib.sha256(attachment['body']).hexdigest() != attachment['sha256']
                or type(attachment['mime_type']) is not str
                or re.fullmatch(r'[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+',attachment['mime_type']) is None
                or len(attachment['mime_type']) > 127):
            raise PermissionError('Verified original attachment bytes are required.')
        return attachment

    def _submission(self, page_id, node, values):
        nodes = {n['node_id']:n for n in self._views[page_id]['nodes']}
        fields = values.get('fields', []); uploads = values.get('uploads', [])
        if not values and node['form_method'] != 'GET':
            raise PermissionError('POST fields must be explicitly confirmed.')
        if not node['form_supported'] or node['form_method'] not in ('GET','POST'):
            raise PermissionError('Original form contains unsupported controls.')
        members = [n for n in nodes.values() if node['form_id'] and n['form_id'] == node['form_id']
            and n['field_name'] and not n['disabled'] and n['input_type'] not in ('submit','button','reset')]
        if {n['node_id'] for n in members} != {f['node_id'] for f in fields + uploads}:
            raise PermissionError('Every original successful form control must be explicitly confirmed.')
        names = [n['field_name'] for n in members]
        if len(names) != len(set(names)) or len(uploads) > 1:
            raise PermissionError('Ambiguous form field names are unsupported.')
        native_fields = []; native_uploads = []; fills = []
        for field in fields:
            current = nodes.get(field['node_id'])
            if (current is None or current['form_id'] != node['form_id'] or current['secret']
                    or current['disabled'] or current['tag'] not in ('INPUT','TEXTAREA')
                    or current['input_type'] not in ('text','search','email','url','tel','number','textarea')):
                raise PermissionError('Original text form control is unsupported.')
            handle = self._validate_native(page_id,current)
            native_fields.append(dict(element=handle)); fills.append((current,field['text']))
        for upload in uploads:
            current = nodes.get(upload['node_id']); original = self._uploads.get(page_id)
            if (current is None or current['form_id'] != node['form_id'] or current['tag'] != 'INPUT'
                    or current['input_type'] != 'file' or original is None
                    or upload['artifact_id'] != original['artifact_id']):
                raise PermissionError('File must match the original confirmed upload.')
            handle = self._validate_native(page_id,current)
            native_uploads.append(dict(element=handle,original=original['element'],file=original['file'],form=original['form']))
        validation = dict(basis=self._bases[page_id],fields=native_fields,uploads=native_uploads)
        handle = self._handles[page_id][node['node_id']]
        if not handle.evaluate(VALIDATE_FORM_SCRIPT,validation):
            raise PermissionError('Original form or selected file identity changed.')
        return fills, validation

    def _dispose_upload(self, page_id):
        original = self._uploads.pop(page_id,None)
        if original:
            for key in ('element','file','form'): original[key].dispose()

    def action(self, *, attachment=None, **arguments):
        # The installed host executor owns approval. This private worker method
        # validates its bounded wire contract and the original observed object.
        try: validate_request(dict(operation='action', arguments=arguments))
        except ValueError as error: raise PermissionError('Invalid original action binding.') from error
        page_id = arguments['page_id']; self._page(page_id)
        view = self._views.get(page_id)
        handle = self._handles.get(page_id, {}).get(arguments['node_id'])
        if view is None or view['revision'] != arguments['revision'] or handle is None:
            raise PermissionError('Original browser observation is no longer current.')
        node = next(n for n in view['nodes'] if n['node_id'] == arguments['node_id'])
        kind = arguments['action']; input_type = node['input_type']
        if (node['secret'] or node['disabled'] or input_type in ('password','hidden')
                or kind == 'upload' and (node['tag'] != 'INPUT' or input_type != 'file')
                or kind != 'upload' and input_type == 'file'
                or kind == 'fill' and (node['tag'] not in ('INPUT','TEXTAREA')
                    or input_type not in ('','text','search','email','url','tel','number','textarea'))
                or kind == 'submit' and (node['tag'] not in ('BUTTON','INPUT') or input_type != 'submit')
                or kind in ('click','submit') and input_type in ('submit','image')
                    and not node['form_supported']):
            raise PermissionError('Original target does not support this exact action.')
        handle = self._validate_native(page_id,node)
        submit = kind == 'submit' or kind == 'click' and input_type in ('submit','image')
        fills = []; validation = None
        if submit: fills,validation = self._submission(page_id,node,arguments['values'])
        data = self._attachment(attachment,arguments['values']['artifact_id']) if kind == 'upload' else None
        if kind != 'upload' and attachment is not None:
            raise PermissionError('Unexpected attachment on another action.')
        # Invalidate before the first native effect: timeout/disconnection leaves
        # an unknown outcome and can never cause automatic replay.
        self._views.pop(page_id)
        self._active_action = page_id
        try:
            if kind == 'upload':
                handle.set_input_files(dict(name=data['artifact_id'],mimeType=data['mime_type'],buffer=data['body']),timeout=30000)
                original = dict(artifact_id=data['artifact_id'],element=handle.evaluate_handle('(e) => e'),
                    file=handle.evaluate_handle('(e) => e.files[0]'),form=handle.evaluate_handle('(e) => e.form'))
                self._dispose_upload(page_id); self._uploads[page_id] = original
            elif kind == 'fill': handle.fill(arguments['values']['text'], timeout=30000)
            else:
                for current,text in fills: self._validate_native(page_id,current).fill(text,timeout=30000)
                if validation is not None and not handle.evaluate(VALIDATE_FORM_SCRIPT,validation):
                    raise PermissionError('Original form changed during confirmed field entry.')
                handle.click(timeout=30000)
        finally: self._active_action = None
        return dict(page_id=page_id, before_revision=arguments['revision'],
            node_id=arguments['node_id'], action=kind, approval_digest=arguments['approval_digest'],
            action_status='observed', observed_at=int(time.time()),
            network_complete=self._gaps == 0, blocked_resources=self._gaps)

    def close(self):
        if self._closed: return
        failures = []
        for page_id in list(self._handles):
            try: self._dispose_handles(page_id)
            except Exception as error: failures.append(error)
        for page_id in list(self._uploads):
            try: self._dispose_upload(page_id)
            except Exception as error: failures.append(error)
        for target, method in ((self._context, 'close'), (self._manager, 'stop'), (self._profile, 'cleanup')):
            if target is not None:
                try: getattr(target, method)()
                except Exception as error: failures.append(error)
        self._closed = not failures
        if failures: raise RuntimeError('Browser driver cleanup is not confirmed.') from failures[0]

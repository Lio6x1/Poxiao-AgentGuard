"""Owner-only manual browser lease, with a temporary private login context."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import copy
import secrets
import threading
import time

from agentguard.core.chat_stream import ChatStreamError


_MAX_SHARED_TEXT_BYTES = 4096


@dataclass
class _Lease:
    id: str
    browser: object
    page_id: str
    deadline: float
    state: str = 'offered'
    busy: bool = False
    clicking: bool = False
    error: str | None = None
    page: dict | None = None
    login_allowed: bool = False
    login: dict | None = None
    login_submitted: bool = False
    result: dict | None = None


def _page_summary(view):
    nodes=[]
    for node in view['nodes']:
        if (node.get('tag') not in ('A','BUTTON') or node.get('disabled') is not False
                or node.get('secret') or node.get('form_action')
                or node.get('input_type') in ('submit','image')):continue
        nodes.append({key:node.get(key) for key in ('node_id','tag','name','destination')})
    return {key:view[key] for key in ('page_id','revision','url','title')} | {'nodes':nodes}


class BrowserControl:
    def __init__(self,current):
        self._current=current
        self._condition=threading.Condition()
        self._lease=None

    @staticmethod
    def _public(lease):
        return dict(id=lease.id,task_id=lease.browser.context.task_id,state=lease.state,
                    page=copy.deepcopy(lease.page) if lease.state!='login' else None,
                    login=copy.deepcopy(lease.login),login_allowed=(lease.login_allowed and lease.page is not None
                        and '?' not in lease.page['url'] and '#' not in lease.page['url']),
                    login_submitted=lease.login_submitted,busy=lease.busy,clicking=lease.clicking,error=lease.error)

    def blocks_model(self,browser):
        with self._condition:
            return self._lease is not None and self._lease.browser is browser

    def request(self,browser,page_id,revision):
        if not self._current(browser.context) or browser.base.stop.is_set():
            raise PermissionError('Original live browser task required.')
        remaining=browser.handover_check(page_id,revision)
        with self._condition:
            if self._lease is not None:raise PermissionError('A browser handover is already open.')
            if remaining<=0:raise PermissionError('The original browser scope expired.')
            lease=_Lease('takeover-'+secrets.token_hex(12),browser,page_id,time.monotonic()+min(120,remaining))
            self._lease=lease
            self._condition.notify_all()
            try:
                while lease.result is None:
                    if browser.base.stop.is_set() or not self._current(browser.context):
                        return dict(ok=False,status='cancelled')
                    remaining=lease.deadline-time.monotonic()
                    if remaining<=0:
                        if lease.state in ('claimed','login') or lease.busy:browser.base.stop.set()
                        return dict(ok=False,status='expired')
                    self._condition.wait(min(.1,remaining))
                if browser.base.stop.is_set() or not self._current(browser.context):
                    return dict(ok=False,status='cancelled')
                return lease.result
            finally:
                self._lease=None
                self._condition.notify_all()

    def _accessible(self,lease,sid,request_stop):
        return (lease is not None and self._lease is lease and lease.result is None and lease.browser.context.session_id==sid
                and lease.browser.handover_owner(request_stop) and self._current(lease.browser.context)
                and time.monotonic()<lease.deadline)

    def status(self,sid,*,request_stop=None):
        with self._condition:
            lease=self._lease
            if not self._accessible(lease,sid,request_stop):return None
            return self._public(lease)

    def verify_approval(self,sid,*,request_stop=None):
        with self._condition:
            lease=self._lease
            if (lease is not None and lease.clicking and lease.browser.context.session_id==sid
                    and not self._accessible(lease,sid,request_stop)):
                raise PermissionError('Original manual browser session required.')

    def _reserve(self,sid,task_id,lease_id,*,states,revision=None,request_stop):
        lease=self._lease
        view=(lease.login if lease.state=='login' else lease.page) if lease is not None else None
        if (not self._accessible(lease,sid,request_stop) or lease.state not in states or lease.busy
                or lease.id!=lease_id or lease.browser.context.task_id!=task_id
                or revision is not None and (view is None or view['revision']!=revision)):
            raise PermissionError('人工接管没有匹配的有效页面。')
        lease.busy=True
        return lease

    def _done(self,lease):
        with self._condition:
            lease.busy=False
            lease.clicking=False
            self._condition.notify_all()

    @contextmanager
    def _operation(self,sid,task_id,lease_id,*,states,revision=None,request_stop):
        with self._condition:
            lease=self._reserve(sid,task_id,lease_id,states=states,revision=revision,request_stop=request_stop)
        try:
            yield lease
        finally:
            self._done(lease)

    def claim(self,sid,task_id,lease_id,*,request_stop=None):
        with self._operation(sid,task_id,lease_id,states=('offered',),request_stop=request_stop) as lease:
            page=_page_summary(lease.browser.handover_view(lease.page_id))
            login_allowed=getattr(lease.browser,'handover_login_available',lambda:False)()
            with self._condition:
                if not self._accessible(lease,sid,request_stop):
                    raise PermissionError('Browser handover ended while opening.')
                lease.page=page
                lease.login_allowed=login_allowed
                lease.state='claimed'
        return self._public(lease)

    def frame(self,sid,task_id,lease_id,revision,*,request_stop=None):
        with self._operation(sid,task_id,lease_id,states=('claimed',),revision=revision,request_stop=request_stop) as lease:
            raw=lease.browser.handover_frame(lease.page_id,revision)
            with self._condition:
                if not self._accessible(lease,sid,request_stop):
                    raise PermissionError('Browser handover ended while observing.')
            return raw

    def click(self,sid,task_id,lease_id,revision,node_id,*,request_stop=None):
        # The HTTP dispatcher holds its lock until this method returns. The
        # ordinary approval must arrive in a separate, authenticated request.
        with self._condition:
            lease=self._reserve(sid,task_id,lease_id,states=('claimed',),revision=revision,request_stop=request_stop)
            if node_id not in {node['node_id'] for node in lease.page['nodes']}:
                self._done(lease)
                raise PermissionError('请选择当前人工页面上的链接或按钮。')
            lease.clicking=True
            lease.error=None
            accepted=self._public(lease)
        try:
            threading.Thread(target=self._click,args=(lease,sid,revision,node_id,request_stop),
                             name='browser-human-click',daemon=True).start()
        except RuntimeError:
            self._done(lease)
            raise
        return accepted

    def _click(self,lease,sid,revision,node_id,request_stop):
        try:
            with self._condition:
                if not self._accessible(lease,sid,request_stop):return
            result=lease.browser.handover_click(lease.page_id,revision,node_id)
            if not result['ok']:raise PermissionError('Browser action was blocked.')
            with self._condition:
                if self._accessible(lease,sid,request_stop):
                    lease.page=_page_summary(result['snapshot'])
        except Exception as error:
            with self._condition:
                if self._lease is lease:
                    lease.error=('你已拒绝本次网页点击。' if isinstance(error,ChatStreamError) and error.code=='rejected'
                                 else '网页点击未确认完成，请核对当前页面和会话记录。')
        finally:
            self._done(lease)

    def release(self,sid,task_id,lease_id,*,request_stop=None):
        with self._operation(sid,task_id,lease_id,states=('offered','claimed','login'),request_stop=request_stop) as lease:
            if lease.state=='claimed':
                view=lease.browser.handover_share(lease.page_id)
                result=dict(ok=True,status='returned',snapshot=view)
            else:
                if lease.state=='login':lease.browser.handover_login_close(lease.id)
                result=dict(ok=False,status='declined')
            with self._condition:
                if not self._accessible(lease,sid,request_stop):
                    raise PermissionError('Browser handover ended before returning the page.')
                lease.result=result
        return {'state':result['status']}

    def share_text(self, sid, task_id, lease_id, revision, text, *, request_stop=None):
        if (type(text) is not str or not text.strip() or len(text) > _MAX_SHARED_TEXT_BYTES
                or len(text.encode('utf-8')) > _MAX_SHARED_TEXT_BYTES
                or any((ord(char) < 32 and char not in '\t\n\r') or ord(char) == 127 for char in text)):
            raise ValueError('请只分享不超过 4 KiB 的正文。')
        with self._operation(sid, task_id, lease_id, states=('claimed','login'), revision=revision,
                             request_stop=request_stop) as lease:
            original_revision=lease.page['revision']
            if lease.state=='login':
                if not lease.login_submitted or text not in lease.login['document_text']:
                    raise PermissionError('Share an exact excerpt from the observed private page.')
                lease.browser.handover_login_close(lease.id)
            else:lease.browser.handover_check(lease.page_id, original_revision)
            with self._condition:
                if not self._accessible(lease, sid, request_stop):
                    raise PermissionError('Browser handover ended before sharing.')
                lease.result = dict(ok=True, status='shared', revision=original_revision, text=text)
        return {'state': 'shared'}

    def login_start(self,sid,task_id,lease_id,revision,*,request_stop=None):
        with self._condition:
            lease=self._reserve(sid,task_id,lease_id,states=('claimed',),revision=revision,request_stop=request_stop)
            if not self._public(lease)['login_allowed']:
                self._done(lease)
                raise PermissionError('Private login requires explicit POST permission.')
            lease.state='login'
            seconds=lease.deadline-time.monotonic()
        return self._start_login(lease,sid,request_stop,lease.browser.handover_login_open,
                                 (lease.page_id,revision,lease.id),{'seconds':seconds})

    def login_submit(self,sid,task_id,lease_id,revision,form_id,values,*,request_stop=None):
        from agentguard.agent.browser_protocol import validate_request
        validate_request(dict(operation='login_submit',arguments=dict(lease_id=lease_id,revision=revision,form_id=form_id,values=values)))
        with self._condition:
            lease=self._reserve(sid,task_id,lease_id,states=('login',),revision=revision,request_stop=request_stop)
            form=lease.login['form']
            if (lease.login_submitted or form is None or form['id']!=form_id
                    or {field['id'] for field in form['fields']}!={field['id'] for field in values}):
                self._done(lease)
                raise PermissionError('The private login form changed.')
            lease.login=None
        return self._start_login(lease,sid,request_stop,lease.browser.handover_login_submit,
                                 (lease.id,form_id,revision,values),{},submitted=True)

    def _start_login(self,lease,sid,request_stop,action,args,kwargs,*,submitted=False):
        accepted=self._public(lease)
        def run():
            try:
                with self._condition:
                    if not self._accessible(lease,sid,request_stop):return
                login=action(*args,**kwargs)
                with self._condition:
                    if self._accessible(lease,sid,request_stop):
                        lease.login=login
                        lease.login_submitted=submitted
            except Exception:
                # An interrupted private submission must be cleaned up before
                # another model or browser action can start.
                lease.browser.base.stop.set()
            finally:self._done(lease)
        try:threading.Thread(target=run,name='browser-owner-login',daemon=True).start()
        except RuntimeError:
            lease.browser.base.stop.set()
            self._done(lease)
            raise
        return accepted


def control_for(manager):
    def current(ctx):
        with manager.condition:
            row=manager.records.get(ctx.session_id)
            return (ctx.task_id==ctx.root_task_id and manager.active==ctx.session_id and row is not None and bool(row['turns'])
                    and row['turns'][-1].get('task_id')==ctx.task_id
                    and manager._host_context(ctx.session_id).owner_id==ctx.owner_id)
    with manager.condition:
        if not hasattr(manager,'_browser_control'):manager._browser_control=BrowserControl(current)
        return manager._browser_control

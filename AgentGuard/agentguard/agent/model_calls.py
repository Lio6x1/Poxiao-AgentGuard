"""Trusted call context propagated to final API send seams, not model arguments."""
from contextlib import contextmanager
from contextvars import ContextVar

from .budget import ROLES

_CURRENT=ContextVar('agentguard_product_model_call',default=None)


class ModelCallScope:
    def __init__(self,ctx,role,ledger,*,stop=None):
        if role not in ROLES:raise ValueError('Invalid model call role.')
        self.ctx,self.role,self.ledger,self.stop=ctx,role,ledger,stop
    def __enter__(self):
        self._token=_CURRENT.set(self);return self
    def __exit__(self,*args):_CURRENT.reset(self._token)


@contextmanager
def role_scope(role):
    current=_CURRENT.get()
    if current is None:yield;return
    mapped={'reviewer':'reviewer','semantic':'reviewer','summary':'summary','planner':'planner','child':'child'}.get(role)
    if mapped is None:raise ValueError('Unregistered product model role.')
    with ModelCallScope(current.ctx,mapped,current.ledger,stop=current.stop):yield


def begin_send(request_digest):
    scope=_CURRENT.get()
    if scope is None:return None  # Existing non-product SDK contracts remain unchanged.
    if scope.stop is not None and scope.stop.is_set():raise ValueError('Task cancelled before model send.')
    row=scope.ledger.reserve(scope.ctx,role=scope.role,request_digest=request_digest)
    scope.ledger.mark_sent(row.id)
    return scope.ledger,row.id


def finish_send(send,*,success,response_seen,usage):
    if send is None:return
    normalized=None
    if type(usage) is dict:
        values=[usage.get('prompt_tokens'),usage.get('completion_tokens')]
        if all(type(v) is int and 0<=v<2**53 for v in values):
            normalized=dict(input_tokens=values[0],output_tokens=values[1])
    ledger,identifier=send
    ledger.settle(identifier,state='completed' if success else 'failed' if response_seen else 'unknown',usage=normalized)

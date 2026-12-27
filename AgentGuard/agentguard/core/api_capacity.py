"""Opt-in capacity for new manual API experiments; legacy plans stay unchanged.

The provider context limit is in TOKENS, not bytes. Storage bounds remain host
resource guards: the request envelope uses the existing 16 MiB source-ledger
envelope. This is not a claim of tested support for every possible 1M-token
document. Exact server framing/tokenization remains the provider's authority.
Model metadata: https://api-docs.deepseek.com/api/list-models/
"""
from contextlib import contextmanager
from contextvars import ContextVar

PROFILE = dict(version=1, name='deepseek-context-v1', context_tokens=1048576,
    evidence_catalog_entries=512, semantic_json_nodes=8192,
    request_bytes=16*1024*1024, expanded_bytes=16*1024*1024,
    evidence_bytes=64*1024*1024, compressed_bytes=64*1024*1024+65536,
    trace_bytes=256*1024*1024, trace_record_bytes=32*1024*1024,
    trace_events=90000)
_ACTIVE = ContextVar('agentguard_api_input_capacity', default=False)


@contextmanager
def provider_capacity():
    with capacity_scope('provider-v1'):
        yield


@contextmanager
def capacity_scope(profile):
    """Bind a trusted host selection in the current worker; never inherit it.

    Fresh SDK pool threads do not inherit ContextVars. Conversely, a legacy
    host must not gain provider capacity from an unrelated caller's context.
    This selects existing resource bounds, not permissions or model evidence.
    """
    if profile not in ('legacy-v1', 'provider-v1'):
        raise ValueError('a known trusted capacity profile is required')
    token = _ACTIVE.set(profile == 'provider-v1')
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def limit(name, legacy):
    return PROFILE[name] if _ACTIVE.get() else legacy


def chunk_limit(legacy=22):
    size = limit('compressed_bytes',512*1024)
    return (4*((size+2)//3)+32767)//32768 if _ACTIVE.get() else legacy


def model_context_tokens(config):
    if _ACTIVE.get() and config.provider=='deepseek' and config.model in {
            'deepseek-flash','deepseek-v4-pro','deepseek-v4-flash'}:
        return PROFILE['context_tokens']
    return None

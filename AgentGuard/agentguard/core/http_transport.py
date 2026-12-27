"""HTTP-only transport for the owned v5 loopback model adapter.

Build only the protocol handlers these adapters use. In particular, do not
initialize a system TLS trust store for an HTTP-only local connection.
"""
from urllib.request import (HTTPDefaultErrorHandler, HTTPErrorProcessor,
                            HTTPHandler, HTTPRedirectHandler, OpenerDirector,
                            ProxyHandler, UnknownHandler)


def loopback_http_opener(redirect_handler):
    if not isinstance(redirect_handler, HTTPRedirectHandler):
        raise ValueError('explicit redirect policy required')
    opener = OpenerDirector()
    for handler in (ProxyHandler({}), UnknownHandler(), HTTPHandler(),
                    HTTPDefaultErrorHandler(), redirect_handler, HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener

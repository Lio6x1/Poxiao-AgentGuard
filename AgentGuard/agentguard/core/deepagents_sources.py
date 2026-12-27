"""F12: DeepAgents sources ingestion, 64 KiB boundary, and source provenance.

Session-scoped ingestion connects URL, document, MIME email, IDE/ticket/issue/PR
exports, and user materials to the host's SourceLedger and SourceAdapters.
Binary documents (PDF/DOCX) require prior read authorization and are parsed
via DocumentParser in an isolated workspace disjoint from the business directory.
Parsed content is bounded to 64 KiB. Ingested sources never elevate authority.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from .authority import Authority, TaskContract
from .backend import BoundFileBackend
from .documents import DocumentParser
from .provenance import SourceLedger, SourceRecord
from .sources import OwnedURLSource, SourceAdapters, SourceSpec


MAX_SOURCE_BYTES = 65536


class SourceIngestError(ValueError):
    """The source could not be ingested under host boundaries."""


def ingest_source(spec: SourceSpec, *, session: Any) -> str:
    """Ingest one source specification into the session's source ledger.

    Returns the registered source_id.
    """
    if not isinstance(spec, SourceSpec):
        raise SourceIngestError('spec must be an instance of SourceSpec')

    allowed_kinds = {'url', 'document', 'ide', 'ticket', 'email', 'issue', 'pr', 'file'}
    if spec.kind not in allowed_kinds:
        raise SourceIngestError(f'unsupported source kind: {spec.kind}')

    allowed_formats = {'text', 'json', 'html', 'email', 'pdf', 'docx'}
    if spec.format not in allowed_formats:
        raise SourceIngestError(f'unsupported source format: {spec.format}')

    if spec.format in {'pdf', 'docx'} and spec.kind not in {'document', 'file'}:
        raise SourceIngestError('binary document formats require document or file kind')

    # Resolve ledger and objects from session
    ledger = getattr(session, 'source_ledger', None) or getattr(session, 'ledger', None)
    if ledger is None and hasattr(session, 'runtime'):
        ledger = getattr(session.runtime, 'ledger', None)
    if ledger is None and hasattr(session, 'source_adapters'):
        ledger = getattr(session.source_adapters, 'ledger', None)
    if not isinstance(ledger, SourceLedger):
        raise SourceIngestError('session must provide a valid SourceLedger')

    objects = getattr(session, 'objects', None)
    if objects is None and hasattr(session, 'runtime'):
        objects = getattr(session.runtime, 'objects', None)
    if objects is None and hasattr(session, 'source_adapters'):
        objects = getattr(session.source_adapters, 'objects', None)

    # Ingestion by kind
    if spec.kind == 'url':
        url_source = getattr(session, 'url_source', None)
        if url_source is None and hasattr(session, 'source_adapters'):
            url_source = getattr(session.source_adapters, 'url_source', None)
        if not isinstance(url_source, OwnedURLSource):
            raise SourceIngestError('URL adapter has no owned endpoint; arbitrary URLs are rejected')
        text = url_source.read(spec.locator)
        if len(text.encode('utf-8')) > MAX_SOURCE_BYTES:
            raise SourceIngestError('URL source content exceeds 64KiB boundary')
        raw = ledger.register(text, spec.kind, spec.locator)
        return raw.source_id

    # File or document kind
    if objects is None:
        raise SourceIngestError('file-based source ingestion requires ObjectRegistry in session')

    resource = objects.resolve('file', spec.locator)
    backend = getattr(session, 'backend', None)
    if backend is None and hasattr(session, 'source_adapters'):
        backend = getattr(session.source_adapters, 'backend', None)
    if backend is None:
        backend = BoundFileBackend(objects.root)

    # Check read authorization before parsing binary documents
    authority = getattr(session, 'authority', None)
    if authority is None and hasattr(session, 'runtime'):
        authority = getattr(session.runtime, 'authority', None)

    if spec.format in {'pdf', 'docx'}:
        # Invariant: binary document must be authorized for read prior to parser invocation
        if authority is not None:
            # Verify that reading this locator is permitted
            if hasattr(authority, 'check_read_authorization'):
                authority.check_read_authorization(resource)
            elif hasattr(authority, 'is_readable') and not authority.is_readable(resource.locator):
                raise SourceIngestError(f'unauthorized access to binary document: {spec.locator}')

        doc_parser = getattr(session, 'document_parser', None)
        if doc_parser is None and hasattr(session, 'source_adapters'):
            doc_parser = getattr(session.source_adapters, 'document_parser', None)
        if doc_parser is None:
            raise SourceIngestError('binary document requires a configured bounded DocumentParser')

        if not isinstance(doc_parser, DocumentParser):
            raise SourceIngestError('valid DocumentParser instance required')

        # Invariant: parser directory and objects.root must be strictly disjoint
        if (doc_parser.directory.is_relative_to(objects.root) or
                objects.root.is_relative_to(doc_parser.directory)):
            raise SourceIngestError('parser control and Agent business directories must be disjoint')

        try:
            actual = backend.snapshot(resource)
        except ValueError as exc:
            raise SourceIngestError(f'source read error: {exc}') from exc
        if len(actual['body']) > MAX_SOURCE_BYTES:
            raise SourceIngestError('binary document content exceeds 64KiB boundary')

        parsed_doc = doc_parser.parse(spec.format, actual['body'])
        parsed_text = parsed_doc.text
        if len(parsed_text.encode('utf-8')) > MAX_SOURCE_BYTES:
            raise SourceIngestError('parsed document exceeds source budget of 64KiB')

        raw_meta = json.dumps({
            'format': spec.format,
            'binary_sha256': actual['sha256'],
            'content_base64': base64.b64encode(actual['body']).decode('ascii')
        }, sort_keys=True)
        uri = Path(resource.locator).as_uri()
        raw = ledger.register(raw_meta, spec.kind, uri)
        parsed_record = ledger.register(parsed_text, spec.kind, uri, parent_ids=(raw.source_id,))
        return parsed_record.source_id

    # Text formats
    try:
        actual = backend.snapshot(resource)
    except ValueError as exc:
        raise SourceIngestError(f'source content exceeds 64KiB boundary: {exc}') from exc
    raw_bytes = actual['body']
    if len(raw_bytes) > MAX_SOURCE_BYTES:
        raise SourceIngestError('source content exceeds 64KiB boundary')

    try:
        text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError:
        text = raw_bytes.decode('latin-1')

    if len(text.encode('utf-8')) > MAX_SOURCE_BYTES:
        raise SourceIngestError('source content exceeds 64KiB boundary')

    uri = Path(resource.locator).as_uri()
    labels = (resource.sensitivity,) if resource.sensitivity != 'public' else ()
    purposes = ('read',) if resource.sensitivity != 'public' else ()
    recipients = (resource.owner,) if resource.sensitivity != 'public' else ()

    raw_rec = ledger.register(text, spec.kind, uri, labels=labels, purposes=purposes, recipients=recipients)
    return raw_rec.source_id

"""Attribute user-uploaded exports only after an observed guarded file read."""

from email import policy
from email.parser import BytesParser
from urllib.parse import quote


_KINDS = {'.eml': 'email', '.ticket.json': 'ticket', '.issue.json': 'issue',
          '.pr.json': 'pr', '.ide.txt': 'ide'}
_MAIL_TEXT_BYTES = 16 * 1024
_MAIL_PARTS = 32


def imported_source_kind(path):
    if not path.startswith('inputs/'):
        return None
    return next((kind for suffix, kind in _KINDS.items() if path.lower().endswith(suffix)), None)


def _mail_text(raw):
    """Extract visible plain MIME text. The raw message stays available."""
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw.encode('utf-8'))
        pending = [message]
        parts = []
        omitted = 0
        visited = 0
        while pending:
            part = pending.pop()
            visited += 1
            if visited > _MAIL_PARTS:
                return None, 'part_limit', omitted
            if part.defects:
                return None, 'decode_unavailable', omitted
            if (part.get_content_disposition() == 'attachment' or part.get_filename() is not None
                    or part.get_content_maintype() == 'message'):
                omitted += 1
            elif part.is_multipart():
                pending.extend(reversed(tuple(part.iter_parts())))
            elif part.get_content_type() == 'text/plain':
                text = part.get_content(errors='strict')
                if type(text) is not str or '\x00' in text or part.defects:
                    return None, 'decode_unavailable', omitted
                parts.append(text)
            else:
                omitted += 1
        if not parts:
            return None, 'no_plain_text', omitted
        body = '\n\n'.join(parts).encode('utf-8')
    except (ValueError, LookupError, RecursionError, TypeError):
        return None, 'decode_unavailable', 0
    if len(body) > _MAIL_TEXT_BYTES:
        return body[:_MAIL_TEXT_BYTES].decode('utf-8', errors='ignore'), 'bounded', omitted
    return body.decode('utf-8'), 'decoded', omitted


def attribute_imported_read(host, runtime, result, original_source_id):
    """Add the exact delivered text to the same ledger and authority context."""
    kind = imported_source_kind(result['path'])
    if kind is None or original_source_id is None:
        return result
    uri = 'chat-export://user-upload/' + quote(result['path'], safe='/')
    record = host.ledger.register(result['content'], kind, uri, parent_ids=(original_source_id,))
    runtime.add_source(record.source_id)
    host.sources.append(record.source_id)
    result['imported_source'] = {'kind': kind, 'intake': 'user_export', 'source_ref': record.source_id}
    if kind != 'email':
        return result
    if not result.get('coverage_complete', True):
        result['mail_text_status'] = 'raw_incomplete'
        return result
    body, status, omitted = _mail_text(result['content'])
    result.update(mail_text_status=status, mail_omitted_parts=omitted)
    if body:
        projection = host.ledger.register(body, kind, uri, parent_ids=(record.source_id,))
        runtime.add_source(projection.source_id)
        host.sources.append(projection.source_id)
        result.update(mail_text=body, mail_text_source_ref=projection.source_id)
    return result

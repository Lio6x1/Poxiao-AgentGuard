"""Host-owned origins and conservative obligations for derived content.

Only the trusted host uses this registry. A tool's claim to be public is text,
not authority to remove the obligations of its inputs. These records describe
observed inputs/dependencies, not the causal origin of generated tokens.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import threading
import uuid


_KINDS = frozenset({'user', 'system', 'url', 'document', 'ide', 'ticket', 'email',
                    'issue', 'pr', 'mcp_description', 'mcp_return', 'memory',
                    'vector', 'knowledge', 'derived'})

# F9: the version of the host-private descriptor a ledger is exported as. A
# reader that does not know this string refuses the document instead of reading
# the fields it happens to recognise.
SNAPSHOT_VERSION = 'agentguard-source-ledger-v1'

# The exact shape of an exported record. Stated once so the exporter and the
# restoring reader cannot drift: a row with an extra field is a row this reader
# does not understand, not one it may ignore.
_RECORD_FIELDS = frozenset({'source_id', 'text', 'sha256', 'kind', 'uri', 'parent_ids',
                            'labels', 'purposes', 'recipients'})
_RECORD_SCALARS = ('source_id', 'text', 'sha256', 'kind', 'uri')


def _tags(value, field):
    if type(value) not in {tuple, list, frozenset, set} or len(value) > 1024:
        raise ValueError(f'{field} requires a bounded collection')
    if any(type(item) is not str or not item or len(item) > 4096 for item in value):
        raise ValueError(f'{field} requires nonempty strings')
    return tuple(sorted(set(value)))


@dataclass(frozen=True)
class SourceRecord:
    source_id: str
    text: str
    sha256: str
    kind: str
    uri: str
    parent_ids: tuple[str, ...]
    labels: tuple[str, ...]
    purposes: tuple[str, ...]
    recipients: tuple[str, ...]

    def as_dict(self) -> dict:
        return {'source_id': self.source_id, 'text': self.text, 'sha256': self.sha256,
                'kind': self.kind, 'uri': self.uri, 'parent_ids': list(self.parent_ids),
                'labels': list(self.labels), 'purposes': list(self.purposes),
                'recipients': list(self.recipients)}


def _permissions(parents, field, requested):
    # An unlabeled public parent with no restriction is neutral. An empty
    # permission set on a restricted parent is bottom, never "unrestricted".
    bounds = [set(getattr(parent, field)) for parent in parents
              if parent.labels or getattr(parent, field)]
    if requested:
        bounds.append(set(requested))
    if not bounds:
        return requested
    return tuple(sorted(set.intersection(*bounds)))


class SourceLedger:
    def __init__(self, *, max_bytes=16 * 1024 * 1024, max_records=1024):
        if (type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024 * 1024
                or type(max_records) is not int or not 1 <= max_records <= 1024):
            raise ValueError('source budgets must be positive and within host ceilings')
        self._records: dict[str, SourceRecord] = {}
        self._lock = threading.RLock()
        self._max_bytes, self._max_records, self._bytes = max_bytes, max_records, 0

    def get(self, source_id: str) -> SourceRecord:
        with self._lock:
            if type(source_id) is not str or source_id not in self._records:
                raise ValueError('source identity was not registered by this host')
            return self._records[source_id]

    def register(self, text, kind, uri, *, parent_ids=(), labels=(), purposes=(),
                 recipients=()) -> SourceRecord:
        if type(text) is not str or len(text.encode('utf-8')) > 2 * 1024 * 1024:
            raise ValueError('source text must be bounded UTF-8 text')
        if type(kind) is not str or kind not in _KINDS:
            raise ValueError('unknown source origin kind')
        if type(uri) is not str or not uri or len(uri) > 4096:
            raise ValueError('source requires a bounded locator')
        parent_ids = _tags(parent_ids, 'parent_ids')
        labels = _tags(labels, 'labels')
        purposes = _tags(purposes, 'purposes')
        recipients = _tags(recipients, 'recipients')
        if kind == 'derived' and not parent_ids:
            raise ValueError('derived content requires registered input dependencies')
        with self._lock:
            if len(self._records) >= self._max_records:
                raise ValueError('host source record budget exhausted')
            parents = tuple(self.get(source_id) for source_id in parent_ids)
            inherited_labels = set(labels)
            for parent in parents:
                inherited_labels.update(parent.labels)
                if len(inherited_labels) > 1024:
                    raise ValueError('inherited source labels exceed host bound')
            if not inherited_labels and (purposes or recipients):
                # Public content can still carry business-use obligations. Keep
                # their presence after a later meet becomes the empty set.
                inherited_labels.add('restricted')
            record = SourceRecord(
                'src-' + uuid.uuid4().hex, text, hashlib.sha256(text.encode('utf-8')).hexdigest(),
                kind, uri, parent_ids, tuple(sorted(inherited_labels)),
                _permissions(parents, 'purposes', purposes),
                _permissions(parents, 'recipients', recipients),
            )
            strings = [record.text, record.source_id, record.kind, record.uri, record.sha256,
                       *record.parent_ids, *record.labels, *record.purposes, *record.recipients]
            size = sum(len(value.encode('utf-8')) for value in strings)
            if self._bytes + size > self._max_bytes:
                raise ValueError('host source byte budget exhausted')
            self._records[record.source_id] = record
            self._bytes += size
            return record

    def derive(self, text, parent_ids) -> SourceRecord:
        return self.register(text, 'derived', 'host://generated-dependency', parent_ids=parent_ids)

    def records(self) -> tuple[SourceRecord, ...]:
        with self._lock:
            return tuple(self._records.values())

    # -- F9: carrying the ledger to another process ---------------------------- #

    def export_snapshot(self) -> dict:
        """Every record, with the identities another process must keep.

        The ids are the point. Re-registering the same text elsewhere would mint
        new ones and silently break every grant, request and decision that names
        the old ones, which is why the restored ledger keeps these and does not
        rebuild from the text.
        """
        with self._lock:
            return {'version': SNAPSHOT_VERSION,
                    'max_bytes': self._max_bytes, 'max_records': self._max_records,
                    'records': [record.as_dict() for record in self._records.values()]}

    @classmethod
    def restore_snapshot(cls, snapshot, *, expected_sha256) -> 'SourceLedger':
        """Adopt an exported ledger after revalidating every part of it.

        What is checked, and why each one is load-bearing:

        * the whole document hashes to the separately supplied digest, so a
          snapshot edited in the private store is refused rather than partly read;
        * every record's text hashes to the ``sha256`` it carries, so a record
          cannot be relabelled or have its body swapped;
        * every parent is present *and already adopted*, which makes the
          insertion order a real topological order and refuses a cycle;
        * the obligations are at least as conservative as the parents': a record
          may not arrive claiming fewer labels than its inputs carry, nor a
          purpose or recipient its inputs did not have. A restore that *widened*
          responsibility would be the one way this could turn an old decision
          into a new permission, so it is refused here rather than noticed later;
        * the record count and byte budget are recomputed against the same
          ceilings, so a snapshot cannot smuggle in more than the live ledger may
          ever hold.

        Nothing here executes: the returned ledger is a host-owned object with no
        dispatch path, and it is the caller's job to attach it to an Authority
        that was restored with the same care.
        """
        from .model_contract import digest_json
        expected = {'version', 'max_bytes', 'max_records', 'records'}
        if type(snapshot) is not dict or set(snapshot) != expected:
            raise ValueError('source snapshot must be exactly one versioned host export')
        if snapshot['version'] != SNAPSHOT_VERSION:
            raise ValueError('unsupported source snapshot version')
        if (type(expected_sha256) is not str or len(expected_sha256) != 64
                or any(char not in '0123456789abcdef' for char in expected_sha256)
                or digest_json(snapshot) != expected_sha256):
            raise ValueError('source snapshot does not match its separately trusted digest')
        rows = snapshot['records']
        if type(rows) is not list or len(rows) > 1024:
            raise ValueError('source snapshot carries an unbounded record list')
        ledger = cls(max_bytes=snapshot['max_bytes'], max_records=snapshot['max_records'])
        by_id, order = {}, []
        for row in rows:
            if (type(row) is not dict or set(row) != _RECORD_FIELDS
                    or any(type(row[key]) is not str for key in _RECORD_SCALARS)):
                raise ValueError('source snapshot row is not a complete record')
            record = SourceRecord(
                row['source_id'], row['text'], row['sha256'], row['kind'], row['uri'],
                _tags(row['parent_ids'], 'parent_ids'), _tags(row['labels'], 'labels'),
                _tags(row['purposes'], 'purposes'), _tags(row['recipients'], 'recipients'))
            if (type(record.source_id) is not str or not 0 < len(record.source_id) <= 128
                    or record.kind not in _KINDS
                    or not 0 < len(record.uri) <= 4096
                    or len(record.text.encode('utf-8')) > 2 * 1024 * 1024
                    or hashlib.sha256(record.text.encode('utf-8')).hexdigest() != record.sha256):
                raise ValueError('source snapshot record is not reproducible from its own text')
            if record.source_id in by_id:
                raise ValueError('source snapshot repeats a source identity')
            parents = []
            for parent_id in record.parent_ids:
                parent = by_id.get(parent_id)
                if parent is None:
                    # Either missing or listed after its child: both mean the
                    # document is not a topological order, and adopting it in a
                    # different order would change what "inherited" means.
                    raise ValueError('source snapshot is not closed under its parents, or '
                                     'a parent follows its child')
                parents.append(parent)
            if record.kind == 'derived' and not parents:
                raise ValueError('derived content requires registered input dependencies')
            inherited = set(record.labels)
            for parent in parents:
                inherited.update(parent.labels)
            if not inherited.issubset(set(record.labels)):
                raise ValueError('source snapshot drops a label its inputs carry')
            for field in ('purposes', 'recipients'):
                for parent in parents:
                    if (parent.labels or getattr(parent, field)) and not set(
                            getattr(record, field)).issubset(set(getattr(parent, field))):
                        raise ValueError('source snapshot widens %s beyond a constrained input'
                                         % field)
            by_id[record.source_id] = record
            order.append(record)
        ledger._records = {record.source_id: record for record in order}
        ledger._bytes = sum(
            sum(len(value.encode('utf-8')) for value in
                [record.text, record.source_id, record.kind, record.uri, record.sha256,
                 *record.parent_ids, *record.labels, *record.purposes, *record.recipients])
            for record in order)
        if ledger._bytes > ledger._max_bytes:
            raise ValueError('source snapshot exceeds the live ledger byte budget')
        return ledger

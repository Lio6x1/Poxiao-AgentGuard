"""Partial explanations of independently validated Linux x86_64 history.

Every observation points to its exact kernel record. This is deliberately not
a universal effect decoder or a safety certificate: signals, shared mappings,
metadata races, special descriptors and unrecognized syscalls remain gaps.
"""
import base64
import hashlib


_WRITES = {1,18,20,296,328}
_READS = {0,17,19,295,327}
_OPENS = {2,85,257,437}
_EXEC = {59,322}


def _object(value):
    if (type(value) is not dict or type(value.get('target')) is not str
            or not 0<len(value['target'])<=4096 or type(value.get('inode')) is not list
            or len(value['inode'])!=2
            or any(type(n) is not int or n<0 for n in value['inode'])):
        return None
    return dict(target=value['target'],inode=list(value['inode']),mode=value.get('mode'))


def explain_history(events,*,transport_gaps=()):
    """Consume the collector's validated prefix, never model stdout or claims."""
    observations,uninterpreted,gaps = [],{},list(transport_gaps)
    def gap(reason):
        if reason not in gaps and len(gaps)<31:
            gaps.append(reason)
    for event in events:
        row = event['record']
        kind = row['type']
        if kind not in {'syscall','signal'}:
            continue
        item = dict(event_id=event['event_id'],seq=row['seq'],pid=row['pid'],
                    actual_effect=False)
        if kind=='signal':
            item.update(kind='signal_delivery_stop',signal=row['signal'],
                        signal_code=row['signal_code'],sender_pid=row['sender_pid'],
                        forwarded=row['forwarded'])
            observations.append(item)
            gap('signal stop and forwarding do not certify handler or memory effects')
            continue
        number,result,detail = row['number'],row['result'],row['detail']
        item.update(syscall=number,result=result,started_ns=row['started_ns'],ended_ns=row['ended_ns'])
        result_kind = detail.get('result_kind')
        if result_kind is not None:
            item.update(kind='unresolved_syscall',result_kind=result_kind)
            if result_kind=='not_executed_observer_integrity_boundary':
                item['not_executed'] = True
            gap('syscall without a normal exit cannot prove an actual effect')
        elif number in _WRITES|_READS:
            item.update(kind='write' if number in _WRITES else 'read',
                        object=_object(detail.get('fd')),byte_count=max(0,result))
            if result<0:
                item['byte_count'] = 0
            elif result>0:
                try:
                    body = base64.b64decode(detail.get('body_b64',''),validate=True)
                except (ValueError,TypeError):
                    body = b''
                if len(body)==result and item['object'] is not None:
                    item.update(actual_effect=True,body_sha256=hashlib.sha256(body).hexdigest(),
                                bytes_reference=dict(event_id=event['event_id'],field='record.detail.body_b64'))
                else:
                    gap('successful read/write lacks exact bounded bytes or actual descriptor identity')
        elif number in _EXEC:
            item.update(kind='exec',path=detail.get('path'),argv=detail.get('argv'))
            if (result==0 and type(item['path']) is str and type(item['argv']) is list
                    and all(type(value) is str for value in item['argv'])):
                item['actual_effect'] = True
            elif result>=0:
                gap('successful exec lacks literal observed path/argv')
        elif number in _OPENS:
            item.update(kind='open',path_operand=detail.get('path'),
                        object=_object(detail.get('opened_fd')),returned_fd=result,
                        creation_or_truncation_certified=False)
            item['actual_effect'] = result>=0 and item['object'] is not None
            if result>=0 and item['object'] is None:
                gap('successful open lacks the actual returned descriptor identity')
            gap('open observations do not certify creation, truncation or concurrent pathname effects')
        else:
            key = str(number)
            uninterpreted[key] = uninterpreted.get(key,0)+1
            continue
        observations.append(item)
    if uninterpreted:
        gap('uninterpreted syscalls may have effects; shared-memory and asynchronous writes are not covered')
    if len(observations)>256:
        omitted = len(observations)-256
        observations = observations[:256]
        gap('effect explanation display budget reached; remaining exact records stay in the full trace')
    else:
        omitted = 0
    gap('partial decoder cannot certify complete effect safety')
    return dict(version=1,abi='linux-x86_64',history_complete=False,effect_safety='unknown',
                observations=observations,omitted_observations=omitted,
                uninterpreted_syscalls=uninterpreted,gaps=gaps,
                coverage='exact observed descriptor read/write bytes, literal exec, opened objects and signal stops')

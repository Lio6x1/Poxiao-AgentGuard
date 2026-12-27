"""Cancellable local console consent, without an input thread or subprocess."""
import hmac
import json
import math
import os
import re
import sys
import time


def _console_reader():
    if not sys.stdin.isatty():return None
    if os.name=='nt':
        import msvcrt
        return lambda:msvcrt.getwch() if msvcrt.kbhit() else None
    import select
    descriptor=sys.stdin.fileno()
    def read():
        if not select.select([descriptor],[],[],0)[0]:return None
        raw=os.read(descriptor,1)
        return raw.decode('ascii',errors='replace') if raw else '\x04'
    return read


def confirm_local(preview,stop,deadline,*,read_char=None,write=None):
    if (type(preview) is not dict or type(preview.get('digest')) is not str
            or re.fullmatch('[0-9a-f]{64}',preview['digest']) is None
            or type(deadline) not in (int,float) or not math.isfinite(deadline)):
        return False
    if stop.is_set() or time.time()>=deadline:return False
    read_char=read_char or _console_reader()
    if read_char is None:return False
    write=write or sys.stdout.write
    write(json.dumps(preview,ensure_ascii=False,indent=2)+'\nType the displayed digest to approve, or Enter to refuse: ')
    if write==sys.stdout.write:sys.stdout.flush()
    supplied=''
    while not stop.is_set() and time.time()<deadline:
        char=read_char()
        if stop.is_set() or time.time()>=deadline:break
        if char is None:stop.wait(.05);continue
        if type(char) is not str or len(char)!=1 or ord(char)>127:break
        if char in ('\r','\n'):
            write('\n');return hmac.compare_digest(supplied,preview['digest'])
        if char in ('\x03','\x04'):break
        if char in ('\b','\x7f'):supplied=supplied[:-1]
        elif len(supplied)<65:supplied+=char
    write('\nLocal approval stopped or expired.\n')
    return False

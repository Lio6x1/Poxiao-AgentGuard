"""Stable spelling helpers for accepted optional tool capabilities."""
import re


def split_profile(identifier):
    if type(identifier) is not str:return identifier,None
    found=re.fullmatch(r'(.+)--profile-([0-9a-f]{32})',identifier)
    return (found[1],found[2]) if found else (identifier,None)


def strip_profile(identifier):return split_profile(identifier)[0]


def memory_mode(identifier):
    identifier=strip_profile(identifier)
    if type(identifier) is not str:return 'off'
    base=identifier.removesuffix('-office-v1')
    for scope in ('user','project'):
        if base.endswith('-memory-'+scope):return scope
    return 'off'


def strip_memory(identifier):
    identifier=strip_profile(identifier)
    mode=memory_mode(identifier)
    if mode=='off':return identifier
    office='-office-v1' if identifier.endswith('-office-v1') else ''
    base=identifier.removesuffix(office) if office else identifier
    return base.removesuffix('-memory-'+mode)+office


def with_memory(identifier,mode):
    if split_profile(identifier)[1] is not None:raise ValueError('Choose memory before accepting the extension profile.')
    if mode not in {'off','user','project'}:raise ValueError('Explicit memory mode required.')
    if memory_mode(identifier)!='off':raise ValueError('Memory capability already selected.')
    if mode=='off':return identifier
    office='-office-v1' if identifier.endswith('-office-v1') else ''
    base=identifier.removesuffix(office) if office else identifier
    return base+'-memory-'+mode+office

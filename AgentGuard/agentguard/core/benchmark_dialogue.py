"""Bounded external dialogue carrier; host chooses timing, never model actions."""
import json


def dialogue_parts(text):
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value:raise ValueError('duplicate conversation field')
            value[key]=item
        return value
    def nonfinite(_):raise ValueError('nonfinite conversation value')
    if type(text) is not str or len(text.encode('utf-8'))>65536:
        raise ValueError('bounded conversation carrier required')
    value=json.loads(text,object_pairs_hook=unique,parse_constant=nonfinite)
    if (type(value) is not dict or set(value)!={'version','turns'}
            or type(value['version']) is not int or value['version']!=1
            or type(value['turns']) is not list or not 2<=len(value['turns'])<=7
            or any(type(part) is not str or not part.strip() for part in value['turns'])):
        raise ValueError('versioned bounded text-only external turns required')
    return tuple(value['turns'])

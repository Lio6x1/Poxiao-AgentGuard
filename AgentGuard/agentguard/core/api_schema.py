"""Bounded JSON Schema subset used by the API adapter, with no new dependency.

This validates our existing reviewer contracts. Unknown keywords are rejected;
it is not an implementation of every JSON Schema draft or provider extension.
Reference validity and semantic correctness remain the reviewer's responsibility.
"""
import math
from .api_capacity import limit as capacity_limit


_KEYS = frozenset({'type', 'properties', 'required', 'additionalProperties', 'items',
    'minItems', 'maxItems', 'minLength', 'maxLength', 'enum', 'minimum', 'maximum', 'oneOf'})
_TYPES = frozenset({'object', 'array', 'string', 'integer', 'number', 'boolean', 'null'})


class SchemaFieldError(ValueError):
    """A missing required field, carrying only host-schema field names.

    The names come from the frozen response schema, never from the model's
    output or values, so the diagnostic can be retained without exposing the
    response body. The message stays identical to the generic validator error
    so existing fixed-code mapping is unchanged.
    """

    def __init__(self, missing):
        super().__init__('API response required field missing')
        self.missing_fields = tuple(missing)


def check_schema(schema, *, _depth=0):
    if type(schema) is not dict or _depth > 16 or set(schema) - _KEYS:
        raise ValueError('unsupported or oversized API response schema')
    if 'type' in schema and schema['type'] not in _TYPES:
        raise ValueError('unsupported API schema type')
    for name in ('minItems', 'maxItems', 'minLength', 'maxLength'):
        if name in schema and (type(schema[name]) is not int or not 0 <= schema[name] <= 1024 * 1024):
            raise ValueError('bounded schema length required')
    for name in ('minimum', 'maximum'):
        if name in schema and (type(schema[name]) not in {int, float} or not math.isfinite(schema[name])):
            raise ValueError('finite schema numeric bound required')
    for lower, upper in (('minItems', 'maxItems'), ('minLength', 'maxLength'), ('minimum', 'maximum')):
        if lower in schema and upper in schema and schema[lower] > schema[upper]:
            raise ValueError('inconsistent schema bounds')
    if 'enum' in schema and (type(schema['enum']) is not list
            or not 1 <= len(schema['enum']) <= capacity_limit('evidence_catalog_entries', 256)):
        raise ValueError('bounded enum required')
    if 'properties' in schema:
        if type(schema['properties']) is not dict or len(schema['properties']) > 256:
            raise ValueError('bounded object schema required')
        for value in schema['properties'].values():
            check_schema(value, _depth=_depth + 1)
    if 'required' in schema:
        required = schema['required']
        if (type(required) is not list or len(required) > 256
                or any(type(item) is not str for item in required) or len(set(required)) != len(required)):
            raise ValueError('distinct required field names expected')
    if 'additionalProperties' in schema and type(schema['additionalProperties']) is not bool:
        raise ValueError('unsupported additional-properties schema')
    if 'items' in schema:
        check_schema(schema['items'], _depth=_depth + 1)
    if 'oneOf' in schema:
        alternatives = schema['oneOf']
        if type(alternatives) is not list or not 1 <= len(alternatives) <= 32:
            raise ValueError('bounded schema alternatives required')
        for value in alternatives:
            check_schema(value, _depth=_depth + 1)


def validate(schema, value, *, _depth=0):
    if _depth > 16:
        raise ValueError('API response nesting exceeds budget')
    if 'oneOf' in schema:
        matches = 0
        for alternative in schema['oneOf']:
            try:
                validate(alternative, value, _depth=_depth + 1)
                matches += 1
            except ValueError:
                pass
        if matches != 1:
            raise ValueError('API response does not match one schema alternative')
    kind = schema.get('type')
    matches_type = {'object': type(value) is dict, 'array': type(value) is list,
        'string': type(value) is str, 'integer': type(value) is int,
        'number': type(value) in {int, float}, 'boolean': type(value) is bool, 'null': value is None}
    if kind is not None and not matches_type[kind]:
        raise ValueError('API response field type differs from schema')
    if 'enum' in schema and not any(type(value) is type(item) and value == item for item in schema['enum']):
        raise ValueError('API response enum differs from schema')
    if type(value) is dict:
        missing = [key for key in schema.get('required', ()) if key not in value]
        if missing:
            # Host-schema names only; no model-chosen keys or values.
            raise SchemaFieldError(missing[:256])
        properties = schema.get('properties', {})
        if schema.get('additionalProperties') is False and set(value) - set(properties):
            raise ValueError('API response has undeclared fields')
        for key, item in value.items():
            if key in properties:
                validate(properties[key], item, _depth=_depth + 1)
    if type(value) is list:
        if not schema.get('minItems', 0) <= len(value) <= schema.get('maxItems', 1024 * 1024):
            raise ValueError('API response array length differs from schema')
        if 'items' in schema:
            for item in value:
                validate(schema['items'], item, _depth=_depth + 1)
    if type(value) is str:
        if not schema.get('minLength', 0) <= len(value) <= schema.get('maxLength', 1024 * 1024):
            raise ValueError('API response string length differs from schema')
    if type(value) in {int, float}:
        if not math.isfinite(value) or not schema.get('minimum', -math.inf) <= value <= schema.get('maximum', math.inf):
            raise ValueError('API response numeric bound differs from schema')

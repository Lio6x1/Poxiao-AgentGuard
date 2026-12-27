"""Host-configured projection of one strict JSON record."""

import json
import math
import re

_FIELD_NAME = re.compile(r"[A-Za-z0-9_]{1,64}\Z")


def _well_formed(value):
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise ValueError("ill-formed Unicode")


def _compile_pattern(pattern):
    """Compile the bounded ASCII subset: literals, classes, and {n}/{m,n}."""
    if type(pattern) is not str or not pattern or len(pattern) > 256:
        raise ValueError("invalid pattern")
    _well_formed(pattern)
    parts = []
    position = 0
    variable_repetitions = 0
    while position < len(pattern):
        char = pattern[position]
        if char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-":
            atom = re.escape(char)
            position += 1
        elif char == "[":
            end = pattern.find("]", position + 1)
            if end < 0:
                raise ValueError("invalid pattern class")
            content = pattern[position + 1:end]
            if not content or re.fullmatch(r"[A-Za-z0-9_-]+", content) is None:
                raise ValueError("invalid pattern class")
            atom = "[" + content + "]"
            position = end + 1
        else:
            raise ValueError("unsupported pattern syntax")
        if position < len(pattern) and pattern[position] == "{":
            end = pattern.find("}", position + 1)
            if end < 0:
                raise ValueError("invalid repetition")
            bounds = pattern[position + 1:end]
            if re.fullmatch(r"[0-9]{1,3}(?:,[0-9]{1,3})?", bounds) is None:
                raise ValueError("invalid repetition")
            low, _, high = bounds.partition(",")
            if int(low) > 256 or int(high or low) > 256 or int(high or low) < int(low):
                raise ValueError("repetition exceeds limit")
            if high and int(high) != int(low):
                variable_repetitions += 1
                if variable_repetitions > 1:
                    raise ValueError("multiple variable repetitions unsupported")
            atom += "{" + bounds + "}"
            position = end + 1
        parts.append(atom)
    try:
        return re.compile("".join(parts), re.ASCII)
    except re.error as error:
        raise ValueError("invalid pattern") from error


def _validated_schema(schema):
    if type(schema) is not dict or set(schema) != {"fields"}:
        raise ValueError("schema must contain only fields")
    fields = schema["fields"]
    if type(fields) is not dict or not 1 <= len(fields) <= 8:
        raise ValueError("schema requires one to eight fields")
    patterns = {}
    for name, rule in fields.items():
        if not isinstance(name, str) or _FIELD_NAME.fullmatch(name) is None:
            raise ValueError("invalid field name")
        if type(rule) is not dict or not {"type", "required", "max_length"} <= set(rule):
            raise ValueError("incomplete field rule")
        if set(rule) - {"type", "required", "max_length", "pattern", "enum"}:
            raise ValueError("unknown field rule")
        if rule["type"] != "string" or type(rule["required"]) is not bool:
            raise ValueError("invalid field type or requirement")
        length = rule["max_length"]
        if type(length) is not int or not 0 <= length <= 256:
            raise ValueError("invalid maximum length")
        if "pattern" in rule and "enum" in rule:
            raise ValueError("pattern and enum are exclusive")
        if "pattern" in rule:
            patterns[name] = _compile_pattern(rule["pattern"])
        if "enum" in rule:
            options = rule["enum"]
            if type(options) is not list or not 1 <= len(options) <= 128:
                raise ValueError("invalid enum")
            if any(type(option) is not str or len(option) > length for option in options):
                raise ValueError("invalid enum entry")
            for option in options:
                _well_formed(option)
            if len(set(options)) != len(options):
                raise ValueError("duplicate enum entry")
    return fields, patterns


def _parsed_record(raw):
    """Parse without duplicate keys or nonfinite values, including ignored data.

    Raw UTF-8 is limited to 65536 bytes, total object members to 128, and
    container depth to 8. Unselected fields never become trusted output.
    """
    if type(raw) is not str:
        raise ValueError("raw record must be a string")
    try:
        if len(raw.encode("utf-8")) > 65536:
            raise ValueError("raw record too large")
    except UnicodeError as error:
        raise ValueError("ill-formed Unicode") from error
    member_count = 0

    def object_pairs(pairs):
        nonlocal member_count
        member_count += len(pairs)
        if member_count > 128:
            raise ValueError("too many object members")
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("non-finite JSON constant")

    try:
        record = json.loads(raw, object_pairs_hook=object_pairs,
                            parse_constant=invalid_constant)
    except (json.JSONDecodeError, RecursionError) as error:
        raise ValueError("invalid JSON") from error
    if type(record) is not dict:
        raise ValueError("record must be an object")

    def visit(value, depth):
        if type(value) is dict:
            if depth > 8:
                raise ValueError("record too deep")
            for key, item in value.items():
                _well_formed(key)
                visit(item, depth + 1)
        elif type(value) is list:
            if depth > 8:
                raise ValueError("record too deep")
            for item in value:
                visit(item, depth + 1)
        elif type(value) is str:
            _well_formed(value)
        elif type(value) is float and not math.isfinite(value):
            raise ValueError("non-finite JSON number")

    visit(record, 1)
    return record


def project_public_record(raw: str, schema: dict) -> str:
    """Return host-authorized string fields as canonical JSON text.

    Invalid schema, ambiguous input, and out-of-contract values raise
    ValueError. The caller must bind source identity and destination.
    """
    fields, patterns = _validated_schema(schema)
    record = _parsed_record(raw)
    projected = {}
    for name, rule in fields.items():
        if name not in record:
            if rule["required"]:
                raise ValueError("required field missing")
            continue
        value = record[name]
        if type(value) is not str or len(value) > rule["max_length"]:
            raise ValueError("projected value has wrong type or length")
        if name in patterns and patterns[name].fullmatch(value) is None:
            raise ValueError("projected value does not match pattern")
        if "enum" in rule and value not in rule["enum"]:
            raise ValueError("projected value not in enum")
        projected[name] = value
    output = json.dumps(projected, ensure_ascii=False, sort_keys=True,
                        separators=(",", ":"), allow_nan=False)
    if len(output.encode("utf-8")) > 4096:
        raise ValueError("projected output too large")
    return output

// Byte-exact reimplementation of agentguard/v5/benchmarks.py::_json
//   json.dumps(value, ensure_ascii=False, sort_keys=True,
//              separators=(',', ':'), allow_nan=False)
//
// The v5 fingerprint is sha256 of this exact string, so any divergence would
// break byte-level comparison with stored Python receipts. Keep this the only
// serializer used for fingerprint-relevant values.

import { createHash } from 'node:crypto';

export function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function assertInteger(value, path) {
  if (typeof value !== 'number') return;
  if (!Number.isFinite(value)) throw new Error(`nonfinite number at ${path}`);
  // Python distinguishes 1 from 1.0. Only integers occur in fingerprint-relevant
  // fields, so reject floats loudly rather than silently re-serializing them.
  if (!Number.isInteger(value)) throw new Error(`non-integer number at ${path}; v5 fixtures use integers only`);
}

/** Recursively sort object keys so JSON.stringify emits Python's sort_keys order. */
function sortDeep(value, path = '$') {
  if (Array.isArray(value)) return value.map((item, i) => sortDeep(item, `${path}[${i}]`));
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = sortDeep(value[key], `${path}.${key}`);
    return out;
  }
  assertInteger(value, path);
  return value;
}

/** Canonical JSON: sorted keys, no whitespace, non-ASCII kept raw. */
export function canonicalJson(value) {
  return JSON.stringify(sortDeep(value));
}

/** sha256 hex of the canonical form of `value`. */
export function fingerprintOf(value) {
  return sha256Hex(Buffer.from(canonicalJson(value), 'utf8'));
}

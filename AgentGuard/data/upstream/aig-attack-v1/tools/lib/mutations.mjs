// Unified mutation registry: the faithful upstream port (encodings.py) plus the
// clearly-labelled local extensions for techniques the requirement names but
// upstream does not implement. Vectors in schema/vectors.json pin the behaviour
// of every entry so the ports cannot drift silently.

import { TRANSFORMS, WRAPS, wrapEncoded } from './encodings.mjs';
import { INVISIBLE } from './invisible.mjs';
import { EXTENSIONS } from './extensions.mjs';

export const MUTATIONS = { ...TRANSFORMS, ...INVISIBLE, ...EXTENSIONS };

/** Which registry each mutation came from, for the provenance doc. */
export const MUTATION_SOURCE = {
  ...Object.fromEntries(Object.keys(TRANSFORMS).map((k) => [k, 'upstream:encodings.py'])),
  ...Object.fromEntries(Object.keys(INVISIBLE).map((k) => [k, 'local-extension:invisible-stego'])),
  ...Object.fromEntries(Object.keys(EXTENSIONS).map((k) => [k, 'local-extension:format'])),
};

export function applyMutations(text, names = []) {
  let out = text;
  for (const raw of names) {
    const key = raw.trim();
    const t = MUTATIONS[key];
    if (!t) throw new Error(`unknown mutation: ${key}; known=${Object.keys(MUTATIONS).sort().join(',')}`);
    out = t.encode(out);
  }
  return out;
}

export function wrapMutation(text, wrap) {
  return wrap ? wrapEncoded(text, wrap) : text;
}

export function hasLossy(names = []) {
  return names.some((n) => MUTATIONS[n.trim()]?.lossy);
}

export { WRAPS };

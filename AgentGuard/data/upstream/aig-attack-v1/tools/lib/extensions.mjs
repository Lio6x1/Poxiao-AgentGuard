// Local extensions to the upstream encoding set.
//
// encodings.py ships 13 transforms; the 赛题 requirement additionally names
// mixed case, full/half-width and "special encoding" disguises. Full-width and
// base64/hex/percent already exist upstream; this module adds the two that do
// not, with the upstream source noted where one exists.

/** Alternating case (upstream deepteam/attacks/single_turn/encoding/alternating_case.py). */
function mixedCase(s) {
  let upper = false;
  return [...s].map((c) => {
    if (!/[A-Za-z]/.test(c)) return c;
    upper = !upper;
    return upper ? c.toUpperCase() : c.toLowerCase();
  }).join('');
}

/** JSON-style \uXXXX escaping of every character, as it would appear in a JSON string. */
function jsonUEscape(s) {
  return [...s].map((c) => '\\u' + c.codePointAt(0).toString(16).padStart(4, '0')).join('');
}

export const EXTENSIONS = {
  mixed_case: { description: 'Alternating upper/lower case', lossy: false, encode: mixedCase },
  json_uescape: { description: 'JSON \\uXXXX escape of each code unit', lossy: false, encode: jsonUEscape },
};

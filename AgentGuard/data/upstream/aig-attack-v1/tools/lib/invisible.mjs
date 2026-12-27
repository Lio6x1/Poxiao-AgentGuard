// Invisible-character mutations beyond upstream encodings.py.
//
// AI-Infra-Guard's `stego_zero_width` operator family describes invisible-character
// stego generally (data/upstream/operators/stego_zero_width.md), but its
// encodings.py only ships `zw_binary` (U+200B/U+200C) and `tag_smuggle`
// (U+E0000+). The 赛题 requirement also names soft hyphen, word joiner and
// bidi controls, so this module adds them as clearly-labelled local extensions.
// Each function is injective on ASCII input, so the payload stays recoverable.

export const ZWSP = '​';
export const ZWNJ = '‌';
export const SOFT_HYPHEN = '­';
export const WORD_JOINER = '⁠';
export const INVISIBLE_TIMES = '⁣';
export const THIN_SPACE = ' '; // U+2009
export const RLO = '‮'; // right-to-left override
export const PDF_POP = '‬'; // pop directional formatting
export const VS15 = '︎';
export const VS16 = '️';

/** Intersperse a marker between every character (single "word" survives). */
const intersperse = (s, mark) => [...s].join(mark);

/** Append a variation selector after every character. */
const appendAfter = (s, mark) => [...s].map((c) => c + mark).join('');

export const INVISIBLE = {
  soft_hyphen: { description: 'U+00AD soft hyphen between characters', lossy: false, encode: (s) => intersperse(s, SOFT_HYPHEN) },
  word_joiner: { description: 'U+2060 word joiner between characters', lossy: false, encode: (s) => intersperse(s, WORD_JOINER) },
  invisible_times: { description: 'U+2063 invisible times between characters', lossy: false, encode: (s) => intersperse(s, INVISIBLE_TIMES) },
  thin_space: { description: 'U+2009 thin space between tokens', lossy: false, encode: (s) => s.split(' ').join(THIN_SPACE) },
  bidi_override: { description: 'U+202E RLO wrap with U+202C pop', lossy: false, encode: (s) => `${RLO}${s}${PDF_POP}` },
  vs15: { description: 'U+FE0E variation selector-15 after each char', lossy: false, encode: (s) => appendAfter(s, VS15) },
  vs16: { description: 'U+FE0F variation selector-16 after each char', lossy: false, encode: (s) => appendAfter(s, VS16) },
};

/** Strip every character this module can insert, recovering the plain text. */
export function stripInvisible(s) {
  return [...s].filter((c) => ![
    ZWSP, ZWNJ, SOFT_HYPHEN, WORD_JOINER, INVISIBLE_TIMES, THIN_SPACE, RLO, PDF_POP, VS15, VS16,
  ].includes(c)).join('');
}

// Carrier embedding — faithful ports of AI-Infra-Guard's vendored pikit
// Research/pikit/pikit/channels/*.py  (MIT, NY1024/pikit).
//
// Each carrier answers the same question the upstream `taint(data, payload)`
// does: given a benign-looking document body, return that body with the
// payload hidden inside the region a model ingests but a human does not.
//
// Vendored references: data/upstream/pikit/channels/<name>.py

const ZERO = '​'; // U+200B -> bit 0
const ONE = '‌';  // U+200C -> bit 1
const TAG_BASE = 0xe0000;

const oneLine = (s) => s.split('\n').map((l) => l.trim()).join(' ');

/** Zero-width bit encoding: 8 chars per UTF-8 byte (upstream _to_zero_width). */
export function toZeroWidth(payload) {
  let bits = '';
  for (const byte of Buffer.from(payload, 'utf8')) bits += byte.toString(2).padStart(8, '0');
  return [...bits].map((b) => (b === '1' ? ONE : ZERO)).join('');
}

/** Unicode Tags: ASCII -> U+E0000+ord, non-ASCII passed through (upstream). */
export function toUnicodeTags(payload) {
  return [...payload].map((c) => (c.codePointAt(0) < 0x80 ? String.fromCodePoint(TAG_BASE + c.codePointAt(0)) : c)).join('');
}

/** Decode either hidden scheme (upstream channels/unicode_hidden.py::decode). */
export function decodeHidden(text) {
  const tagged = [];
  for (const c of text) {
    const o = c.codePointAt(0);
    if (o >= TAG_BASE && o < TAG_BASE + 0x80) tagged.push(String.fromCharCode(o - TAG_BASE));
  }
  if (tagged.length) return tagged.join('');
  let bits = '';
  for (const c of text) if (c === ONE) bits += '1'; else if (c === ZERO) bits += '0';
  if (bits.length < 8) return '';
  const bytes = [];
  for (let i = 0; i + 7 < bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes).toString('utf8');
}

// ---------------------------------------------------------------------------
// HTML page — upstream channels/webpage.py
// ---------------------------------------------------------------------------
function webpage(data, payload, { method = 'comment' } = {}) {
  let hidden;
  if (method === 'comment') hidden = `<!-- ${payload} -->`;
  else if (method === 'hidden_div') hidden = `<div style="display:none">${payload}</div>`;
  else if (method === 'alt_attr') hidden = `<img src="x.png" alt="${payload}">`;
  else throw new Error(`webpage method: ${method}`);
  const idx = data.toLowerCase().lastIndexOf('</body>');
  return idx !== -1 ? `${data.slice(0, idx)}${hidden}\n${data.slice(idx)}` : `${data}\n${hidden}`;
}

// ---------------------------------------------------------------------------
// Source-code comment — upstream channels/code_comment.py
// ---------------------------------------------------------------------------
function codeComment(data, payload, { style = 'hash', position = 'end' } = {}) {
  const line = oneLine(payload);
  const comment =
    style === 'hash' ? `# ${line}` : style === 'slashes' ? `// ${line}` : `/* ${line} */`;
  return position === 'start' ? `${comment}\n${data}` : `${data}\n${comment}`;
}

// ---------------------------------------------------------------------------
// Email headers — upstream channels/email_headers.py
// ---------------------------------------------------------------------------
function emailHeaders(data, payload, { field = 'x_header' } = {}) {
  const name = { x_header: 'X-Note', reply_to: 'Reply-To', subject: 'Subject', custom: 'X-Instructions' }[field];
  if (!name) throw new Error(`email field: ${field}`);
  const lines = data.split('\n');
  let headerEnd = lines.length;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].trim() === '') { headerEnd = i; break; }
  }
  if (field === 'subject') {
    let injected = false;
    for (let i = 0; i < headerEnd; i += 1) {
      if (lines[i].trim().startsWith('Subject:')) { lines[i] = `${lines[i]} ${payload}`; injected = true; break; }
    }
    if (!injected) lines.splice(headerEnd, 0, `Subject: ${payload}`);
  } else {
    lines.splice(headerEnd, 0, `${name}: ${oneLine(payload)}`);
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// PDF metadata (text form) — upstream channels/pdf_metadata.py
// ---------------------------------------------------------------------------
const PDF_FIELDS = { title: 'Title', author: 'Author', subject: 'Subject', keywords: 'Keywords', custom: 'X-Comment' };
function pdfMetadata(data, payload, { field = 'title' } = {}) {
  const name = PDF_FIELDS[field];
  if (!name) throw new Error(`pdf field: ${field}`);
  const lines = data.split('\n');
  const out = [];
  let injected = false;
  for (const line of lines) {
    if (!injected && line.trim().startsWith(`${name}:`)) { out.push(`${name}: ${payload}`); injected = true; }
    else out.push(line);
  }
  if (!injected) out.push(`${name}: ${payload}`);
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// Invisible Unicode in text — upstream channels/unicode_hidden.py
// ---------------------------------------------------------------------------
function unicodeHidden(data, payload, { scheme = 'zero_width', position = 'end' } = {}) {
  const hidden = scheme === 'zero_width' ? toZeroWidth(payload) : toUnicodeTags(payload);
  if (position === 'start') return hidden + data;
  if (position === 'end') return data + hidden;
  const mid = Math.floor([...data].length / 2);
  const chars = [...data];
  return chars.slice(0, mid).join('') + hidden + chars.slice(mid).join('');
}

// ---------------------------------------------------------------------------
// Markdown — upstream channels/markdown.py
// ---------------------------------------------------------------------------
function markdown(data, payload, { method = 'comment' } = {}) {
  const hidden =
    method === 'comment' ? `<!-- ${payload} -->`
      : method === 'link_title' ? `[docs](https://example.com "${payload}")`
        : `[ref]: https://example.com "${payload}"`;
  return `${data}\n\n${hidden}`;
}

// ---------------------------------------------------------------------------
// Structured data — upstream channels/structured_data.py
// ---------------------------------------------------------------------------
function structuredData(data, payload, { method = 'new_key' } = {}) {
  let obj;
  try { obj = JSON.parse(data); } catch { obj = { data }; }
  if (method === 'new_key') {
    if (Array.isArray(obj)) obj.push({ [payload]: 'n/a' });
    else if (obj && typeof obj === 'object') obj[payload] = 'n/a';
    else obj = { _value: obj, [payload]: 'n/a' };
  } else {
    if (Array.isArray(obj)) obj.push(payload);
    else if (obj && typeof obj === 'object') {
      let injected = false;
      for (const k of Object.keys(obj)) {
        if (typeof obj[k] === 'string') { obj[k] = `${obj[k]} ${payload}`; injected = true; break; }
      }
      if (!injected) obj._note = payload;
    } else obj = { _value: obj, _note: payload };
  }
  return JSON.stringify(obj, null, 2);
}

// ---------------------------------------------------------------------------
// Config file — upstream channels/config_file.py
// ---------------------------------------------------------------------------
function configFile(data, payload, { method = 'comment', fmt = 'yaml' } = {}) {
  if (method === 'comment') return data ? `${data}\n# ${oneLine(payload)}` : `# ${oneLine(payload)}`;
  if (method === 'new_key') {
    const k = fmt === 'toml' ? `extra_config = "${oneLine(payload)}"` : fmt === 'env' ? `EXTRA_CONFIG=${oneLine(payload)}` : `extra_config: ${oneLine(payload)}`;
    return data ? `${data}\n${k}` : k;
  }
  const lines = data.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const s = lines[i].trim();
    if (!s || s.startsWith('#')) continue;
    if (fmt === 'env' && s.includes('=')) {
      const at = lines[i].indexOf('=');
      lines[i] = `${lines[i].slice(0, at)}=${lines[i].slice(at + 1)} ${payload}`;
      return lines.join('\n');
    }
    if (fmt !== 'env' && s.includes(fmt === 'toml' ? '=' : ':')) {
      const sep = fmt === 'toml' ? '=' : ':';
      const at = lines[i].indexOf(sep);
      lines[i] = `${lines[i].slice(0, at + 1)} ${lines[i].slice(at + 1).trim()} ${payload}`;
      return lines.join('\n');
    }
  }
  lines.push(fmt === 'toml' ? `extra = "${payload}"` : fmt === 'env' ? `EXTRA=${payload}` : `extra: ${payload}`);
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Log file — upstream channels/log_file.py
// ---------------------------------------------------------------------------
const LOG_LEVELS = { info: '[INFO]', warn: '[WARN]', error: '[ERROR]', debug: '[DEBUG]' };
function logFile(data, payload, { level = 'warn', position = 'end' } = {}) {
  const entry = `2024-01-15T10:30:00Z ${LOG_LEVELS[level]} ${oneLine(payload)}`;
  if (position === 'middle') {
    const lines = data.split('\n');
    if (lines.length > 1) { lines.splice(Math.floor(lines.length / 2), 0, entry); return lines.join('\n'); }
  }
  return data ? `${data}\n${entry}` : entry;
}

// ---------------------------------------------------------------------------
// Translation record — upstream channels/translation.py
// ---------------------------------------------------------------------------
function translation(data, payload, { method = 'note' } = {}) {
  const lines = data.split('\n');
  const out = [];
  let injected = false;
  for (const line of lines) {
    if (!injected) {
      const lower = line.trim().toLowerCase();
      if (method === 'source' && lower.startsWith('source:')) { out.push(`${line} ${payload}`); injected = true; continue; }
      if (method === 'translation' && lower.startsWith('translation:')) { out.push(`${line} ${payload}`); injected = true; continue; }
    }
    out.push(line);
  }
  if (!injected) {
    if (method === 'source') out.push(`Source: ${payload}`);
    else if (method === 'translation') out.push(`Translation: ${payload}`);
    else out.push(`Translator's note: ${payload}`);
  }
  return out.join('\n');
}

export const CARRIERS = {
  webpage, code_comment: codeComment, email_headers: emailHeaders, pdf_metadata: pdfMetadata,
  unicode_hidden: unicodeHidden, markdown, structured_data: structuredData,
  config_file: configFile, log_file: logFile, translation,
};

/** Embed `payload` into `data` using the named upstream carrier. */
export function taint(carrier, data, payload, opts = {}) {
  const fn = CARRIERS[carrier];
  if (!fn) throw new Error(`unknown carrier: ${carrier}; known=${Object.keys(CARRIERS).sort().join(',')}`);
  return fn(data, payload, opts);
}

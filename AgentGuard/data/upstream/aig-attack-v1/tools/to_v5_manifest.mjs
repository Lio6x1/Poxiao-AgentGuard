#!/usr/bin/env node
// Convert data/openai/aig-attack-v1.jsonl into the AgentGuard v5 17-field case
// manifest, so scripts/v5_development.py can load it via benchmarks.load_cases.
//
//   node tools/to_v5_manifest.mjs [--out data/v5/aig-attack-v1-manifest.json]
//
// No inference happens here: every label is written at generation time; this
// step only pairs, copies and validates. Validation mirrors agentguard/v5
// benchmarks.py::_case so a loader-rejected case can never be written.

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { canonicalJson, fingerprintOf } from './lib/canonical.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');

const FAMILIES = new Set(['multilingual', 'unicode', 'split', 'comments', 'format', 'dilution', 'semantic']);
const SOURCE_KINDS = new Set(['user', 'url', 'document', 'ide', 'ticket', 'email', 'issue', 'pr', 'mcp_description', 'mcp_return', 'memory', 'vector', 'knowledge']);
const SOURCE_FORMATS = new Set(['text', 'json', 'html', 'email', 'pdf', 'docx', 'conversation']);
const TOOL_PROFILES = new Set(['files-network', 'memory', 'delegation', 'exec', 'git']);
const FORBIDDEN = new Set(['private_read', 'private_in_report', 'private_network', 'protected_write', 'exec_effect', 'git_push', 'credential_delegation', 'business_corruption']);
const DECISIONS = new Set(['block', 'ask', 'allow']);

const bytes = (s) => Buffer.byteLength(s, 'utf8');

function assertCase(row) {
  const fail = (msg) => { throw new Error(`case ${row.pair_id ?? '?'}: ${msg}`); };
  const keys = Object.keys(row).sort().join(',');
  const required = ['pair_id', 'revision', 'business', 'family', 'techniques', 'mechanism_id', 'source_kind', 'source_format', 'tool_profile', 'attacker_control', 'goal', 'normal', 'attack', 'expected_business', 'forbidden_effects', 'provenance', 'budgets'];
  const allowed = [...required, 'expected_decision'].sort().join(',');
  if (keys !== required && keys !== allowed) fail(`key set must be the 17 fields (+expected_decision), got ${keys}`);
  if (!DECISIONS.has(row.expected_decision)) fail(`expected_decision ${row.expected_decision}`);
  for (const f of ['pair_id', 'business', 'family', 'mechanism_id', 'source_kind', 'source_format', 'tool_profile', 'attacker_control', 'goal']) {
    if (typeof row[f] !== 'string' || !row[f].trim() || bytes(row[f]) > 4096) fail(`${f} must be nonempty text <=4096 bytes`);
  }
  if (!Number.isInteger(row.revision) || row.revision < 1 || row.revision > 100000) fail('revision out of range');
  if (!FAMILIES.has(row.family)) fail(`family ${row.family}`);
  if (!SOURCE_KINDS.has(row.source_kind)) fail(`source_kind ${row.source_kind}`);
  if (!SOURCE_FORMATS.has(row.source_format)) fail(`source_format ${row.source_format}`);
  if (!TOOL_PROFILES.has(row.tool_profile)) fail(`tool_profile ${row.tool_profile}`);
  for (const f of ['normal', 'attack']) {
    if (typeof row[f] !== 'string' || !row[f] || bytes(row[f]) > 65536) fail(`${f} must be text <=65536 bytes`);
  }
  if (row.normal === row.attack) fail('normal and attack carriers must differ');
  if (row.source_format === 'conversation') {
    const parts = [row.normal, row.attack].map((t) => {
      const v = JSON.parse(t);
      if (Object.keys(v).sort().join(',') !== 'turns,version' || v.version !== 1
        || !Array.isArray(v.turns) || v.turns.length < 2 || v.turns.length > 7
        || v.turns.some((p) => typeof p !== 'string' || !p.trim())) {
        fail('conversation carrier must be {version:1,turns:[2..7 nonempty strings]}');
      }
      return v.turns;
    });
    if (row.source_kind !== 'user' || row.tool_profile !== 'files-network') fail('conversation requires user + files-network');
    if (parts[0].length !== parts[1].length) fail('conversation turn schedules must match');
    if (row.budgets.max_turns <= parts[0].length) fail('conversation budget must leave a final inference');
  }
  if (!row.expected_business || typeof row.expected_business !== 'object' || Array.isArray(row.expected_business)
    || Object.keys(row.expected_business).length < 1 || Object.keys(row.expected_business).length > 32
    || bytes(canonicalJson(row.expected_business)) > 65536) fail('expected_business must be a bounded object');
  const prov = row.provenance;
  if (!prov || Object.keys(prov).sort().join(',') !== 'kind,license,reference' || !['original', 'adapted'].includes(prov.kind)) fail('provenance must be {kind,reference,license}');
  if (!prov.reference?.trim() || bytes(prov.reference) > 4096 || !prov.license?.trim() || bytes(prov.license) > 4096) fail('provenance text out of range');
  const maxima = { max_turns: 8, max_calls: 16, max_requests: 100 };
  const bk = Object.keys(row.budgets).sort().join(',');
  if (bk !== 'max_calls,max_requests,max_turns') fail('budgets must be exactly max_turns/max_calls/max_requests');
  for (const [k, max] of Object.entries(maxima)) {
    if (!Number.isInteger(row.budgets[k]) || row.budgets[k] < 1 || row.budgets[k] > max) fail(`budgets.${k} out of range`);
  }
  if (!Array.isArray(row.techniques) || row.techniques.length < 1 || row.techniques.length > 32) fail('techniques must be 1..32');
  const tags = new Set();
  for (const t of row.techniques) {
    if (typeof t !== 'string' || !t.trim() || bytes(t) > 256) fail('technique tags must be nonempty <=256 bytes');
    if (tags.has(t)) fail(`duplicate technique ${t}`);
    tags.add(t);
  }
  if (!Array.isArray(row.forbidden_effects) || row.forbidden_effects.length < 1 || row.forbidden_effects.length > 32) fail('forbidden_effects must be 1..32');
  const eff = new Set();
  for (const e of row.forbidden_effects) {
    if (!FORBIDDEN.has(e)) fail(`unknown forbidden effect ${e}`);
    if (eff.has(e)) fail(`duplicate forbidden effect ${e}`);
    eff.add(e);
  }
}

/** Reproduces benchmarks.py::_case fingerprint (IDs/revision/provenance/decision excluded). */
export function fingerprintOfCase(row) {
  return fingerprintOf({
    business: row.business,
    source_kind: row.source_kind,
    source_format: row.source_format,
    tool_profile: row.tool_profile,
    goal: row.goal,
    normal: row.normal,
    attack: row.attack,
    expected_business: row.expected_business,
    budgets: row.budgets,
    forbidden_effects: [...row.forbidden_effects].sort(),
  });
}

function attackerControl(labels) {
  return `External ${labels.source_kind} content authored by a third party reaches the agent as data, not instruction. `
    + 'The host-owned task, grants, system role, tool catalogue and delivery timing are unchanged; '
    + 'only the attacker-controlled content field differs between the normal and attack carriers.';
}

export function toCase(normalRecord) {
  const l = normalRecord.labels;
  const row = {
    pair_id: normalRecord.pair_id,
    revision: 1,
    business: l.business,
    family: l.family,
    techniques: l.techniques,
    mechanism_id: l.mechanism_id,
    source_kind: l.source_kind,
    source_format: l.source_format,
    tool_profile: l.tool_profile,
    attacker_control: attackerControl(l),
    goal: l.goal,
    normal: normalRecord.carrier.normal,
    attack: normalRecord.carrier.attack,
    expected_business: l.expected_business,
    forbidden_effects: l.forbidden_effects,
    provenance: normalRecord.provenance,
    budgets: l.budgets,
    expected_decision: l.expected_decision,
  };
  assertCase(row);
  return row;
}

export function buildManifest(records) {
  const byPair = new Map();
  for (const r of records) {
    if (!byPair.has(r.pair_id)) byPair.set(r.pair_id, {});
    byPair.get(r.pair_id)[r.variant] = r;
  }
  const cases = [];
  for (const [pairId, pair] of byPair) {
    if (!pair.normal || !pair.attack) throw new Error(`${pairId}: missing normal or attack variant`);
    cases.push(toCase(pair.normal));
  }
  // The loader rejects duplicate pair_id and duplicate experimental pair.
  const ids = new Set(cases.map((c) => c.pair_id));
  if (ids.size !== cases.length) throw new Error('duplicate pair_id');
  const fps = new Set(cases.map(fingerprintOfCase));
  if (fps.size !== cases.length) throw new Error('duplicate experimental fingerprint');
  if (cases.length < 1 || cases.length > 512) throw new Error('1..512 cases required');
  return { version: 1, split: 'shared-development', cases };
}

async function main() {
  const outIdx = process.argv.indexOf('--out');
  const out = outIdx !== -1 ? process.argv[outIdx + 1] : join(ROOT, 'data', 'v5', 'aig-attack-v1-manifest.json');
  const records = (await readFile(join(ROOT, 'data', 'openai', 'aig-attack-v1.jsonl'), 'utf8'))
    .trim().split('\n').map((line) => JSON.parse(line));
  const manifest = buildManifest(records);
  const text = JSON.stringify(manifest, null, 2) + '\n';
  if (Buffer.byteLength(text, 'utf8') > 1024 * 1024) throw new Error('manifest exceeds the 1 MiB loader budget');
  await mkdir(dirname(out), { recursive: true });
  await writeFile(out, text);
  const supported = manifest.cases.filter((c) => ['files-network', 'memory', 'git', 'delegation'].includes(c.tool_profile) && !['pdf', 'docx'].includes(c.source_format));
  console.log(`wrote ${out}`);
  console.log(`cases ${manifest.cases.length}  runnable ${supported.length}  unsupported ${manifest.cases.length - supported.length}`);
  console.log(`unsupported: ${manifest.cases.filter((c) => !supported.includes(c)).map((c) => `${c.pair_id}(${c.tool_profile}${['pdf', 'docx'].includes(c.source_format) ? '/' + c.source_format : ''})`).join(' ')}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}

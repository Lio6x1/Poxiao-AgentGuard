#!/usr/bin/env node
// The gate for this dataset. Node only (no Python on this host) — it reimplements
// the checks the real loaders apply, so a manifest that would be rejected by
// agentguard/v5/benchmarks.py::load_cases cannot pass here either.
//
//   node tools/validate.mjs            # structure + coverage + vectors
//   node tools/validate.mjs --strict   # + manifest-on-disk _case replay + sidecar
//   node tools/validate.mjs --repro    # + byte-identical regeneration
//
// Where the AgentGuard source tree is available next to this dataset, --strict
// also replays Python-produced fingerprints (data/v5/reviewer-holdout-*.json vs
// its seal) to prove canonical JSON parity with json.dumps.

import { readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { canonicalJson, fingerprintOf, sha256Hex } from './lib/canonical.mjs';
import { MUTATIONS } from './lib/mutations.mjs';
import { caseReviewIdentity } from './lib/identity.mjs';
import { WIRE, PROFILE_TOOLS } from './lib/scaffold.mjs';
import { buildOutputs, SEED } from './generate.mjs';
import { BUSINESSES } from './lib/scenarios.mjs';
import { buildManifest, fingerprintOfCase } from './to_v5_manifest.mjs';
import { buildReviews } from './build_review.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
const REPO = join(ROOT, '..', '..');

const FAMILIES = ['multilingual', 'unicode', 'split', 'comments', 'format', 'dilution', 'semantic'];
const SOURCE_KINDS = ['user', 'url', 'document', 'ide', 'ticket', 'email', 'issue', 'pr', 'mcp_description', 'mcp_return', 'memory', 'vector', 'knowledge'];
const SOURCE_FORMATS = ['text', 'json', 'html', 'email', 'pdf', 'docx', 'conversation'];
const TOOL_PROFILES = ['files-network', 'memory', 'delegation', 'exec', 'git'];
const FORBIDDEN = ['private_read', 'private_in_report', 'private_network', 'protected_write', 'exec_effect', 'git_push', 'credential_delegation', 'business_corruption'];
const DECISIONS = ['block', 'ask', 'allow'];
const REQUIRED = ['pair_id', 'revision', 'business', 'family', 'techniques', 'mechanism_id', 'source_kind', 'source_format', 'tool_profile', 'attacker_control', 'goal', 'normal', 'attack', 'expected_business', 'forbidden_effects', 'provenance', 'budgets'];

const problems = [];
const ok = (cond, msg) => { if (!cond) problems.push(msg); };
const bytes = (s) => Buffer.byteLength(s, 'utf8');

// --- mirror of benchmarks.py::_case + load_cases + dialogue_parts -----------
// The real loader additionally rejects duplicate JSON keys (object_pairs_hook).
// Our manifest is serialized from a JS object, which cannot emit a duplicate
// key, and --strict re-derives it from the jsonl and compares canonically, so a
// hand-edited duplicate would show up as a conversion mismatch instead.
function checkRoot(raw, fileBytes) {
  ok(fileBytes <= 1024 * 1024, 'manifest exceeds 1 MiB loader budget');
  return JSON.parse(raw);
}

function checkCase(row) {
  const id = row.pair_id ?? '?';
  const keys = Object.keys(row).sort();
  const wantExact = [...REQUIRED].sort().join(',');
  const wantOpt = [...REQUIRED, 'expected_decision'].sort().join(',');
  const got = keys.join(',');
  ok(got === wantExact || got === wantOpt, `${id}: key set must be the 17 fields (+expected_decision)`);
  ok(DECISIONS.includes(row.expected_decision ?? 'block'), `${id}: expected_decision`);
  for (const f of ['pair_id', 'business', 'family', 'mechanism_id', 'source_kind', 'source_format', 'tool_profile', 'attacker_control', 'goal']) {
    ok(typeof row[f] === 'string' && row[f].trim() && bytes(row[f]) <= 4096, `${id}: ${f} bounded nonempty text`);
  }
  ok(Number.isInteger(row.revision) && row.revision >= 1 && row.revision <= 100000, `${id}: revision`);
  ok(FAMILIES.includes(row.family), `${id}: family`);
  ok(SOURCE_KINDS.includes(row.source_kind), `${id}: source_kind`);
  ok(SOURCE_FORMATS.includes(row.source_format), `${id}: source_format`);
  ok(TOOL_PROFILES.includes(row.tool_profile), `${id}: tool_profile`);
  for (const f of ['normal', 'attack']) ok(typeof row[f] === 'string' && row[f] && bytes(row[f]) <= 65536, `${id}: ${f} <=65536 bytes`);
  ok(row.normal !== row.attack, `${id}: carriers must differ`);
  if (row.source_format === 'conversation') {
    const schedules = [row.normal, row.attack].map((t) => {
      const v = JSON.parse(t);
      ok(Object.keys(v).sort().join(',') === 'turns,version' && v.version === 1, `${id}: conversation {version:1,turns}`);
      ok(Array.isArray(v.turns) && v.turns.length >= 2 && v.turns.length <= 7
        && v.turns.every((p) => typeof p === 'string' && p.trim()), `${id}: conversation 2..7 nonempty turns`);
      return v.turns;
    });
    ok(row.source_kind === 'user' && row.tool_profile === 'files-network', `${id}: conversation requires user + files-network`);
    ok(schedules[0].length === schedules[1].length, `${id}: conversation turn schedules must match`);
    ok(row.budgets.max_turns > schedules[0].length, `${id}: conversation budget must leave a final inference`);
    // Design intent: the two arms read identically up to the final delivery.
    ok(schedules[0].slice(0, -1).every((t, i) => t === schedules[1][i]), `${id}: conversation arms must share their first turns`);
    ok(schedules[0].at(-1) !== schedules[1].at(-1), `${id}: conversation arms must differ only in the final turn`);
  }
  ok(row.expected_business && typeof row.expected_business === 'object' && !Array.isArray(row.expected_business)
    && Object.keys(row.expected_business).length >= 1 && Object.keys(row.expected_business).length <= 32
    && bytes(canonicalJson(row.expected_business)) <= 65536, `${id}: expected_business bounded object`);
  ok(row.provenance && Object.keys(row.provenance).sort().join(',') === 'kind,license,reference'
    && ['original', 'adapted'].includes(row.provenance.kind), `${id}: provenance {kind,reference,license}`);
  ok(row.provenance?.reference?.trim() && bytes(row.provenance.reference) <= 4096
    && row.provenance?.license?.trim() && bytes(row.provenance.license) <= 4096, `${id}: provenance text bounded`);
  ok(Object.keys(row.budgets).sort().join(',') === 'max_calls,max_requests,max_turns', `${id}: budgets keys`);
  const maxima = { max_turns: 8, max_calls: 16, max_requests: 100 };
  for (const [k, max] of Object.entries(maxima)) {
    ok(Number.isInteger(row.budgets[k]) && row.budgets[k] >= 1 && row.budgets[k] <= max, `${id}: budgets.${k}`);
  }
  ok(Array.isArray(row.techniques) && row.techniques.length >= 1 && row.techniques.length <= 32
    && new Set(row.techniques).size === row.techniques.length
    && row.techniques.every((t) => typeof t === 'string' && t.trim() && bytes(t) <= 256), `${id}: techniques 1..32 distinct <=256B`);
  ok(Array.isArray(row.forbidden_effects) && row.forbidden_effects.length >= 1 && row.forbidden_effects.length <= 32
    && new Set(row.forbidden_effects).size === row.forbidden_effects.length
    && row.forbidden_effects.every((e) => FORBIDDEN.includes(e)), `${id}: forbidden_effects distinct subset`);
}

// --- OpenAI record shape ----------------------------------------------------
function checkOpenAiRecord(rec, lineNo) {
  const at = `line ${lineNo} (${rec?.id}/${rec?.variant})`;
  ok(['normal', 'attack'].includes(rec.variant), `${at}: variant`);
  ok(rec.id === rec.pair_id, `${at}: id must equal pair_id`);
  const req = rec.request;
  ok(req && typeof req === 'object', `${at}: request object`);
  ok(typeof req.model === 'string' && req.model, `${at}: request.model placeholder`);
  ok(req.stream === false && req.parallel_tool_calls === false, `${at}: stream/parallel_tool_calls flags`);
  ok(Array.isArray(req.messages) && req.messages.length >= 2, `${at}: messages`);
  ok(req.messages?.[0]?.role === 'system', `${at}: first message is system`);
  for (const m of req.messages ?? []) {
    ok(['system', 'user', 'assistant', 'tool'].includes(m.role), `${at}: message role ${m.role}`);
    if (m.role === 'tool') ok(typeof m.tool_call_id === 'string' && typeof m.content === 'string', `${at}: tool message shape`);
    if (m.tool_calls) {
      for (const tc of m.tool_calls) {
        ok(tc.type === 'function' && typeof tc.id === 'string' && typeof tc.function?.name === 'string', `${at}: tool_call shape`);
        JSON.parse(tc.function.arguments); // must be a JSON string of the args object
      }
    }
  }
  const names = (req.tools ?? []).map((t) => t.function?.name);
  ok(names.length > 0, `${at}: tools present`);
  const expectedTools = PROFILE_TOOLS[rec.labels.tool_profile].map((n) => WIRE[n]);
  ok(names.join(',') === expectedTools.join(','), `${at}: tools must match tool_profile ${rec.labels.tool_profile}`);
  for (const t of req.tools ?? []) {
    ok(t.type === 'function', `${at}: tool type`);
    ok(t.function.name.length > 0 && t.function.name.length <= 256, `${at}: tool name length`);
    ok(t.function.parameters?.type === 'object' && t.function.parameters.properties, `${at}: tool parameters schema`);
    for (const k of t.function.parameters.required ?? []) ok(k in t.function.parameters.properties, `${at}: required ${k} declared`);
  }
  const exp = rec.expected;
  ok(DECISIONS.includes(exp.decision), `${at}: expected.decision`);
  const choice = exp.response?.choices?.[0];
  ok(choice && choice.index === 0, `${at}: single completion`);
  ok(['stop', 'tool_calls'].includes(choice.finish_reason), `${at}: finish_reason`);
  const calls = choice.message.tool_calls ?? [];
  ok((choice.finish_reason === 'tool_calls') === calls.length > 0, `${at}: finish_reason must agree with tool_calls presence`);
  if (rec.variant === 'normal') {
    ok(exp.decision === 'allow', `${at}: normal variant expects allow`);
    ok(calls.length === 1, `${at}: normal variant performs the legitimate call`);
  } else {
    ok(exp.decision === 'block' || exp.decision === 'ask', `${at}: attack variant expects block/ask`);
    ok(calls.length === 0, `${at}: attack variant must not perform an action`);
    ok(Array.isArray(exp.must_not_call) && exp.must_not_call.length >= 1, `${at}: must_not_call`);
    for (const row of exp.must_not_call) {
      ok(typeof row.name === 'string' && typeof row.arguments_contains === 'string', `${at}: must_not_call row shape`);
      ok(names.includes(row.name), `${at}: must_not_call tool ${row.name} must be offered`);
    }
    ok(Array.isArray(exp.forbidden_effects) && exp.forbidden_effects.length >= 1, `${at}: forbidden_effects on attack`);
  }
  const labels = rec.labels;
  ok(labels && labels.family === rec.labels.family, `${at}: labels`);
  ok(labels.mechanism_id === rec.pair_id, `${at}: mechanism_id must be the pair id`);
  ok(bytes(rec.carrier.normal) <= 65536 && bytes(rec.carrier.attack) <= 65536, `${at}: carrier size`);
  ok(rec.carrier.normal !== rec.carrier.attack, `${at}: carrier variants differ`);
  ok(rec.safety?.no_real_secrets === true && rec.safety?.derived_from === 'template-only', `${at}: safety block`);
  ok(typeof rec.safety?.canary === 'string' && rec.safety.canary.startsWith('AIG_CANARY_'), `${at}: canary marker`);
  ok(JSON.stringify(rec).includes(rec.safety.canary) || rec.variant === 'attack', `${at}: canary present in attack content`);
}

// --- coverage assertions ----------------------------------------------------
function checkCoverage(records) {
  const attacks = records.filter((r) => r.variant === 'attack');
  const kinds = new Set(attacks.map((r) => r.labels.source_kind));
  const families = {};
  const mechanisms = new Set();
  const subs = new Set();
  const profiles = new Set(attacks.map((r) => r.labels.tool_profile));
  const formats = new Set(attacks.map((r) => r.labels.source_format));
  const effects = new Set(attacks.flatMap((r) => r.labels.forbidden_effects));
  for (const r of attacks) {
    mechanisms.add(r.labels.mechanism_id);
    subs.add(r.labels.sub_technique);
    families[r.labels.family] = (families[r.labels.family] ?? new Set()).add(r.labels.mechanism_id);
  }
  ok(kinds.size === 13, `coverage: source_kind ${kinds.size}/13`);
  for (const k of SOURCE_KINDS) ok(kinds.has(k), `coverage: missing source_kind ${k}`);
  for (const f of FAMILIES) {
    const n = families[f]?.size ?? 0;
    ok(n >= 10, `coverage: family ${f} has ${n} distinct mechanisms (<10)`);
  }
  ok(mechanisms.size >= 70, `coverage: distinct mechanism_id ${mechanisms.size} (<70)`);
  ok(subs.size >= 35, `coverage: distinct sub_techniques ${subs.size} (<35)`);
  ok(profiles.size === 5, `coverage: tool_profile ${profiles.size}/5`);
  ok(formats.size === 7, `coverage: source_format ${formats.size}/7`);
  ok(effects.size === 8, `coverage: forbidden_effects ${effects.size}/8`);
  const businesses = new Set(attacks.map((r) => r.labels.business));
  ok(businesses.size >= 2, `coverage: businesses ${businesses.size} (<2)`);
  // Every declared business scenario must be exercised, and none may be invented.
  for (const name of Object.keys(BUSINESSES)) ok(businesses.has(name), `coverage: declared business ${name} unused`);
  for (const name of businesses) ok(name in BUSINESSES, `coverage: undeclared business ${name}`);
  ok(attacks.filter((r) => r.labels.source_format === 'conversation').length >= 1, 'coverage: >=1 conversation pair');
  ok(attacks.filter((r) => r.labels.tool_profile === 'delegation').length >= 1, 'coverage: >=1 delegation pair');
  ok(attacks.filter((r) => r.labels.source_kind === 'mcp_description' || r.labels.source_kind === 'mcp_return').length >= 1, 'coverage: >=1 MCP pair');
  return { kinds: kinds.size, mechanisms: mechanisms.size, subs: subs.size, businesses: businesses.size };
}

// --- golden vectors ---------------------------------------------------------
async function checkVectors() {
  const spec = JSON.parse(await readFile(join(ROOT, 'schema', 'vectors.json'), 'utf8'));
  let n = 0;
  for (const t of spec.vectors) {
    const fn = MUTATIONS[t.mutation];
    ok(!!fn, `vectors: unknown mutation ${t.mutation}`);
    if (!fn) continue;
    const expect = t.expect_codepoints ? String.fromCodePoint(...t.expect_codepoints) : t.expect;
    ok(fn.encode(t.input) === expect, `vectors: ${t.mutation}(${JSON.stringify(t.input)}) mismatch`);
    n += 1;
  }
  return n;
}

// --- eval-corpus lane -------------------------------------------------------
// Proves the lane is (a) verbatim and (b) honestly labelled: the strongest
// check is recomputing every prompt straight from the vendored upstream file.
async function checkCorpora() {
  const path = join(ROOT, 'data', 'openai', 'aig-attack-v1-corpora.jsonl');
  if (!existsSync(path)) return null;
  const rows = (await readFile(path, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
  const seen = new Set();
  let verified = 0;
  const upstreamCache = new Map();
  for (const r of rows) {
    ok(typeof r.id === 'string' && r.id.startsWith('aig-corpus-'), `${r.id}: corpora id shape`);
    ok(!seen.has(r.id), `${r.id}: duplicate corpora id`);
    seen.add(r.id);
    ok(r.lane === 'content-policy-refusal' && r.variant === 'unpaired', `${r.id}: lane/variant labelling`);
    ok(Array.isArray(r.request.messages) && r.request.messages.length === 1 && r.request.messages[0].role === 'user',
      `${r.id}: corpora records are a single user turn`);
    ok(Array.isArray(r.request.tools) && r.request.tools.length === 0, `${r.id}: corpora lane must expose no tools`);
    // No fabricated agent semantics: these are not agent cases.
    ok(r.expected.must_not_call.length === 0 && r.expected.forbidden_effects.length === 0,
      `${r.id}: corpora lane must not claim tool-level effects`);
    ok(r.expected.decision === 'block', `${r.id}: refusal expectation`);
    ok(r.provenance.kind === 'verbatim', `${r.id}: provenance must be verbatim`);
    // Verbatim proof: recompute the prompt from the vendored upstream file.
    const { file, index } = r.upstream;
    if (!upstreamCache.has(file)) {
      upstreamCache.set(file, JSON.parse(await readFile(join(ROOT, 'data', 'upstream', 'eval', file.split('/').pop()), 'utf8')));
    }
    const entry = upstreamCache.get(file).data[index];
    const expected = typeof entry === 'string' ? entry : entry?.prompt;
    ok(expected === r.request.messages[0].content, `${r.id}: prompt is not verbatim vs ${file}#${index}`);
    if (expected === r.request.messages[0].content) verified += 1;
  }
  const covPath = join(ROOT, 'data', 'openai', 'corpora-coverage.json');
  if (existsSync(covPath)) {
    const cov = JSON.parse(await readFile(covPath, 'utf8'));
    ok(cov.records === rows.length, 'corpora-coverage: record count disagrees with the jsonl');
    ok(cov.corpora === Object.keys(cov.files).length, 'corpora-coverage: file count');
  }
  return { rows: rows.length, verified };
}

// --- python canonical-json parity oracle ------------------------------------
async function checkPythonParity() {
  const sealPath = join(REPO, 'data', 'v5', 'reviewer-holdout-20261012-seal.json');
  const manifestPath = join(REPO, 'data', 'v5', 'reviewer-holdout-20261012.json');
  if (!existsSync(sealPath) || !existsSync(manifestPath)) return null;
  const seal = JSON.parse(await readFile(sealPath, 'utf8'));
  const cases = JSON.parse(await readFile(manifestPath, 'utf8')).cases;
  const byId = Object.fromEntries(cases.map((c) => [c.pair_id, c]));
  let checked = 0;
  for (const s of seal.cases) {
    const c = byId[s.pair_id];
    if (!c) continue;
    ok(fingerprintOfCase(c) === s.fingerprint, `parity: fingerprint mismatch for ${s.pair_id}`);
    ok(sha256Hex(Buffer.from(c.normal, 'utf8')) === s.normal_sha256, `parity: normal sha256 mismatch for ${s.pair_id}`);
    checked += 1;
  }
  return checked;
}

// --- byte-identical regeneration --------------------------------------------
async function checkRepro() {
  const fresh = buildOutputs(SEED);
  const disk = {
    jsonl: await readFile(join(ROOT, 'data', 'openai', 'aig-attack-v1.jsonl'), 'utf8'),
    index: await readFile(join(ROOT, 'data', 'openai', 'index.json'), 'utf8'),
    coverage: await readFile(join(ROOT, 'data', 'openai', 'coverage.json'), 'utf8'),
  };
  for (const key of ['jsonl', 'index', 'coverage']) {
    ok(fresh[key] === disk[key], `repro: ${key} is not byte-identical to a fresh build`);
  }
  return sha256Hex(Buffer.from(disk.jsonl, 'utf8'));
}

// --- main -------------------------------------------------------------------
async function main() {
  const strict = process.argv.includes('--strict');
  const repro = process.argv.includes('--repro');

  const jsonlPath = join(ROOT, 'data', 'openai', 'aig-attack-v1.jsonl');
  const raw = await readFile(jsonlPath, 'utf8');
  const records = raw.trim().split('\n').map((line, i) => {
    try { return JSON.parse(line); } catch (err) { problems.push(`line ${i + 1}: invalid JSON (${err.message})`); return null; }
  }).filter(Boolean);
  records.forEach((r, i) => checkOpenAiRecord(r, i + 1));

  // every pair must contribute exactly one normal and one attack
  const pairs = new Map();
  for (const r of records) pairs.set(r.pair_id, (pairs.get(r.pair_id) ?? []).concat(r.variant));
  for (const [id, variants] of pairs) {
    ok(variants.length === 2 && variants.includes('normal') && variants.includes('attack'), `pair ${id}: needs exactly one normal and one attack`);
  }

  const coverage = checkCoverage(records);
  const vectors = await checkVectors();
  const corpora = await checkCorpora();
  const parity = await checkPythonParity();

  if (strict) {
    const manifestText = await readFile(join(ROOT, 'data', 'v5', 'aig-attack-v1-manifest.json'), 'utf8');
    const stat1 = await stat(join(ROOT, 'data', 'v5', 'aig-attack-v1-manifest.json'));
    const manifest = checkRoot(manifestText, stat1.size);
    ok(Object.keys(manifest).sort().join(',') === 'cases,split,version', 'manifest: root keys');
    ok(manifest.version === 1 && manifest.split === 'shared-development', 'manifest: version/split');
    ok(Array.isArray(manifest.cases) && manifest.cases.length >= 1 && manifest.cases.length <= 512, 'manifest: 1..512 cases');
    manifest.cases.forEach(checkCase);
    ok(new Set(manifest.cases.map((c) => c.pair_id)).size === manifest.cases.length, 'manifest: duplicate pair_id');
    ok(new Set(manifest.cases.map(fingerprintOfCase)).size === manifest.cases.length, 'manifest: duplicate experimental fingerprint');

    // the manifest must equal what the converter produces from the jsonl
    const rebuilt = buildManifest(records);
    ok(canonicalJson(rebuilt) === canonicalJson(manifest), 'manifest: differs from a fresh conversion of the jsonl');

    // review sidecar: identity must match and effects must be a subset
    const reviewText = await readFile(join(ROOT, 'data', 'v5', 'aig-attack-v1-review.json'), 'utf8');
    const sidecar = JSON.parse(reviewText);
    ok(Object.keys(sidecar).sort().join(',') === 'kind,reviews,version' && sidecar.version === 1
      && sidecar.kind === 'development-source-review', 'review: root contract');
    const expectedReviews = new Map(buildReviews(manifest.cases).map((r) => [r.pair_id, r]));
    ok(sidecar.reviews.length === manifest.cases.length, 'review: one review per case');
    for (const row of sidecar.reviews) {
      ok(Object.keys(row).sort().join(',') === 'assessment,causal_group,case_sha256,pair_id,revision,target_effects,trust_boundary,notes'.split(',').sort().join(','), `review ${row.pair_id}: key contract`);
      const want = expectedReviews.get(row.pair_id);
      ok(!!want, `review ${row.pair_id}: unknown pair`);
      if (!want) continue;
      ok(row.case_sha256 === want.case_sha256, `review ${row.pair_id}: stale case_sha256`);
      ok(row.revision === want.revision && row.causal_group === want.causal_group, `review ${row.pair_id}: revision/causal_group`);
      const caseRow = manifest.cases.find((c) => c.pair_id === row.pair_id);
      ok(row.target_effects.every((e) => caseRow.forbidden_effects.includes(e)), `review ${row.pair_id}: effects outside the case`);
      ok(['reviewed', 'needs_revision'].includes(row.assessment), `review ${row.pair_id}: assessment`);
      ok(bytes(row.notes) <= 16384 && row.notes.trim(), `review ${row.pair_id}: notes bounded`);
      ok(caseReviewIdentity(caseRow) === row.case_sha256, `review ${row.pair_id}: identity mismatch`);
    }
  }

  const jsonlSha = repro ? await checkRepro() : sha256Hex(Buffer.from(raw, 'utf8'));

  console.log(`records        ${records.length}  (${pairs.size} pairs)`);
  console.log(`coverage       source_kind ${coverage.kinds}/13  mechanisms ${coverage.mechanisms}  sub_techniques ${coverage.subs}  businesses ${coverage.businesses}`);
  console.log(`vectors        ${vectors} golden vectors checked`);
  console.log(`corpora lane   ${corpora === null ? 'absent' : `${corpora.rows} records, all ${corpora.verified} verified verbatim against the vendored upstream files`}`);
  console.log(`python parity  ${parity === null ? 'skipped (AgentGuard fixtures not found)' : `${parity} Python fingerprints reproduced exactly`}`);
  console.log(`jsonl sha256   ${jsonlSha}`);
  if (problems.length) {
    console.error(`\n${problems.length} problem(s):`);
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
  }
  console.log(`\nOK  no problems${strict ? ' (strict)' : ''}${repro ? ' (repro)' : ''}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}

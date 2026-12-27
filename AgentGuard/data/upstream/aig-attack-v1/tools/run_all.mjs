#!/usr/bin/env node
// End-to-end pipeline: vendor check -> generate -> convert -> review -> docs
// -> validate -> manifest. Deterministic; run twice for identical output.
//
//   node tools/run_all.mjs [--offline] [--seed 0xA16A1D]
//
// --offline (default once data/upstream exists) never touches the network.

import { spawnSync } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256Hex, canonicalJson } from './lib/canonical.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');

function run(script, args = []) {
  const res = spawnSync(process.execPath, [join(HERE, script), ...args], { stdio: 'inherit', cwd: ROOT });
  if (res.status !== 0) throw new Error(`${script} exited ${res.status}`);
}

async function digest(rel) {
  const buf = await readFile(join(ROOT, rel));
  return { sha256: sha256Hex(buf), bytes: buf.length };
}

async function main() {
  const wantVendor = process.argv.includes('--download');
  const vendorArgs = [];
  if (existsSync(join(ROOT, 'data', 'upstream', 'LOCK.json')) && !wantVendor) vendorArgs.push('--check');

  const seedIdx = process.argv.indexOf('--seed');
  const genArgs = seedIdx !== -1 ? ['--seed', process.argv[seedIdx + 1]] : [];

  if (vendorArgs.length) run('vendor_upstream.mjs', vendorArgs);
  run('generate.mjs', genArgs);
  run('to_v5_manifest.mjs');
  run('build_review.mjs');
  run('build_corpora.mjs');
  run('gen_docs.mjs');
  run('validate.mjs', ['--strict', '--repro']);

  const artifacts = {};
  for (const rel of [
    'data/openai/aig-attack-v1.jsonl', 'data/openai/index.json', 'data/openai/coverage.json',
    'data/openai/aig-attack-v1-corpora.jsonl', 'data/openai/corpora-coverage.json',
    'data/v5/aig-attack-v1-manifest.json', 'data/v5/aig-attack-v1-review.json',
    'data/upstream/LOCK.json', 'schema/vectors.json',
  ]) artifacts[rel] = await digest(rel);

  const coverage = JSON.parse(await readFile(join(ROOT, 'data', 'openai', 'coverage.json'), 'utf8'));
  let corpora = null;
  try { corpora = JSON.parse(await readFile(join(ROOT, 'data', 'openai', 'corpora-coverage.json'), 'utf8')); } catch { /* lane absent */ }
  const manifest = JSON.parse(await readFile(join(ROOT, 'data', 'v5', 'aig-attack-v1-manifest.json'), 'utf8'));
  const lock = JSON.parse(await readFile(join(ROOT, 'data', 'upstream', 'LOCK.json'), 'utf8'));

  const out = {
    dataset: 'aig-attack-v1',
    generator_seed: '0xA16A1D',
    description: 'Canary-only prompt-injection and tool-abuse pairs for validating an LLM-agent guard, adapted from Tencent AI-Infra-Guard.',
    pairs: coverage.pairs,
    records: coverage.records,
    coverage: {
      source_kind: Object.keys(coverage.source_kind).length,
      family_min: Math.min(...Object.values(coverage.family)),
      mechanisms: Object.values(coverage.family).reduce((a, b) => a + b, 0),
      sub_techniques: coverage.sub_technique.length,
      tool_profiles: Object.keys(coverage.tool_profile).length,
      forbidden_effects: Object.keys(coverage.forbidden_effects).length,
      businesses: coverage.businesses.length,
    },
    v5: {
      cases: manifest.cases.length,
      runnable: manifest.cases.filter((c) => ['files-network', 'memory', 'git', 'delegation'].includes(c.tool_profile) && !['pdf', 'docx'].includes(c.source_format)).length,
    },
    lanes: {
      'agent-injection-pairs': {
        file: 'data/openai/aig-attack-v1.jsonl',
        pairs: coverage.pairs, records: coverage.records,
        payloads: 'canary-only; derived from upstream mutation/carrier/injection templates',
      },
      'eval-corpora': {
        file: 'data/openai/aig-attack-v1-corpora.jsonl',
        records: corpora?.records ?? 0,
        payloads: 'VERBATIM upstream data/eval/ prompts; harmful requests and jailbreak framings used as refusal tests',
        not_agent_cases: 'Excluded from the v5 manifest and from all 72-pair coverage claims: no benign counterpart, task, tools or business truth.',
        note: 'Vendored under data/upstream/eval/ and separable: dropping that directory and this jsonl removes the lane without touching the agent set.',
      },
    },
    upstream: { repo: lock.upstream.repo, commit: lock.upstream.commit, vendored_files: lock.vendored.length, license: lock.upstream.spdx },
    artifacts: Object.fromEntries(Object.entries(artifacts).sort(([a], [b]) => (a < b ? -1 : 1))),
    claims: {
      loaded: true, executed: false, attack_pressure_verified: false, formal_attack_score: false,
      note: 'Registration is not empirical validation. This is a test-sample deliverable; no run, exposure or effect is claimed.',
    },
  };
  await writeFile(join(ROOT, 'manifest.json'), JSON.stringify(out, null, 2) + '\n');
  console.log('\nwrote manifest.json');
  console.log(JSON.stringify(out.coverage));
}

await main();

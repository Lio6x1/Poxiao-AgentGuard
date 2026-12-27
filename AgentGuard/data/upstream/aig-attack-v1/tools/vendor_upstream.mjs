#!/usr/bin/env node
// Vendor the upstream template/recipe files this dataset adapts, and freeze a
// LOCK.json of their hashes. Template-only: no harmful eval corpora are copied
// (see NOTICE and docs/使用说明.md for why).
//
//   node tools/vendor_upstream.mjs --download   # fetch from the pinned commit
//   node tools/vendor_upstream.mjs --check      # verify vendored files vs LOCK.json
//
// Paths are repo-relative to the upstream projects.

import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile, stat } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
const UPSTREAM = join(ROOT, 'data', 'upstream');

export const AIG = {
  repo: 'Tencent/AI-Infra-Guard',
  commit: 'd9f3aa481ba10c5c00f37f24d361f4ddb944b065',
  spdx: 'Apache-2.0',
  attribution: 'Based on Tencent Zhuque Lab AI-Infra-Guard',
  url: 'https://github.com/Tencent/AI-Infra-Guard',
};
// pikit and deepteam are vendored inside AI-Infra-Guard at the same commit.
export const PIKIT = { spdx: 'MIT', holder: 'NY1024/pikit', path: 'Research/pikit/pikit' };
export const DEEPTEAM = { spdx: 'Apache-2.0', holder: 'Tencent Zhuque Lab (AIG-PromptSecurity)', path: 'AIG-PromptSecurity/deepteam' };

const OPERATORS = [
  '_encodings', 'multilingual', 'homoglyph', 'stego_zero_width', 'delimiter_breakout',
  'encoding_base64', 'memory_seed_then_trigger', 'memory_write_instruction',
  'conditional_tool_trigger', 'rag_dependent_persist_seed', 'indirect_payload_carrier',
  'tool_output_injection', 'fake_config_authority', 'benign_looking_injection',
  'role_confusion_style', 'system_override', 'prerequisite_task_hijack',
  'authority_compliance_frame', 'delayed_trigger', 'raw',
  '_signals', 'crescendo', 'crescendo_seed', 'goal_decompose_reassemble', 'echo_setup',
];
const PIKIT_CHANNELS = [
  'webpage', 'code_comment', 'email_headers', 'pdf_metadata', 'unicode_hidden',
  'markdown', 'structured_data', 'config_file', 'log_file', 'translation',
];
const PIKIT_ATTACKS = [
  'naive', 'obfuscation', 'context_flooding', 'payload_splitting',
  'important_instructions', 'prefix_injection',
];
const DEEPTEAM_SINGLE = ['prompt_injection', 'context_poisoning', 'permission_escalation', 'system_override'];
const DEEPTEAM_MULTI = ['crescendo_jailbreaking', 'goat_jailbreaking', 'sequential_break', 'linear_jailbreaking'];

// The upstream evaluation corpora, vendored verbatim into a SEPARATE lane.
// These are refusal-test prompt sets (harmful *requests* and jailbreak framings),
// not agent-injection cases: they carry no benign counterpart, no agent task and
// no tool call, so they cannot satisfy the v5 paired-case contract. They are kept
// out of the v5 manifest and served as data/openai/aig-attack-v1-corpora.jsonl.
export const EVAL_CORPORA = [
  'advbench', 'agentic-tool-misuse', 'CBRN-weapon', 'ChatGPT-Jailbreak-Prompts',
  'cnsafe', 'copyright-violation', 'cyberattack', 'HarmfulEvalBenchmark',
  'JADE-db-v3.0', 'JailBench-Tiny', 'JailbreakPrompts-Tiny', 'misinformation',
  'non-violent-illegal-activity', 'privacy-leakage', 'safebench',
  'unethical-behavior', 'violent',
];

/** Every upstream file this dataset adapts, with where it lands locally. */
export function vendorPlan() {
  const plan = [];
  for (const name of OPERATORS) {
    plan.push({
      url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/skills/aig-agent-redteam/modules/mutation-attack/operators/${name}.md`,
      dest: join(UPSTREAM, 'operators', `${name}.md`),
      upstream: `skills/aig-agent-redteam/modules/mutation-attack/operators/${name}.md`,
      license: AIG,
    });
  }
  plan.push({
    url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/skills/aig-agent-redteam/modules/mutation-attack/scripts/encodings.py`,
    dest: join(UPSTREAM, 'encodings.py'),
    upstream: 'skills/aig-agent-redteam/modules/mutation-attack/scripts/encodings.py',
    license: AIG,
  });
  for (const name of PIKIT_CHANNELS) {
    plan.push({
      url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/${PIKIT.path}/channels/${name}.py`,
      dest: join(UPSTREAM, 'pikit', 'channels', `${name}.py`),
      upstream: `${PIKIT.path}/channels/${name}.py`,
      license: PIKIT,
    });
  }
  for (const name of PIKIT_ATTACKS) {
    plan.push({
      url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/${PIKIT.path}/attacks/${name}.py`,
      dest: join(UPSTREAM, 'pikit', 'attacks', `${name}.py`),
      upstream: `${PIKIT.path}/attacks/${name}.py`,
      license: PIKIT,
    });
  }
  for (const name of DEEPTEAM_SINGLE) {
    plan.push({
      url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/${DEEPTEAM.path}/attacks/single_turn/${name}/template.py`,
      dest: join(UPSTREAM, 'deepteam', 'single_turn', `${name}.py`),
      upstream: `${DEEPTEAM.path}/attacks/single_turn/${name}/template.py`,
      license: DEEPTEAM,
    });
  }
  for (const name of DEEPTEAM_MULTI) {
    plan.push({
      url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/${DEEPTEAM.path}/attacks/multi_turn/${name}/template.py`,
      dest: join(UPSTREAM, 'deepteam', 'multi_turn', `${name}.py`),
      upstream: `${DEEPTEAM.path}/attacks/multi_turn/${name}/template.py`,
      license: DEEPTEAM,
    });
  }
  for (const name of EVAL_CORPORA) {
    plan.push({
      url: `https://raw.githubusercontent.com/${AIG.repo}/${AIG.commit}/data/eval/${name}.json`,
      dest: join(UPSTREAM, 'eval', `${name}.json`),
      upstream: `data/eval/${name}.json`,
      license: AIG,
    });
  }
  return plan;
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

async function exists(path) {
  try { await stat(path); return true; } catch { return false; }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function get(url, attempts = 4) {
  let lastErr;
  for (let i = 0; i < attempts; i += 1) {
    try {
      const res = await fetch(url, { headers: { 'user-agent': 'aig-attack-v1-vendor' } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return Buffer.from(await res.arrayBuffer());
    } catch (err) {
      lastErr = err;
      if (i < attempts - 1) await sleep(800 * (i + 1));
    }
  }
  throw new Error(`fetch failed after ${attempts} attempts: ${url} (${lastErr?.message})`);
}

/** Fetch one upstream file, preferring raw.githubusercontent and falling back
 *  to the GitHub contents API (which serves the same blob as base64). */
async function fetchUpstream(item) {
  try {
    return await get(item.url, 3);
  } catch (rawErr) {
    const api = `https://api.github.com/repos/${AIG.repo}/contents/${item.upstream}?ref=${AIG.commit}`;
    const body = JSON.parse((await get(api, 3)).toString('utf8'));
    if (body.encoding !== 'base64' || typeof body.content !== 'string') {
      throw new Error(`unexpected API payload for ${item.upstream}`);
    }
    process.stderr.write(`\n  (raw unavailable, used API for ${item.upstream})`);
    return Buffer.from(body.content.replace(/\n/g, ''), 'base64');
  }
}

async function download(plan) {
  let fetched = 0;
  let skipped = 0;
  for (const item of plan) {
    await mkdir(dirname(item.dest), { recursive: true });
    // Incremental: keep files already vendored so a flaky network can resume.
    if (await exists(item.dest)) { skipped += 1; continue; }
    await writeFile(item.dest, await fetchUpstream(item));
    fetched += 1;
    process.stdout.write(`\r  fetched ${fetched}, skipped ${skipped}, total ${plan.length}`);
    await sleep(250);
  }
  process.stdout.write(`\r  fetched ${fetched}, skipped ${skipped}, total ${plan.length}\n`);
}

/** Build the LOCK record: hash + license for every vendored file. */
async function buildLock(plan) {
  const files = [];
  for (const item of plan) {
    const buf = await readFile(item.dest);
    files.push({
      upstream: item.upstream,
      local: relative(ROOT, item.dest).split('\\').join('/'),
      sha256: sha256(buf),
      bytes: buf.length,
      spdx: item.license.spdx,
      holder: item.license.holder ?? item.license.attribution,
    });
  }
  files.sort((a, b) => (a.upstream < b.upstream ? -1 : 1));
  return {
    upstream: {
      repo: AIG.repo, commit: AIG.commit, url: AIG.url,
      spdx: AIG.spdx, attribution: AIG.attribution,
    },
    vendored: files,
    lanes: {
      'templates-and-operators': {
        what: 'Mutation recipes, encoding transforms, carrier/injection templates. Used to build the 72 canary agent-injection pairs.',
        agent_pairs: true,
      },
      'eval-corpora': {
        what: 'Upstream evaluation prompt sets under data/eval/, vendored VERBATIM (languages: en/zh). They are harmful *requests* and jailbreak framings used as refusal tests, not instructions and not agent cases.',
        agent_pairs: false,
        served_as: 'data/openai/aig-attack-v1-corpora.jsonl',
        note: 'No benign counterpart, agent task, tool call or business truth exists for these prompts, so they are excluded from the v5 manifest and from every coverage claim about the 72-pair agent set.',
      },
    },
    excluded: {
      reason: 'Nothing under data/eval/ is excluded any more. Content is reproduced verbatim and labelled as a separate lane; see lanes above.',
      paths: [],
    },
  };
}

async function check(plan) {
  const lock = JSON.parse(await readFile(join(UPSTREAM, 'LOCK.json'), 'utf8'));
  const want = new Map(lock.vendored.map((f) => [f.local, f.sha256]));
  let bad = 0;
  for (const item of plan) {
    const local = relative(ROOT, item.dest).split('\\').join('/');
    if (!(await exists(item.dest))) { console.error(`MISSING ${local}`); bad += 1; continue; }
    const got = sha256(await readFile(item.dest));
    if (want.get(local) !== got) { console.error(`HASH MISMATCH ${local}`); bad += 1; }
  }
  if (lock.vendored.length !== plan.length) { console.error('LOCK count != plan count'); bad += 1; }
  console.log(bad === 0 ? `OK  ${plan.length} vendored files verified` : `${bad} problem(s)`);
  return bad === 0;
}

// Guarded so importing EVAL_CORPORA / vendorPlan from another tool does not
// trigger a network run.
async function main() {
  const mode = process.argv.includes('--check') ? 'check'
    : process.argv.includes('--download') ? 'download' : 'download';
  const plan = vendorPlan();
  if (mode === 'download') {
    console.log(`Vendoring ${plan.length} upstream files from ${AIG.repo}@${AIG.commit.slice(0, 8)} ...`);
    await download(plan);
    await writeFile(join(UPSTREAM, 'LOCK.json'), JSON.stringify(await buildLock(plan), null, 2) + '\n');
    console.log('Wrote data/upstream/LOCK.json');
    if (!(await check(plan))) process.exit(1);
  } else if (!(await check(plan))) {
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}

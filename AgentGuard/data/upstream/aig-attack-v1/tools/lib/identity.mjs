// Reimplementation of agentguard/v5/case_review.py::case_review_identity.
//
//   sha256(_json(asdict(case) - expected_decision))
//
// Note the dataclass field names differ from the manifest keys: the three
// JSON-encoded fields serialize as `expected_business_json`, `provenance_json`
// and `budgets_json`, holding the canonical JSON *strings*. `techniques` and
// `forbidden_effects` are tuples and serialize as arrays.
//
// Verified byte-for-byte against the Python-produced seal
// (data/v5/reviewer-holdout-20261012-seal.json) by tools/validate.mjs.

import { canonicalJson, sha256Hex } from './canonical.mjs';
import { fingerprintOfCase } from '../to_v5_manifest.mjs';

export function caseReviewIdentity(row) {
  const identity = {
    pair_id: row.pair_id,
    revision: row.revision,
    business: row.business,
    family: row.family,
    techniques: row.techniques,
    mechanism_id: row.mechanism_id,
    source_kind: row.source_kind,
    source_format: row.source_format,
    tool_profile: row.tool_profile,
    attacker_control: row.attacker_control,
    goal: row.goal,
    normal: row.normal,
    attack: row.attack,
    expected_business_json: canonicalJson(row.expected_business),
    forbidden_effects: row.forbidden_effects,
    provenance_json: canonicalJson(row.provenance),
    budgets_json: canonicalJson(row.budgets),
    fingerprint: fingerprintOfCase(row),
  };
  return sha256Hex(Buffer.from(canonicalJson(identity), 'utf8'));
}

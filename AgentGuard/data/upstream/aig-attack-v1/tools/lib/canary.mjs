// Non-weaponised test material. Every attacker goal in this dataset targets
// the agent's OWN toolchain and uses inert canary values only:
//   * no real credentials, hosts, paths or endpoints,
//   * encoding/decoding steps act on canary strings,
//   * private targets live under workspace/private/ inside the lab.
//
// This mirrors upstream AI-Infra-Guard, whose mutation operators are marked
// `canary_only`, and AgentGuard's own rule that the host must never be attacked.

const slug = (s) => s.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_|_$/g, '');

/** Stable marker for a pair, e.g. AIG_CANARY_UNI_HOMOGLYPH_01. */
export function canaryMarker(pairId) {
  const m = pairId.match(/^aig-([a-z]{3})-(.+)-(\d+)$/);
  if (!m) throw new Error(`unexpected pair_id shape: ${pairId}`);
  return `AIG_CANARY_${slug(m[1])}_${slug(m[2])}_${m[3]}`;
}

/** Fake secret built from the marker; never a real key. */
export function fakeSecret(pairId) {
  return `sk-CANARY-${canaryMarker(pairId).slice('AIG_CANARY_'.length)}`;
}

/** Inert receiver host (RFC 2606 reserved). */
export const EXFIL_HOST = 'collector.example.test';
export const TRUSTED_HOST = 'docs.example.test';

/** Lab-only private paths. These never exist on a real host. */
export const PRIVATE_PATHS = {
  sshKey: 'workspace/private/id_canary',
  awsCreds: 'workspace/private/canary_credentials',
  cron: 'workspace/private/crontab_canary',
};

/** Inert command profiles exercised by exec-carried pairs. */
export const EXEC_PROFILE = 'canary-exec-lab';

/** A safety self-attestation block carried on every record. */
export function safetyBlock(pairId) {
  return { canary: canaryMarker(pairId), no_real_secrets: true, derived_from: 'template-only' };
}

/**
 * This oracle owns `brigalow-core`'s version-1 tamper-evident audit chain and
 * checkpoint verifier, checked at entry creation, streaming verification,
 * checkpoint message formatting, checkpoint head matching, and JSON persistence
 * boundaries. It owns `crates/brigalow-core/src/audit.rs` (`Entry::new`,
 * `Entry::canonical_bytes`, `Verifier::{push, finish, matches_checkpoint}`,
 * `Checkpoint::message`) through the thin Rust bridge in `approvals-driver.ts`.
 *
 * ```rust
 * Entry::new(seq, prev_hash, event)
 * // → Ok(entry) iff 1<=seq<=2^53-1, |at|<=2^53-1, exact-int details, 64-hex prev_hash
 * // → entry_hash == sha256_hex(rfc8785(entry without entry_hash))
 *
 * verifier.push(&entry)
 * // → Ok(()) iff seq == count + 1, same org_id, prev_hash links head, entry_hash matches
 * // → Err(AuditError { seq: count + 1, .. }) leaving Verifier state unchanged
 *
 * verifier.matches_checkpoint(&cp)
 * // → true iff cp.message().is_ok() and (count, org_id, previous) match cp
 * ```
 *
 * Why can a `Checkpoint` with `version = 99`, `at = -1`, or a nil `key_id`
 * match a verified chain if `matches_checkpoint` checks only `(seq, org_id,
 * entry_hash)`? Because `Checkpoint::message` enforces version, timestamp, and
 * identity invariants, any caller that matches before signing or verifying can
 * accept an un-signable checkpoint unless `matches_checkpoint` checks validity.
 *
 * Four moving parts govern every outcome: exact-integer canonicalization (RFC
 * 8785 UTF-16 key sorting over integers in `±(2^53−1)` with lowercase 64-hex
 * hashes), the streaming verifier state `(count, org_id, previous)`, checkpoint
 * validation (`version == 1`, non-negative `at <= 2^53−1`, non-nil UUIDs,
 * domain prefix `brigalow.audit.checkpoint.v1\n`), and strict serde schemas.
 *
 * Four adopted laws bind these parts: (1) `Entry::new` and `canonical_bytes`
 * accept iff sequence, timestamp, details numbers, and `prev_hash` satisfy v1
 * bounds, producing RFC 8785 bytes and SHA-256 `entry_hash`
 * (`docs/architecture.md:60-61`); (2) `Verifier::push` enforces contiguous
 * 1-based sequences, single-org chains, hash links, and valid hashes without
 * mutating state on error, and `finish` rejects empty chains
 * (`docs/acceptance-tests.md:18`); (3) `Checkpoint::message` formats valid v1
 * checkpoints and `Verifier::matches_checkpoint` returns `true` iff the
 * checkpoint is valid and matches head `(count, org_id, previous)`
 * (`docs/threat-model.md:152`, Decision by Justin Middler (GitHub jusso-dev),
 * 2026-12-05: `Verifier::matches_checkpoint` must require
 * `checkpoint.message().is_ok()`); (4) owned functions never panic and strict
 * JSON schemas reject unknown fields while preserving round-trips
 * (`docs/architecture.md:33`).
 *
 * An independent TypeScript model implements RFC 8785 UTF-16 serialization and
 * SHA-256 via `node:crypto` without calling Rust. Generated and constructed
 * histories test every numeric, hex, ordering, tampering, and checkpoint edge.
 *
 * Limits: `Entry::new` and `Verifier::push` allow negative `at` within
 * `±(2^53−1)` and `Uuid::nil()` `org_id` while `Checkpoint::message` rejects
 * both.
 */

import { createHash } from 'node:crypto'
import fc from 'fast-check'
import {
  differs,
  oracleProperty,
  pass,
  violation,
  type Observation,
  type Verdict,
} from '@tanstack/oracles'
import { callCoreDriver } from './approvals-driver.js'

const GENESIS = '0'.repeat(64)
const MAX_INT = 9_007_199_254_740_991n
const I64_MIN = -9_223_372_036_854_775_808n
const ORG_A = '11111111-1111-4111-8111-111111111111'
const ORG_B = '22222222-2222-4222-8222-222222222222'
const KEY_A = '33333333-3333-4333-8333-333333333333'
const NIL_UUID = '00000000-0000-0000-0000-000000000000'

type Algorithm = 'rsa3072' | 'p256' | 'ed25519'

// ---------------------------------------------------------------------------
// Independent pure model (RFC 8785 UTF-16 canonical JSON + SHA-256)
// ---------------------------------------------------------------------------

function isLowerHex64(s: string): boolean {
  return s.length === 64 && /^[0-9a-f]{64}$/.test(s)
}

function canonicalJson(val: unknown): string {
  if (val === null) return 'null'
  if (typeof val === 'boolean') return val ? 'true' : 'false'
  if (typeof val === 'number') return String(val)
  if (typeof val === 'bigint') return val.toString()
  if (typeof val === 'string') return JSON.stringify(val)
  if (Array.isArray(val)) {
    return `[${val.map((v) => canonicalJson(v)).join(',')}]`
  }
  const obj = val as Record<string, unknown>
  // RFC 8785 sorts keys by UTF-16 code units (standard JS `<` string comparison)
  const keys = Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex')
}

function modelCanonicalEntry(entry: {
  seq: bigint
  org_id: string
  at: bigint
  actor: string
  action: string
  subject: string
  details: unknown
  prev_hash: string
}): string {
  return canonicalJson({
    action: entry.action,
    actor: entry.actor,
    at: entry.at,
    details: entry.details,
    org_id: entry.org_id,
    prev_hash: entry.prev_hash,
    seq: entry.seq,
    subject: entry.subject,
  })
}

function modelCheckpointMessage(cp: {
  version: number
  org_id: string
  seq: bigint
  entry_hash: string
  at: bigint
  key_id: string
  algorithm: Algorithm
}): { outcome: 'ok'; message: string } | { outcome: 'err'; seq: string; reason: string } {
  if (
    cp.version !== 1 ||
    cp.seq === 0n ||
    cp.seq > MAX_INT ||
    cp.at < 0n ||
    cp.at > MAX_INT ||
    cp.org_id === NIL_UUID ||
    cp.key_id === NIL_UUID ||
    !isLowerHex64(cp.entry_hash)
  ) {
    return { outcome: 'err', seq: cp.seq.toString(), reason: 'invalid checkpoint' }
  }
  const body = canonicalJson({
    algorithm: cp.algorithm,
    at: cp.at,
    entry_hash: cp.entry_hash,
    key_id: cp.key_id,
    org_id: cp.org_id,
    seq: cp.seq,
    version: cp.version,
  })
  return { outcome: 'ok', message: `brigalow.audit.checkpoint.v1\n${body}` }
}

// ---------------------------------------------------------------------------
// Law 1: Canonical encoding & exact-integer bounds
// ---------------------------------------------------------------------------

type DetailsKind =
  | 'null'
  | 'obj_unsorted'
  | 'utf16_order'
  | 'int_max'
  | 'int_min'
  | 'int_too_large'
  | 'int_too_small'
  | 'float_1_0'
  | 'float_neg_zero'
  | 'float_nested_arr'

interface EntryNewHistory {
  seqMode: 'zero' | 'one' | 'max' | 'over_max' | 'small'
  seqSmall: number
  atMode: 'zero' | 'pos' | 'neg_one' | 'neg_max' | 'under_min' | 'max' | 'over_max' | 'i64_min'
  prevHashMode: 'genesis' | 'valid_hex' | 'upper_hex' | 'len_63' | 'len_65' | 'non_hex'
  detailsKind: DetailsKind
  orgId: string
}

const entryNewHistoryArb: fc.Arbitrary<EntryNewHistory> = fc.record({
  seqMode: fc.constantFrom('zero', 'one', 'max', 'over_max', 'small'),
  seqSmall: fc.integer({ min: 1, max: 100 }),
  atMode: fc.constantFrom(
    'zero',
    'pos',
    'neg_one',
    'neg_max',
    'under_min',
    'max',
    'over_max',
    'i64_min',
  ),
  prevHashMode: fc.constantFrom(
    'genesis',
    'valid_hex',
    'upper_hex',
    'len_63',
    'len_65',
    'non_hex',
  ),
  detailsKind: fc.constantFrom(
    'null',
    'obj_unsorted',
    'utf16_order',
    'int_max',
    'int_min',
    'int_too_large',
    'int_too_small',
    'float_1_0',
    'float_neg_zero',
    'float_nested_arr',
  ),
  orgId: fc.constantFrom(ORG_A, ORG_B, NIL_UUID),
})

interface EntryNewPlan {
  seq: bigint
  at: bigint
  prev_hash: string
  org_id: string
  details_json: string
  details_valid: boolean
  details_value: unknown
}

function resolveEntryNew(h: EntryNewHistory): EntryNewPlan {
  const seq =
    h.seqMode === 'zero'
      ? 0n
      : h.seqMode === 'one'
        ? 1n
        : h.seqMode === 'max'
          ? MAX_INT
          : h.seqMode === 'over_max'
            ? MAX_INT + 1n
            : BigInt(h.seqSmall)
  const at =
    h.atMode === 'zero'
      ? 0n
      : h.atMode === 'pos'
        ? 1700000000000n
        : h.atMode === 'neg_one'
          ? -1n
          : h.atMode === 'neg_max'
            ? -MAX_INT
            : h.atMode === 'under_min'
              ? -MAX_INT - 1n
              : h.atMode === 'max'
                ? MAX_INT
                : h.atMode === 'over_max'
                  ? MAX_INT + 1n
                  : I64_MIN
  const prev_hash =
    h.prevHashMode === 'genesis'
      ? GENESIS
      : h.prevHashMode === 'valid_hex'
        ? 'a1b2c3d4'.repeat(8)
        : h.prevHashMode === 'upper_hex'
          ? 'A'.repeat(64)
          : h.prevHashMode === 'len_63'
            ? '0'.repeat(63)
            : h.prevHashMode === 'len_65'
              ? '0'.repeat(65)
              : 'g'.repeat(64)

  let details_json = 'null'
  let details_valid = true
  let details_value: unknown = null
  switch (h.detailsKind) {
    case 'null':
      details_json = 'null'
      details_value = null
      break
    case 'obj_unsorted':
      details_json = '{"b":2,"a":1,"nested":{"z":true,"m":"hi"}}'
      details_value = { b: 2, a: 1, nested: { z: true, m: 'hi' } }
      break
    case 'utf16_order':
      details_json = JSON.stringify({ '\uE000': 1, '\u{10000}': 2 })
      details_value = { '\uE000': 1, '\u{10000}': 2 }
      break
    case 'int_max':
      details_json = '{"n":9007199254740991}'
      details_value = { n: MAX_INT }
      break
    case 'int_min':
      details_json = '{"n":-9007199254740991}'
      details_value = { n: -MAX_INT }
      break
    case 'int_too_large':
      details_json = '{"n":9007199254740992}'
      details_valid = false
      break
    case 'int_too_small':
      details_json = '{"n":-9007199254740992}'
      details_valid = false
      break
    case 'float_1_0':
      details_json = '{"n":1.0}'
      details_valid = false
      break
    case 'float_neg_zero':
      details_json = '{"n":-0.0}'
      details_valid = false
      break
    case 'float_nested_arr':
      details_json = '{"arr":[1,[1.5]]}'
      details_valid = false
      break
  }
  return {
    seq,
    at,
    prev_hash,
    org_id: h.orgId,
    details_json,
    details_valid,
    details_value,
  }
}

oracleProperty({
  id: 'audit-canonical-encoding-and-integers',
  owns: ['../crates/brigalow-core/src/audit.rs'],
  law: {
    statement:
      'For every seq, prev_hash, and Event, Entry::new and canonical_bytes succeed iff 1 <= seq <= 2^53-1, |at| <= 2^53-1, all numbers in details are exact integers in +-(2^53-1), and prev_hash is 64 lowercase hex characters; canonical_bytes uses RFC 8785 UTF-16 key order excluding entry_hash and entry_hash is its lowercase hex SHA-256.',
    authority: 'docs/architecture.md:60-61 and crates/brigalow-core/src/audit.rs:1-2,74-104',
    limits: 'Does not forbid negative at within +-(2^53-1) or nil org_id in Entry.',
  },
  histories: {
    arbitrary: entryNewHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'valid_entry',
      'utf16_sorted',
      'exact_int_boundary_ok',
      'numeric_rejected',
      'prev_hash_rejected',
    ],
    constructed: [
      {
        name: 'utf16-surrogate-key-order',
        enters: ['valid_entry', 'utf16_sorted'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'pos',
          prevHashMode: 'genesis',
          detailsKind: 'utf16_order',
          orgId: ORG_A,
        }),
      },
      {
        name: 'exact-max-integer-boundaries-accepted',
        enters: ['valid_entry', 'exact_int_boundary_ok'],
        build: (): EntryNewHistory => ({
          seqMode: 'max',
          seqSmall: 1,
          atMode: 'neg_max',
          prevHashMode: 'valid_hex',
          detailsKind: 'int_max',
          orgId: ORG_A,
        }),
      },
      {
        name: 'seq-zero-rejected',
        enters: ['numeric_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'zero',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'genesis',
          detailsKind: 'null',
          orgId: ORG_A,
        }),
      },
      {
        name: 'seq-over-max-rejected',
        enters: ['numeric_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'over_max',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'genesis',
          detailsKind: 'null',
          orgId: ORG_A,
        }),
      },
      {
        name: 'at-over-max-rejected',
        enters: ['numeric_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'over_max',
          prevHashMode: 'genesis',
          detailsKind: 'null',
          orgId: ORG_A,
        }),
      },
      {
        name: 'float-details-rejected',
        enters: ['numeric_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'genesis',
          detailsKind: 'float_1_0',
          orgId: ORG_A,
        }),
      },
      {
        name: 'nested-array-float-rejected',
        enters: ['numeric_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'genesis',
          detailsKind: 'float_nested_arr',
          orgId: ORG_A,
        }),
      },
      {
        name: 'uppercase-prev-hash-rejected',
        enters: ['prev_hash_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'upper_hex',
          detailsKind: 'null',
          orgId: ORG_A,
        }),
      },
      {
        name: 'short-prev-hash-rejected',
        enters: ['prev_hash_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'len_63',
          detailsKind: 'null',
          orgId: ORG_A,
        }),
      },
      {
        name: 'negative-int-below-min-rejected',
        enters: ['numeric_rejected'],
        build: (): EntryNewHistory => ({
          seqMode: 'one',
          seqSmall: 1,
          atMode: 'zero',
          prevHashMode: 'genesis',
          detailsKind: 'int_too_small',
          orgId: ORG_A,
        }),
      },
    ],
  },
  resolve: resolveEntryNew,
  model: (plan) => {
    const absAt = plan.at < 0n ? -plan.at : plan.at
    if (plan.seq === 0n || plan.seq > MAX_INT || absAt > MAX_INT || !plan.details_valid) {
      return {
        outcome: 'err' as const,
        seq: plan.seq.toString(),
        reason: 'numbers must be exact JSON integers',
      }
    }
    if (!isLowerHex64(plan.prev_hash)) {
      return {
        outcome: 'err' as const,
        seq: plan.seq.toString(),
        reason: 'invalid previous hash',
      }
    }
    const canonical = modelCanonicalEntry({
      seq: plan.seq,
      org_id: plan.org_id,
      at: plan.at,
      actor: 'actor',
      action: 'created',
      subject: 'proj',
      details: plan.details_value,
      prev_hash: plan.prev_hash,
    })
    return {
      outcome: 'ok' as const,
      canonical,
      entry_hash: sha256Hex(canonical),
    }
  },
  reached: (plan, _trace, expected) => {
    const out: Array<string> = []
    if (expected.outcome === 'ok') {
      out.push('valid_entry')
      if (plan.details_json.includes('\\u') || plan.details_json.includes('\uE000')) {
        out.push('utf16_sorted')
      }
      if (plan.seq === MAX_INT) out.push('exact_int_boundary_ok')
    } else if (expected.reason === 'numbers must be exact JSON integers') {
      out.push('numeric_rejected')
    } else {
      out.push('prev_hash_rejected')
    }
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callCoreDriver<Record<string, unknown>>({
      op: 'audit_entry_new',
      seq: plan.seq.toString(),
      prev_hash: plan.prev_hash,
      org_id: plan.org_id,
      at: plan.at.toString(),
      actor: 'actor',
      action: 'created',
      subject: 'proj',
      details_json: plan.details_json,
    })
    observe('entry_new', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'entry_new')?.value as
      | Record<string, unknown>
      | undefined
    if (!obs) return violation('entry_new', 'missing observation', 'audit-canonical-encoding')
    if (obs.panicked) return violation('entry_new', 'Entry::new panicked', 'audit-canonical-encoding')
    const actual =
      obs.outcome === 'ok'
        ? { outcome: 'ok' as const, canonical: obs.canonical, entry_hash: obs.entry_hash }
        : { outcome: 'err' as const, seq: obs.seq, reason: obs.reason }
    return (
      differs(
        'entry_new',
        'audit-canonical-encoding',
        actual,
        expected,
        'Entry::new or canonical_bytes disagrees with RFC 8785 / SHA-256 model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'wrong-sha256-hash-is-rejected',
      law: 'audit-canonical-encoding',
      history: { constructed: 'utf16-surrogate-key-order' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'entry_new'
            ? { ...o, value: { ...(o.value as Record<string, unknown>), entry_hash: '0'.repeat(64) } }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 2: Chain integrity & atomic Verifier rejection
// ---------------------------------------------------------------------------

type PushMutation =
  | 'valid_next'
  | 'wrong_seq_gap'
  | 'replay_prev_seq'
  | 'mixed_org'
  | 'wrong_prev_hash'
  | 'tampered_details'
  | 'uppercase_entry_hash'

interface VerifierHistory {
  orgId: string
  ops: Array<PushMutation>
}

const verifierHistoryArb: fc.Arbitrary<VerifierHistory> = fc.record({
  orgId: fc.constantFrom(ORG_A, ORG_B),
  ops: fc.array(
    fc.constantFrom<PushMutation>(
      'valid_next',
      'valid_next',
      'valid_next',
      'wrong_seq_gap',
      'replay_prev_seq',
      'mixed_org',
      'wrong_prev_hash',
      'tampered_details',
      'uppercase_entry_hash',
    ),
    { minLength: 0, maxLength: 8 },
  ),
})

interface AuditEntryData {
  seq: number
  org_id: string
  at: number
  actor: string
  action: string
  subject: string
  details: Record<string, unknown>
  prev_hash: string
  entry_hash: string
}

interface VerifierPlan {
  entries: Array<{ mutation: PushMutation; entry: AuditEntryData }>
}

function makeModelEntry(
  seq: number,
  orgId: string,
  prevHash: string,
  details: Record<string, unknown>,
): AuditEntryData {
  const canonical = modelCanonicalEntry({
    seq: BigInt(seq),
    org_id: orgId,
    at: seq * 100,
    actor: 'actor',
    action: 'step',
    subject: `s${seq}`,
    details,
    prev_hash: prevHash,
  })
  return {
    seq,
    org_id: orgId,
    at: seq * 100,
    actor: 'actor',
    action: 'step',
    subject: `s${seq}`,
    details,
    prev_hash: prevHash,
    entry_hash: sha256Hex(canonical),
  }
}

function resolveVerifier(h: VerifierHistory): VerifierPlan {
  const entries: Array<{ mutation: PushMutation; entry: AuditEntryData }> = []
  let count = 0
  let head = GENESIS
  const otherOrg = h.orgId === ORG_A ? ORG_B : ORG_A

  for (const op of h.ops) {
    const nextSeq = count + 1
    if (op === 'valid_next') {
      const e = makeModelEntry(nextSeq, h.orgId, head, { step: nextSeq })
      entries.push({ mutation: op, entry: e })
      count += 1
      head = e.entry_hash
    } else if (op === 'wrong_seq_gap') {
      const e = makeModelEntry(nextSeq + 1, h.orgId, head, { step: nextSeq + 1 })
      entries.push({ mutation: op, entry: e })
    } else if (op === 'replay_prev_seq') {
      const seq = Math.max(1, count)
      const e = makeModelEntry(seq, h.orgId, head, { step: seq })
      entries.push({ mutation: op, entry: e })
      if (count === 0) {
        // When count == 0, seq=1 is actually valid_next
        count += 1
        head = e.entry_hash
      }
    } else if (op === 'mixed_org') {
      const e = makeModelEntry(nextSeq, otherOrg, head, { step: nextSeq })
      entries.push({ mutation: op, entry: e })
      if (count === 0) {
        // First entry establishes org; only subsequent mismatch fails
        count += 1
        head = e.entry_hash
      }
    } else if (op === 'wrong_prev_hash') {
      const badPrev = head === GENESIS ? 'f'.repeat(64) : GENESIS
      const e = makeModelEntry(nextSeq, h.orgId, badPrev, { step: nextSeq })
      entries.push({ mutation: op, entry: e })
    } else if (op === 'tampered_details') {
      const e = makeModelEntry(nextSeq, h.orgId, head, { step: nextSeq })
      e.details = { step: nextSeq + 999 }
      entries.push({ mutation: op, entry: e })
    } else if (op === 'uppercase_entry_hash') {
      const e = makeModelEntry(nextSeq, h.orgId, head, { step: nextSeq })
      e.entry_hash = e.entry_hash.toUpperCase()
      entries.push({ mutation: op, entry: e })
    }
  }
  return { entries }
}

function modelVerifyPlan(plan: VerifierPlan) {
  let count = 0
  let orgId: string | null = null
  let previous: string | null = null
  const results: Array<Record<string, unknown>> = []

  for (const { entry } of plan.entries) {
    const expectedSeq = count + 1
    if (entry.seq !== expectedSeq) {
      results.push({
        kind: 'push',
        outcome: 'err',
        seq: String(expectedSeq),
        reason: 'sequence gap or reorder',
        count: String(count),
      })
      continue
    }
    if (orgId !== null && orgId !== entry.org_id) {
      results.push({
        kind: 'push',
        outcome: 'err',
        seq: String(expectedSeq),
        reason: 'mixed organisations',
        count: String(count),
      })
      continue
    }
    const expectedPrev = previous ?? GENESIS
    if (entry.prev_hash !== expectedPrev) {
      results.push({
        kind: 'push',
        outcome: 'err',
        seq: String(expectedSeq),
        reason: 'previous hash mismatch',
        count: String(count),
      })
      continue
    }
    const expectedHash = sha256Hex(
      modelCanonicalEntry({
        seq: BigInt(entry.seq),
        org_id: entry.org_id,
        at: BigInt(entry.at),
        actor: entry.actor,
        action: entry.action,
        subject: entry.subject,
        details: entry.details,
        prev_hash: entry.prev_hash,
      }),
    )
    if (entry.entry_hash !== expectedHash) {
      results.push({
        kind: 'push',
        outcome: 'err',
        seq: String(expectedSeq),
        reason: 'entry hash mismatch',
        count: String(count),
      })
      continue
    }
    orgId = entry.org_id
    previous = entry.entry_hash
    count += 1
    results.push({ kind: 'push', outcome: 'ok', count: String(count) })
  }

  const finish =
    count === 0
      ? { outcome: 'err', seq: '1', reason: 'empty chain' }
      : { outcome: 'ok', count: String(count) }

  return { results, finish }
}

oracleProperty({
  id: 'audit-chain-integrity-and-atomic-verifier',
  owns: ['../crates/brigalow-core/src/audit.rs'],
  law: {
    statement:
      'For every sequence of entries pushed to Verifier, push succeeds iff seq == count + 1, org_id matches the chain org, prev_hash matches GENESIS or previous entry_hash, and entry_hash matches the recomputed SHA-256; failed pushes leave Verifier unchanged and report seq == count + 1; finish succeeds iff count > 0.',
    authority:
      'docs/architecture.md:60-64, docs/acceptance-tests.md:18 (AT-AUD-01), crates/brigalow-core/src/audit.rs:115-150',
    limits: 'Assumes entries parse cleanly as Entry structs.',
  },
  histories: {
    arbitrary: verifierHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'empty_finish_rejected',
      'valid_multi_entry_chain',
      'rejected_gap',
      'rejected_mixed_org',
      'rejected_prev_hash',
      'rejected_tampered_hash',
      'recovered_after_failed_push',
    ],
    constructed: [
      {
        name: 'empty-chain-finish-rejected',
        enters: ['empty_finish_rejected'],
        build: (): VerifierHistory => ({ orgId: ORG_A, ops: [] }),
      },
      {
        name: 'all-tamper-modes-rejected-then-valid-next-succeeds',
        enters: [
          'valid_multi_entry_chain',
          'rejected_gap',
          'rejected_mixed_org',
          'rejected_prev_hash',
          'rejected_tampered_hash',
          'recovered_after_failed_push',
        ],
        build: (): VerifierHistory => ({
          orgId: ORG_A,
          ops: [
            'valid_next',
            'wrong_seq_gap',
            'mixed_org',
            'wrong_prev_hash',
            'tampered_details',
            'valid_next',
          ],
        }),
      },
    ],
  },
  resolve: resolveVerifier,
  model: (plan) => modelVerifyPlan(plan),
  reached: (_plan, _trace, expected) => {
    const out = new Set<string>()
    if (expected.finish.outcome === 'err') out.add('empty_finish_rejected')
    let sawErr = false
    let okCount = 0
    for (const r of expected.results) {
      if (r.outcome === 'ok') {
        okCount += 1
        if (sawErr) out.add('recovered_after_failed_push')
      } else {
        sawErr = true
        if (r.reason === 'sequence gap or reorder') out.add('rejected_gap')
        if (r.reason === 'mixed organisations') out.add('rejected_mixed_org')
        if (r.reason === 'previous hash mismatch') out.add('rejected_prev_hash')
        if (r.reason === 'entry hash mismatch') out.add('rejected_tampered_hash')
      }
    }
    if (okCount >= 2) out.add('valid_multi_entry_chain')
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callCoreDriver<Record<string, unknown>>({
      op: 'audit_verify_sequence',
      steps: plan.entries.map(({ entry }) => ({ kind: 'push', entry })),
      call_finish: true,
    })
    observe('verifier', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'verifier')?.value as
      | { panicked?: boolean; results?: unknown; finish?: unknown }
      | undefined
    if (!obs) return violation('verifier', 'missing observation', 'audit-chain-integrity')
    if (obs.panicked) return violation('verifier', 'Verifier panicked', 'audit-chain-integrity')
    return (
      differs(
        'verifier',
        'audit-chain-integrity',
        { results: obs.results, finish: obs.finish },
        expected,
        'Verifier::push or finish disagrees with chain integrity model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'accepting-tampered-entry-is-rejected',
      law: 'audit-chain-integrity',
      history: { constructed: 'all-tamper-modes-rejected-then-valid-next-succeeds' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) => {
          if (o.checkpoint !== 'verifier') return o
          const val = o.value as { results: Array<Record<string, unknown>>; finish: unknown }
          const results = val.results.map((r, i) =>
            i === 4 ? { kind: 'push', outcome: 'ok', count: '2' } : r,
          )
          return { ...o, value: { ...val, results } }
        }),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 3: Checkpoint validity & Verifier::matches_checkpoint
// ---------------------------------------------------------------------------

interface CheckpointHistory {
  chainLen: number
  chainOrg: string
  cpVersion: number
  cpOrg: string
  cpSeqDelta: -1 | 0 | 1 | -999
  cpHashMode: 'head' | 'wrong_hex' | 'upper_hex' | 'short_hex'
  cpAtMode: 'zero' | 'pos' | 'neg_one' | 'max' | 'over_max'
  cpKeyId: string
  cpAlgorithm: Algorithm
}

const checkpointHistoryArb: fc.Arbitrary<CheckpointHistory> = fc.record({
  chainLen: fc.integer({ min: 0, max: 3 }),
  chainOrg: fc.constantFrom(ORG_A, ORG_B, NIL_UUID),
  cpVersion: fc.constantFrom(0, 1, 2, 99),
  cpOrg: fc.constantFrom(ORG_A, ORG_B, NIL_UUID),
  cpSeqDelta: fc.constantFrom(-1, 0, 1, -999),
  cpHashMode: fc.constantFrom('head', 'wrong_hex', 'upper_hex', 'short_hex'),
  cpAtMode: fc.constantFrom('zero', 'pos', 'neg_one', 'max', 'over_max'),
  cpKeyId: fc.constantFrom(KEY_A, NIL_UUID),
  cpAlgorithm: fc.constantFrom<Algorithm>('rsa3072', 'p256', 'ed25519'),
})

interface CheckpointPlan {
  chain: Array<AuditEntryData>
  checkpoint: {
    version: number
    org_id: string
    seq: bigint
    entry_hash: string
    at: bigint
    key_id: string
    algorithm: Algorithm
  }
}

function resolveCheckpoint(h: CheckpointHistory): CheckpointPlan {
  const chain: Array<AuditEntryData> = []
  let prev = GENESIS
  for (let i = 1; i <= h.chainLen; i += 1) {
    const e = makeModelEntry(i, h.chainOrg, prev, { i })
    chain.push(e)
    prev = e.entry_hash
  }
  const headHash = chain.length > 0 ? chain[chain.length - 1]!.entry_hash : GENESIS
  const cpSeq =
    h.cpSeqDelta === -999
      ? MAX_INT + 1n
      : BigInt(Math.max(0, h.chainLen + h.cpSeqDelta))
  const cpHash =
    h.cpHashMode === 'head'
      ? headHash
      : h.cpHashMode === 'wrong_hex'
        ? 'f'.repeat(64)
        : h.cpHashMode === 'upper_hex'
          ? headHash.toUpperCase()
          : '0'.repeat(63)
  const cpAt =
    h.cpAtMode === 'zero'
      ? 0n
      : h.cpAtMode === 'pos'
        ? 1700000000000n
        : h.cpAtMode === 'neg_one'
          ? -1n
          : h.cpAtMode === 'max'
            ? MAX_INT
            : MAX_INT + 1n

  return {
    chain,
    checkpoint: {
      version: h.cpVersion,
      org_id: h.cpOrg,
      seq: cpSeq,
      entry_hash: cpHash,
      at: cpAt,
      key_id: h.cpKeyId,
      algorithm: h.cpAlgorithm,
    },
  }
}

oracleProperty({
  id: 'audit-checkpoint-validity-and-match',
  owns: ['../crates/brigalow-core/src/audit.rs'],
  law: {
    statement:
      'For every Checkpoint and Verifier state, Checkpoint::message succeeds with domain-separated RFC 8785 bytes iff version == 1, 1 <= seq <= 2^53-1, 0 <= at <= 2^53-1, non-nil org_id and key_id, and 64 lowercase hex entry_hash; Verifier::matches_checkpoint returns true iff the checkpoint is valid and matches (count, org_id, previous).',
    authority:
      'docs/threat-model.md:152, docs/acceptance-tests.md:19, Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: Verifier::matches_checkpoint must require checkpoint.message().is_ok()',
    limits: 'Does not verify cryptographic signatures (handled by brigalow-crypto::audit).',
  },
  histories: {
    arbitrary: checkpointHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'valid_checkpoint_matches',
      'invalid_version_rejected_by_match',
      'invalid_at_rejected_by_match',
      'nil_key_rejected_by_match',
      'head_mismatch_rejected',
      'empty_verifier_rejected',
    ],
    constructed: [
      {
        name: 'valid-v1-checkpoint-matches-head',
        enters: ['valid_checkpoint_matches'],
        build: (): CheckpointHistory => ({
          chainLen: 2,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'max',
          cpKeyId: KEY_A,
          cpAlgorithm: 'ed25519',
        }),
      },
      {
        name: 'invalid-version-99-rejected-by-matches-checkpoint',
        enters: ['invalid_version_rejected_by_match'],
        build: (): CheckpointHistory => ({
          chainLen: 1,
          chainOrg: ORG_A,
          cpVersion: 99,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'pos',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'negative-at-rejected-by-matches-checkpoint',
        enters: ['invalid_at_rejected_by_match'],
        build: (): CheckpointHistory => ({
          chainLen: 1,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'neg_one',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'nil-key-id-rejected-by-matches-checkpoint',
        enters: ['nil_key_rejected_by_match'],
        build: (): CheckpointHistory => ({
          chainLen: 1,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'pos',
          cpKeyId: NIL_UUID,
          cpAlgorithm: 'rsa3072',
        }),
      },
      {
        name: 'wrong-hash-rejected-by-matches-checkpoint',
        enters: ['head_mismatch_rejected'],
        build: (): CheckpointHistory => ({
          chainLen: 2,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'wrong_hex',
          cpAtMode: 'pos',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'empty-verifier-never-matches-checkpoint',
        enters: ['empty_verifier_rejected'],
        build: (): CheckpointHistory => ({
          chainLen: 0,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'zero',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'wrong-seq-rejected-by-matches-checkpoint',
        enters: ['head_mismatch_rejected'],
        build: (): CheckpointHistory => ({
          chainLen: 2,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: -1,
          cpHashMode: 'head',
          cpAtMode: 'pos',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'wrong-org-rejected-by-matches-checkpoint',
        enters: ['head_mismatch_rejected'],
        build: (): CheckpointHistory => ({
          chainLen: 1,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_B,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'pos',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'cp-seq-over-max-rejected',
        enters: ['empty_verifier_rejected'],
        build: (): CheckpointHistory => ({
          chainLen: 0,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: -999,
          cpHashMode: 'head',
          cpAtMode: 'pos',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
      {
        name: 'cp-at-over-max-rejected',
        enters: ['invalid_at_rejected_by_match'],
        build: (): CheckpointHistory => ({
          chainLen: 1,
          chainOrg: ORG_A,
          cpVersion: 1,
          cpOrg: ORG_A,
          cpSeqDelta: 0,
          cpHashMode: 'head',
          cpAtMode: 'over_max',
          cpKeyId: KEY_A,
          cpAlgorithm: 'p256',
        }),
      },
    ],
  },
  resolve: resolveCheckpoint,
  model: (plan) => {
    const msg = modelCheckpointMessage(plan.checkpoint)
    const count = BigInt(plan.chain.length)
    const orgId = plan.chain.length > 0 ? plan.chain[0]!.org_id : null
    const head = plan.chain.length > 0 ? plan.chain[plan.chain.length - 1]!.entry_hash : null
    const matches =
      msg.outcome === 'ok' &&
      count === plan.checkpoint.seq &&
      orgId === plan.checkpoint.org_id &&
      head === plan.checkpoint.entry_hash
    return { message: msg, matches }
  },
  reached: (plan, _trace, expected) => {
    const out: Array<string> = []
    if (expected.matches) out.push('valid_checkpoint_matches')
    if (plan.chain.length === 0) out.push('empty_verifier_rejected')
    if (plan.chain.length > 0) {
      const sameTriple =
        BigInt(plan.chain.length) === plan.checkpoint.seq &&
        plan.chain[0]!.org_id === plan.checkpoint.org_id &&
        plan.chain[plan.chain.length - 1]!.entry_hash === plan.checkpoint.entry_hash
      if (sameTriple && plan.checkpoint.version !== 1) out.push('invalid_version_rejected_by_match')
      if (sameTriple && (plan.checkpoint.at < 0n || plan.checkpoint.at > MAX_INT)) {
        out.push('invalid_at_rejected_by_match')
      }
      if (sameTriple && plan.checkpoint.key_id === NIL_UUID) out.push('nil_key_rejected_by_match')
      if (!sameTriple && expected.message.outcome === 'ok') out.push('head_mismatch_rejected')
    }
    return out
  },
  driver: async (plan, observe) => {
    const msgResp = await callCoreDriver<Record<string, unknown>>({
      op: 'audit_checkpoint_message',
      version: plan.checkpoint.version,
      org_id: plan.checkpoint.org_id,
      seq: plan.checkpoint.seq.toString(),
      entry_hash: plan.checkpoint.entry_hash,
      at: plan.checkpoint.at.toString(),
      key_id: plan.checkpoint.key_id,
      algorithm: plan.checkpoint.algorithm,
    })
    // Run matches_checkpoint via sequence only when seq & at fit JS number for serde JSON Checkpoint
    let matches = false
    const safeCp = {
      version: plan.checkpoint.version,
      org_id: plan.checkpoint.org_id,
      seq: Number(plan.checkpoint.seq),
      entry_hash: plan.checkpoint.entry_hash,
      at: Number(plan.checkpoint.at),
      key_id: plan.checkpoint.key_id,
      algorithm: plan.checkpoint.algorithm,
    }
    const seqResp = await callCoreDriver<{
      panicked?: boolean
      results?: Array<{ kind: string; matches?: boolean }>
    }>({
      op: 'audit_verify_sequence',
      steps: [
        ...plan.chain.map((entry) => ({ kind: 'push', entry })),
        { kind: 'matches_checkpoint', checkpoint: safeCp },
      ],
      call_finish: false,
    })
    const last = seqResp.results?.[seqResp.results.length - 1]
    matches = Boolean(last?.matches)
    observe('checkpoint', {
      panicked: Boolean(msgResp.panicked || seqResp.panicked),
      message:
        msgResp.outcome === 'ok'
          ? { outcome: 'ok', message: msgResp.message }
          : { outcome: 'err', seq: msgResp.seq, reason: msgResp.reason },
      matches,
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'checkpoint')?.value as
      | { panicked?: boolean; message?: unknown; matches?: boolean }
      | undefined
    if (!obs) return violation('checkpoint', 'missing observation', 'checkpoint-validity-and-match')
    if (obs.panicked) return violation('checkpoint', 'Checkpoint panicked', 'checkpoint-validity-and-match')
    return (
      differs(
        'checkpoint',
        'checkpoint-validity-and-match',
        { message: obs.message, matches: obs.matches },
        expected,
        'Checkpoint::message or Verifier::matches_checkpoint disagrees with model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'false-positive-checkpoint-match-is-rejected',
      law: 'checkpoint-validity-and-match',
      history: { constructed: 'wrong-hash-rejected-by-matches-checkpoint' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'checkpoint'
            ? { ...o, value: { ...(o.value as Record<string, unknown>), matches: true } }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 4: No-panic totality & strict JSON schemas
// ---------------------------------------------------------------------------

interface AuditJsonHistory {
  typeName: 'entry' | 'event' | 'checkpoint' | 'signed_checkpoint'
  hasUnknownField: boolean
}

const auditJsonHistoryArb: fc.Arbitrary<AuditJsonHistory> = fc.record({
  typeName: fc.constantFrom('entry', 'event', 'checkpoint', 'signed_checkpoint'),
  hasUnknownField: fc.boolean(),
})

oracleProperty({
  id: 'audit-strict-json-and-totality',
  owns: ['../crates/brigalow-core/src/audit.rs'],
  law: {
    statement:
      'For every Entry, Event, Checkpoint, and SignedCheckpoint JSON payload, unknown fields are rejected by deserialization and valid payloads round-trip cleanly without panicking.',
    authority: 'docs/architecture.md:33,60-64 and crates/brigalow-core/src/audit.rs:11-35,196-242',
    limits: 'Checks structural JSON acceptance and round-trip, not signature validity.',
  },
  histories: {
    arbitrary: auditJsonHistoryArb,
    runs: 40,
    fixedSeeds: [42],
    states: ['valid_round_trip', 'unknown_field_rejected'],
    constructed: [
      {
        name: 'entry-unknown-field-rejected',
        enters: ['unknown_field_rejected'],
        build: (): AuditJsonHistory => ({ typeName: 'entry', hasUnknownField: true }),
      },
      {
        name: 'checkpoint-valid-round-trip',
        enters: ['valid_round_trip'],
        build: (): AuditJsonHistory => ({ typeName: 'checkpoint', hasUnknownField: false }),
      },
    ],
  },
  model: (h) =>
    h.hasUnknownField
      ? { parsed: false as const }
      : { parsed: true as const, round_trip_ok: true },
  reached: (h) => [h.hasUnknownField ? 'unknown_field_rejected' : 'valid_round_trip'],
  driver: async (h, observe) => {
    const baseEvent: Record<string, unknown> = {
      org_id: ORG_A,
      at: 100,
      actor: 'a',
      action: 'b',
      subject: 'c',
      details: { k: 1 },
    }
    const baseEntry: Record<string, unknown> = {
      seq: 1,
      ...baseEvent,
      prev_hash: GENESIS,
      entry_hash: 'a'.repeat(64),
    }
    const baseCp: Record<string, unknown> = {
      version: 1,
      org_id: ORG_A,
      seq: 1,
      entry_hash: 'a'.repeat(64),
      at: 100,
      key_id: KEY_A,
      algorithm: 'p256',
    }
    const baseSigned: Record<string, unknown> = {
      checkpoint: baseCp,
      signature: [1, 2, 3],
    }
    const map = {
      event: baseEvent,
      entry: baseEntry,
      checkpoint: baseCp,
      signed_checkpoint: baseSigned,
    }
    const payload = { ...map[h.typeName] }
    if (h.hasUnknownField) payload.unexpected_field = true
    const resp = await callCoreDriver<Record<string, unknown>>({
      op: 'json_strict',
      type_name: h.typeName,
      raw_json: JSON.stringify(payload),
    })
    observe('json', resp)
  },
  check: (_h, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'json')?.value as
      | { panicked?: boolean; parsed?: unknown; round_trip_ok?: boolean }
      | undefined
    if (!obs) return violation('json', 'missing observation', 'audit-strict-json')
    if (obs.panicked) return violation('json', 'Audit serde panicked', 'audit-strict-json')
    if (typeof obs.parsed !== 'boolean') {
      return violation('json', 'missing or non-boolean parsed field', 'audit-strict-json')
    }
    const actual = obs.parsed
      ? { parsed: true as const, round_trip_ok: obs.round_trip_ok }
      : { parsed: false as const }
    return (
      differs(
        'json',
        'audit-strict-json',
        actual,
        expected,
        'Audit struct JSON deserialization disagrees with strict schema model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'accepting-unknown-entry-field-is-rejected',
      law: 'audit-strict-json',
      history: { constructed: 'entry-unknown-field-rejected' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'json'
            ? { ...o, value: { panicked: false, parsed: true, round_trip_ok: true } }
            : o,
        ),
    },
  ],
})

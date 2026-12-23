/**
 * This oracle owns `brigalow-core`'s k-of-n approval state machine, checked at
 * creation, status, eligibility, decision, and JSON persistence boundaries. It
 * owns `crates/brigalow-core/src/approvals.rs` (`Rule::valid`, `Approval::new`,
 * `Approval::status`, `Approval::independent_of`, `Approval::may_decide`,
 * `Approval::decide`) through the thin Rust bridge in `approvals-driver.ts`.
 *
 * ```rust
 * Approval::new(rule, requester, now)
 * // → Ok(Pending) with expires_at = now + ttl_seconds when rule is valid and fits i64
 * // → Err(Invalid) when rule is invalid or now + ttl_seconds overflows
 *
 * approval.decide(principal, decision, now)
 * // → Err(Forbidden) when non-human, custodian, unlisted, requester, or unowned/issuer api:
 * // → Err(Closed) when Approved, Denied, or now >= expires_at for an eligible principal
 * // → Err(Duplicate) when an eligible principal already decided while Pending
 * // → Ok(Denied) on first Deny; Ok(Approved) at k distinct Approves; else Ok(Pending)
 *
 * approval.may_decide(principal, now) // → true iff decide(principal, _, now) returns Ok(_)
 * ```
 *
 * Why does a delegated `api:` request with `credential_owner: Some("")` look
 * owned at a glance, yet break separation of duties? Because `Rule::valid`
 * forbids empty actor IDs, an empty owner string never excludes any approver
 * while bypassing the missing-owner guard. Likewise, `Approval` is loaded from
 * Postgres JSONB: trusting `decisions` or `required == 0` on deserialized data
 * lets a tampered record report `Approved` without eligible human approvals.
 *
 * Four moving parts govern every outcome: the rule (bounded, unique, non-empty
 * approvers, quorum `1..=n`, and TTL `1..=604800`), the deadline (`now + ttl`),
 * the independence guard (excluding the requester, any `credential_owner`, and
 * all actors when an `api:` requester lacks a non-empty `credential_owner`),
 * and the recorded decisions map (eligible decisions only, deny-wins before
 * quorum, terminal permanence once `Approved` or `Denied`).
 *
 * Five adopted laws bind these parts: (1) `Approval::new` succeeds iff the rule
 * is valid and `now + ttl_seconds` fits `i64` (`docs/product/scope.md:36`,
 * `approvals.rs:17-28,60-74`); (2) for non-decreasing `now`, `status(now)`
 * reflects eligible `Deny`, eligible `Approve` quorum, expiry at `now >=
 * expires_at`, or `Pending`, and terminal `Approved`/`Denied` never revert
 * (`docs/threat-model.md:118`, `docs/acceptance-tests.md:50-52`, commit
 * `bb3af43f`); (3) eligibility requires a human `Approver` without
 * `KeyCustodian`, listed in `rule.approvers`, and passing the independence
 * guard, with `Forbidden` taking precedence over `Closed` and `Duplicate`
 * (`docs/threat-model.md:30,117`, Decision by Justin Middler (GitHub
 * jusso-dev), 2026-12-05: empty `credential_owner` on `api:` requests must fail
 * closed); (4) `may_decide(p, now)` agrees with `decide(p, _, now).is_ok()`,
 * duplicates return `Duplicate` only while `Pending`, and failed calls leave
 * state unchanged (`docs/threat-model.md:117`, `docs/acceptance-tests.md:96`);
 * (5) owned functions never panic, JSON round-trips preserve behavior, omitted
 * `ttl_seconds` defaults to 86400s (`docs/product/scope.md:36`), unknown JSON
 * fields on `Approval` or `Rule` are rejected, and `status` ignores invalid
 * rules or unauthorised persisted decisions (Decision by Justin Middler (GitHub
 * jusso-dev), 2026-12-05).
 *
 * An independent TypeScript model computes rule validity, `BigInt` expiry
 * arithmetic, independence, and step-by-step state transitions without calling
 * Rust. Generated and constructed histories drive every boundary through the
 * real `brigalow-core` crate, and checks compare every observed status, error,
 * mutation flag, and decision map against the model.
 *
 * Limits: `Approval::new` is not required to reject rules whose requester makes
 * quorum unreachable; non-monotonic `now` stepping backwards across `expires_at`
 * is outside Law 2's domain; whitespace-only approver IDs and UTF-8 byte vs.
 * character length counting remain unchanged under Law 1.
 */

import fc from 'fast-check'
import {
  differs,
  oracleProperty,
  pass,
  violation,
  type Observation,
  type Verdict,
} from '@tanstack/oracles'
import {
  callDeserializeInspect,
  callNew,
  callRunSequence,
  type ApprovalError,
  type Decision,
  type PrincipalInput,
  type Role,
  type RuleInput,
  type SequenceStep,
  type Status,
} from './approvals-driver.js'

const I64_MAX = 9223372036854775807n
const I64_MIN = -9223372036854775808n
const MAX_TTL = 86400 * 7
const MAX_APPROVERS = 32
const MAX_APPROVER_BYTES = 2048

const ALL_ROLES: ReadonlyArray<Role> = [
  'org_admin',
  'key_custodian',
  'project_admin',
  'approver',
  'submitter',
  'auditor',
]

// ---------------------------------------------------------------------------
// Independent pure model (never imports or calls production logic)
// ---------------------------------------------------------------------------

function utf8ByteLength(s: string): number {
  return Buffer.byteLength(s, 'utf8')
}

function modelRuleValid(rule: RuleInput): boolean {
  if (rule.required <= 0 || rule.required > rule.approvers.length) return false
  if (rule.approvers.length > MAX_APPROVERS) return false
  if (rule.ttl_seconds <= 0 || rule.ttl_seconds > MAX_TTL) return false
  const seen = new Set<string>()
  for (const a of rule.approvers) {
    if (a.length === 0 || utf8ByteLength(a) > MAX_APPROVER_BYTES) return false
    if (seen.has(a)) return false
    seen.add(a)
  }
  return true
}

function modelAllowsApprove(p: PrincipalInput): boolean {
  if (!p.human) return false
  if (p.roles.includes('key_custodian')) return false
  return p.roles.includes('approver')
}

function modelIndependentOf(
  requester: string,
  credentialOwner: string | null,
  actor: string,
): boolean {
  if (actor === requester) return false
  if (credentialOwner !== null && credentialOwner === actor) return false
  if (requester.startsWith('api:')) {
    return credentialOwner !== null && credentialOwner.length > 0
  }
  return true
}

function modelStatus(
  rule: RuleInput,
  requester: string,
  credentialOwner: string | null,
  expiresAt: bigint,
  decisions: Readonly<Record<string, Decision>>,
  now: bigint,
): Status {
  if (!modelRuleValid(rule)) return 'denied'
  const approverSet = new Set(rule.approvers)
  let approveCount = 0
  for (const [actor, dec] of Object.entries(decisions)) {
    if (!approverSet.has(actor)) continue
    if (!modelIndependentOf(requester, credentialOwner, actor)) continue
    if (dec === 'deny') return 'denied'
    if (dec === 'approve') approveCount += 1
  }
  if (approveCount >= rule.required) return 'approved'
  if (now >= expiresAt) return 'expired'
  return 'pending'
}

interface ModelStepExpectation {
  kind: SequenceStep['kind']
  status?: Status
  independent?: boolean
  may_decide?: boolean
  may_before?: boolean
  outcome?: 'ok' | 'err'
  error?: ApprovalError
  status_after?: Status
  mutated?: boolean
  decisions?: Record<string, Decision>
  ok?: boolean
  exact_json?: boolean
}

function modelRunSequence(input: {
  rule: RuleInput
  requester: string
  credential_owner: string | null
  created_at: string
  steps: ReadonlyArray<SequenceStep>
}): {
  created: boolean
  expires_at?: string
  results: Array<ModelStepExpectation>
} {
  const createdAt = BigInt(input.created_at)
  const expiresAt = createdAt + BigInt(input.rule.ttl_seconds)
  if (!modelRuleValid(input.rule) || expiresAt > I64_MAX || expiresAt < I64_MIN) {
    return { created: false, results: [] }
  }
  let credentialOwner = input.credential_owner
  const decisions: Record<string, Decision> = Object.create(null) as Record<string, Decision>
  const approverSet = new Set(input.rule.approvers)
  const results: Array<ModelStepExpectation> = []

  for (const step of input.steps) {
    if (step.kind === 'status') {
      results.push({
        kind: 'status',
        status: modelStatus(
          input.rule,
          input.requester,
          credentialOwner,
          expiresAt,
          decisions,
          BigInt(step.now),
        ),
      })
    } else if (step.kind === 'independent_of') {
      results.push({
        kind: 'independent_of',
        independent: modelIndependentOf(
          input.requester,
          credentialOwner,
          step.actor,
        ),
      })
    } else if (step.kind === 'may_decide') {
      const now = BigInt(step.now)
      const st = modelStatus(
        input.rule,
        input.requester,
        credentialOwner,
        expiresAt,
        decisions,
        now,
      )
      const may =
        st === 'pending' &&
        modelAllowsApprove(step.principal) &&
        modelIndependentOf(input.requester, credentialOwner, step.principal.actor) &&
        approverSet.has(step.principal.actor) &&
        !Object.hasOwn(decisions, step.principal.actor)
      results.push({ kind: 'may_decide', may_decide: may })
    } else if (step.kind === 'decide') {
      const now = BigInt(step.now)
      const stBefore = modelStatus(
        input.rule,
        input.requester,
        credentialOwner,
        expiresAt,
        decisions,
        now,
      )
      const eligible =
        modelAllowsApprove(step.principal) &&
        modelIndependentOf(input.requester, credentialOwner, step.principal.actor) &&
        approverSet.has(step.principal.actor)
      const mayBefore =
        stBefore === 'pending' && eligible && !Object.hasOwn(decisions, step.principal.actor)

      if (!eligible) {
        results.push({
          kind: 'decide',
          may_before: mayBefore,
          outcome: 'err',
          error: 'forbidden',
          status_after: stBefore,
          mutated: false,
          decisions: { ...decisions },
        })
      } else if (stBefore !== 'pending') {
        results.push({
          kind: 'decide',
          may_before: mayBefore,
          outcome: 'err',
          error: 'closed',
          status_after: stBefore,
          mutated: false,
          decisions: { ...decisions },
        })
      } else if (Object.hasOwn(decisions, step.principal.actor)) {
        results.push({
          kind: 'decide',
          may_before: mayBefore,
          outcome: 'err',
          error: 'duplicate',
          status_after: stBefore,
          mutated: false,
          decisions: { ...decisions },
        })
      } else {
        decisions[step.principal.actor] = step.decision
        const stAfter = modelStatus(
          input.rule,
          input.requester,
          credentialOwner,
          expiresAt,
          decisions,
          now,
        )
        results.push({
          kind: 'decide',
          may_before: mayBefore,
          outcome: 'ok',
          status: stAfter,
          status_after: stAfter,
          mutated: true,
          decisions: { ...decisions },
        })
      }
    } else if (step.kind === 'set_credential_owner') {
      credentialOwner = step.owner
      results.push({ kind: 'set_credential_owner', ok: true })
    } else if (step.kind === 'round_trip') {
      results.push({ kind: 'round_trip', ok: true, exact_json: true })
    }
  }

  return {
    created: true,
    expires_at: expiresAt.toString(),
    results,
  }
}

// ---------------------------------------------------------------------------
// Shared arbitraries (pure primitive combinators so canShrinkWithoutContext holds)
// ---------------------------------------------------------------------------

const ACTOR_POOL = ['alice', 'bob', 'carol', 'dave', 'eve', 'req', 'api:tok'] as const

const roleSubsetArb: fc.Arbitrary<Array<Role>> = fc.subarray([...ALL_ROLES])

const principalArb: fc.Arbitrary<PrincipalInput> = fc.record({
  actor: fc.constantFrom(...ACTOR_POOL),
  roles: roleSubsetArb,
  human: fc.boolean(),
})

const decisionArb: fc.Arbitrary<Decision> = fc.constantFrom('approve', 'deny')

// ---------------------------------------------------------------------------
// Law 1: Rule and creation validity
// ---------------------------------------------------------------------------

interface CreationHistory {
  approvers: Array<string>
  required: number
  ttl_seconds: number
  requester: string
  nowMode: 'zero' | 'normal' | 'negative' | 'near_max_fit' | 'near_max_overflow'
  nowOffset: number
}

const NUMBERED_APPROVERS = Array.from({ length: 33 }, (_, i) => `a${i}`)

const approverCandidateArb = fc.oneof(
  fc.constantFrom('alice', 'bob', 'carol', 'dave', '', 'api:tok', ...NUMBERED_APPROVERS),
  fc.constant('a'.repeat(2048)),
  fc.constant('a'.repeat(2049)),
  fc.constant('€'.repeat(682)),
  fc.constant('€'.repeat(683)),
)

const creationHistoryArb: fc.Arbitrary<CreationHistory> = fc.record({
  approvers: fc.array(approverCandidateArb, { minLength: 0, maxLength: 34 }),
  required: fc.oneof(fc.integer({ min: 0, max: 35 }), fc.constant(65535)),
  ttl_seconds: fc.oneof(
    fc.constantFrom(0, 1, 60, 86400, MAX_TTL, MAX_TTL + 1),
    fc.integer({ min: 0, max: MAX_TTL + 10 }),
  ),
  requester: fc.constantFrom('req', 'alice', 'api:tok', ''),
  nowMode: fc.constantFrom(
    'zero',
    'normal',
    'negative',
    'near_max_fit',
    'near_max_overflow',
  ),
  nowOffset: fc.integer({ min: 0, max: 1000 }),
})

interface CreationPlan {
  rule: RuleInput
  requester: string
  now: string
}

function resolveCreation(h: CreationHistory): CreationPlan {
  const ttl = BigInt(h.ttl_seconds)
  let nowBig: bigint
  switch (h.nowMode) {
    case 'zero':
      nowBig = 0n
      break
    case 'normal':
      nowBig = 1_700_000_000n + BigInt(h.nowOffset)
      break
    case 'negative':
      nowBig = -BigInt(h.nowOffset + 1)
      break
    case 'near_max_fit':
      nowBig = I64_MAX - ttl
      break
    case 'near_max_overflow':
      nowBig = ttl > 0n ? I64_MAX - ttl + 1n : I64_MAX
      break
  }
  return {
    rule: {
      approvers: h.approvers,
      required: h.required,
      ttl_seconds: h.ttl_seconds,
    },
    requester: h.requester,
    now: nowBig.toString(),
  }
}

oracleProperty({
  id: 'approvals-rule-and-creation',
  owns: ['../crates/brigalow-core/src/approvals.rs'],
  law: {
    statement:
      'For every Rule, requester, and timestamp now, Approval::new succeeds with expires_at == now + ttl_seconds and empty decisions iff 1 <= required <= approvers.len() <= 32, 1 <= ttl_seconds <= 604800, every approver is non-empty and <= 2048 UTF-8 bytes with no duplicates, and now + ttl_seconds fits in i64; otherwise it returns Err(Invalid).',
    authority:
      'docs/product/scope.md:36 and crates/brigalow-core/src/approvals.rs:17-28,60-74',
    limits:
      'Does not constrain whitespace-only approver IDs or unreachable quorums when requester is in rule.approvers.',
  },
  histories: {
    arbitrary: creationHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'valid_created',
      'invalid_rule',
      'i64_fit_edge',
      'i64_overflow',
      'utf8_byte_limit_exceeded',
      'max_approvers_boundary',
    ],
    constructed: [
      {
        name: 'valid-32-approvers-7d-ttl',
        enters: ['valid_created', 'max_approvers_boundary'],
        build: (): CreationHistory => ({
          approvers: Array.from({ length: 32 }, (_, i) => `a${i}`),
          required: 32,
          ttl_seconds: MAX_TTL,
          requester: 'req',
          nowMode: 'normal',
          nowOffset: 0,
        }),
      },
      {
        name: 'invalid-33-approvers',
        enters: ['invalid_rule'],
        build: (): CreationHistory => ({
          approvers: Array.from({ length: 33 }, (_, i) => `a${i}`),
          required: 1,
          ttl_seconds: 60,
          requester: 'req',
          nowMode: 'normal',
          nowOffset: 0,
        }),
      },
      {
        name: 'i64-exact-fit-at-max',
        enters: ['valid_created', 'i64_fit_edge'],
        build: (): CreationHistory => ({
          approvers: ['alice', 'bob'],
          required: 2,
          ttl_seconds: 120,
          requester: 'req',
          nowMode: 'near_max_fit',
          nowOffset: 0,
        }),
      },
      {
        name: 'i64-overflow-by-one',
        enters: ['i64_overflow'],
        build: (): CreationHistory => ({
          approvers: ['alice', 'bob'],
          required: 2,
          ttl_seconds: 120,
          requester: 'req',
          nowMode: 'near_max_overflow',
          nowOffset: 0,
        }),
      },
      {
        name: 'utf8-2049-bytes-rejected',
        enters: ['invalid_rule', 'utf8_byte_limit_exceeded'],
        build: (): CreationHistory => ({
          approvers: ['€'.repeat(683)],
          required: 1,
          ttl_seconds: 60,
          requester: 'req',
          nowMode: 'zero',
          nowOffset: 0,
        }),
      },
      {
        name: 'ttl-exceeds-7d-by-one',
        enters: ['invalid_rule'],
        build: (): CreationHistory => ({
          approvers: ['alice'],
          required: 1,
          ttl_seconds: MAX_TTL + 1,
          requester: 'req',
          nowMode: 'zero',
          nowOffset: 0,
        }),
      },
      {
        name: 'empty-approver-rejected',
        enters: ['invalid_rule'],
        build: (): CreationHistory => ({
          approvers: [''],
          required: 1,
          ttl_seconds: 60,
          requester: 'req',
          nowMode: 'zero',
          nowOffset: 0,
        }),
      },
      {
        name: 'exact-2048-byte-approver-valid',
        enters: ['valid_created'],
        build: (): CreationHistory => ({
          approvers: ['a'.repeat(2048)],
          required: 1,
          ttl_seconds: 60,
          requester: 'req',
          nowMode: 'zero',
          nowOffset: 0,
        }),
      },
      {
        name: 'duplicate-approver-rejected',
        enters: ['invalid_rule'],
        build: (): CreationHistory => ({
          approvers: ['alice', 'alice'],
          required: 1,
          ttl_seconds: 60,
          requester: 'req',
          nowMode: 'zero',
          nowOffset: 0,
        }),
      },
    ],
  },
  resolve: resolveCreation,
  model: (plan) => {
    const valid = modelRuleValid(plan.rule)
    const nowBig = BigInt(plan.now)
    const expiresBig = nowBig + BigInt(plan.rule.ttl_seconds)
    const fits = expiresBig <= I64_MAX && expiresBig >= I64_MIN
    if (valid && fits) {
      return {
        rule_valid: true,
        outcome: 'ok' as const,
        expires_at: expiresBig.toString(),
        decisions_len: 0,
        status_at_creation: 'pending' as Status,
      }
    }
    return {
      rule_valid: valid,
      outcome: 'err' as const,
      error: 'invalid' as ApprovalError,
    }
  },
  reached: (plan, _trace, expected) => {
    const out: Array<string> = []
    if (expected.outcome === 'ok') out.push('valid_created')
    if (!expected.rule_valid) out.push('invalid_rule')
    if (expected.outcome === 'ok' && expected.expires_at === I64_MAX.toString()) {
      out.push('i64_fit_edge')
    }
    if (expected.rule_valid && expected.outcome === 'err') {
      out.push('i64_overflow')
    }
    if (plan.rule.approvers.some((a) => utf8ByteLength(a) > MAX_APPROVER_BYTES)) {
      out.push('utf8_byte_limit_exceeded')
    }
    if (plan.rule.approvers.length === MAX_APPROVERS && expected.rule_valid) {
      out.push('max_approvers_boundary')
    }
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callNew(plan.rule, plan.requester, plan.now)
    observe('new', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'new')?.value as
      | Record<string, unknown>
      | undefined
    if (!obs) return violation('new', 'missing new observation', 'rule-and-creation')
    if (obs.panicked) return violation('new', 'Approval::new panicked', 'rule-and-creation')
    const actual =
      obs.outcome === 'ok'
        ? {
            rule_valid: obs.rule_valid,
            outcome: obs.outcome,
            expires_at: obs.expires_at,
            decisions_len: obs.decisions_len,
            status_at_creation: obs.status_at_creation,
          }
        : {
            rule_valid: obs.rule_valid,
            outcome: obs.outcome,
            error: obs.error,
          }
    return (
      differs(
        'new',
        'rule-and-creation',
        actual,
        expected,
        'Approval::new or Rule::valid disagrees with the rule validity and expiry model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'wrong-expiry-timestamp-is-rejected',
      law: 'rule-and-creation',
      history: { constructed: 'i64-exact-fit-at-max' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'new'
            ? { ...o, value: { ...(o.value as Record<string, unknown>), expires_at: '0' } }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Shared sequence history grammar for Laws 2, 3, and 4
// ---------------------------------------------------------------------------

interface SequenceAction {
  kind: 'status' | 'may_decide' | 'decide' | 'independent_of' | 'round_trip'
  actor: string
  roles: Array<Role>
  human: boolean
  decision: Decision
  deltaSeconds: number
}

interface ApprovalSequenceHistory {
  approvers: Array<string>
  required: number
  ttlSeconds: number
  requester: string
  credentialOwner: string | null
  createdAt: number
  actions: Array<SequenceAction>
}

const VALID_APPROVER_NAMES = ['alice', 'bob', 'carol', 'dave', 'eve', 'constructor'] as const

const sequenceActionArb: fc.Arbitrary<SequenceAction> = fc.record({
  kind: fc.constantFrom(
    'status',
    'may_decide',
    'decide',
    'decide',
    'decide',
    'independent_of',
    'round_trip',
  ),
  actor: fc.constantFrom('alice', 'bob', 'carol', 'dave', 'eve', 'constructor', 'req', 'outsider', 'api:tok'),
  roles: roleSubsetArb,
  human: fc.boolean(),
  decision: decisionArb,
  deltaSeconds: fc.oneof(fc.constant(0), fc.integer({ min: 0, max: 80 })),
})

const validSequenceHistoryArb: fc.Arbitrary<ApprovalSequenceHistory> = fc.record({
  approvers: fc.subarray([...VALID_APPROVER_NAMES], { minLength: 1, maxLength: 6 }),
  required: fc.integer({ min: 1, max: 5 }),
  ttlSeconds: fc.integer({ min: 1, max: 120 }),
  requester: fc.constantFrom('req', 'alice', 'api:tok'),
  credentialOwner: fc.constantFrom(null, '', 'alice', 'bob', 'owner'),
  createdAt: fc.integer({ min: 1000, max: 10_000 }),
  actions: fc.array(sequenceActionArb, { minLength: 1, maxLength: 12 }),
})

interface ResolvedSequencePlan {
  rule: RuleInput
  requester: string
  credential_owner: string | null
  created_at: string
  steps: Array<SequenceStep>
}

function resolveSequence(h: ApprovalSequenceHistory): ResolvedSequencePlan {
  // Clamp required into 1..=approvers.length so every resolved plan has a legal rule
  const approvers = h.approvers.length > 0 ? h.approvers : ['alice']
  const required = Math.max(1, Math.min(h.required, approvers.length))
  let now = BigInt(h.createdAt)
  const steps: Array<SequenceStep> = []
  for (const act of h.actions) {
    now += BigInt(act.deltaSeconds)
    const nowStr = now.toString()
    if (act.kind === 'status') {
      steps.push({ kind: 'status', now: nowStr })
    } else if (act.kind === 'independent_of') {
      steps.push({ kind: 'independent_of', actor: act.actor })
    } else if (act.kind === 'may_decide') {
      steps.push({
        kind: 'may_decide',
        principal: { actor: act.actor, roles: act.roles, human: act.human },
        now: nowStr,
      })
    } else if (act.kind === 'decide') {
      steps.push({
        kind: 'decide',
        principal: { actor: act.actor, roles: act.roles, human: act.human },
        decision: act.decision,
        now: nowStr,
      })
    } else {
      steps.push({ kind: 'round_trip' })
    }
  }
  return {
    rule: { approvers, required, ttl_seconds: h.ttlSeconds },
    requester: h.requester,
    credential_owner: h.credentialOwner,
    created_at: BigInt(h.createdAt).toString(),
    steps,
  }
}

// ---------------------------------------------------------------------------
// Law 2: Quorum, deny-wins, and terminal permanence
// ---------------------------------------------------------------------------

oracleProperty({
  id: 'approvals-quorum-deny-expiry',
  owns: ['../crates/brigalow-core/src/approvals.rs'],
  law: {
    statement:
      'For every valid Approval and sequence of decisions with non-decreasing now, status(now) is Denied once any eligible approver denies, Approved once >= required distinct eligible approvers approve before expires_at, Expired when neither occurred and now >= expires_at, and Pending otherwise; Approved and Denied never revert after expires_at and reject further eligible decisions with Err(Closed).',
    authority:
      'docs/product/scope.md:36, docs/architecture.md:52, docs/threat-model.md:118, docs/acceptance-tests.md:50-52, commit bb3af43f',
    limits: 'Assumes monotonically non-decreasing timestamps now.',
  },
  histories: {
    arbitrary: validSequenceHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'reached_approved',
      'approved_persists_past_expiry',
      'reached_denied_after_approve',
      'reached_expired_at_exact_boundary',
      'closed_rejects_eligible',
    ],
    constructed: [
      {
        name: 'quorum-persists-past-expiry-and-blocks-late-deny',
        enters: [
          'reached_approved',
          'approved_persists_past_expiry',
          'closed_rejects_eligible',
        ],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob', 'carol'],
          required: 2,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 10 },
            { kind: 'decide', actor: 'bob', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 49 },
            { kind: 'status', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
            { kind: 'decide', actor: 'carol', roles: ['approver'], human: true, decision: 'deny', deltaSeconds: 80 },
          ],
        }),
      },
      {
        name: 'deny-wins-after-partial-approval',
        enters: ['reached_denied_after_approve', 'closed_rejects_eligible'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob', 'carol'],
          required: 2,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 5 },
            { kind: 'decide', actor: 'bob', roles: ['approver'], human: true, decision: 'deny', deltaSeconds: 5 },
            { kind: 'decide', actor: 'carol', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 5 },
          ],
        }),
      },
      {
        name: 'exact-expiry-boundary-rejects-eligible',
        enters: ['reached_expired_at_exact_boundary', 'closed_rejects_eligible'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 2,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'status', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 59 },
            { kind: 'status', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 0 },
          ],
        }),
      },
    ],
  },
  resolve: resolveSequence,
  model: (plan) => modelRunSequence(plan),
  reached: (plan, _trace, expected) => {
    const out = new Set<string>()
    const expiresAt = BigInt(plan.created_at) + BigInt(plan.rule.ttl_seconds)
    let sawApprove = false
    for (let i = 0; i < expected.results.length; i += 1) {
      const r = expected.results[i]!
      const s = plan.steps[i]!
      if (r.kind === 'decide' && r.outcome === 'ok' && r.status === 'pending') {
        sawApprove = true
      }
      if (r.kind === 'decide' && r.outcome === 'ok' && r.status === 'approved') {
        out.add('reached_approved')
      }
      if (
        (r.kind === 'status' && r.status === 'approved' && s.kind === 'status' && BigInt(s.now) >= expiresAt) ||
        (r.kind === 'decide' && r.status_after === 'approved' && s.kind === 'decide' && BigInt(s.now) >= expiresAt)
      ) {
        out.add('approved_persists_past_expiry')
      }
      if (r.kind === 'decide' && r.outcome === 'ok' && r.status === 'denied' && sawApprove) {
        out.add('reached_denied_after_approve')
      }
      if (r.kind === 'status' && r.status === 'expired' && s.kind === 'status' && BigInt(s.now) === expiresAt) {
        out.add('reached_expired_at_exact_boundary')
      }
      if (r.kind === 'decide' && r.outcome === 'err' && r.error === 'closed') {
        out.add('closed_rejects_eligible')
      }
    }
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callRunSequence(plan)
    observe('sequence', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'sequence')?.value as
      | { panicked?: boolean; created?: boolean; expires_at?: string; results?: Array<Record<string, unknown>> }
      | undefined
    if (!obs) return violation('sequence', 'missing sequence observation', 'quorum-deny-expiry')
    if (obs.panicked) return violation('sequence', 'Rust driver panicked', 'quorum-deny-expiry')
    if (obs.created !== expected.created) {
      return violation('sequence', 'creation outcome mismatch', 'quorum-deny-expiry', {
        actual: obs.created,
        expected: expected.created,
      })
    }
    const actualSteps = (obs.results ?? []).map((r) =>
      r.kind === 'status'
        ? { kind: r.kind, status: r.status }
        : r.kind === 'decide'
          ? {
              kind: r.kind,
              outcome: r.outcome,
              status: r.status,
              error: r.error,
              status_after: r.status_after,
            }
          : { kind: r.kind },
    )
    const expectedSteps = expected.results.map((r) =>
      r.kind === 'status'
        ? { kind: r.kind, status: r.status }
        : r.kind === 'decide'
          ? {
              kind: r.kind,
              outcome: r.outcome,
              status: r.status,
              error: r.error,
              status_after: r.status_after,
            }
          : { kind: r.kind },
    )
    return (
      differs(
        'sequence',
        'quorum-deny-expiry',
        actualSteps,
        expectedSteps,
        'Observed lifecycle status or Closed decision differs from quorum/deny-wins/expiry model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'reverted-approved-to-expired-is-rejected',
      law: 'quorum-deny-expiry',
      history: { constructed: 'quorum-persists-past-expiry-and-blocks-late-deny' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) => {
          if (o.checkpoint !== 'sequence') return o
          const val = o.value as { results: Array<Record<string, unknown>> }
          const results = val.results.map((r, i) =>
            i === 2 ? { ...r, status: 'expired' } : r,
          )
          return { ...o, value: { ...val, results } }
        }),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 3: Approver eligibility, custodian separation, and delegated API ownership
// ---------------------------------------------------------------------------

oracleProperty({
  id: 'approvals-eligibility-and-api-ownership',
  owns: ['../crates/brigalow-core/src/approvals.rs'],
  law: {
    statement:
      'For every Approval, Principal, Decision, and now, a principal is eligible iff human == true, roles contains Approver without KeyCustodian, actor is in rule.approvers, actor != requester, credential_owner != Some(actor), and when requester starts with "api:" a non-empty credential_owner is present; ineligible principals always receive Err(Forbidden) even when closed or duplicated.',
    authority:
      'docs/product/scope.md:31, docs/threat-model.md:30,117, docs/acceptance-tests.md:51, Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: empty credential_owner on api: requests must fail closed',
    limits: 'Does not check tenant org_id or policy scope (enforced in store/server layers).',
  },
  histories: {
    arbitrary: validSequenceHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'custodian_combined_forbidden',
      'requester_forbidden',
      'api_missing_owner_forbidden',
      'api_empty_owner_forbidden',
      'api_owner_excluded_other_allowed',
      'forbidden_beats_closed',
    ],
    constructed: [
      {
        name: 'custodian-with-approver-role-forbidden',
        enters: ['custodian_combined_forbidden'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            {
              kind: 'decide',
              actor: 'alice',
              roles: ['key_custodian', 'approver'],
              human: true,
              decision: 'approve',
              deltaSeconds: 1,
            },
          ],
        }),
      },
      {
        name: 'requester-self-approve-forbidden',
        enters: ['requester_forbidden'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          requester: 'alice',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            {
              kind: 'may_decide',
              actor: 'alice',
              roles: ['approver'],
              human: true,
              decision: 'approve',
              deltaSeconds: 0,
            },
            {
              kind: 'decide',
              actor: 'alice',
              roles: ['approver'],
              human: true,
              decision: 'approve',
              deltaSeconds: 1,
            },
          ],
        }),
      },
      {
        name: 'api-request-without-owner-blocks-all',
        enters: ['api_missing_owner_forbidden'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          requester: 'api:tok',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'independent_of', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 0 },
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
          ],
        }),
      },
      {
        name: 'api-request-with-empty-owner-fails-closed',
        enters: ['api_empty_owner_forbidden'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          requester: 'api:tok',
          credentialOwner: '',
          createdAt: 1000,
          actions: [
            { kind: 'independent_of', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 0 },
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
          ],
        }),
      },
      {
        name: 'api-request-excludes-owner-allows-other',
        enters: ['api_owner_excluded_other_allowed'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          requester: 'api:tok',
          credentialOwner: 'alice',
          createdAt: 1000,
          actions: [
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
            { kind: 'decide', actor: 'bob', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
          ],
        }),
      },
      {
        name: 'forbidden-precedes-closed-after-expiry',
        enters: ['forbidden_beats_closed'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'decide', actor: 'outsider', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 60 },
          ],
        }),
      },
    ],
  },
  resolve: resolveSequence,
  model: (plan) => modelRunSequence(plan),
  reached: (plan, _trace, expected) => {
    const out = new Set<string>()
    const expiresAt = BigInt(plan.created_at) + BigInt(plan.rule.ttl_seconds)
    let sawOwnerForbidden = false
    let sawOtherAllowed = false
    const decided = new Set<string>()
    for (let i = 0; i < expected.results.length; i += 1) {
      const r = expected.results[i]!
      const s = plan.steps[i]!
      if (s.kind === 'decide' && r.kind === 'decide') {
        if (
          r.outcome === 'err' &&
          r.error === 'forbidden' &&
          s.principal.roles.includes('key_custodian') &&
          s.principal.roles.includes('approver')
        ) {
          out.add('custodian_combined_forbidden')
        }
        if (r.outcome === 'err' && r.error === 'forbidden' && s.principal.actor === plan.requester) {
          out.add('requester_forbidden')
        }
        if (
          r.outcome === 'err' &&
          r.error === 'forbidden' &&
          plan.requester.startsWith('api:') &&
          plan.credential_owner === null
        ) {
          out.add('api_missing_owner_forbidden')
        }
        if (
          r.outcome === 'err' &&
          r.error === 'forbidden' &&
          plan.requester.startsWith('api:') &&
          plan.credential_owner === ''
        ) {
          out.add('api_empty_owner_forbidden')
        }
        if (
          plan.requester.startsWith('api:') &&
          plan.credential_owner !== null &&
          plan.credential_owner.length > 0
        ) {
          const wouldSucceedWithOtherOwner =
            r.status_after === 'pending' &&
            modelAllowsApprove(s.principal) &&
            plan.rule.approvers.includes(s.principal.actor) &&
            s.principal.actor !== plan.requester &&
            !decided.has(s.principal.actor)
          if (
            r.outcome === 'err' &&
            r.error === 'forbidden' &&
            s.principal.actor === plan.credential_owner &&
            wouldSucceedWithOtherOwner
          ) {
            sawOwnerForbidden = true
          }
          if (r.outcome === 'ok' && s.principal.actor !== plan.credential_owner) {
            sawOtherAllowed = true
          }
        }
        if (r.outcome === 'err' && r.error === 'forbidden' && BigInt(s.now) >= expiresAt) {
          out.add('forbidden_beats_closed')
        }
        if (r.outcome === 'ok') {
          decided.add(s.principal.actor)
        }
      }
    }
    if (sawOwnerForbidden && sawOtherAllowed) {
      out.add('api_owner_excluded_other_allowed')
    }
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callRunSequence(plan)
    observe('eligibility', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'eligibility')?.value as
      | { panicked?: boolean; results?: Array<Record<string, unknown>> }
      | undefined
    if (!obs) return violation('eligibility', 'missing eligibility observation', 'eligibility-and-api-ownership')
    if (obs.panicked) return violation('eligibility', 'Rust driver panicked', 'eligibility-and-api-ownership')
    const actualSteps = (obs.results ?? []).map((r) =>
      r.kind === 'independent_of'
        ? { kind: r.kind, independent: r.independent }
        : r.kind === 'may_decide'
          ? { kind: r.kind, may_decide: r.may_decide }
          : r.kind === 'decide'
            ? { kind: r.kind, outcome: r.outcome, error: r.error }
            : { kind: r.kind },
    )
    const expectedSteps = expected.results.map((r) =>
      r.kind === 'independent_of'
        ? { kind: r.kind, independent: r.independent }
        : r.kind === 'may_decide'
          ? { kind: r.kind, may_decide: r.may_decide }
          : r.kind === 'decide'
            ? { kind: r.kind, outcome: r.outcome, error: r.error }
            : { kind: r.kind },
    )
    return (
      differs(
        'eligibility',
        'eligibility-and-api-ownership',
        actualSteps,
        expectedSteps,
        'Observed eligibility or Forbidden check disagrees with separation-of-duties model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'allowing-custodian-decision-is-rejected',
      law: 'eligibility-and-api-ownership',
      history: { constructed: 'custodian-with-approver-role-forbidden' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) => {
          if (o.checkpoint !== 'eligibility') return o
          const val = o.value as { results: Array<Record<string, unknown>> }
          return {
            ...o,
            value: {
              ...val,
              results: [{ kind: 'decide', outcome: 'ok', status: 'approved' }],
            },
          }
        }),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 4: Single decision, may_decide/decide equivalence, and atomic rejection
// ---------------------------------------------------------------------------

oracleProperty({
  id: 'approvals-single-decision-and-equivalence',
  owns: ['../crates/brigalow-core/src/approvals.rs'],
  law: {
    statement:
      'For every Approval, Principal, Decision, and now, may_decide(p, now) is true iff decide(p, decision, now) returns Ok(_); an eligible approver deciding twice while Pending gets Err(Duplicate) (and Err(Closed) once closed); every Err(_) leaves recorded decisions unchanged.',
    authority:
      'docs/threat-model.md:117, docs/acceptance-tests.md:96, crates/brigalow-core/src/approvals.rs:99-121',
    limits: 'Assumes valid initial approval and monotonically non-decreasing now.',
  },
  histories: {
    arbitrary: validSequenceHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: ['duplicate_while_pending', 'closed_beats_duplicate', 'atomic_error_no_mutation'],
    constructed: [
      {
        name: 'duplicate-while-pending-then-closed-beats-duplicate',
        enters: ['duplicate_while_pending', 'closed_beats_duplicate', 'atomic_error_no_mutation'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['alice', 'bob', 'carol'],
          required: 2,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'deny', deltaSeconds: 1 },
            { kind: 'decide', actor: 'bob', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
            { kind: 'decide', actor: 'alice', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
          ],
        }),
      },
      {
        name: 'constructor-actor-accepts-first-rejects-duplicate',
        enters: ['duplicate_while_pending', 'atomic_error_no_mutation'],
        build: (): ApprovalSequenceHistory => ({
          approvers: ['bob', 'constructor'],
          required: 2,
          ttlSeconds: 60,
          requester: 'req',
          credentialOwner: null,
          createdAt: 1000,
          actions: [
            { kind: 'decide', actor: 'constructor', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
            { kind: 'decide', actor: 'constructor', roles: ['approver'], human: true, decision: 'approve', deltaSeconds: 1 },
          ],
        }),
      },
    ],
  },
  resolve: resolveSequence,
  model: (plan) => modelRunSequence(plan),
  reached: (plan, _trace, expected) => {
    const out = new Set<string>()
    const decided = new Set<string>()
    for (let i = 0; i < expected.results.length; i += 1) {
      const r = expected.results[i]!
      const s = plan.steps[i]!
      if (s.kind === 'decide' && r.kind === 'decide') {
        if (r.outcome === 'err') {
          if (r.mutated === false) out.add('atomic_error_no_mutation')
          if (r.error === 'duplicate') out.add('duplicate_while_pending')
          if (r.error === 'closed' && decided.has(s.principal.actor)) {
            out.add('closed_beats_duplicate')
          }
        } else if (r.decisions) {
          for (const k of Object.keys(r.decisions)) decided.add(k)
        }
      }
    }
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callRunSequence(plan)
    observe('equivalence', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'equivalence')?.value as
      | { panicked?: boolean; results?: Array<Record<string, unknown>> }
      | undefined
    if (!obs) return violation('equivalence', 'missing equivalence observation', 'single-decision-and-equivalence')
    if (obs.panicked) return violation('equivalence', 'Rust driver panicked', 'single-decision-and-equivalence')
    const actualSteps = (obs.results ?? []).map((r) =>
      r.kind === 'decide'
        ? {
            kind: r.kind,
            may_before: r.may_before,
            outcome: r.outcome,
            error: r.error,
            mutated: r.mutated,
            decisions: r.decisions,
          }
        : r.kind === 'round_trip'
          ? { kind: r.kind, ok: r.ok, exact_json: r.exact_json }
          : { kind: r.kind },
    )
    const expectedSteps = expected.results.map((r) =>
      r.kind === 'decide'
        ? {
            kind: r.kind,
            may_before: r.may_before,
            outcome: r.outcome,
            error: r.error,
            mutated: r.mutated,
            decisions: r.decisions,
          }
        : r.kind === 'round_trip'
          ? { kind: r.kind, ok: r.ok, exact_json: r.exact_json }
          : { kind: r.kind },
    )
    return (
      differs(
        'equivalence',
        'single-decision-and-equivalence',
        actualSteps,
        expectedSteps,
        'Observed may_decide, Duplicate/Closed error, mutation flag, or decisions map disagrees with model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'may-decide-disagreeing-with-decide-is-rejected',
      law: 'single-decision-and-equivalence',
      history: { constructed: 'duplicate-while-pending-then-closed-beats-duplicate' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) => {
          if (o.checkpoint !== 'equivalence') return o
          const val = o.value as { results: Array<Record<string, unknown>> }
          const results = val.results.map((r, i) =>
            i === 1 ? { ...r, may_before: true } : r,
          )
          return { ...o, value: { ...val, results } }
        }),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 5: No-panic totality, JSON round-trip, and persisted JSON integrity
// ---------------------------------------------------------------------------

interface PersistedJsonHistory {
  approvers: Array<string>
  required: number
  ttlSeconds: number
  omitTtlSeconds: boolean
  requester: string
  credentialOwner: string | null
  expiresAt: number
  now: number
  injectedActor: string | null
  injectedDecision: Decision
  hasUnknownField: boolean
  hasUnknownRuleField: boolean
  roundTripValidFirst: boolean
}

const persistedJsonHistoryArb: fc.Arbitrary<PersistedJsonHistory> = fc.record({
  approvers: fc.subarray(['alice', 'bob', 'carol'], { minLength: 1, maxLength: 3 }),
  required: fc.integer({ min: 0, max: 3 }),
  ttlSeconds: fc.constantFrom(0, 60, 120),
  omitTtlSeconds: fc.boolean(),
  requester: fc.constantFrom('req', 'alice', 'api:tok'),
  credentialOwner: fc.constantFrom(null, '', 'alice', 'bob'),
  expiresAt: fc.integer({ min: 1000, max: 2000 }),
  now: fc.integer({ min: 900, max: 2100 }),
  injectedActor: fc.constantFrom(null, 'alice', 'bob', 'req', 'outsider'),
  injectedDecision: decisionArb,
  hasUnknownField: fc.boolean(),
  hasUnknownRuleField: fc.boolean(),
  roundTripValidFirst: fc.boolean(),
})

interface PersistedJsonPlan {
  raw_json: string
  rule: RuleInput
  requester: string
  credential_owner: string | null
  expires_at: bigint
  now: bigint
  decisions: Record<string, Decision>
  has_unknown_field: boolean
  omitted_ttl: boolean
  round_trip_valid_first: boolean
}

function resolvePersisted(h: PersistedJsonHistory): PersistedJsonPlan {
  const decisions: Record<string, Decision> = Object.create(null) as Record<string, Decision>
  if (h.injectedActor !== null) {
    decisions[h.injectedActor] = h.injectedDecision
  }
  const ruleObj: Record<string, unknown> = {
    approvers: h.approvers,
    required: h.required,
  }
  if (!h.omitTtlSeconds) {
    ruleObj.ttl_seconds = h.ttlSeconds
  }
  if (h.hasUnknownRuleField) {
    ruleObj.unexpected_rule_field = true
  }
  const obj: Record<string, unknown> = {
    rule: ruleObj,
    requester: h.requester,
    expires_at: h.expiresAt,
    decisions: { ...decisions },
  }
  if (h.credentialOwner !== null) {
    obj.credential_owner = h.credentialOwner
  }
  if (h.hasUnknownField) {
    obj.unexpected_field = true
  }
  const effectiveTtl = h.omitTtlSeconds ? 86400 : h.ttlSeconds
  return {
    raw_json: JSON.stringify(obj),
    rule: { approvers: h.approvers, required: h.required, ttl_seconds: effectiveTtl },
    requester: h.requester,
    credential_owner: h.credentialOwner,
    expires_at: BigInt(h.expiresAt),
    now: BigInt(h.now),
    decisions,
    has_unknown_field: h.hasUnknownField || h.hasUnknownRuleField,
    omitted_ttl: h.omitTtlSeconds,
    round_trip_valid_first: h.roundTripValidFirst,
  }
}

oracleProperty({
  id: 'approvals-totality-and-persistence',
  owns: ['../crates/brigalow-core/src/approvals.rs'],
  law: {
    statement:
      'For every Approval JSON payload, unknown fields on Approval or Rule are rejected by deserialization and omitted ttl_seconds defaults to 86400; for parsed approvals, status(now) never panics, fails closed as Denied when rule.valid() is false, and counts only decisions from actors in rule.approvers who satisfy independent_of; round-tripping valid approvals through JSON preserves behavior.',
    authority:
      'docs/product/scope.md:36, docs/architecture.md:33,40, docs/threat-model.md:30,109, Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: add deny_unknown_fields to Approval and make status() ignore invalid rules or unauthorised decisions',
    limits: 'Tests JSON payloads within JS safe integer range for expires_at/now.',
  },
  histories: {
    arbitrary: persistedJsonHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'unknown_field_rejected',
      'invalid_rule_fails_closed',
      'requester_self_decision_ignored',
      'outsider_decision_ignored',
      'valid_persisted_approved',
      'omitted_ttl_defaults_24h',
    ],
    constructed: [
      {
        name: 'unknown-json-field-rejected',
        enters: ['unknown_field_rejected'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 120,
          omitTtlSeconds: false,
          requester: 'req',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: null,
          injectedDecision: 'approve',
          hasUnknownField: true,
          hasUnknownRuleField: false,
          roundTripValidFirst: false,
        }),
      },
      {
        name: 'invalid-rule-required-zero-fails-closed',
        enters: ['invalid_rule_fails_closed'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice'],
          required: 0,
          ttlSeconds: 120,
          omitTtlSeconds: false,
          requester: 'req',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: null,
          injectedDecision: 'approve',
          hasUnknownField: false,
          hasUnknownRuleField: false,
          roundTripValidFirst: false,
        }),
      },
      {
        name: 'requester-self-approve-in-json-ignored',
        enters: ['requester_self_decision_ignored'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 120,
          omitTtlSeconds: false,
          requester: 'alice',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: 'alice',
          injectedDecision: 'approve',
          hasUnknownField: false,
          hasUnknownRuleField: false,
          roundTripValidFirst: false,
        }),
      },
      {
        name: 'outsider-approve-in-json-ignored',
        enters: ['outsider_decision_ignored'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 120,
          omitTtlSeconds: false,
          requester: 'req',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: 'outsider',
          injectedDecision: 'approve',
          hasUnknownField: false,
          hasUnknownRuleField: false,
          roundTripValidFirst: false,
        }),
      },
      {
        name: 'valid-eligible-approve-in-json-approved',
        enters: ['valid_persisted_approved'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 120,
          omitTtlSeconds: false,
          requester: 'req',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: 'alice',
          injectedDecision: 'approve',
          hasUnknownField: false,
          hasUnknownRuleField: false,
          roundTripValidFirst: true,
        }),
      },
      {
        name: 'omitted-ttl-defaults-to-24h',
        enters: ['omitted_ttl_defaults_24h'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 60,
          omitTtlSeconds: true,
          requester: 'req',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: null,
          injectedDecision: 'approve',
          hasUnknownField: false,
          hasUnknownRuleField: false,
          roundTripValidFirst: false,
        }),
      },
      {
        name: 'unknown-rule-field-rejected',
        enters: ['unknown_field_rejected'],
        build: (): PersistedJsonHistory => ({
          approvers: ['alice', 'bob'],
          required: 1,
          ttlSeconds: 120,
          omitTtlSeconds: false,
          requester: 'req',
          credentialOwner: null,
          expiresAt: 1200,
          now: 1100,
          injectedActor: null,
          injectedDecision: 'approve',
          hasUnknownField: false,
          hasUnknownRuleField: true,
          roundTripValidFirst: false,
        }),
      },
    ],
  },
  resolve: resolvePersisted,
  model: (plan) => {
    if (plan.has_unknown_field) {
      return { parsed: false as const }
    }
    const status = modelStatus(
      plan.rule,
      plan.requester,
      plan.credential_owner,
      plan.expires_at,
      plan.decisions,
      plan.now,
    )
    return {
      parsed: true as const,
      rule_valid: modelRuleValid(plan.rule),
      rule_ttl_seconds: plan.rule.ttl_seconds,
      status,
      ...(plan.round_trip_valid_first
        ? { round_trip_ok: true, round_trip_status: status }
        : {}),
    }
  },
  reached: (plan, _trace, expected) => {
    const out: Array<string> = []
    if (plan.has_unknown_field) {
      out.push('unknown_field_rejected')
      return out
    }
    if (plan.omitted_ttl && expected.rule_ttl_seconds === 86400) {
      out.push('omitted_ttl_defaults_24h')
    }
    if (!expected.rule_valid) {
      out.push('invalid_rule_fails_closed')
    } else {
      if (Object.hasOwn(plan.decisions, plan.requester)) out.push('requester_self_decision_ignored')
      if (Object.keys(plan.decisions).some((a) => !plan.rule.approvers.includes(a))) {
        out.push('outsider_decision_ignored')
      }
      if (expected.status === 'approved') out.push('valid_persisted_approved')
    }
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callDeserializeInspect({
      raw_json: plan.raw_json,
      now: plan.now.toString(),
      principal: null,
      round_trip: plan.round_trip_valid_first,
    })
    observe('persisted', resp)
  },
  check: (plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'persisted')?.value as
      | {
          panicked?: boolean
          parsed?: unknown
          rule_valid?: boolean
          rule_ttl_seconds?: number
          status?: Status
          round_trip_ok?: boolean
          round_trip_status?: Status
        }
      | undefined
    if (!obs) return violation('persisted', 'missing persisted observation', 'totality-and-persistence')
    if (obs.panicked) return violation('persisted', 'Rust driver panicked', 'totality-and-persistence')
    if (typeof obs.parsed !== 'boolean') {
      return violation('persisted', 'missing or non-boolean parsed field', 'totality-and-persistence')
    }
    const actual = obs.parsed
      ? {
          parsed: true as const,
          rule_valid: obs.rule_valid,
          rule_ttl_seconds: obs.rule_ttl_seconds,
          status: obs.status,
          ...(plan.round_trip_valid_first
            ? { round_trip_ok: obs.round_trip_ok, round_trip_status: obs.round_trip_status }
            : {}),
        }
      : { parsed: false as const }
    return (
      differs(
        'persisted',
        'totality-and-persistence',
        actual,
        expected,
        'Deserialized Approval handling disagrees with persistence integrity model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'accepting-unknown-json-field-is-rejected',
      law: 'totality-and-persistence',
      history: { constructed: 'unknown-json-field-rejected' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'persisted'
            ? { ...o, value: { panicked: false, parsed: true, rule_valid: true, status: 'pending' } }
            : o,
        ),
    },
  ],
})

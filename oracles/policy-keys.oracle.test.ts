/**
 * This oracle owns `brigalow-core`'s signing policy, key lifecycle, RBAC, and
 * release-window authorisation rules, checked across every role subset, key
 * purpose/trust/backend combination, policy/submission validator, authorisation
 * precedence step, release-window boundary, and persisted JSON schema. It owns
 * `crates/brigalow-core/src/{lib,rbac,keys,policy,windows}.rs` through the thin
 * Rust bridge in `approvals-driver.ts`.
 *
 * ```rust
 * principal.allows(action)
 * // → false when KeyCustodian & (Submit|Approve), !human & privileged, or roles empty
 *
 * binding_allowed(&key, purpose, lab)
 * // → Active && purpose_compatible && (Test || (!lab && backend != "software" && Private|ExternalCa))
 *
 * policy.authorise(&key, &principal, lab)
 * // → Err("role" | "scope" | "key_binding" | "algorithm" | "attestation_claims_required" | "claim:<name>") | Ok(())
 *
 * window.available(now)
 * // → !closed && valid() && starts_at <= now < ends_at && cap.is_none_or(|n| used < n)
 * ```
 *
 * Why can a `software` key or an uncertified `Generated` key slip into a
 * `Release` binding if only `trust` is checked? Because `KeyRecord` is loaded
 * from persisted JSON, trusting `trust == Private` without rejecting
 * `backend == "software"` or uncertified `Generated` release keys breaks the
 * core custody boundary that software keys remain lab-only.
 *
 * Five moving parts govern every outcome: role-based separation of duties
 * (6 roles, `human` flag, optional project/policy scope), key custody rules
 * (`purpose_compatible`, `activate`, `binding_allowed`, `can_attest`), policy
 * and submission validators plus deterministic `authorise` error precedence,
 * half-open release windows `[starts_at, ends_at)` with optional caps, and
 * strict `deny_unknown_fields` JSON schemas.
 *
 * Five adopted laws bind these parts: (1) RBAC denies `Submit`/`Approve` to any
 * `KeyCustodian`, restricts privileged actions to humans, denies empty roles,
 * and enforces scope matching (`docs/product/scope.md:31`,
 * `docs/threat-model.md:30,93`); (2) `Release` activation requires `Certified`,
 * non-`software` backend, and `Private`/`ExternalCa` trust, and `binding_allowed`
 * enforces matching non-attestation purpose, `Active` state, and HSM trust for
 * `Release` (`docs/threat-model.md:32,41,102,105`, Decision by Justin Middler
 * (GitHub jusso-dev), 2026-12-05); (3) `Policy::valid`, `Submission::valid`,
 * and `Policy::authorise` enforce exact bounds, attestation-key rules, release
 * claims, and error precedence (`docs/threat-model.md:27,32,39,109,127`); (4)
 * `ReleaseWindow` enforces non-negative `<= 7d` half-open intervals, non-zero
 * caps, and `used < cap` (`docs/acceptance-tests.md:53-54`); (5) owned
 * functions never panic and all persisted/API structs (`Key`, `KeyRecord`,
 * `Policy`, `Submission`, `SignRequest`, `Principal`, `Scope`, `ReleaseWindow`)
 * reject unknown JSON fields (Decision by Justin Middler (GitHub jusso-dev),
 * 2026-12-05).
 *
 * An independent TypeScript model computes every RBAC matrix cell, key state
 * transition, validation predicate, error precedence, window bound, and JSON
 * schema rule without calling Rust.
 *
 * Limits: `ReleaseWindow::valid` is not required to reject `used > cap`, and
 * `KeyRecord::can_attest` does not check `trust` (attestation keys are pinned
 * directly by public key).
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
import { callCoreDriver, type Role } from './approvals-driver.js'

const PROJ_A = '11111111-1111-4111-8111-111111111111'
const PROJ_B = '22222222-2222-4222-8222-222222222222'
const POL_A = '33333333-3333-4333-8333-333333333333'
const POL_B = '44444444-4444-4444-8444-444444444444'
const KEY_A = '55555555-5555-4555-8555-555555555555'
const KEY_B = '66666666-6666-4666-8666-666666666666'
const REQ_A = '77777777-7777-4777-8777-777777777777'

const I64_MAX = 9_223_372_036_854_775_807n
const MAX_WINDOW_SECS = 86400n * 7n

const ALL_ROLES: ReadonlyArray<Role> = [
  'org_admin',
  'key_custodian',
  'project_admin',
  'approver',
  'submitter',
  'auditor',
]

type ActionName =
  | 'read'
  | 'manage_project'
  | 'manage_identity'
  | 'manage_key'
  | 'submit'
  | 'approve'
  | 'audit'

const ALL_ACTIONS: ReadonlyArray<ActionName> = [
  'read',
  'manage_project',
  'manage_identity',
  'manage_key',
  'submit',
  'approve',
  'audit',
]

type Purpose = 'test' | 'release' | 'attestation'
type KeyState = 'generated' | 'certified' | 'active' | 'disabled' | 'retired'
type TrustTier = 'lab' | 'private' | 'untrusted' | 'external-ca'
type Algorithm = 'rsa3072' | 'p256' | 'ed25519'

// ---------------------------------------------------------------------------
// Independent pure model
// ---------------------------------------------------------------------------

function modelAllows(roles: ReadonlyArray<Role>, human: boolean, action: ActionName): boolean {
  if (roles.length === 0) return false
  if (roles.includes('key_custodian') && (action === 'submit' || action === 'approve')) {
    return false
  }
  switch (action) {
    case 'read':
      return true
    case 'manage_identity':
      return human && roles.includes('org_admin')
    case 'manage_project':
      return human && (roles.includes('org_admin') || roles.includes('project_admin'))
    case 'manage_key':
      return human && roles.includes('key_custodian')
    case 'submit':
      return roles.includes('submitter')
    case 'approve':
      return human && roles.includes('approver')
    case 'audit':
      return human && (roles.includes('org_admin') || roles.includes('auditor'))
  }
}

function modelPermitsScope(
  scope: { project: string; policy: string } | null,
  project: string,
  policy: string | null,
): boolean {
  if (scope === null) return true
  if (scope.project !== project) return false
  return policy === null || scope.policy === policy
}

function modelPurposeCompatible(keyPurpose: Purpose, policyPurpose: Purpose): boolean {
  return keyPurpose === policyPurpose && policyPurpose !== 'attestation'
}

function modelBindingAllowed(
  key: { purpose: Purpose; state: KeyState; trust: TrustTier; backend: string },
  policyPurpose: Purpose,
  lab: boolean,
): boolean {
  if (key.state !== 'active') return false
  if (!modelPurposeCompatible(key.purpose, policyPurpose)) return false
  if (policyPurpose === 'test') return true
  return (
    !lab &&
    key.backend !== 'software' &&
    (key.trust === 'private' || key.trust === 'external-ca')
  )
}

function modelActivate(key: {
  purpose: Purpose
  state: KeyState
  trust: TrustTier
  backend: string
}): { activated: boolean; state_after: KeyState } {
  if (key.state !== 'generated' && key.state !== 'certified') {
    return { activated: false, state_after: key.state }
  }
  if (key.purpose === 'release') {
    if (
      key.state !== 'certified' ||
      key.backend === 'software' ||
      (key.trust !== 'private' && key.trust !== 'external-ca')
    ) {
      return { activated: false, state_after: key.state }
    }
  }
  return { activated: true, state_after: 'active' }
}

function modelCanAttest(
  key: { purpose: Purpose; project: string; offline: boolean; state: KeyState },
  project: string,
): boolean {
  return (
    key.purpose === 'attestation' &&
    key.project === project &&
    !key.offline &&
    key.state === 'active'
  )
}

function isSlug(s: string): boolean {
  return s.length > 0 && s.length <= 64 && /^[a-z0-9-]+$/.test(s)
}

function utf8Len(s: string): number {
  return Buffer.byteLength(s, 'utf8')
}

function charLen(s: string): number {
  return Array.from(s).length
}

function modelPolicyValid(p: {
  name: string
  key: string
  purpose: Purpose
  claims: Record<string, string>
  algorithms: ReadonlyArray<Algorithm>
  gates: ReadonlyArray<string>
  attestation: boolean
  attestation_key: string | null
}): boolean {
  if (p.purpose === 'attestation') return false
  if (p.attestation !== (p.attestation_key !== null)) return false
  if (p.attestation_key === p.key) return false
  if (p.gates.length > 8) return false
  if (!p.gates.every(isSlug) || new Set(p.gates).size !== p.gates.length) return false
  if (!isSlug(p.name)) return false
  if (p.algorithms.length === 0 || p.algorithms.length > 3) return false
  if (new Set(p.algorithms).size !== p.algorithms.length) return false
  const claimEntries = Object.entries(p.claims)
  if (claimEntries.length > 16) return false
  if (
    !claimEntries.every(
      ([k, v]) => k.length > 0 && utf8Len(k) <= 100 && v.length > 0 && utf8Len(v) <= 1024,
    )
  ) {
    return false
  }
  if (p.purpose !== 'test') {
    if (!('repository' in p.claims) || !('ref' in p.claims) || !('environment' in p.claims)) {
      return false
    }
    if (p.claims.ref_protected !== 'true') return false
  }
  return true
}

function modelSubmissionValid(s: {
  artifact_name: string
  metadata: Record<string, string>
}): boolean {
  if (s.artifact_name.length === 0 || charLen(s.artifact_name) > 200) return false
  const entries = Object.entries(s.metadata)
  if (entries.length > 16) return false
  return entries.every(([k, v]) => k.length > 0 && utf8Len(k) <= 100 && utf8Len(v) <= 1024)
}

function modelWindowValid(w: {
  name: string
  starts_at: bigint
  ends_at: bigint
  cap: number | null
}): boolean {
  if (w.name.length === 0 || charLen(w.name) > 200) return false
  if (w.starts_at < 0n || w.ends_at <= w.starts_at) return false
  if (w.ends_at - w.starts_at > MAX_WINDOW_SECS) return false
  if (w.cap !== null && w.cap <= 0) return false
  return true
}

function modelWindowAvailable(
  w: {
    name: string
    starts_at: bigint
    ends_at: bigint
    cap: number | null
    used: number
    closed: boolean
  },
  now: bigint,
): boolean {
  return (
    !w.closed &&
    modelWindowValid(w) &&
    now >= w.starts_at &&
    now < w.ends_at &&
    (w.cap === null || w.used < w.cap)
  )
}

// ---------------------------------------------------------------------------
// Law 1: RBAC least privilege, custodian separation & scope (exhaustive over all 64 role masks x 2 human)
// ---------------------------------------------------------------------------

interface RbacHistory {
  mask: number
  human: boolean
  scopeMode:
    | 'none'
    | 'match_both'
    | 'wrong_project'
    | 'wrong_policy'
    | 'project_only'
    | 'wrong_project_no_policy'
}

const rbacEnumerated: Array<RbacHistory> = []
for (let mask = 0; mask < 64; mask += 1) {
  for (const human of [false, true]) {
    const scopeModes: ReadonlyArray<RbacHistory['scopeMode']> = [
      'none',
      'match_both',
      'wrong_project',
      'wrong_policy',
      'project_only',
      'wrong_project_no_policy',
    ]
    rbacEnumerated.push({
      mask,
      human,
      scopeMode: scopeModes[(mask + (human ? 1 : 0)) % scopeModes.length]!,
    })
  }
}

const custodianSubmitterIndex = rbacEnumerated.findIndex(
  (h) => h.mask === 18 && h.human,
)

oracleProperty({
  id: 'rbac-least-privilege-and-scope',
  owns: ['../crates/brigalow-core/src/rbac.rs'],
  law: {
    statement:
      'For every combination of the 6 roles, human flag, 7 actions, and project/policy scope, Principal::allows denies Submit and Approve whenever KeyCustodian is present, restricts all actions other than Read and Submit to humans, denies empty role sets, and permits_scope grants iff scope is None or matches project and optional policy.',
    authority: 'docs/product/scope.md:31, docs/threat-model.md:30,93, crates/brigalow-core/src/rbac.rs:1,44-66',
    limits: 'Exhaustive over all 64 role subsets x 2 human flags x 7 actions (896 decisions).',
  },
  histories: {
    enumerated: rbacEnumerated,
    states: ['custodian_blocked', 'nonhuman_privileged_blocked', 'scope_mismatch_blocked'],
  },
  label: (h) => `mask-${h.mask}-human-${h.human}-${h.scopeMode}`,
  model: (h) => {
    const roles = ALL_ROLES.filter((_, i) => (h.mask & (1 << i)) !== 0)
    const scope =
      h.scopeMode === 'none'
        ? null
        : { project: PROJ_A, policy: POL_A }
    const targetProj =
      h.scopeMode === 'wrong_project' || h.scopeMode === 'wrong_project_no_policy'
        ? PROJ_B
        : PROJ_A
    const targetPol =
      h.scopeMode === 'project_only' || h.scopeMode === 'wrong_project_no_policy'
        ? null
        : h.scopeMode === 'wrong_policy'
          ? POL_B
          : POL_A
    const expectedScope = modelPermitsScope(scope, targetProj, targetPol)
    return {
      actions: Object.fromEntries(ALL_ACTIONS.map((a) => [a, modelAllows(roles, h.human, a)])),
      permits_scope: Object.fromEntries(ALL_ACTIONS.map((a) => [a, expectedScope])),
    }
  },
  reached: (h, _trace, expected) => {
    const roles = ALL_ROLES.filter((_, i) => (h.mask & (1 << i)) !== 0)
    const out: Array<string> = []
    if (roles.includes('key_custodian') && (roles.includes('submitter') || roles.includes('approver'))) {
      out.push('custodian_blocked')
    }
    if (!h.human && roles.includes('org_admin')) out.push('nonhuman_privileged_blocked')
    if (Object.values(expected.permits_scope).some((v) => !v)) out.push('scope_mismatch_blocked')
    return out
  },
  driver: async (h, observe) => {
    const roles = ALL_ROLES.filter((_, i) => (h.mask & (1 << i)) !== 0)
    const scope = h.scopeMode === 'none' ? null : { project: PROJ_A, policy: POL_A }
    const targetProj =
      h.scopeMode === 'wrong_project' || h.scopeMode === 'wrong_project_no_policy'
        ? PROJ_B
        : PROJ_A
    const targetPol =
      h.scopeMode === 'project_only' || h.scopeMode === 'wrong_project_no_policy'
        ? null
        : h.scopeMode === 'wrong_policy'
          ? POL_B
          : POL_A
    const actions: Record<string, boolean> = {}
    const permitsScope: Record<string, boolean> = {}
    for (const action of ALL_ACTIONS) {
      const resp = await callCoreDriver<{ panicked?: boolean; allows: boolean; permits_scope: boolean }>({
        op: 'rbac_eval',
        principal: { actor: 'u', roles, human: h.human, scope },
        action,
        project: targetProj,
        policy: targetPol,
      })
      actions[action] = resp.allows
      permitsScope[action] = resp.permits_scope
    }
    observe('rbac', { actions, permits_scope: permitsScope })
  },
  check: (_h, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'rbac')?.value
    if (!obs) return violation('rbac', 'missing observation', 'rbac-least-privilege')
    return differs('rbac', 'rbac-least-privilege', obs, expected, 'Principal::allows or permits_scope disagrees with RBAC model') ?? pass
  },
  calibrations: [
    {
      name: 'custodian-allowed-submit-is-rejected',
      law: 'rbac-least-privilege',
      history: { enumerated: custodianSubmitterIndex },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'rbac'
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  actions: { ...(o.value as { actions: Record<string, boolean> }).actions, submit: true },
                },
              }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 2: Key lifecycle, trust tiers & purpose binding
// ---------------------------------------------------------------------------

interface KeyOpsHistory {
  keyPurpose: Purpose
  policyPurpose: Purpose
  state: KeyState
  trust: TrustTier
  backend: 'hsm' | 'software'
  offline: boolean
  lab: boolean
  sameProject: boolean
}

const keyOpsHistoryArb: fc.Arbitrary<KeyOpsHistory> = fc.record({
  keyPurpose: fc.constantFrom<Purpose>('test', 'release', 'attestation'),
  policyPurpose: fc.constantFrom<Purpose>('test', 'release', 'attestation'),
  state: fc.constantFrom<KeyState>('generated', 'certified', 'active', 'disabled', 'retired'),
  trust: fc.constantFrom<TrustTier>('lab', 'private', 'untrusted', 'external-ca'),
  backend: fc.constantFrom<'hsm' | 'software'>('hsm', 'software'),
  offline: fc.boolean(),
  lab: fc.boolean(),
  sameProject: fc.boolean(),
})

oracleProperty({
  id: 'keys-lifecycle-trust-and-binding',
  owns: ['../crates/brigalow-core/src/lib.rs', '../crates/brigalow-core/src/keys.rs'],
  law: {
    statement:
      'For every KeyRecord, policy Purpose, and lab flag, purpose_compatible holds iff key.purpose == policy_purpose != Attestation; binding_allowed requires Active, purpose_compatible, and for Release requires !lab, backend != "software", and Private/ExternalCa trust; KeyRecord::activate transitions only Generated/Certified (and for Release only Certified with backend != "software" and Private/ExternalCa trust) to Active; can_attest requires Attestation, matching project, !offline, and Active.',
    authority:
      'docs/product/scope.md:21,34, docs/threat-model.md:32,41,102,105, Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: reject backend=="software" for Release in both activate() and binding_allowed(), and require Certified for Release activate()',
    limits: 'can_attest does not restrict trust tier because attestation keys are pinned by public key.',
  },
  histories: {
    arbitrary: keyOpsHistoryArb,
    runs: 120,
    fixedSeeds: [42],
    states: [
      'software_release_binding_rejected',
      'generated_release_activate_rejected',
      'certified_hsm_release_activates',
      'active_hsm_release_binds',
      'disabled_cannot_activate',
      'can_attest_true',
      'lab_or_untrusted_release_rejected',
    ],
    constructed: [
      {
        name: 'software-release-binding-rejected-even-when-private',
        enters: ['software_release_binding_rejected'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'release',
          policyPurpose: 'release',
          state: 'active',
          trust: 'private',
          backend: 'software',
          offline: false,
          lab: false,
          sameProject: true,
        }),
      },
      {
        name: 'generated-release-activate-rejected-even-when-private-hsm',
        enters: ['generated_release_activate_rejected'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'release',
          policyPurpose: 'release',
          state: 'generated',
          trust: 'private',
          backend: 'hsm',
          offline: false,
          lab: false,
          sameProject: true,
        }),
      },
      {
        name: 'certified-hsm-release-activates',
        enters: ['certified_hsm_release_activates'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'release',
          policyPurpose: 'release',
          state: 'certified',
          trust: 'external-ca',
          backend: 'hsm',
          offline: false,
          lab: false,
          sameProject: true,
        }),
      },
      {
        name: 'active-hsm-release-binds',
        enters: ['active_hsm_release_binds'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'release',
          policyPurpose: 'release',
          state: 'active',
          trust: 'private',
          backend: 'hsm',
          offline: false,
          lab: false,
          sameProject: true,
        }),
      },
      {
        name: 'disabled-key-cannot-activate',
        enters: ['disabled_cannot_activate'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'test',
          policyPurpose: 'test',
          state: 'disabled',
          trust: 'lab',
          backend: 'hsm',
          offline: false,
          lab: true,
          sameProject: true,
        }),
      },
      {
        name: 'active-online-attestation-key-can-attest',
        enters: ['can_attest_true'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'attestation',
          policyPurpose: 'attestation',
          state: 'active',
          trust: 'untrusted',
          backend: 'hsm',
          offline: false,
          lab: false,
          sameProject: true,
        }),
      },
      {
        name: 'lab-mode-blocks-release-binding',
        enters: ['lab_or_untrusted_release_rejected'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'release',
          policyPurpose: 'release',
          state: 'active',
          trust: 'private',
          backend: 'hsm',
          offline: false,
          lab: true,
          sameProject: true,
        }),
      },
      {
        name: 'untrusted-blocks-release-binding',
        enters: ['lab_or_untrusted_release_rejected'],
        build: (): KeyOpsHistory => ({
          keyPurpose: 'release',
          policyPurpose: 'release',
          state: 'active',
          trust: 'untrusted',
          backend: 'hsm',
          offline: false,
          lab: false,
          sameProject: true,
        }),
      },
    ],
  },
  model: (h) => {
    const key = {
      purpose: h.keyPurpose,
      project: PROJ_A,
      state: h.state,
      trust: h.trust,
      backend: h.backend,
      offline: h.offline,
    }
    const act = modelActivate(key)
    return {
      purpose_compatible: modelPurposeCompatible(h.keyPurpose, h.policyPurpose),
      binding_allowed: modelBindingAllowed(key, h.policyPurpose, h.lab),
      can_attest: modelCanAttest(key, h.sameProject ? PROJ_A : PROJ_B),
      activated: act.activated,
      state_after: act.state_after,
    }
  },
  reached: (h, _trace, expected) => {
    const out: Array<string> = []
    if (h.keyPurpose === 'release' && h.policyPurpose === 'release' && h.state === 'active' && h.backend === 'software' && !h.lab && (h.trust === 'private' || h.trust === 'external-ca')) {
      out.push('software_release_binding_rejected')
    }
    if (h.keyPurpose === 'release' && h.state === 'generated' && h.backend === 'hsm' && (h.trust === 'private' || h.trust === 'external-ca')) {
      out.push('generated_release_activate_rejected')
    }
    if (h.keyPurpose === 'release' && h.state === 'certified' && expected.activated) {
      out.push('certified_hsm_release_activates')
    }
    if (h.policyPurpose === 'release' && expected.binding_allowed) {
      out.push('active_hsm_release_binds')
    }
    if (h.state === 'disabled' && !expected.activated) out.push('disabled_cannot_activate')
    if (expected.can_attest) out.push('can_attest_true')
    if (
      h.keyPurpose === 'release' &&
      h.policyPurpose === 'release' &&
      h.state === 'active' &&
      h.backend === 'hsm' &&
      (h.lab || h.trust === 'untrusted')
    ) {
      out.push('lab_or_untrusted_release_rejected')
    }
    return out
  },
  driver: async (h, observe) => {
    const resp = await callCoreDriver<Record<string, unknown>>({
      op: 'key_ops',
      record: {
        key: { id: KEY_A, algorithm: 'p256', purpose: h.keyPurpose },
        project: PROJ_A,
        backend: h.backend,
        state: h.state,
        offline: h.offline,
        trust: h.trust,
        anchor: null,
        public_key: [1, 2, 3],
        chain: h.state === 'certified' || h.state === 'active' ? [[4, 5, 6]] : [],
        revision: 0,
      },
      policy_purpose: h.policyPurpose,
      lab: h.lab,
      attest_project: h.sameProject ? PROJ_A : PROJ_B,
    })
    observe('key_ops', resp)
  },
  check: (_h, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'key_ops')?.value as
      | Record<string, unknown>
      | undefined
    if (!obs) return violation('key_ops', 'missing observation', 'keys-lifecycle-and-binding')
    if (obs.panicked) return violation('key_ops', 'Key op panicked', 'keys-lifecycle-and-binding')
    const actual = {
      purpose_compatible: obs.purpose_compatible,
      binding_allowed: obs.binding_allowed,
      can_attest: obs.can_attest,
      activated: obs.activated,
      state_after: obs.state_after,
    }
    return (
      differs(
        'key_ops',
        'keys-lifecycle-and-binding',
        actual,
        expected,
        'KeyRecord lifecycle or binding_allowed disagrees with custody model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'allowing-software-release-binding-is-rejected',
      law: 'keys-lifecycle-and-binding',
      history: { constructed: 'software-release-binding-rejected-even-when-private' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'key_ops'
            ? { ...o, value: { ...(o.value as Record<string, unknown>), binding_allowed: true } }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 3: Policy & submission validation and authorisation precedence
// ---------------------------------------------------------------------------

interface PolicyAuthHistory {
  purpose: Purpose
  nameMode: 'valid' | 'empty' | 'upper' | 'len_64' | 'len_65'
  gatesMode: 'empty' | 'valid' | 'dup' | 'nine' | 'bad_char'
  algosMode: 'p256' | 'all_3' | 'empty' | 'dup' | 'rsa_only'
  attestation: boolean
  attKeyMode: 'none' | 'distinct' | 'same_as_key'
  hasReleaseClaims: boolean
  refProtectedVal: 'true' | 'false'
  keyMatch: boolean
  projMatch: boolean
  lab: boolean
  principalRoles: Array<Role>
  scopeMatches: boolean
  principalHasAttClaims: boolean
  principalMatchesPolicyClaims: boolean
  subNameMode: 'valid' | 'empty' | '200_utf8' | '201_utf8'
  subMetaMode: 'valid' | 'empty_key' | '17_keys' | 'key_101'
}

const policyAuthHistoryArb: fc.Arbitrary<PolicyAuthHistory> = fc.record({
  purpose: fc.constantFrom<Purpose>('test', 'release', 'attestation'),
  nameMode: fc.constantFrom('valid', 'empty', 'upper', 'len_64', 'len_65'),
  gatesMode: fc.constantFrom('empty', 'valid', 'dup', 'nine', 'bad_char'),
  algosMode: fc.constantFrom('p256', 'all_3', 'empty', 'dup', 'rsa_only'),
  attestation: fc.boolean(),
  attKeyMode: fc.constantFrom('none', 'distinct', 'same_as_key'),
  hasReleaseClaims: fc.boolean(),
  refProtectedVal: fc.constantFrom('true', 'false'),
  keyMatch: fc.boolean(),
  projMatch: fc.boolean(),
  lab: fc.boolean(),
  principalRoles: fc.subarray([...ALL_ROLES]),
  scopeMatches: fc.boolean(),
  principalHasAttClaims: fc.boolean(),
  principalMatchesPolicyClaims: fc.boolean(),
  subNameMode: fc.constantFrom('valid', 'empty', '200_utf8', '201_utf8'),
  subMetaMode: fc.constantFrom('valid', 'empty_key', '17_keys', 'key_101'),
})

function resolvePolicyAuth(h: PolicyAuthHistory) {
  const name =
    h.nameMode === 'valid'
      ? 'rel-1'
      : h.nameMode === 'empty'
        ? ''
        : h.nameMode === 'upper'
          ? 'Rel-1'
          : h.nameMode === 'len_64'
            ? 'a'.repeat(64)
            : 'a'.repeat(65)
  const gates =
    h.gatesMode === 'empty'
      ? []
      : h.gatesMode === 'valid'
        ? ['scan-1', 'rebuild']
        : h.gatesMode === 'dup'
          ? ['scan', 'scan']
          : h.gatesMode === 'nine'
            ? Array.from({ length: 9 }, (_, i) => `g${i}`)
            : ['Bad_Gate']
  const algorithms: Array<Algorithm> =
    h.algosMode === 'p256'
      ? ['p256']
      : h.algosMode === 'all_3'
        ? ['rsa3072', 'p256', 'ed25519']
        : h.algosMode === 'empty'
          ? []
          : h.algosMode === 'dup'
            ? ['p256', 'p256']
            : ['rsa3072']
  const attestation_key =
    h.attKeyMode === 'none' ? null : h.attKeyMode === 'distinct' ? KEY_B : KEY_A
  const claims: Record<string, string> = h.hasReleaseClaims
    ? {
        environment: 'prod',
        ref: 'refs/heads/main',
        ref_protected: h.refProtectedVal,
        repository: 'acme/app',
      }
    : h.purpose === 'release' && h.refProtectedVal === 'true'
      ? { ref_protected: 'true' }
      : {}
  const policy = {
    id: POL_A,
    name,
    project: PROJ_A,
    key: KEY_A,
    purpose: h.purpose,
    claims,
    algorithms,
    timestamp: 'disabled',
    approval: null,
    gates,
    attestation: h.attestation,
    attestation_key,
  }
  const key = {
    key: { id: h.keyMatch ? KEY_A : KEY_B, algorithm: 'p256' as Algorithm, purpose: h.purpose === 'attestation' ? ('release' as Purpose) : h.purpose },
    project: h.projMatch ? PROJ_A : PROJ_B,
    backend: 'hsm',
    state: 'active' as KeyState,
    offline: false,
    trust: 'private' as TrustTier,
    anchor: null,
    public_key: [1, 2, 3],
    chain: [[4, 5]],
    revision: 0,
  }
  const pClaims: Record<string, string> = {}
  if (h.principalMatchesPolicyClaims) {
    Object.assign(pClaims, claims)
  }
  if (h.principalHasAttClaims) {
    pClaims.iss = 'https://idp.test'
    pClaims.sub = 'job-1'
    pClaims.repository = pClaims.repository ?? 'acme/app'
    pClaims.sha = 'deadbeef'
    pClaims.workflow = 'release.yml'
  }
  const principal = {
    actor: 'ci',
    roles: h.principalRoles,
    human: false,
    scope: h.scopeMatches ? { project: PROJ_A, policy: POL_A } : { project: PROJ_A, policy: POL_B },
    claims: pClaims,
  }
  const artifact_name =
    h.subNameMode === 'valid'
      ? 'app.bin'
      : h.subNameMode === 'empty'
        ? ''
        : h.subNameMode === '200_utf8'
          ? '€'.repeat(200)
          : '€'.repeat(201)
  const metadata: Record<string, string> =
    h.subMetaMode === 'valid'
      ? { k: 'v' }
      : h.subMetaMode === 'empty_key'
        ? { '': 'v' }
        : h.subMetaMode === '17_keys'
          ? Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`k${i}`, 'v']))
          : { ['k'.repeat(101)]: 'v' }
  const submission = {
    request_id: REQ_A,
    policy: POL_A,
    digest_alg: 'sha256',
    digest: Array.from({ length: 32 }, () => 0),
    artifact_name,
    format: 'raw',
    metadata,
  }
  return { policy, key, principal, lab: h.lab, submission }
}

oracleProperty({
  id: 'policy-submission-validation-and-authorise',
  owns: [
    '../crates/brigalow-core/src/policy.rs',
    '../crates/brigalow-core/src/keys.rs',
    '../crates/brigalow-core/src/rbac.rs',
  ],
  law: {
    statement:
      'For every Policy, KeyRecord, Principal, Submission, and lab flag, Policy::valid and Submission::valid enforce exact bounds, uniqueness, character sets, attestation key separation, and release claims; Policy::authorise returns errors in strict order role -> scope -> key_binding -> algorithm -> attestation_claims_required -> claim:<first sorted mismatch>, or Ok(()).',
    authority: 'docs/threat-model.md:27,32,39,109,127, docs/acceptance-tests.md:41-42, crates/brigalow-core/src/policy.rs:44-148',
    limits: 'Tests single-key authorisation without approval rules attached (covered by approvals oracle).',
  },
  histories: {
    arbitrary: policyAuthHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'authorise_ok',
      'err_role',
      'err_scope',
      'err_key_binding',
      'err_algorithm',
      'err_attestation_claims',
      'err_claim_mismatch',
      'submission_valid_200_utf8',
      'submission_invalid_201_utf8',
    ],
    constructed: [
      {
        name: 'valid-release-policy-with-attestation-succeeds',
        enters: ['authorise_ok', 'submission_valid_200_utf8'],
        build: (): PolicyAuthHistory => ({
          purpose: 'release',
          nameMode: 'len_64',
          gatesMode: 'valid',
          algosMode: 'all_3',
          attestation: true,
          attKeyMode: 'distinct',
          hasReleaseClaims: true,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: true,
          principalMatchesPolicyClaims: true,
          subNameMode: '200_utf8',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'custodian-role-fails-before-scope-and-claims',
        enters: ['err_role', 'submission_invalid_201_utf8'],
        build: (): PolicyAuthHistory => ({
          purpose: 'release',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: true,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['key_custodian', 'submitter'],
          scopeMatches: false,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: false,
          subNameMode: '201_utf8',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'wrong-scope-fails-before-key-binding',
        enters: ['err_scope'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: false,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: false,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'wrong-algorithm-fails-after-key-binding',
        enters: ['err_algorithm'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'rsa_only',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'missing-attestation-claims-fails',
        enters: ['err_attestation_claims'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: true,
          attKeyMode: 'distinct',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'claim-mismatch-reports-sorted-claim-name',
        enters: ['err_claim_mismatch'],
        build: (): PolicyAuthHistory => ({
          purpose: 'release',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: true,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: false,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'attestation-key-same-as-signing-key-fails-binding',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: true,
          attKeyMode: 'same_as_key',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: true,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'attestation-purpose-policy-invalid',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'attestation',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: true,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'attestation-enabled-without-key-invalid',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: true,
          attKeyMode: 'none',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: true,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'duplicate-gate-invalid',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'dup',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'release-policy-missing-required-claims-invalid',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'release',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'release-policy-unprotected-ref-invalid',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'release',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: true,
          refProtectedVal: 'false',
          keyMatch: true,
          projMatch: true,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'key-project-mismatch-fails-binding',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'test',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: false,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: false,
          lab: false,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
      {
        name: 'release-policy-in-lab-mode-fails-binding',
        enters: ['err_key_binding'],
        build: (): PolicyAuthHistory => ({
          purpose: 'release',
          nameMode: 'valid',
          gatesMode: 'empty',
          algosMode: 'p256',
          attestation: false,
          attKeyMode: 'none',
          hasReleaseClaims: true,
          refProtectedVal: 'true',
          keyMatch: true,
          projMatch: true,
          lab: true,
          principalRoles: ['submitter'],
          scopeMatches: true,
          principalHasAttClaims: false,
          principalMatchesPolicyClaims: true,
          subNameMode: 'valid',
          subMetaMode: 'valid',
        }),
      },
    ],
  },
  resolve: resolvePolicyAuth,
  model: (plan) => {
    const valid = modelPolicyValid(plan.policy)
    const subValid = modelSubmissionValid(plan.submission)
    let authorise: { outcome: 'ok' } | { outcome: 'err'; reason: string }
    if (!modelAllows(plan.principal.roles, plan.principal.human, 'submit')) {
      authorise = { outcome: 'err', reason: 'role' }
    } else if (!modelPermitsScope(plan.principal.scope, plan.policy.project, plan.policy.id)) {
      authorise = { outcome: 'err', reason: 'scope' }
    } else if (
      !valid ||
      plan.policy.key !== plan.key.key.id ||
      plan.policy.project !== plan.key.project ||
      !modelBindingAllowed(
        {
          purpose: plan.key.key.purpose,
          state: plan.key.state,
          trust: plan.key.trust,
          backend: plan.key.backend,
        },
        plan.policy.purpose,
        plan.lab,
      )
    ) {
      authorise = { outcome: 'err', reason: 'key_binding' }
    } else if (!plan.policy.algorithms.includes(plan.key.key.algorithm)) {
      authorise = { outcome: 'err', reason: 'algorithm' }
    } else if (
      plan.policy.attestation &&
      ['iss', 'sub', 'repository', 'sha', 'workflow'].some(
        (c) => !plan.principal.claims[c] || plan.principal.claims[c]!.length === 0,
      )
    ) {
      authorise = { outcome: 'err', reason: 'attestation_claims_required' }
    } else {
      const sortedNames = Object.keys(plan.policy.claims).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      const failed = sortedNames.find((k) => plan.principal.claims[k] !== plan.policy.claims[k])
      authorise = failed
        ? { outcome: 'err', reason: `claim:${failed}` }
        : { outcome: 'ok' }
    }
    return { valid, authorise, sub_valid: subValid }
  },
  reached: (plan, _trace, expected) => {
    const out: Array<string> = []
    if (expected.authorise.outcome === 'ok') out.push('authorise_ok')
    else {
      const r = expected.authorise.reason
      if (r === 'role') out.push('err_role')
      else if (r === 'scope') out.push('err_scope')
      else if (r === 'key_binding') out.push('err_key_binding')
      else if (r === 'algorithm') out.push('err_algorithm')
      else if (r === 'attestation_claims_required') out.push('err_attestation_claims')
      else if (r.startsWith('claim:')) out.push('err_claim_mismatch')
    }
    if (charLen(plan.submission.artifact_name) === 200 && expected.sub_valid) {
      out.push('submission_valid_200_utf8')
    }
    if (charLen(plan.submission.artifact_name) === 201 && !expected.sub_valid) {
      out.push('submission_invalid_201_utf8')
    }
    return out
  },
  driver: async (plan, observe) => {
    const polResp = await callCoreDriver<Record<string, unknown>>({
      op: 'policy_ops',
      policy: plan.policy,
      key: plan.key,
      principal: plan.principal,
      lab: plan.lab,
    })
    const subResp = await callCoreDriver<Record<string, unknown>>({
      op: 'submission_valid',
      submission: plan.submission,
    })
    observe('policy', {
      panicked: Boolean(polResp.panicked || subResp.panicked),
      valid: polResp.valid,
      authorise: polResp.authorise,
      sub_valid: subResp.valid,
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'policy')?.value as
      | { panicked?: boolean; valid?: boolean; authorise?: unknown; sub_valid?: boolean }
      | undefined
    if (!obs) return violation('policy', 'missing observation', 'policy-validation-and-authorise')
    if (obs.panicked) return violation('policy', 'Policy op panicked', 'policy-validation-and-authorise')
    return (
      differs(
        'policy',
        'policy-validation-and-authorise',
        { valid: obs.valid, authorise: obs.authorise, sub_valid: obs.sub_valid },
        expected,
        'Policy/Submission validation or authorise disagrees with model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'wrong-authorise-error-reason-is-rejected',
      law: 'policy-validation-and-authorise',
      history: { constructed: 'custodian-role-fails-before-scope-and-claims' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'policy'
            ? { ...o, value: { ...(o.value as Record<string, unknown>), authorise: { outcome: 'err', reason: 'scope' } } }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 4: ReleaseWindow bounds & half-open availability
// ---------------------------------------------------------------------------

interface WindowHistory {
  nameMode: 'valid' | 'empty' | '200_utf8' | '201_utf8'
  startsAtMode: 'neg' | 'zero' | 'normal' | 'near_max'
  durationMode: 'zero' | 'neg' | 'short' | 'exact_7d' | 'over_7d'
  cap: number | null
  used: number
  closed: boolean
  nowPos: 'before' | 'at_start' | 'inside' | 'at_end' | 'after'
}

const windowHistoryArb: fc.Arbitrary<WindowHistory> = fc.record({
  nameMode: fc.constantFrom('valid', 'empty', '200_utf8', '201_utf8'),
  startsAtMode: fc.constantFrom('neg', 'zero', 'normal', 'near_max'),
  durationMode: fc.constantFrom('zero', 'neg', 'short', 'exact_7d', 'over_7d'),
  cap: fc.constantFrom(null, 0, 1, 5),
  used: fc.constantFrom(0, 1, 5, 10),
  closed: fc.boolean(),
  nowPos: fc.constantFrom('before', 'at_start', 'inside', 'at_end', 'after'),
})

function resolveWindow(h: WindowHistory) {
  const name =
    h.nameMode === 'valid'
      ? 'rel-win'
      : h.nameMode === 'empty'
        ? ''
        : h.nameMode === '200_utf8'
          ? '€'.repeat(200)
          : '€'.repeat(201)
  const starts_at =
    h.startsAtMode === 'neg'
      ? -1n
      : h.startsAtMode === 'zero'
        ? 0n
        : h.startsAtMode === 'normal'
          ? 36000n
          : I64_MAX - 1000n
  const dur =
    h.durationMode === 'zero'
      ? 0n
      : h.durationMode === 'neg'
        ? -10n
        : h.durationMode === 'short'
          ? 100n
          : h.durationMode === 'exact_7d'
            ? MAX_WINDOW_SECS
            : MAX_WINDOW_SECS + 1n
  const ends_at = starts_at + dur > I64_MAX ? I64_MAX : starts_at + dur
  const now =
    h.nowPos === 'before'
      ? starts_at - 1n
      : h.nowPos === 'at_start'
        ? starts_at
        : h.nowPos === 'inside'
          ? starts_at + (ends_at > starts_at + 1n ? 1n : 0n)
          : h.nowPos === 'at_end'
            ? ends_at
            : ends_at + (ends_at < I64_MAX ? 1n : 0n)
  return {
    window: {
      id: REQ_A,
      key: KEY_A,
      project: PROJ_A,
      name,
      starts_at,
      ends_at,
      cap: h.cap,
      used: h.used,
      closed: h.closed,
    },
    now,
  }
}

oracleProperty({
  id: 'release-window-bounds-and-availability',
  owns: ['../crates/brigalow-core/src/windows.rs'],
  law: {
    statement:
      'For every ReleaseWindow and timestamp now, valid() holds iff name is 1..=200 Unicode scalar values, 0 <= starts_at < ends_at, ends_at - starts_at <= 604800, and cap != Some(0); available(now) holds iff !closed && valid() && starts_at <= now < ends_at && cap.is_none_or(|n| used < n).',
    authority: 'docs/product/scope.md:37, docs/acceptance-tests.md:53-54,96, crates/brigalow-core/src/windows.rs:17-31',
    limits: 'valid() does not check used <= cap; only available() enforces used < cap.',
  },
  histories: {
    arbitrary: windowHistoryArb,
    runs: 100,
    fixedSeeds: [42],
    states: [
      'available_at_start',
      'unavailable_at_exact_end',
      'exact_7d_valid',
      'over_7d_invalid',
      'exhausted_cap_unavailable',
      'uncapped_available',
    ],
    constructed: [
      {
        name: 'exact-7d-window-available-at-start',
        enters: ['available_at_start', 'exact_7d_valid'],
        build: (): WindowHistory => ({
          nameMode: '200_utf8',
          startsAtMode: 'zero',
          durationMode: 'exact_7d',
          cap: 5,
          used: 0,
          closed: false,
          nowPos: 'at_start',
        }),
      },
      {
        name: 'exact-end-boundary-unavailable',
        enters: ['unavailable_at_exact_end'],
        build: (): WindowHistory => ({
          nameMode: 'valid',
          startsAtMode: 'normal',
          durationMode: 'short',
          cap: 5,
          used: 0,
          closed: false,
          nowPos: 'at_end',
        }),
      },
      {
        name: 'over-7d-invalid',
        enters: ['over_7d_invalid'],
        build: (): WindowHistory => ({
          nameMode: 'valid',
          startsAtMode: 'zero',
          durationMode: 'over_7d',
          cap: 5,
          used: 0,
          closed: false,
          nowPos: 'at_start',
        }),
      },
      {
        name: 'exhausted-cap-unavailable',
        enters: ['exhausted_cap_unavailable'],
        build: (): WindowHistory => ({
          nameMode: 'valid',
          startsAtMode: 'normal',
          durationMode: 'short',
          cap: 5,
          used: 5,
          closed: false,
          nowPos: 'inside',
        }),
      },
      {
        name: 'uncapped-window-available',
        enters: ['uncapped_available'],
        build: (): WindowHistory => ({
          nameMode: 'valid',
          startsAtMode: 'normal',
          durationMode: 'short',
          cap: null,
          used: 10,
          closed: false,
          nowPos: 'inside',
        }),
      },
      {
        name: 'closed-window-unavailable',
        enters: ['exact_7d_valid'],
        build: (): WindowHistory => ({
          nameMode: 'valid',
          startsAtMode: 'zero',
          durationMode: 'exact_7d',
          cap: 5,
          used: 0,
          closed: true,
          nowPos: 'inside',
        }),
      },
      {
        name: 'near-max-i64-window-available-at-start',
        enters: ['available_at_start'],
        build: (): WindowHistory => ({
          nameMode: 'valid',
          startsAtMode: 'near_max',
          durationMode: 'short',
          cap: 5,
          used: 0,
          closed: false,
          nowPos: 'at_start',
        }),
      },
    ],
  },
  resolve: resolveWindow,
  model: (plan) => ({
    valid: modelWindowValid(plan.window),
    available: modelWindowAvailable(plan.window, plan.now),
  }),
  reached: (plan, _trace, expected) => {
    const out: Array<string> = []
    if (expected.available && plan.now === plan.window.starts_at) out.push('available_at_start')
    if (expected.valid && !plan.window.closed && plan.now === plan.window.ends_at && !expected.available) {
      out.push('unavailable_at_exact_end')
    }
    if (expected.valid && plan.window.ends_at - plan.window.starts_at === MAX_WINDOW_SECS) {
      out.push('exact_7d_valid')
    }
    if (!expected.valid && plan.window.ends_at - plan.window.starts_at === MAX_WINDOW_SECS + 1n) {
      out.push('over_7d_invalid')
    }
    if (expected.valid && plan.window.cap !== null && plan.window.used >= plan.window.cap && !expected.available) {
      out.push('exhausted_cap_unavailable')
    }
    if (expected.available && plan.window.cap === null) out.push('uncapped_available')
    return out
  },
  driver: async (plan, observe) => {
    const resp = await callCoreDriver<Record<string, unknown>>({
      op: 'window_ops',
      window: {
        ...plan.window,
        starts_at: plan.window.starts_at.toString(),
        ends_at: plan.window.ends_at.toString(),
      },
      now: plan.now.toString(),
    })
    observe('window', resp)
  },
  check: (_plan, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'window')?.value as
      | { panicked?: boolean; valid?: boolean; available?: boolean }
      | undefined
    if (!obs) return violation('window', 'missing observation', 'release-window')
    if (obs.panicked) return violation('window', 'ReleaseWindow panicked', 'release-window')
    return (
      differs(
        'window',
        'release-window',
        { valid: obs.valid, available: obs.available },
        expected,
        'ReleaseWindow::valid or available disagrees with model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'inclusive-end-boundary-is-rejected',
      law: 'release-window',
      history: { constructed: 'exact-end-boundary-unavailable' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'window'
            ? { ...o, value: { ...(o.value as Record<string, unknown>), available: true } }
            : o,
        ),
    },
  ],
})

// ---------------------------------------------------------------------------
// Law 5: No-panic totality & strict JSON schemas for all core structs
// ---------------------------------------------------------------------------

type CoreJsonType =
  | 'key'
  | 'key_record'
  | 'policy'
  | 'submission'
  | 'sign_request'
  | 'principal'
  | 'scope'
  | 'release_window'

interface CoreJsonHistory {
  typeName: CoreJsonType
  hasUnknownField: boolean
}

const coreJsonHistoryArb: fc.Arbitrary<CoreJsonHistory> = fc.record({
  typeName: fc.constantFrom<CoreJsonType>(
    'key',
    'key_record',
    'policy',
    'submission',
    'sign_request',
    'principal',
    'scope',
    'release_window',
  ),
  hasUnknownField: fc.boolean(),
})

oracleProperty({
  id: 'core-strict-json-and-totality',
  owns: [
    '../crates/brigalow-core/src/keys.rs',
    '../crates/brigalow-core/src/policy.rs',
    '../crates/brigalow-core/src/rbac.rs',
    '../crates/brigalow-core/src/windows.rs',
  ],
  law: {
    statement:
      'For every Key, KeyRecord, Policy, Submission, SignRequest, Principal, Scope, and ReleaseWindow JSON payload, unknown fields are rejected by deserialization and valid payloads round-trip cleanly without panicking.',
    authority:
      'docs/architecture.md:33, docs/threat-model.md:109, Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: add #[serde(deny_unknown_fields)] to Key and SignRequest',
    limits: 'Validates schema strictness and round-trip serializability.',
  },
  histories: {
    arbitrary: coreJsonHistoryArb,
    runs: 50,
    fixedSeeds: [42],
    states: ['key_unknown_rejected', 'sign_request_unknown_rejected', 'valid_round_trip'],
    constructed: [
      {
        name: 'key-unknown-field-rejected',
        enters: ['key_unknown_rejected'],
        build: (): CoreJsonHistory => ({ typeName: 'key', hasUnknownField: true }),
      },
      {
        name: 'sign-request-unknown-field-rejected',
        enters: ['sign_request_unknown_rejected'],
        build: (): CoreJsonHistory => ({ typeName: 'sign_request', hasUnknownField: true }),
      },
      {
        name: 'sign-request-valid-round-trip',
        enters: ['valid_round_trip'],
        build: (): CoreJsonHistory => ({ typeName: 'sign_request', hasUnknownField: false }),
      },
    ],
  },
  model: (h) =>
    h.hasUnknownField
      ? { parsed: false as const }
      : { parsed: true as const, round_trip_ok: true },
  reached: (h) => {
    if (!h.hasUnknownField) return ['valid_round_trip']
    if (h.typeName === 'key') return ['key_unknown_rejected']
    if (h.typeName === 'sign_request') return ['sign_request_unknown_rejected']
    return []
  },
  driver: async (h, observe) => {
    const keyObj = { id: KEY_A, algorithm: 'p256', purpose: 'test' }
    const subObj = {
      request_id: REQ_A,
      policy: POL_A,
      digest_alg: 'sha256',
      digest: Array.from({ length: 32 }, () => 0),
      artifact_name: 'a.bin',
      format: 'raw',
    }
    const map: Record<CoreJsonType, Record<string, unknown>> = {
      key: keyObj,
      key_record: {
        key: keyObj,
        project: PROJ_A,
        backend: 'hsm',
        state: 'active',
        offline: false,
        trust: 'private',
        anchor: null,
        public_key: [1],
        chain: [],
        revision: 0,
      },
      policy: {
        id: POL_A,
        name: 'p1',
        project: PROJ_A,
        key: KEY_A,
        purpose: 'test',
        claims: {},
        algorithms: ['p256'],
        timestamp: 'disabled',
      },
      submission: subObj,
      sign_request: {
        submission: subObj,
        project: PROJ_A,
        requester: 'ci',
        verified_claims: {},
        state: 'signing',
        policy: null,
        key: null,
        output: null,
        timestamp: null,
        failure: null,
      },
      principal: {
        org_id: PROJ_A,
        actor: 'u',
        roles: ['submitter'],
        scope: null,
        human: false,
      },
      scope: { project: PROJ_A, policy: POL_A },
      release_window: {
        id: REQ_A,
        key: KEY_A,
        project: PROJ_A,
        name: 'w',
        starts_at: 0,
        ends_at: 100,
        cap: 5,
        used: 0,
        closed: false,
      },
    }
    const payload = { ...map[h.typeName] }
    if (h.hasUnknownField) payload.unexpected_field = true
    const resp = await callCoreDriver<Record<string, unknown>>({
      op: 'json_strict',
      type_name: h.typeName,
      raw_json: JSON.stringify(payload),
    })
    observe('core_json', resp)
  },
  check: (_h, observations, expected): Verdict => {
    const obs = observations.find((o) => o.checkpoint === 'core_json')?.value as
      | { panicked?: boolean; parsed?: unknown; round_trip_ok?: boolean }
      | undefined
    if (!obs) return violation('core_json', 'missing observation', 'core-strict-json')
    if (obs.panicked) return violation('core_json', 'Core serde panicked', 'core-strict-json')
    if (typeof obs.parsed !== 'boolean') {
      return violation('core_json', 'missing or non-boolean parsed field', 'core-strict-json')
    }
    const actual = obs.parsed
      ? { parsed: true as const, round_trip_ok: obs.round_trip_ok }
      : { parsed: false as const }
    return (
      differs(
        'core_json',
        'core-strict-json',
        actual,
        expected,
        'Core struct JSON deserialization disagrees with strict schema model',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'accepting-unknown-key-field-is-rejected',
      law: 'core-strict-json',
      history: { constructed: 'key-unknown-field-rejected' },
      corrupt: (trace: ReadonlyArray<Observation>) =>
        trace.map((o) =>
          o.checkpoint === 'core_json'
            ? { ...o, value: { panicked: false, parsed: true, round_trip_ok: true } }
            : o,
        ),
    },
  ],
})

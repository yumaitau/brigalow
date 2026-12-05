import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

export type Role =
  | 'org_admin'
  | 'key_custodian'
  | 'project_admin'
  | 'approver'
  | 'submitter'
  | 'auditor'

export type Decision = 'approve' | 'deny'
export type Status = 'pending' | 'approved' | 'denied' | 'expired'
export type ApprovalError = 'forbidden' | 'closed' | 'duplicate' | 'invalid'

export interface RuleInput {
  approvers: ReadonlyArray<string>
  required: number
  ttl_seconds: number
}

export interface PrincipalInput {
  actor: string
  roles: ReadonlyArray<Role>
  human: boolean
}

export type SequenceStep =
  | { kind: 'status'; now: string }
  | { kind: 'independent_of'; actor: string }
  | { kind: 'may_decide'; principal: PrincipalInput; now: string }
  | { kind: 'decide'; principal: PrincipalInput; decision: Decision; now: string }
  | { kind: 'set_credential_owner'; owner: string | null }
  | { kind: 'round_trip' }

export interface NewResponse {
  panicked: boolean
  rule_valid: boolean
  outcome: 'ok' | 'err'
  expires_at?: string
  decisions_len?: number
  status_at_creation?: Status
  error?: ApprovalError
}

export type StepResult =
  | { kind: 'status'; status: Status }
  | { kind: 'independent_of'; independent: boolean }
  | { kind: 'may_decide'; may_decide: boolean }
  | {
      kind: 'decide'
      may_before: boolean
      outcome: 'ok' | 'err'
      status?: Status
      error?: ApprovalError
      status_after: Status
      mutated: boolean
      decisions: Record<string, Decision>
    }
  | { kind: 'set_credential_owner'; ok: boolean }
  | { kind: 'round_trip'; ok: boolean; exact_json?: boolean }

export interface RunSequenceResponse {
  panicked: boolean
  created: boolean
  error?: ApprovalError
  expires_at?: string
  results?: ReadonlyArray<StepResult>
}

export interface DeserializeInspectResponse {
  panicked: boolean
  parsed: boolean
  rule_valid?: boolean
  rule_ttl_seconds?: number
  status?: Status
  round_trip_ok?: boolean
  round_trip_status?: Status
  principal_check?: {
    independent: boolean
    may_decide: boolean
    decide: { outcome: 'ok'; status: Status } | { outcome: 'err'; error: ApprovalError }
  } | null
}

const HERE = dirname(fileURLToPath(import.meta.url))
const DEFAULT_BIN = resolve(
  HERE,
  'rust-driver/target/release/brigalow-approvals-driver',
)

interface Pending {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
}

interface DriverSession {
  proc: ChildProcessWithoutNullStreams
  buffer: string
  queue: Array<Pending>
  retired: boolean
}

let active: DriverSession | null = null
let exitHookInstalled = false

function retireSession(session: DriverSession, err: Error): void {
  session.retired = true
  if (active === session) {
    active = null
  }
  while (session.queue.length > 0) {
    session.queue.shift()!.reject(err)
  }
}

export function closeDriver(): void {
  const session = active
  active = null
  if (session) {
    session.retired = true
    if (session.proc.exitCode === null && !session.proc.killed) {
      session.proc.stdin.end()
      session.proc.kill()
    }
  }
}

function ensureSession(): DriverSession {
  if (
    active &&
    !active.retired &&
    active.proc.exitCode === null &&
    !active.proc.killed
  ) {
    return active
  }
  if (!exitHookInstalled) {
    exitHookInstalled = true
    process.on('exit', closeDriver)
  }
  const bin = process.env.BRIGALOW_DRIVER_BIN || DEFAULT_BIN
  const proc = spawn(bin, [], { stdio: ['pipe', 'pipe', 'pipe'] })
  proc.unref()
  proc.stdin.unref()
  proc.stdout.unref()
  proc.stderr.unref()

  const session: DriverSession = {
    proc,
    buffer: '',
    queue: [],
    retired: false,
  }

  proc.stdout.setEncoding('utf8')
  proc.stdout.on('data', (chunk: string) => {
    session.buffer += chunk
    let nl = session.buffer.indexOf('\n')
    while (nl !== -1) {
      const line = session.buffer.slice(0, nl)
      session.buffer = session.buffer.slice(nl + 1)
      const next = session.queue.shift()
      if (next) {
        try {
          next.resolve(JSON.parse(line))
        } catch (err) {
          next.reject(err instanceof Error ? err : new Error(String(err)))
        }
      }
      nl = session.buffer.indexOf('\n')
    }
  })

  proc.stdin.on('error', (err) => {
    retireSession(
      session,
      err instanceof Error ? err : new Error(`Rust driver stdin error: ${String(err)}`),
    )
  })

  proc.on('error', (err) => {
    retireSession(
      session,
      err instanceof Error ? err : new Error(`Rust driver error: ${String(err)}`),
    )
  })

  proc.on('close', (code, signal) => {
    retireSession(
      session,
      new Error(`Rust driver exited unexpectedly (code=${code}, signal=${signal})`),
    )
  })

  active = session
  return session
}

function callDriver<T>(payload: unknown): Promise<T> {
  return new Promise<T>((resolvePromise, rejectPromise) => {
    let serialized: string
    try {
      serialized = `${JSON.stringify(payload)}\n`
    } catch (err) {
      rejectPromise(err instanceof Error ? err : new Error(String(err)))
      return
    }
    const session = ensureSession()
    session.queue.push({
      resolve: (v) => resolvePromise(v as T),
      reject: rejectPromise,
    })
    session.proc.stdin.write(serialized)
  })
}

export function callNew(
  rule: RuleInput,
  requester: string,
  now: string,
): Promise<NewResponse> {
  return callDriver<NewResponse>({ op: 'new', rule, requester, now })
}

export function callRunSequence(input: {
  rule: RuleInput
  requester: string
  credential_owner: string | null
  created_at: string
  steps: ReadonlyArray<SequenceStep>
}): Promise<RunSequenceResponse> {
  return callDriver<RunSequenceResponse>({ op: 'run_sequence', ...input })
}

export function callDeserializeInspect(input: {
  raw_json: string
  now: string
  principal: PrincipalInput | null
  round_trip?: boolean
}): Promise<DeserializeInspectResponse> {
  return callDriver<DeserializeInspectResponse>({
    op: 'deserialize_inspect',
    ...input,
  })
}

export function callCoreDriver<T>(payload: Record<string, unknown>): Promise<T> {
  return callDriver<T>(payload)
}

use brigalow_core::approvals::{Approval, Decision, Error, Rule, Status};
use brigalow_core::audit::{Checkpoint, Entry, Event, SignedCheckpoint, Verifier};
use brigalow_core::keys::{binding_allowed, Algorithm, Key, KeyRecord, KeyState};
use brigalow_core::policy::{Policy, SignRequest, Submission};
use brigalow_core::rbac::{Action, Principal, Role, Scope};
use brigalow_core::windows::ReleaseWindow;
use brigalow_core::{purpose_compatible, Purpose};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use uuid::Uuid;

#[derive(Deserialize)]
struct PrincipalInput {
    actor: String,
    roles: Vec<Role>,
    human: bool,
    #[serde(default)]
    scope: Option<Scope>,
    #[serde(default)]
    claims: BTreeMap<String, String>,
}

impl From<PrincipalInput> for Principal {
    fn from(p: PrincipalInput) -> Self {
        Self {
            org_id: Uuid::nil(),
            actor: p.actor,
            credential_owner: None,
            roles: p.roles,
            scope: p.scope,
            human: p.human,
            claims: p.claims,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Step {
    Status {
        now: String,
    },
    IndependentOf {
        actor: String,
    },
    MayDecide {
        principal: PrincipalInput,
        now: String,
    },
    Decide {
        principal: PrincipalInput,
        decision: Decision,
        now: String,
    },
    SetCredentialOwner {
        owner: Option<String>,
    },
    RoundTrip,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ActionInput {
    Read,
    ManageProject,
    ManageIdentity,
    ManageKey,
    Submit,
    Approve,
    Audit,
}

impl From<ActionInput> for Action {
    fn from(a: ActionInput) -> Self {
        match a {
            ActionInput::Read => Action::Read,
            ActionInput::ManageProject => Action::ManageProject,
            ActionInput::ManageIdentity => Action::ManageIdentity,
            ActionInput::ManageKey => Action::ManageKey,
            ActionInput::Submit => Action::Submit,
            ActionInput::Approve => Action::Approve,
            ActionInput::Audit => Action::Audit,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AuditStep {
    Push { entry: Entry },
    MatchesCheckpoint { checkpoint: Checkpoint },
    CheckpointMessage { checkpoint: Checkpoint },
    Count,
}

#[derive(Deserialize)]
struct WindowInput {
    id: Uuid,
    key: Uuid,
    project: Uuid,
    name: String,
    starts_at: String,
    ends_at: String,
    cap: Option<u32>,
    used: u32,
    closed: bool,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    // --- Approvals ---
    RuleValid {
        rule: Rule,
    },
    New {
        rule: Rule,
        requester: String,
        now: String,
    },
    RunSequence {
        rule: Rule,
        requester: String,
        credential_owner: Option<String>,
        created_at: String,
        steps: Vec<Step>,
    },
    DeserializeInspect {
        raw_json: String,
        now: String,
        principal: Option<PrincipalInput>,
        #[serde(default)]
        round_trip: bool,
    },
    // --- Audit ---
    AuditEntryNew {
        seq: String,
        prev_hash: String,
        org_id: Uuid,
        at: String,
        actor: String,
        action: String,
        subject: String,
        details_json: String,
    },
    AuditVerifySequence {
        steps: Vec<AuditStep>,
        call_finish: bool,
    },
    AuditCheckpointMessage {
        version: u8,
        org_id: Uuid,
        seq: String,
        entry_hash: String,
        at: String,
        key_id: Uuid,
        algorithm: Algorithm,
    },
    // --- Policy / Keys / RBAC / Windows ---
    RbacEval {
        principal: PrincipalInput,
        action: ActionInput,
        project: Uuid,
        policy: Option<Uuid>,
    },
    KeyOps {
        record: KeyRecord,
        policy_purpose: Purpose,
        lab: bool,
        attest_project: Uuid,
    },
    PolicyOps {
        policy: Policy,
        key: KeyRecord,
        principal: PrincipalInput,
        lab: bool,
    },
    SubmissionValid {
        submission: Submission,
    },
    WindowOps {
        window: WindowInput,
        now: String,
    },
    JsonStrict {
        type_name: String,
        raw_json: String,
    },
}

fn status_str(s: Status) -> &'static str {
    match s {
        Status::Pending => "pending",
        Status::Approved => "approved",
        Status::Denied => "denied",
        Status::Expired => "expired",
    }
}

fn err_str(e: Error) -> &'static str {
    match e {
        Error::Forbidden => "forbidden",
        Error::Closed => "closed",
        Error::Duplicate => "duplicate",
        Error::Invalid => "invalid",
    }
}

fn decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Approve => "approve",
        Decision::Deny => "deny",
    }
}

fn key_state_str(s: KeyState) -> &'static str {
    match s {
        KeyState::Generated => "generated",
        KeyState::Certified => "certified",
        KeyState::Active => "active",
        KeyState::Disabled => "disabled",
        KeyState::Retired => "retired",
    }
}

fn decisions_map(a: &Approval) -> BTreeMap<String, &'static str> {
    a.decisions
        .iter()
        .map(|(k, v)| (k.clone(), decision_str(*v)))
        .collect()
}

fn parse_i64(s: &str) -> i64 {
    s.parse::<i64>().expect("valid i64 string")
}

fn parse_u64(s: &str) -> u64 {
    s.parse::<u64>().expect("valid u64 string")
}

#[derive(Serialize)]
struct PanicResp {
    panicked: bool,
    message: String,
}

fn round_trip_check<T: for<'de> Deserialize<'de> + Serialize>(raw_json: &str) -> Value {
    match serde_json::from_str::<T>(raw_json) {
        Err(_) => json!({ "panicked": false, "parsed": false }),
        Ok(val) => {
            let re = serde_json::to_string(&val).unwrap();
            let reparsed = serde_json::from_str::<T>(&re).is_ok();
            json!({ "panicked": false, "parsed": true, "round_trip_ok": reparsed })
        }
    }
}

fn handle(req: Request) -> Value {
    match req {
        Request::RuleValid { rule } => json!({
            "panicked": false,
            "valid": rule.valid(),
        }),
        Request::New {
            rule,
            requester,
            now,
        } => {
            let now = parse_i64(&now);
            let rule_valid = rule.valid();
            match Approval::new(rule, requester, now) {
                Ok(a) => json!({
                    "panicked": false,
                    "rule_valid": rule_valid,
                    "outcome": "ok",
                    "expires_at": a.expires_at.to_string(),
                    "decisions_len": a.decisions.len(),
                    "status_at_creation": status_str(a.status(now)),
                }),
                Err(e) => json!({
                    "panicked": false,
                    "rule_valid": rule_valid,
                    "outcome": "err",
                    "error": err_str(e),
                }),
            }
        }
        Request::RunSequence {
            rule,
            requester,
            credential_owner,
            created_at,
            steps,
        } => {
            let created_at = parse_i64(&created_at);
            let mut approval = match Approval::new(rule, requester, created_at) {
                Ok(a) => a,
                Err(e) => {
                    return json!({
                        "panicked": false,
                        "created": false,
                        "error": err_str(e),
                    });
                }
            };
            approval.credential_owner = credential_owner;
            let mut results = Vec::with_capacity(steps.len());
            for step in steps {
                match step {
                    Step::Status { now } => {
                        let now = parse_i64(&now);
                        results.push(json!({
                            "kind": "status",
                            "status": status_str(approval.status(now)),
                        }));
                    }
                    Step::IndependentOf { actor } => {
                        results.push(json!({
                            "kind": "independent_of",
                            "independent": approval.independent_of(&actor),
                        }));
                    }
                    Step::MayDecide { principal, now } => {
                        let p: Principal = principal.into();
                        let now = parse_i64(&now);
                        results.push(json!({
                            "kind": "may_decide",
                            "may_decide": approval.may_decide(&p, now),
                        }));
                    }
                    Step::Decide {
                        principal,
                        decision,
                        now,
                    } => {
                        let p: Principal = principal.into();
                        let now = parse_i64(&now);
                        let may_before = approval.may_decide(&p, now);
                        let before_json = serde_json::to_string(&approval).unwrap();
                        let res = approval.decide(&p, decision, now);
                        let after_json = serde_json::to_string(&approval).unwrap();
                        let mutated = before_json != after_json;
                        let status_after = status_str(approval.status(now));
                        match res {
                            Ok(st) => results.push(json!({
                                "kind": "decide",
                                "may_before": may_before,
                                "outcome": "ok",
                                "status": status_str(st),
                                "status_after": status_after,
                                "mutated": mutated,
                                "decisions": decisions_map(&approval),
                            })),
                            Err(e) => results.push(json!({
                                "kind": "decide",
                                "may_before": may_before,
                                "outcome": "err",
                                "error": err_str(e),
                                "status_after": status_after,
                                "mutated": mutated,
                                "decisions": decisions_map(&approval),
                            })),
                        }
                    }
                    Step::SetCredentialOwner { owner } => {
                        approval.credential_owner = owner;
                        results.push(json!({
                            "kind": "set_credential_owner",
                            "ok": true,
                        }));
                    }
                    Step::RoundTrip => {
                        let serialized = serde_json::to_string(&approval).unwrap();
                        match serde_json::from_str::<Approval>(&serialized) {
                            Ok(reloaded) => {
                                let reserialized = serde_json::to_string(&reloaded).unwrap();
                                approval = reloaded;
                                results.push(json!({
                                    "kind": "round_trip",
                                    "ok": true,
                                    "exact_json": serialized == reserialized,
                                }));
                            }
                            Err(_) => {
                                results.push(json!({
                                    "kind": "round_trip",
                                    "ok": false,
                                }));
                            }
                        }
                    }
                }
            }
            json!({
                "panicked": false,
                "created": true,
                "expires_at": approval.expires_at.to_string(),
                "results": results,
            })
        }
        Request::DeserializeInspect {
            raw_json,
            now,
            principal,
            round_trip,
        } => {
            let now = parse_i64(&now);
            match serde_json::from_str::<Approval>(&raw_json) {
                Err(_) => json!({
                    "panicked": false,
                    "parsed": false,
                }),
                Ok(mut a) => {
                    let rule_valid = a.rule.valid();
                    let status = status_str(a.status(now));
                    let (round_trip_ok, round_trip_status) = if round_trip {
                        let re = serde_json::to_string(&a).unwrap();
                        match serde_json::from_str::<Approval>(&re) {
                            Ok(reloaded) => (Some(true), Some(status_str(reloaded.status(now)))),
                            Err(_) => (Some(false), None),
                        }
                    } else {
                        (None, None)
                    };
                    let principal_check = principal.map(|pi| {
                        let p: Principal = pi.into();
                        let independent = a.independent_of(&p.actor);
                        let may = a.may_decide(&p, now);
                        let decide_res = match a.decide(&p, Decision::Approve, now) {
                            Ok(s) => json!({ "outcome": "ok", "status": status_str(s) }),
                            Err(e) => json!({ "outcome": "err", "error": err_str(e) }),
                        };
                        json!({
                            "independent": independent,
                            "may_decide": may,
                            "decide": decide_res,
                        })
                    });
                    json!({
                        "panicked": false,
                        "parsed": true,
                        "rule_valid": rule_valid,
                        "rule_ttl_seconds": a.rule.ttl_seconds,
                        "status": status,
                        "round_trip_ok": round_trip_ok,
                        "round_trip_status": round_trip_status,
                        "principal_check": principal_check,
                    })
                }
            }
        }
        Request::AuditEntryNew {
            seq,
            prev_hash,
            org_id,
            at,
            actor,
            action,
            subject,
            details_json,
        } => {
            let seq = parse_u64(&seq);
            let at = parse_i64(&at);
            let details: Value = serde_json::from_str(&details_json).expect("valid json details");
            let event = Event {
                org_id,
                at,
                actor,
                action,
                subject,
                details,
            };
            match Entry::new(seq, prev_hash, event) {
                Ok(entry) => {
                    let canonical = String::from_utf8(entry.canonical_bytes().unwrap()).unwrap();
                    json!({
                        "panicked": false,
                        "outcome": "ok",
                        "canonical": canonical,
                        "entry_hash": entry.entry_hash,
                        "entry": entry,
                    })
                }
                Err(e) => json!({
                    "panicked": false,
                    "outcome": "err",
                    "seq": e.seq.to_string(),
                    "reason": e.reason,
                }),
            }
        }
        Request::AuditVerifySequence { steps, call_finish } => {
            let mut verifier = Verifier::default();
            let mut results = Vec::with_capacity(steps.len());
            for step in steps {
                match step {
                    AuditStep::Push { entry } => match verifier.push(&entry) {
                        Ok(()) => results.push(json!({
                            "kind": "push",
                            "outcome": "ok",
                            "count": verifier.count().to_string(),
                        })),
                        Err(e) => results.push(json!({
                            "kind": "push",
                            "outcome": "err",
                            "seq": e.seq.to_string(),
                            "reason": e.reason,
                            "count": verifier.count().to_string(),
                        })),
                    },
                    AuditStep::MatchesCheckpoint { checkpoint } => results.push(json!({
                        "kind": "matches_checkpoint",
                        "matches": verifier.matches_checkpoint(&checkpoint),
                    })),
                    AuditStep::CheckpointMessage { checkpoint } => match checkpoint.message() {
                        Ok(bytes) => results.push(json!({
                            "kind": "checkpoint_message",
                            "outcome": "ok",
                            "message": String::from_utf8(bytes).unwrap(),
                        })),
                        Err(e) => results.push(json!({
                            "kind": "checkpoint_message",
                            "outcome": "err",
                            "seq": e.seq.to_string(),
                            "reason": e.reason,
                        })),
                    },
                    AuditStep::Count => results.push(json!({
                        "kind": "count",
                        "count": verifier.count().to_string(),
                    })),
                }
            }
            let finish = if call_finish {
                match verifier.finish() {
                    Ok(n) => Some(json!({ "outcome": "ok", "count": n.to_string() })),
                    Err(e) => Some(json!({
                        "outcome": "err",
                        "seq": e.seq.to_string(),
                        "reason": e.reason,
                    })),
                }
            } else {
                None
            };
            json!({
                "panicked": false,
                "results": results,
                "finish": finish,
            })
        }
        Request::AuditCheckpointMessage {
            version,
            org_id,
            seq,
            entry_hash,
            at,
            key_id,
            algorithm,
        } => {
            let cp = Checkpoint {
                version,
                org_id,
                seq: parse_u64(&seq),
                entry_hash,
                at: parse_i64(&at),
                key_id,
                algorithm,
            };
            match cp.message() {
                Ok(bytes) => json!({
                    "panicked": false,
                    "outcome": "ok",
                    "message": String::from_utf8(bytes).unwrap(),
                }),
                Err(e) => json!({
                    "panicked": false,
                    "outcome": "err",
                    "seq": e.seq.to_string(),
                    "reason": e.reason,
                }),
            }
        }
        Request::RbacEval {
            principal,
            action,
            project,
            policy,
        } => {
            let p: Principal = principal.into();
            json!({
                "panicked": false,
                "allows": p.allows(action.into()),
                "permits_scope": p.permits_scope(project, policy),
            })
        }
        Request::KeyOps {
            mut record,
            policy_purpose,
            lab,
            attest_project,
        } => {
            let compatible = purpose_compatible(record.key.purpose, policy_purpose);
            let allowed = binding_allowed(&record, policy_purpose, lab);
            let can_attest = record.can_attest(attest_project);
            let activated = record.activate();
            let state_after = key_state_str(record.state);
            json!({
                "panicked": false,
                "purpose_compatible": compatible,
                "binding_allowed": allowed,
                "can_attest": can_attest,
                "activated": activated,
                "state_after": state_after,
            })
        }
        Request::PolicyOps {
            policy,
            key,
            principal,
            lab,
        } => {
            let p: Principal = principal.into();
            let valid = policy.valid();
            let auth = match policy.authorise(&key, &p, lab) {
                Ok(()) => json!({ "outcome": "ok" }),
                Err(reason) => json!({ "outcome": "err", "reason": reason }),
            };
            json!({
                "panicked": false,
                "valid": valid,
                "authorise": auth,
            })
        }
        Request::SubmissionValid { submission } => json!({
            "panicked": false,
            "valid": submission.valid(),
        }),
        Request::WindowOps { window, now } => {
            let now = parse_i64(&now);
            let window = ReleaseWindow {
                id: window.id,
                key: window.key,
                project: window.project,
                name: window.name,
                starts_at: parse_i64(&window.starts_at),
                ends_at: parse_i64(&window.ends_at),
                cap: window.cap,
                used: window.used,
                closed: window.closed,
            };
            json!({
                "panicked": false,
                "valid": window.valid(),
                "available": window.available(now),
            })
        }
        Request::JsonStrict {
            type_name,
            raw_json,
        } => match type_name.as_str() {
            "entry" => round_trip_check::<Entry>(&raw_json),
            "event" => round_trip_check::<Event>(&raw_json),
            "checkpoint" => round_trip_check::<Checkpoint>(&raw_json),
            "signed_checkpoint" => round_trip_check::<SignedCheckpoint>(&raw_json),
            "key" => round_trip_check::<Key>(&raw_json),
            "key_record" => round_trip_check::<KeyRecord>(&raw_json),
            "policy" => round_trip_check::<Policy>(&raw_json),
            "submission" => round_trip_check::<Submission>(&raw_json),
            "sign_request" => round_trip_check::<SignRequest>(&raw_json),
            "principal" => round_trip_check::<Principal>(&raw_json),
            "scope" => round_trip_check::<Scope>(&raw_json),
            "release_window" => round_trip_check::<ReleaseWindow>(&raw_json),
            other => json!({ "panicked": true, "message": format!("unknown type_name {other}") }),
        },
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(&line) {
            Err(e) => json!({ "panicked": true, "message": format!("bad driver request: {e}") }),
            Ok(req) => match catch_unwind(AssertUnwindSafe(|| handle(req))) {
                Ok(val) => val,
                Err(_) => serde_json::to_value(PanicResp {
                    panicked: true,
                    message: "rust panic".into(),
                })
                .unwrap(),
            },
        };
        serde_json::to_writer(&mut out, &resp).unwrap();
        writeln!(out).unwrap();
        out.flush().unwrap();
    }
}

//! Individual decisions only; no bulk action. Time is supplied by the caller.
use crate::rbac::{Action, Principal};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
/// Longest reason a reviewer can give, in characters.
pub const MAX_REASON: usize = 1000;
/// What a reviewer wrote, without characters that could disguise it. A denial must have a reason,
/// so the person who asked knows what to change.
pub fn reason(decision: Decision, text: Option<&str>) -> Result<Option<String>, Error> {
    let kept: String = text
        .unwrap_or_default()
        .chars()
        .filter(|c| *c == '\n' || !(c.is_control() || crate::text::disguises(*c)))
        .collect();
    let kept = kept.trim();
    if kept.chars().count() > MAX_REASON || (kept.is_empty() && decision == Decision::Deny) {
        return Err(Error::Invalid);
    }
    Ok((!kept.is_empty()).then(|| kept.into()))
}
/// Whether a reason could tell somebody what to change. A single word, such as "no", can't. Some languages don't put
/// spaces between words, so there a few characters are enough.
pub fn explains(reason: &str) -> bool {
    let word = |w: &&str| w.chars().any(char::is_alphanumeric);
    let unspaced = |c: &char| matches!(c, '\u{0e00}'..='\u{0eff}' | '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{9fff}');
    reason.split_whitespace().filter(word).count() > 1
        || reason.chars().filter(unspaced).count() > 4
}
/// How long an approval counts for after the sign-in service last confirmed whoever gave it, in hours, when a file needs
/// someone else's approval too. Signing in again starts it afresh.
pub const COUNTS_FOR_HOURS: i32 = 12;
fn default_expiry() -> u32 {
    86400
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub approvers: Vec<String>,
    pub required: u16,
    #[serde(default = "default_expiry")]
    pub ttl_seconds: u32,
}
/// Stands for everyone who has the Approver role when they decide, so reviewers can be managed as
/// people come and go. A person's actor is never this value.
pub const ANY_REVIEWER: &str = "role:approver";
impl Rule {
    pub fn any_reviewer(&self) -> bool {
        self.approvers.iter().any(|a| a == ANY_REVIEWER)
    }
    /// Whether this rule lets `actor` decide. They still need the Approver role.
    pub fn names(&self, actor: &str) -> bool {
        self.any_reviewer() || self.approvers.iter().any(|a| a == actor)
    }
    pub fn valid(&self) -> bool {
        self.required > 0
            && self.required <= 32
            && (self.any_reviewer() || usize::from(self.required) <= self.approvers.len())
            && self.approvers.len() <= 32
            && self.ttl_seconds > 0
            && self.ttl_seconds <= 86400 * 7
            && self
                .approvers
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 2048)
            && self.approvers.iter().collect::<BTreeSet<_>>().len() == self.approvers.len()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Deny,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Expired,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub rule: Rule,
    pub requester: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_owner: Option<String>,
    pub expires_at: i64,
    pub decisions: BTreeMap<String, Decision>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyNot {
    OwnRequest,
    AlreadyDecided,
    NotNamed,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Forbidden,
    Closed,
    Duplicate,
    Invalid,
}
impl Approval {
    pub fn new(rule: Rule, requester: String, now: i64) -> Result<Self, Error> {
        if !rule.valid() {
            return Err(Error::Invalid);
        }
        let expires_at = now
            .checked_add(i64::from(rule.ttl_seconds))
            .ok_or(Error::Invalid)?;
        Ok(Self {
            rule,
            requester,
            credential_owner: None,
            expires_at,
            decisions: BTreeMap::new(),
        })
    }
    pub fn status(&self, now: i64) -> Status {
        if !self.rule.valid() {
            return Status::Denied;
        }
        let mut approvals = 0usize;
        for (actor, decision) in &self.decisions {
            if !self.rule.names(actor) || !self.independent_of(actor) {
                continue;
            }
            match decision {
                Decision::Deny => return Status::Denied,
                Decision::Approve => approvals += 1,
            }
        }
        if approvals >= usize::from(self.rule.required) {
            return Status::Approved;
        }
        if now >= self.expires_at {
            return Status::Expired;
        }
        Status::Pending
    }
    pub fn independent_of(&self, actor: &str) -> bool {
        actor != self.requester
            && self.credential_owner.as_deref() != Some(actor)
            // Legacy API requests have no verified owner. Require reissuance and resubmission.
            && (!self.requester.starts_with("api:")
                || self
                    .credential_owner
                    .as_deref()
                    .is_some_and(|owner| !owner.is_empty()))
    }
    /// Why this person can't decide a request that is still pending, for telling them so.
    /// Agrees with `may_decide`, which remains the check that counts.
    pub fn why_not(&self, p: &Principal) -> Option<WhyNot> {
        if !self.independent_of(&p.actor) {
            Some(WhyNot::OwnRequest)
        } else if self.decisions.contains_key(&p.actor) {
            Some(WhyNot::AlreadyDecided)
        } else if !p.allows(Action::Approve) || !self.rule.names(&p.actor) {
            Some(WhyNot::NotNamed)
        } else {
            None
        }
    }
    /// Named approvers whose decision could still count.
    pub fn remaining(&self) -> impl Iterator<Item = &String> {
        self.rule
            .approvers
            .iter()
            .filter(|a| self.independent_of(a) && !self.decisions.contains_key(*a))
    }
    pub fn may_decide(&self, p: &Principal, now: i64) -> bool {
        self.status(now) == Status::Pending
            && p.allows(Action::Approve)
            && self.independent_of(&p.actor)
            && self.rule.names(&p.actor)
            && !self.decisions.contains_key(&p.actor)
    }
    /// Whether this person approved it, and can still reject it because it's waiting for somebody else.
    pub fn may_change_mind(&self, p: &Principal, now: i64) -> bool {
        self.status(now) == Status::Pending
            && p.allows(Action::Approve)
            && self.independent_of(&p.actor)
            && self.rule.names(&p.actor)
            && self.decisions.get(&p.actor) == Some(&Decision::Approve)
    }
    pub fn decide(&mut self, p: &Principal, decision: Decision, now: i64) -> Result<Status, Error> {
        if !p.allows(Action::Approve)
            || !self.independent_of(&p.actor)
            || !self.rule.names(&p.actor)
        {
            return Err(Error::Forbidden);
        }
        if self.status(now) != Status::Pending {
            return Err(Error::Closed);
        }
        // Someone who sees a problem later can stop it, even if they approved it first.
        match self.decisions.get(&p.actor) {
            None => {}
            Some(Decision::Approve) if decision == Decision::Deny => {}
            Some(_) => return Err(Error::Duplicate),
        }
        self.decisions.insert(p.actor.clone(), decision);
        Ok(self.status(now))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_word_explains_nothing() {
        for no in ["no", " no. ", "- no !", "NOPE\n", "", "\u{4e0d}\u{884c}"] {
            assert!(!explains(no), "{no}");
        }
        for yes in [
            "Too risky",
            "Name the servers",
            "\u{8bf7}\u{8bf4}\u{660e}\u{54ea}\u{53f0}\u{670d}\u{52a1}\u{5668}",
        ] {
            assert!(explains(yes), "{yes}");
        }
    }
    use crate::rbac::Role;
    use uuid::Uuid;
    fn p(actor: &str, roles: Vec<Role>) -> Principal {
        Principal {
            org_id: Uuid::nil(),
            credential_owner: None,
            actor: actor.into(),
            roles,
            scope: None,
            human: true,
            claims: Default::default(),
        }
    }
    fn approval() -> Approval {
        Approval::new(
            Rule {
                approvers: vec!["a".into(), "b".into(), "c".into()],
                required: 2,
                ttl_seconds: 120,
            },
            "requester".into(),
            100,
        )
        .unwrap()
    }
    #[test]
    fn delegated_request_excludes_issuer_and_requires_known_ownership() {
        let mut approval = approval();
        approval.requester = "api:unit".into();
        let owner = p("a", vec![Role::Approver]);
        let other = p("b", vec![Role::Approver]);
        assert!(!approval.may_decide(&other, 101));
        approval.credential_owner = Some(String::new());
        assert!(!approval.may_decide(&other, 101));
        assert_eq!(
            approval.decide(&other, Decision::Approve, 101),
            Err(Error::Forbidden)
        );
        approval.credential_owner = Some(owner.actor.clone());
        assert!(!approval.may_decide(&owner, 101));
        assert_eq!(
            approval.decide(&owner, Decision::Approve, 101),
            Err(Error::Forbidden)
        );
        assert_eq!(
            approval.decide(&other, Decision::Approve, 101),
            Ok(Status::Pending)
        );
    }
    #[test]
    fn status_ignores_ineligible_decisions_and_rejects_invalid_rules_and_unknown_fields() {
        let mut a = approval();
        a.requester = "a".into();
        a.decisions.insert("a".into(), Decision::Approve);
        a.decisions.insert("outsider".into(), Decision::Approve);
        assert_eq!(a.status(101), Status::Pending);
        a.decisions.insert("outsider".into(), Decision::Deny);
        assert_eq!(a.status(101), Status::Pending);
        a.rule.required = 0;
        assert_eq!(a.status(101), Status::Denied);

        let mut value = serde_json::to_value(approval()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<Approval>(value).is_err());
    }
    #[test]
    fn someone_who_approved_can_still_stop_it_and_only_that() {
        let mut a = approval();
        let (alice, bob) = (p("a", vec![Role::Approver]), p("b", vec![Role::Approver]));
        assert!(!a.may_change_mind(&alice, 101), "nothing to change yet");
        a.decide(&alice, Decision::Approve, 101).unwrap();
        assert!(a.may_change_mind(&alice, 102) && !a.may_change_mind(&bob, 102));
        // Approving twice still isn't two approvals, and the time still runs out.
        assert_eq!(
            a.decide(&alice, Decision::Approve, 102),
            Err(Error::Duplicate)
        );
        assert!(!a.may_change_mind(&alice, 220));
        assert_eq!(a.decide(&alice, Decision::Deny, 220), Err(Error::Closed));
        assert!(!a.may_change_mind(&p("a", vec![Role::Submitter]), 102));
        assert_eq!(a.decide(&alice, Decision::Deny, 103), Ok(Status::Denied));
        assert!(!a.may_change_mind(&alice, 104));
        assert_eq!(a.decide(&bob, Decision::Approve, 104), Err(Error::Closed));
        // Once enough people have approved it, it's too late.
        let mut a = approval();
        a.decide(&alice, Decision::Approve, 101).unwrap();
        a.decide(&bob, Decision::Approve, 101).unwrap();
        assert!(!a.may_change_mind(&alice, 102));
        assert_eq!(a.decide(&alice, Decision::Deny, 102), Err(Error::Closed));
    }
    #[test]
    fn at_apr_01_02_03_quorum_deny_exclusions_expiry() {
        let mut a = approval();
        let alice = p("a", vec![Role::Approver]);
        let bob = p("b", vec![Role::Approver]);
        assert_eq!(
            a.decide(&alice, Decision::Approve, 101),
            Ok(Status::Pending)
        );
        assert_eq!(
            a.decide(&alice, Decision::Approve, 101),
            Err(Error::Duplicate)
        );
        assert_eq!(a.decide(&bob, Decision::Approve, 102), Ok(Status::Approved));
        assert_eq!(a.status(220), Status::Approved);
        assert_eq!(
            a.decide(&p("c", vec![Role::Approver]), Decision::Approve, 220),
            Err(Error::Closed)
        );
        let mut a = approval();
        a.decide(&alice, Decision::Approve, 101).unwrap();
        assert_eq!(a.decide(&bob, Decision::Deny, 102), Ok(Status::Denied));
        assert_eq!(
            a.decide(&p("c", vec![Role::Approver]), Decision::Approve, 103),
            Err(Error::Closed)
        );
        let mut a = approval();
        a.requester = "a".into();
        assert_eq!(
            a.decide(&alice, Decision::Approve, 101),
            Err(Error::Forbidden)
        );
        assert_eq!(
            a.decide(
                &p("b", vec![Role::Approver, Role::KeyCustodian]),
                Decision::Approve,
                101
            ),
            Err(Error::Forbidden)
        );
        assert_eq!(a.status(220), Status::Expired);
        assert_eq!(a.decide(&bob, Decision::Approve, 220), Err(Error::Closed));
    }
    #[test]
    fn any_reviewer_still_needs_the_role_and_independence() {
        let rule = |required| Rule {
            approvers: vec![ANY_REVIEWER.into()],
            required,
            ttl_seconds: 60,
        };
        assert!(rule(2).valid() && !rule(0).valid() && !rule(33).valid());
        let mut approval = Approval::new(rule(2), "sam".into(), 100).unwrap();
        let reviewer = |actor| p(actor, vec![Role::Approver]);
        for refused in [
            reviewer("sam"),
            p("jo", vec![Role::Submitter]),
            p("jo", vec![Role::Approver, Role::KeyCustodian]),
        ] {
            assert!(!approval.may_decide(&refused, 101));
            assert_eq!(
                approval.decide(&refused, Decision::Approve, 101),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            approval.decide(&reviewer("jo"), Decision::Approve, 101),
            Ok(Status::Pending)
        );
        assert_eq!(
            approval.decide(&reviewer("jo"), Decision::Approve, 101),
            Err(Error::Duplicate)
        );
        assert_eq!(
            approval.decide(&reviewer("alex"), Decision::Approve, 101),
            Ok(Status::Approved)
        );
    }
    #[test]
    fn a_denial_needs_a_readable_reason() {
        for empty in [None, Some(""), Some(" \r\n\t"), Some("\u{200b}\u{202e}")] {
            assert_eq!(reason(Decision::Deny, empty), Err(Error::Invalid));
            assert_eq!(reason(Decision::Approve, empty), Ok(None));
        }
        assert_eq!(
            reason(
                Decision::Deny,
                Some(" Name the servers.\r\nNot\u{202e} all of them.\0 ")
            ),
            Ok(Some("Name the servers.\nNot all of them.".into()))
        );
        let longest = "\u{e9}".repeat(MAX_REASON);
        assert!(reason(Decision::Deny, Some(&longest)).is_ok());
        assert_eq!(
            reason(Decision::Deny, Some(&format!("{longest}x"))),
            Err(Error::Invalid)
        );
    }
    #[test]
    fn the_reason_shown_agrees_with_the_rule_enforced() {
        let rule = Rule {
            approvers: vec!["a".into(), "b".into(), "c".into()],
            required: 2,
            ttl_seconds: 60,
        };
        let mut approval = Approval::new(rule, "a".into(), 100).unwrap();
        let approver = |actor| p(actor, vec![Role::Approver]);
        approval
            .decide(&approver("b"), Decision::Approve, 101)
            .unwrap();
        for (who, expected) in [
            (approver("a"), Some(WhyNot::OwnRequest)),
            (approver("b"), Some(WhyNot::AlreadyDecided)),
            (approver("c"), None),
            (approver("d"), Some(WhyNot::NotNamed)),
            (p("c", vec![Role::Submitter]), Some(WhyNot::NotNamed)),
        ] {
            assert_eq!(approval.why_not(&who), expected);
            assert_eq!(approval.may_decide(&who, 101), expected.is_none());
        }
        assert_eq!(approval.remaining().collect::<Vec<_>>(), ["c"]);
    }
    #[test]
    fn quorum_order_independence_deny_dominance_and_why_not_agreement() {
        let approvers: Vec<String> = ["r1", "r2", "r3", "r4"].map(String::from).into();
        for required in 1..=3 {
            let rule = Rule {
                approvers: approvers.clone(),
                required,
                ttl_seconds: 120,
            };
            let forward = ["r1", "r2", "r3"];
            let reverse = ["r3", "r2", "r1"];
            let run = |order: &[&str]| {
                let mut a = Approval::new(rule.clone(), "sub".into(), 1000).unwrap();
                let mut last = Status::Pending;
                for (i, actor) in order.iter().enumerate() {
                    let who = p(actor, vec![Role::Approver]);
                    let now = 1001 + i as i64;
                    let may = a.may_decide(&who, now);
                    assert_eq!(may, last == Status::Pending && a.why_not(&who).is_none());
                    match a.decide(&who, Decision::Approve, now) {
                        Ok(s) => {
                            assert!(may);
                            last = s;
                        }
                        Err(Error::Closed) => assert!(!may),
                        Err(e) => panic!("unexpected error: {e:?}"),
                    }
                }
                last
            };
            assert_eq!(run(&forward), Status::Approved);
            assert_eq!(run(&reverse), Status::Approved);

            // Exact expiry boundary: now == expires_at is always Expired and closed.
            let mut exp = Approval::new(rule.clone(), "sub".into(), 1000).unwrap();
            assert_eq!(exp.status(1119), Status::Pending);
            assert_eq!(exp.status(1120), Status::Expired);
            assert!(!exp.may_decide(&p("r1", vec![Role::Approver]), 1120));
            assert_eq!(
                exp.decide(&p("r1", vec![Role::Approver]), Decision::Approve, 1120),
                Err(Error::Closed)
            );

            // A single valid denial immediately closes the approval as Denied.
            let mut denied = Approval::new(rule, "sub".into(), 1000).unwrap();
            if required > 1 {
                assert_eq!(
                    denied.decide(&p("r1", vec![Role::Approver]), Decision::Approve, 1001),
                    Ok(Status::Pending)
                );
            }
            assert_eq!(
                denied.decide(&p("r2", vec![Role::Approver]), Decision::Deny, 1002),
                Ok(Status::Denied)
            );
            assert_eq!(denied.status(1003), Status::Denied);
            assert_eq!(
                denied.decide(&p("r3", vec![Role::Approver]), Decision::Approve, 1003),
                Err(Error::Closed)
            );
        }
    }
}

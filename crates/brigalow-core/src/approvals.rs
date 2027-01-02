//! Individual decisions only; no bulk action. Time is supplied by the caller.
use crate::rbac::{Action, Principal};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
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
/// Stands for everyone who has the Approver role when they decide, in the request's project or for the whole organisation.
/// So reviewers can be managed as people come and go. A person's actor is never this value.
pub const ANY_REVIEWER: &str = "role:approver";
/// Prefix for an entry in `Rule::approvers` that names a directory group instead of one person.
pub const GROUP_PREFIX: &str = "group:";
/// Longest directory group ID or name accepted in a policy or kept from a sign-in service, in characters.
pub const MAX_GROUP_CHARS: usize = 256;
/// Most directory groups kept for one person. Only groups that a policy names are kept, so nobody should get near it.
pub const MAX_GROUPS: usize = 200;
/// A group the way a policy names it and the way it's kept for a person: the issuer of the sign-in service it comes from, and its
/// ID or name, written together like an actor. Two services can each have a group called `reviewers`, and these never match.
pub fn group_key(issuer: &str, id: &str) -> String {
    serde_json::json!([issuer, id]).to_string()
}
/// The issuer and the ID or name behind a group's key. Only for one that's written exactly as `group_key` does, because keys are
/// compared as texts.
pub fn group_parts(key: &str) -> Option<(String, String)> {
    let (issuer, id): (String, String) = serde_json::from_str(key).ok()?;
    (group_key(&issuer, &id) == key).then_some((issuer, id))
}
/// Turns a directory group into a `Rule::approvers` entry.
pub fn group_entry(issuer: &str, id: &str) -> String {
    format!("{GROUP_PREFIX}{}", group_key(issuer, id))
}
/// The key of the directory group behind an entry in `Rule::approvers`, if it is one. Before 1.123 the API took any text, so an old
/// policy can have something else that starts like this. It stays what it was: a name that's nobody's.
pub fn group_of(entry: &str) -> Option<&str> {
    entry
        .strip_prefix(GROUP_PREFIX)
        .filter(|key| group_parts(key).is_some())
}
/// Whether `id` is a valid directory group ID or name (non-empty, trimmed, within `MAX_GROUP_CHARS`,
/// and free of control or disguising Unicode characters).
pub fn valid_group_id(id: &str) -> bool {
    !id.is_empty()
        && id == id.trim()
        && id.chars().count() <= MAX_GROUP_CHARS
        && !id
            .chars()
            .any(|c| c.is_control() || crate::text::disguises(c))
}
impl Rule {
    pub fn any_reviewer(&self) -> bool {
        self.approvers.iter().any(|a| a == ANY_REVIEWER)
    }
    pub fn has_groups(&self) -> bool {
        self.approvers.iter().any(|a| group_of(a).is_some())
    }
    /// The keys of the directory groups it names.
    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.approvers.iter().filter_map(|a| group_of(a))
    }
    /// Entries in `approvers` that name individual people (neither `ANY_REVIEWER` nor `group:...`).
    pub fn named_people(&self) -> impl Iterator<Item = &str> {
        self.approvers
            .iter()
            .map(String::as_str)
            .filter(|a| *a != ANY_REVIEWER && group_of(a).is_none())
    }
    /// Whether this rule lets `actor` decide by name alone (ignoring directory groups).
    /// They still need the Approver role in the request's project.
    pub fn names(&self, actor: &str) -> bool {
        self.any_reviewer() || self.named_people().any(|a| a == actor)
    }
    /// Whether this rule lets `p` decide, by `ANY_REVIEWER`, actor name, or directory group membership.
    /// Callers must still enforce `p.allows_in(Action::Approve, project)` and independence.
    pub fn permits(&self, p: &Principal) -> bool {
        self.names(&p.actor) || self.groups().any(|g| p.groups.iter().any(|pg| pg == g))
    }
    pub fn valid(&self) -> bool {
        let valid_entry = |s: &String| -> bool {
            if s.is_empty() || s.len() > 2048 {
                return false;
            }
            if let Some(key) = group_of(s) {
                return group_parts(key)
                    .is_some_and(|(issuer, id)| !issuer.is_empty() && valid_group_id(&id));
            }
            true
        };
        self.required > 0
            && self.required <= 32
            && (self.any_reviewer()
                || self.has_groups()
                || usize::from(self.required) <= self.approvers.len())
            && self.approvers.len() <= 32
            && self.ttl_seconds > 0
            && self.ttl_seconds <= 86400 * 7
            && self.approvers.iter().all(valid_entry)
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
            if !(self.rule.has_groups() || self.rule.names(actor)) || !self.independent_of(actor) {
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
    /// Agrees with `may_decide`, which remains the check that counts. `project` is the request's own.
    pub fn why_not(&self, p: &Principal, project: Uuid) -> Option<WhyNot> {
        if !self.independent_of(&p.actor) {
            Some(WhyNot::OwnRequest)
        } else if self.decisions.contains_key(&p.actor) {
            Some(WhyNot::AlreadyDecided)
        } else if !p.allows_in(Action::Approve, project) || !self.rule.permits(p) {
            Some(WhyNot::NotNamed)
        } else {
            None
        }
    }
    /// Rule approver entries (including `ANY_REVIEWER` and `group:...`) whose decision could still count.
    pub fn remaining(&self) -> impl Iterator<Item = &String> {
        self.rule
            .approvers
            .iter()
            .filter(|a| self.independent_of(a) && !self.decisions.contains_key(*a))
    }
    pub fn may_decide(&self, p: &Principal, project: Uuid, now: i64) -> bool {
        self.status(now) == Status::Pending
            && p.allows_in(Action::Approve, project)
            && self.independent_of(&p.actor)
            && self.rule.permits(p)
            && !self.decisions.contains_key(&p.actor)
    }
    /// Whether this person approved it, and can still reject it because it's waiting for somebody else.
    pub fn may_change_mind(&self, p: &Principal, project: Uuid, now: i64) -> bool {
        self.status(now) == Status::Pending
            && p.allows_in(Action::Approve, project)
            && self.independent_of(&p.actor)
            && self.rule.permits(p)
            && self.decisions.get(&p.actor) == Some(&Decision::Approve)
    }
    pub fn decide(
        &mut self,
        p: &Principal,
        project: Uuid,
        decision: Decision,
        now: i64,
    ) -> Result<Status, Error> {
        if !p.allows_in(Action::Approve, project)
            || !self.independent_of(&p.actor)
            || !self.rule.permits(p)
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
    fn p(actor: &str, roles: Vec<Role>) -> Principal {
        Principal {
            org_id: Uuid::nil(),
            credential_owner: None,
            actor: actor.into(),
            roles,
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: Default::default(),
        }
    }
    fn pg(actor: &str, roles: Vec<Role>, groups: &[&str]) -> Principal {
        Principal {
            groups: groups.iter().map(|g| (*g).into()).collect(),
            ..p(actor, roles)
        }
    }
    #[test]
    fn a_policy_from_1_122_with_a_made_up_approver_works_as_before() {
        let (role, sec) = (vec![Role::Approver], "group:sec-approvers");
        for odd in ["group:", sec, "group:[\"https://idp.test\"]"] {
            let rule = Rule {
                approvers: vec!["alice".into(), odd.into()],
                required: 1,
                ttl_seconds: 60,
            };
            assert!(rule.valid() && !rule.has_groups(), "{odd}");
            assert!(rule.permits(&p("alice", role.clone())));
            // Being in a group of that name gives nobody anything.
            let member = pg("bob", role.clone(), &["sec-approvers", sec]);
            assert!(!rule.permits(&member), "{odd}");
        }
    }
    #[test]
    fn group_rules_validate_and_require_role_membership_and_independence() {
        const HERE: &str = "https://idp.test";
        let group_entry = |id: &str| super::group_entry(HERE, id);
        let sec = group_key(HERE, "sec-approvers");
        let other = group_key(HERE, "other");
        assert_eq!(sec, r#"["https://idp.test","sec-approvers"]"#);
        assert_eq!(group_entry("sec-approvers"), format!("group:{sec}"));
        assert_eq!(group_of(&group_entry("sec-approvers")), Some(&*sec));
        assert_eq!(group_of("role:approver"), None);
        assert_eq!(group_of("alice"), None);
        // Whatever is in a name, it comes back as it was.
        for name in ["CN=Reviewers,OU=Groups,DC=corp", r#"a "b" \c"#, "caf\u{e9}"] {
            let parts = group_parts(&group_key(HERE, name)).unwrap();
            assert_eq!(parts, (HERE.to_string(), name.to_string()));
        }

        let rule = |approvers: Vec<String>, required| Rule {
            approvers,
            required,
            ttl_seconds: 60,
        };
        // One group can satisfy required > 1 (up to 32).
        assert!(rule(vec![group_entry("sec-approvers")], 1).valid());
        assert!(rule(vec![group_entry("sec-approvers")], 2).valid());
        assert!(rule(vec![group_entry("sec-approvers")], 32).valid());
        assert!(!rule(vec![group_entry("sec-approvers")], 0).valid());
        assert!(!rule(vec![group_entry("sec-approvers")], 33).valid());
        // Invalid group entries are rejected.
        for bad in [
            group_entry(""),
            group_entry(" leading"),
            group_entry("trailing "),
            group_entry("bad\nline"),
            group_entry("bad\0null"),
            group_entry("hide\u{200b}me"),
            group_entry("bidi\u{202e}id"),
            group_entry(&"x".repeat(MAX_GROUP_CHARS + 1)),
            super::group_entry("", "sec-approvers"),
        ] {
            assert!(!rule(vec![bad.clone()], 1).valid(), "{bad:?}");
        }
        // Not written the one way, so they'd never equal what's kept for a person. They aren't groups, and let nobody in. The server
        // puts the first one right, and refuses the second, when somebody makes a policy.
        for odd in [
            r#"group:["https://idp.test", "sec-approvers"]"#,
            r#"group:["https://idp.test","sec-approvers","more"]"#,
        ] {
            let rule = rule(vec![odd.into()], 1);
            let member = pg("bob", vec![Role::Approver], &["sec-approvers"]);
            assert!(!rule.has_groups() && !rule.permits(&member), "{odd}");
        }
        assert!(rule(vec![group_entry(&"x".repeat(MAX_GROUP_CHARS))], 1).valid());
        assert!(rule(vec![group_entry(&"\u{e9}".repeat(MAX_GROUP_CHARS))], 1).valid());
        // Duplicate groups rejected; >32 groups rejected.
        assert!(!rule(vec![group_entry("a"), group_entry("a")], 1).valid());
        let thirty_three: Vec<String> = (0..33).map(|i| group_entry(&format!("g{i}"))).collect();
        assert!(!rule(thirty_three, 1).valid());

        let r = rule(vec![group_entry("sec-approvers")], 2);
        assert!(r.has_groups());
        assert_eq!(r.groups().collect::<Vec<_>>(), [&*sec]);
        assert!(r.named_people().next().is_none());

        let payroll = Uuid::from_u128(1);
        let finance = Uuid::from_u128(2);
        let mut approval = Approval::new(r, "req".into(), 100).unwrap();
        assert_eq!(
            approval.remaining().collect::<Vec<_>>(),
            [&group_entry("sec-approvers")]
        );

        let member_a = pg("a", vec![Role::Approver], &[&sec]);
        let member_b = pg("b", vec![Role::Approver], &[&sec, &other]);
        let outsider = pg("c", vec![Role::Approver], &[&other]);
        let submitter_in_group = pg("d", vec![Role::Submitter], &[&sec]);
        let custodian_in_group = pg("e", vec![Role::Approver, Role::KeyCustodian], &[&sec]);
        // The same name, from the organisation's other sign-in service.
        let elsewhere = group_key("https://other.test", "sec-approvers");
        let namesake = pg("g", vec![Role::Approver], &[&elsewhere]);
        let requester_in_group = pg("req", vec![Role::Approver], &[&sec]);
        let mut wrong_project = pg("f", vec![], &[&sec]);
        wrong_project
            .in_projects
            .insert(finance, vec![Role::Approver]);

        for refused in [
            &outsider,
            &namesake,
            &submitter_in_group,
            &custodian_in_group,
            &requester_in_group,
            &wrong_project,
        ] {
            assert!(!approval.may_decide(refused, payroll, 101));
            assert_eq!(
                approval.decide(refused, payroll, Decision::Approve, 101),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            approval.why_not(&requester_in_group, payroll),
            Some(WhyNot::OwnRequest)
        );
        assert_eq!(approval.why_not(&outsider, payroll), Some(WhyNot::NotNamed));
        assert_eq!(
            approval.why_not(&submitter_in_group, payroll),
            Some(WhyNot::NotNamed)
        );

        assert!(approval.may_decide(&member_a, payroll, 101));
        assert_eq!(
            approval.decide(&member_a, payroll, Decision::Approve, 101),
            Ok(Status::Pending)
        );
        assert!(approval.may_change_mind(&member_a, payroll, 102));
        // If member_a leaves the group, they can no longer change mind or decide.
        let left_a = pg("a", vec![Role::Approver], &[]);
        assert!(!approval.may_change_mind(&left_a, payroll, 102));
        assert_eq!(
            approval.decide(&member_a, payroll, Decision::Approve, 102),
            Err(Error::Duplicate)
        );
        assert_eq!(
            approval.decide(&member_b, payroll, Decision::Approve, 103),
            Ok(Status::Approved)
        );

        // Principal::groups is never serialized.
        let json = serde_json::to_string(&member_a).unwrap();
        assert!(!json.contains("groups") && !json.contains("sec-approvers"));
    }
    /// Kim approves in Payroll, and only submits in Finance. What the rule says about names still counts.
    #[test]
    fn an_approver_in_one_project_decides_nothing_in_another() {
        let (payroll, finance) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut kim = p("kim", vec![]);
        kim.in_projects.insert(payroll, vec![Role::Approver]);
        kim.in_projects.insert(finance, vec![Role::Submitter]);
        for named in [ANY_REVIEWER, "kim"] {
            let rule = Rule {
                approvers: vec![named.into()],
                required: 1,
                ttl_seconds: 120,
            };
            let asked = Approval::new(rule, "sam".into(), 100).unwrap();
            assert!(asked.may_decide(&kim, payroll, 101) && asked.why_not(&kim, payroll).is_none());
            assert!(!asked.may_decide(&kim, finance, 101));
            assert_eq!(asked.why_not(&kim, finance), Some(WhyNot::NotNamed));
            let decide = |project| {
                let mut asked = asked.clone();
                asked.decide(&kim, project, Decision::Approve, 101)
            };
            assert_eq!(decide(payroll), Ok(Status::Approved));
            assert_eq!(decide(finance), Err(Error::Forbidden));
        }
        // Never their own, wherever they have the role.
        let rule = approval().rule;
        let rule = Rule {
            approvers: vec![ANY_REVIEWER.into()],
            ..rule
        };
        let mut own = Approval::new(rule, "kim".into(), 100).unwrap();
        assert_eq!(
            own.decide(&kim, payroll, Decision::Approve, 101),
            Err(Error::Forbidden)
        );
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
        assert!(!approval.may_decide(&other, Uuid::nil(), 101));
        approval.credential_owner = Some(String::new());
        assert!(!approval.may_decide(&other, Uuid::nil(), 101));
        assert_eq!(
            approval.decide(&other, Uuid::nil(), Decision::Approve, 101),
            Err(Error::Forbidden)
        );
        approval.credential_owner = Some(owner.actor.clone());
        assert!(!approval.may_decide(&owner, Uuid::nil(), 101));
        assert_eq!(
            approval.decide(&owner, Uuid::nil(), Decision::Approve, 101),
            Err(Error::Forbidden)
        );
        assert_eq!(
            approval.decide(&other, Uuid::nil(), Decision::Approve, 101),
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
        assert!(
            !a.may_change_mind(&alice, Uuid::nil(), 101),
            "nothing to change yet"
        );
        a.decide(&alice, Uuid::nil(), Decision::Approve, 101)
            .unwrap();
        assert!(
            a.may_change_mind(&alice, Uuid::nil(), 102)
                && !a.may_change_mind(&bob, Uuid::nil(), 102)
        );
        // Approving twice still isn't two approvals, and the time still runs out.
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Approve, 102),
            Err(Error::Duplicate)
        );
        assert!(!a.may_change_mind(&alice, Uuid::nil(), 220));
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Deny, 220),
            Err(Error::Closed)
        );
        assert!(!a.may_change_mind(&p("a", vec![Role::Submitter]), Uuid::nil(), 102));
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Deny, 103),
            Ok(Status::Denied)
        );
        assert!(!a.may_change_mind(&alice, Uuid::nil(), 104));
        assert_eq!(
            a.decide(&bob, Uuid::nil(), Decision::Approve, 104),
            Err(Error::Closed)
        );
        // Once enough people have approved it, it's too late.
        let mut a = approval();
        a.decide(&alice, Uuid::nil(), Decision::Approve, 101)
            .unwrap();
        a.decide(&bob, Uuid::nil(), Decision::Approve, 101).unwrap();
        assert!(!a.may_change_mind(&alice, Uuid::nil(), 102));
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Deny, 102),
            Err(Error::Closed)
        );
    }
    #[test]
    fn at_apr_01_02_03_quorum_deny_exclusions_expiry() {
        let mut a = approval();
        let alice = p("a", vec![Role::Approver]);
        let bob = p("b", vec![Role::Approver]);
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Approve, 101),
            Ok(Status::Pending)
        );
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Approve, 101),
            Err(Error::Duplicate)
        );
        assert_eq!(
            a.decide(&bob, Uuid::nil(), Decision::Approve, 102),
            Ok(Status::Approved)
        );
        assert_eq!(a.status(220), Status::Approved);
        assert_eq!(
            a.decide(
                &p("c", vec![Role::Approver]),
                Uuid::nil(),
                Decision::Approve,
                220
            ),
            Err(Error::Closed)
        );
        let mut a = approval();
        a.decide(&alice, Uuid::nil(), Decision::Approve, 101)
            .unwrap();
        assert_eq!(
            a.decide(&bob, Uuid::nil(), Decision::Deny, 102),
            Ok(Status::Denied)
        );
        assert_eq!(
            a.decide(
                &p("c", vec![Role::Approver]),
                Uuid::nil(),
                Decision::Approve,
                103
            ),
            Err(Error::Closed)
        );
        let mut a = approval();
        a.requester = "a".into();
        assert_eq!(
            a.decide(&alice, Uuid::nil(), Decision::Approve, 101),
            Err(Error::Forbidden)
        );
        assert_eq!(
            a.decide(
                &p("b", vec![Role::Approver, Role::KeyCustodian]),
                Uuid::nil(),
                Decision::Approve,
                101
            ),
            Err(Error::Forbidden)
        );
        assert_eq!(a.status(220), Status::Expired);
        assert_eq!(
            a.decide(&bob, Uuid::nil(), Decision::Approve, 220),
            Err(Error::Closed)
        );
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
            assert!(!approval.may_decide(&refused, Uuid::nil(), 101));
            assert_eq!(
                approval.decide(&refused, Uuid::nil(), Decision::Approve, 101),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            approval.decide(&reviewer("jo"), Uuid::nil(), Decision::Approve, 101),
            Ok(Status::Pending)
        );
        assert_eq!(
            approval.decide(&reviewer("jo"), Uuid::nil(), Decision::Approve, 101),
            Err(Error::Duplicate)
        );
        assert_eq!(
            approval.decide(&reviewer("alex"), Uuid::nil(), Decision::Approve, 101),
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
            .decide(&approver("b"), Uuid::nil(), Decision::Approve, 101)
            .unwrap();
        for (who, expected) in [
            (approver("a"), Some(WhyNot::OwnRequest)),
            (approver("b"), Some(WhyNot::AlreadyDecided)),
            (approver("c"), None),
            (approver("d"), Some(WhyNot::NotNamed)),
            (p("c", vec![Role::Submitter]), Some(WhyNot::NotNamed)),
        ] {
            assert_eq!(approval.why_not(&who, Uuid::nil()), expected);
            assert_eq!(
                approval.may_decide(&who, Uuid::nil(), 101),
                expected.is_none()
            );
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
                    let may = a.may_decide(&who, Uuid::nil(), now);
                    assert_eq!(
                        may,
                        last == Status::Pending && a.why_not(&who, Uuid::nil()).is_none()
                    );
                    match a.decide(&who, Uuid::nil(), Decision::Approve, now) {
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
            assert!(!exp.may_decide(&p("r1", vec![Role::Approver]), Uuid::nil(), 1120));
            assert_eq!(
                exp.decide(
                    &p("r1", vec![Role::Approver]),
                    Uuid::nil(),
                    Decision::Approve,
                    1120
                ),
                Err(Error::Closed)
            );

            // A single valid denial immediately closes the approval as Denied.
            let mut denied = Approval::new(rule, "sub".into(), 1000).unwrap();
            if required > 1 {
                assert_eq!(
                    denied.decide(
                        &p("r1", vec![Role::Approver]),
                        Uuid::nil(),
                        Decision::Approve,
                        1001
                    ),
                    Ok(Status::Pending)
                );
            }
            assert_eq!(
                denied.decide(
                    &p("r2", vec![Role::Approver]),
                    Uuid::nil(),
                    Decision::Deny,
                    1002
                ),
                Ok(Status::Denied)
            );
            assert_eq!(denied.status(1003), Status::Denied);
            assert_eq!(
                denied.decide(
                    &p("r3", vec![Role::Approver]),
                    Uuid::nil(),
                    Decision::Approve,
                    1003
                ),
                Err(Error::Closed)
            );
        }
    }
}

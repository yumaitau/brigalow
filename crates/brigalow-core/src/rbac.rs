//! Pure authorisation rules. Custodian separation applies even to combined roles.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    OrgAdmin,
    KeyCustodian,
    ProjectAdmin,
    Approver,
    Submitter,
    Auditor,
}
impl Role {
    pub const EVERY: [Self; 6] = [
        Self::OrgAdmin,
        Self::ProjectAdmin,
        Self::Approver,
        Self::Submitter,
        Self::Auditor,
        Self::KeyCustodian,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OrgAdmin => "org_admin",
            Self::KeyCustodian => "key_custodian",
            Self::ProjectAdmin => "project_admin",
            Self::Approver => "approver",
            Self::Submitter => "submitter",
            Self::Auditor => "auditor",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        Self::EVERY.into_iter().find(|r| r.as_str() == value)
    }
    /// Roles an administrator can give inside Brigalow. Custodians come only from the identity
    /// provider, so nobody who runs the site can also reach the keys by themselves.
    pub fn can_be_given(self) -> bool {
        self != Self::KeyCustodian
    }
    /// Roles somebody can have in one project only. An administrator gives out the roles, and a custodian has to see everything
    /// that a key signed, so neither fits in one project.
    pub fn fits_a_project(self) -> bool {
        matches!(
            self,
            Self::Submitter | Self::Approver | Self::Auditor | Self::ProjectAdmin
        )
    }
    /// Whether it lets somebody see files that other people sent.
    fn sees_files(self) -> bool {
        matches!(
            self,
            Self::OrgAdmin | Self::ProjectAdmin | Self::Approver | Self::Auditor
        )
    }
    fn lets(self, action: Action, human: bool) -> bool {
        match action {
            Action::Read => true,
            Action::ManageIdentity => human && self == Self::OrgAdmin,
            Action::ManageProject => human && matches!(self, Self::OrgAdmin | Self::ProjectAdmin),
            Action::ManageKey => human && self == Self::KeyCustodian,
            Action::Submit => self == Self::Submitter,
            Action::Approve => human && self == Self::Approver,
            Action::Audit => human && matches!(self, Self::OrgAdmin | Self::Auditor),
        }
    }
}
/// Which files, folders and requests somebody can reach. The database keeps to it, whatever a page forgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    Everything,
    /// What's in these projects, and whatever this person sent.
    Only {
        projects: Vec<Uuid>,
        person: String,
        /// And every request that isn't about an uploaded file, wherever it is. Those are for anybody with a role for the whole
        /// organisation. Files never are.
        requests: bool,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Read,
    ManageProject,
    ManageIdentity,
    ManageKey,
    Submit,
    Approve,
    Audit,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project: Uuid,
    pub policy: Uuid,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub org_id: Uuid,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_owner: Option<String>,
    pub roles: Vec<Role>,
    pub scope: Option<Scope>,
    pub human: bool,
    #[serde(default)]
    pub claims: BTreeMap<String, String>,
    /// Roles in single projects, besides the ones in `roles`, which are for the whole organisation. They're read from the
    /// database for each request, and never kept with a session or a file, or sent to anyone: older versions and `brig` refuse
    /// a field they don't know.
    #[serde(skip)]
    pub in_projects: BTreeMap<Uuid, Vec<Role>>,
    /// The keys of their directory groups that a policy names, read from the database for each request and never kept with a session or
    /// a file, or sent to anyone: older versions and `brig` refuse a field they don't know.
    #[serde(skip)]
    pub groups: Vec<String>,
}
impl Principal {
    /// Whether they may do this in the whole organisation. Somebody who only has roles in projects never may.
    pub fn allows(&self, action: Action) -> bool {
        !self.kept_apart(action) && self.roles.iter().any(|r| r.lets(action, self.human))
    }
    /// Whether they may do this in one project, with a role there or one for the whole organisation.
    pub fn allows_in(&self, action: Action, project: Uuid) -> bool {
        !self.kept_apart(action)
            && (self.allows(action)
                || self
                    .roles_in(project)
                    .iter()
                    .any(|r| r.lets(action, self.human)))
    }
    /// Whether there's anywhere they may do this. It's for showing a page or a menu, and never decides about one thing.
    pub fn allows_somewhere(&self, action: Action) -> bool {
        self.allows(action) || self.in_projects.keys().any(|p| self.allows_in(action, *p))
    }
    /// Custodians never submit or approve, whatever else they have and wherever they have it.
    fn kept_apart(&self, action: Action) -> bool {
        self.roles.contains(&Role::KeyCustodian)
            && matches!(action, Action::Submit | Action::Approve)
    }
    /// The roles they have only in this project. Anything that isn't a role for one project doesn't count.
    pub fn roles_in(&self, project: Uuid) -> Vec<Role> {
        let roles = self.in_projects.get(&project).into_iter().flatten();
        roles.copied().filter(|r| r.fits_a_project()).collect()
    }
    /// Whether they may come in at all.
    pub fn has_a_role(&self) -> bool {
        !self.roles.is_empty()
            || self
                .in_projects
                .keys()
                .any(|p| !self.roles_in(*p).is_empty())
    }
    /// Somebody in a team: all their roles are in projects, and none is for the whole organisation.
    pub fn only_in_projects(&self) -> bool {
        self.roles.is_empty() && self.has_a_role()
    }
    /// Whether they see every file in the organisation, whoever sent it.
    pub fn sees_all(&self) -> bool {
        self.human && self.roles.iter().any(|r| r.sees_files())
    }
    /// Whether they see every file in this project.
    pub fn sees_all_in(&self, project: Uuid) -> bool {
        self.sees_all() || (self.human && self.roles_in(project).iter().any(|r| r.sees_files()))
    }
    /// Whether there's a project in which they see what other people sent.
    pub fn sees_others(&self) -> bool {
        self.sees_all() || self.in_projects.keys().any(|p| self.sees_all_in(*p))
    }
    /// How far the database lets them reach. A build or a token has its one project. Without any role in a project, it's the
    /// whole organisation, as it always was: then the program says what they see of it.
    pub fn reach(&self) -> Reach {
        let person = self.actor.clone();
        if let Some(scope) = &self.scope {
            return Reach::Only {
                projects: vec![scope.project],
                person,
                requests: false,
            };
        }
        if self.sees_all() || (!self.roles.is_empty() && self.in_projects.is_empty()) {
            return Reach::Everything;
        }
        let projects = self.in_projects.keys().copied();
        let projects = projects.filter(|p| self.sees_all_in(*p)).collect();
        // Another role never takes anything away, so this is the sum of what each of theirs gives.
        let requests = self.allows(Action::Read);
        Reach::Only {
            projects,
            person,
            requests,
        }
    }
    /// Whether the database leaves something out for them.
    pub fn is_limited(&self) -> bool {
        self.reach() != Reach::Everything
    }
    /// How a file or a request remembers who sent it. Whether they might send it is asked again before it's signed, also by a
    /// server that doesn't know about roles in projects. So for those, it says that they were a submitter, and nothing more.
    pub fn as_sender(&self, project: Uuid) -> Self {
        let mut sender = self.clone();
        if !sender.allows(Action::Submit) && sender.allows_in(Action::Submit, project) {
            sender.roles.push(Role::Submitter);
        }
        sender.in_projects.clear();
        sender.groups.clear();
        sender
    }
    pub fn permits_scope(&self, project: Uuid, policy: Option<Uuid>) -> bool {
        self.scope
            .as_ref()
            .is_none_or(|s| s.project == project && policy.is_none_or(|p| s.policy == p))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_names_match_their_stored_form() {
        for role in Role::EVERY {
            assert_eq!(serde_json::to_value(role).unwrap(), role.as_str());
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        assert!(!Role::KeyCustodian.can_be_given());
    }
    fn person(roles: &[Role], in_projects: &[(u128, &[Role])]) -> Principal {
        let each = in_projects.iter();
        Principal {
            org_id: Uuid::nil(),
            credential_owner: None,
            actor: "kim".into(),
            roles: roles.to_vec(),
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: each
                .map(|(p, roles)| (Uuid::from_u128(*p), roles.to_vec()))
                .collect(),
            groups: Default::default(),
        }
    }
    #[test]
    fn a_role_in_a_project_counts_there_and_nowhere_else() {
        let (payroll, finance) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let kim = person(&[], &[(1, &[Role::Approver]), (2, &[Role::Submitter])]);
        assert!(
            kim.allows_in(Action::Approve, payroll) && !kim.allows_in(Action::Approve, finance)
        );
        assert!(kim.allows_in(Action::Submit, finance) && !kim.allows_in(Action::Submit, payroll));
        assert!(!kim.allows_in(Action::Read, Uuid::from_u128(3)));
        // Never for the whole organisation, so a check that nobody changed refuses them.
        for action in [Action::Read, Action::Approve, Action::Submit, Action::Audit] {
            assert!(!kim.allows(action), "{action:?}");
        }
        assert!(kim.allows_somewhere(Action::Approve) && !kim.allows_somewhere(Action::Audit));
        assert!(kim.sees_all_in(payroll) && !kim.sees_all_in(finance) && !kim.sees_all());
        assert!(kim.only_in_projects() && kim.has_a_role() && kim.sees_others());
        // Roles that decide about everybody don't fit in a project, whatever the database says.
        let odd = person(&[], &[(1, &[Role::OrgAdmin, Role::KeyCustodian])]);
        assert!(!odd.has_a_role() && !odd.sees_all_in(payroll));
        assert!(!odd.allows_in(Action::ManageIdentity, payroll));
        assert!(!odd.allows_in(Action::ManageKey, payroll));
        // A custodian stays away from submitting and approving there too.
        let custodian = person(
            &[Role::KeyCustodian],
            &[(1, &[Role::Approver, Role::Submitter])],
        );
        assert!(!custodian.allows_in(Action::Approve, payroll));
        assert!(!custodian.allows_in(Action::Submit, payroll));
        assert!(!custodian.allows_somewhere(Action::Approve));
    }
    #[test]
    fn the_database_lets_somebody_reach_what_their_roles_say() {
        let sum = |projects: &[u128], requests: bool| Reach::Only {
            projects: projects.iter().map(|p| Uuid::from_u128(*p)).collect(),
            person: "kim".into(),
            requests,
        };
        let only = |projects: &[u128]| sum(projects, false);
        // Nothing changes for anybody without a role in a project.
        for role in Role::EVERY {
            assert_eq!(person(&[role], &[]).reach(), Reach::Everything);
        }
        assert_eq!(person(&[], &[]).reach(), only(&[]));
        let team = person(&[], &[(1, &[Role::Auditor]), (2, &[Role::Submitter])]);
        assert_eq!(team.reach(), only(&[1]));
        // The wider of two roles counts.
        let both = person(&[Role::Approver], &[(1, &[Role::Submitter])]);
        assert_eq!(both.reach(), Reach::Everything);
        // Neither of these sees other people's files everywhere, and both see every request without one.
        for wide in [Role::Submitter, Role::KeyCustodian] {
            let some = person(&[wide], &[(1, &[Role::Auditor])]);
            assert_eq!(some.reach(), sum(&[1], true));
        }
        let mut token = person(&[Role::Submitter], &[]);
        token.human = false;
        token.scope = Some(Scope {
            project: Uuid::from_u128(4),
            policy: Uuid::from_u128(5),
        });
        assert_eq!(token.reach(), only(&[4]));
    }
    #[test]
    fn what_is_kept_about_a_sender_can_be_read_by_an_older_version() {
        let payroll = Uuid::from_u128(1);
        let mut kim = person(&[], &[(1, &[Role::Submitter, Role::Approver])]);
        kim.groups = vec!["payroll-approvers".into()];
        let kept = kim.as_sender(payroll);
        assert_eq!(kept.roles, [Role::Submitter]);
        assert!(
            kept.in_projects.is_empty() && kept.groups.is_empty() && kept.allows(Action::Submit)
        );
        let text = serde_json::to_string(&kim).unwrap();
        assert!(
            !text.contains("in_projects")
                && !text.contains("groups")
                && !text.contains("payroll-approvers")
                && !text.contains("approver"),
            "{text}"
        );
        let decoded = serde_json::from_str::<Principal>(&text).unwrap();
        assert!(decoded.in_projects.is_empty() && decoded.groups.is_empty());
        // Somebody who can't submit there doesn't get to by being written down.
        assert!(kim.as_sender(Uuid::from_u128(2)).roles.is_empty());
        let staff = person(&[Role::Submitter, Role::Auditor], &[]);
        assert_eq!(staff.as_sender(payroll).roles, staff.roles);
    }
    #[test]
    fn least_privilege_and_custodian_separation() {
        let mut p = Principal {
            org_id: Uuid::nil(),
            credential_owner: None,
            actor: "test".into(),
            roles: vec![Role::OrgAdmin],
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: Default::default(),
        };
        assert!(p.allows(Action::ManageIdentity));
        assert!(!p.allows(Action::Submit));
        assert!(!p.allows(Action::Approve));
        p.roles = vec![Role::Submitter, Role::Approver, Role::KeyCustodian];
        assert!(!p.allows(Action::Submit));
        assert!(!p.allows(Action::Approve));
        assert!(p.allows(Action::ManageKey));
        p.human = false;
        assert!(!p.allows(Action::ManageKey));
        p.roles.clear();
        assert!(!p.allows(Action::Read));
    }

    #[test]
    fn custodian_separation_and_human_only_actions_hold_across_all_role_subsets() {
        let actions = [
            Action::Read,
            Action::ManageProject,
            Action::ManageIdentity,
            Action::ManageKey,
            Action::Submit,
            Action::Approve,
            Action::Audit,
        ];
        // Exhaustively check all 2^6 role subsets × human={false, true}.
        for mask in 0u8..(1 << Role::EVERY.len()) {
            let roles: Vec<Role> = Role::EVERY
                .into_iter()
                .enumerate()
                .filter(|(i, _)| (mask & (1 << i)) != 0)
                .map(|(_, r)| r)
                .collect();
            let has_custodian = roles.contains(&Role::KeyCustodian);
            for human in [false, true] {
                let p = Principal {
                    org_id: Uuid::nil(),
                    credential_owner: None,
                    actor: "test".into(),
                    roles: roles.clone(),
                    scope: None,
                    human,
                    claims: Default::default(),
                    in_projects: Default::default(),
                    groups: Default::default(),
                };
                if roles.is_empty() {
                    for action in actions {
                        assert!(!p.allows(action));
                    }
                }
                if has_custodian {
                    assert!(!p.allows(Action::Submit));
                    assert!(!p.allows(Action::Approve));
                }
                if !human {
                    for action in [
                        Action::ManageProject,
                        Action::ManageIdentity,
                        Action::ManageKey,
                        Action::Approve,
                        Action::Audit,
                    ] {
                        assert!(!p.allows(action));
                    }
                }
            }
        }
    }
}

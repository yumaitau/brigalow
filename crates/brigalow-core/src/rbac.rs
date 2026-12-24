//! Pure authorisation rules. Custodian separation applies even to combined roles.
use serde::{Deserialize, Serialize};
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
    pub claims: std::collections::BTreeMap<String, String>,
}
impl Principal {
    pub fn allows(&self, action: Action) -> bool {
        if self.roles.contains(&Role::KeyCustodian)
            && matches!(action, Action::Submit | Action::Approve)
        {
            return false;
        }
        self.roles.iter().any(|role| match action {
            Action::Read => true,
            Action::ManageIdentity => self.human && *role == Role::OrgAdmin,
            Action::ManageProject => {
                self.human && matches!(role, Role::OrgAdmin | Role::ProjectAdmin)
            }
            Action::ManageKey => self.human && *role == Role::KeyCustodian,
            Action::Submit => *role == Role::Submitter,
            Action::Approve => self.human && *role == Role::Approver,
            Action::Audit => self.human && matches!(role, Role::OrgAdmin | Role::Auditor),
        })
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

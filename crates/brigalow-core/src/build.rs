//! Which build sent a file, from what its build system signed. Nothing that a sender can type ever gets in here.
use crate::rbac::Principal;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    GitHub,
    GitLab,
    AzureDevOps,
    Other,
}
/// Verified claims required to sign a build record (DSSE provenance).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub issuer: String,
    pub subject: String,
    pub repository: String,
    pub commit: String,
    pub workflow: String,
    pub reference: Option<String>,
}
/// What the build system said about the build. Anything missing, it didn't say, or Brigalow didn't keep at the time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Build {
    /// Its name, or its address if it's one that Brigalow doesn't know.
    pub system: String,
    #[serde(skip)]
    pub kind: System,
    #[serde(skip)]
    pub issuer: String,
    pub repository: Option<String>,
    #[serde(rename = "ref")]
    pub reference: Option<String>,
    /// `branch` or `tag`. Missing for anything else, such as a pull request.
    pub ref_type: Option<&'static str>,
    pub ref_protected: Option<bool>,
    pub commit: Option<String>,
    pub environment: Option<String>,
    /// What its author called it. In Azure DevOps, that's the pipeline.
    pub workflow: Option<String>,
    pub workflow_file: Option<String>,
    /// Azure DevOps' own number for the pipeline, because two can have one name.
    pub pipeline: Option<String>,
    pub run: Option<String>,
}
impl Build {
    /// `None` for a person, and for an API token, which says nothing about where a file came from.
    pub fn of(sender: &Principal) -> Option<Self> {
        if sender.human || sender.credential_owner.is_some() {
            return None;
        }
        let (issuer, _) = serde_json::from_str::<(String, String)>(&sender.actor).ok()?;
        let claim = |names: &[&str]| {
            let mut found = names.iter().filter_map(|n| sender.claims.get(*n));
            found.find(|v| !v.trim().is_empty()).cloned()
        };
        let subject = claim(&["sub"]).unwrap_or_default();
        let (kind, system) = if issuer.starts_with("https://token.actions.") {
            (System::GitHub, "GitHub")
        } else if issuer.starts_with("https://vstoken.dev.azure.com/") {
            (System::AzureDevOps, "Azure DevOps")
        } else if subject.starts_with("project_path:") {
            (System::GitLab, "GitLab")
        } else {
            (System::Other, issuer.as_str())
        };
        let system = system.to_string();
        let (repository, reference, commit, run): (&[_], &[_], &[_], &[_]) = match kind {
            System::AzureDevOps => (&["rpo_uri"], &["rpo_ref"], &["rpo_ver"], &["run_id"]),
            System::GitLab => (&["project_path"], &["ref"], &["sha"], &["pipeline_id"]),
            _ => (&["repository"], &["ref"], &["sha"], &["run_id"]),
        };
        let reference = claim(reference);
        // GitLab says which it is. The others put it in the name, and a GitLab branch can be called `refs/tags/x`.
        let ref_type = match (kind, &reference) {
            (_, None) => None,
            (System::GitLab, _) => match claim(&["ref_type"]).as_deref() {
                Some("branch") => Some("branch"),
                Some("tag") => Some("tag"),
                _ => None,
            },
            (_, Some(r)) if r.starts_with("refs/heads/") => Some("branch"),
            (_, Some(r)) if r.starts_with("refs/tags/") => Some("tag"),
            _ => None,
        };
        let (workflow, workflow_file) = match kind {
            System::AzureDevOps => (pipeline_name(&subject), None),
            System::GitLab => (None, claim(&["ci_config_ref_uri"])),
            _ => (claim(&["workflow"]), claim(&["job_workflow_ref"])),
        };
        Some(Self {
            repository: claim(repository).map(|r| without_user(&r)),
            ref_type,
            ref_protected: claim(&["ref_protected"]).and_then(|p| p.parse().ok()),
            reference,
            commit: claim(commit),
            environment: claim(&["environment"]),
            workflow,
            workflow_file,
            pipeline: claim(&["def_id"]).filter(|_| kind == System::AzureDevOps),
            run: claim(run),
            system,
            kind,
            issuer,
        })
    }
    /// The branch or tag without `refs/heads/` or `refs/tags/`.
    pub fn branch(&self) -> Option<&str> {
        let name = self.reference.as_deref()?;
        let start = match (self.kind, self.ref_type) {
            (System::GitLab, _) | (_, None) => "",
            (_, Some("tag")) => "refs/tags/",
            _ => "refs/heads/",
        };
        Some(name.strip_prefix(start).unwrap_or(name))
    }
    /// Whether anything says which build it was.
    pub fn known(&self) -> bool {
        [&self.repository, &self.reference, &self.commit, &self.run]
            .iter()
            .any(|fact| fact.is_some())
    }
    /// Verified claims required to sign a build record, or `None` if any required claim is missing.
    pub fn provenance(&self, sender: &Principal) -> Option<Provenance> {
        let claim = |name: &str| {
            sender
                .claims
                .get(name)
                .filter(|v| !v.trim().is_empty())
                .cloned()
        };
        let issuer = claim("iss").filter(|i| i == &self.issuer)?;
        Some(Provenance {
            issuer,
            subject: claim("sub")?,
            repository: self.repository.clone()?,
            commit: self.commit.clone()?,
            workflow: self
                .workflow
                .clone()
                .or_else(|| self.workflow_file.clone())?,
            reference: self.reference.clone(),
        })
    }
}
/// The last part of `p://organisation/project/pipeline`, which can have a `/` in it.
fn pipeline_name(subject: &str) -> Option<String> {
    let name = subject.strip_prefix("p://")?.splitn(3, '/').nth(2)?;
    (!name.is_empty()).then(|| name.into())
}
/// Azure DevOps puts the organisation before the address, where a browser expects somebody's name and password.
fn without_user(address: &str) -> String {
    let Some((scheme, rest)) = address.split_once("://") else {
        return address.into();
    };
    let (host, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    format!("{scheme}://{host}{path}")
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::Role;
    use uuid::Uuid;

    fn sender(issuer: &str, claims: &[(&str, &str)]) -> Principal {
        Principal {
            org_id: Uuid::nil(),
            credential_owner: None,
            actor: serde_json::to_string(&(issuer, "somebody")).unwrap(),
            roles: vec![Role::Submitter],
            scope: None,
            human: false,
            claims: claims
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            in_projects: Default::default(),
            groups: Default::default(),
        }
    }
    const GITHUB: &str = "https://token.actions.githubusercontent.com";
    const AZURE: &str = "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6";
    #[test]
    fn at_id_11_only_a_build_system_can_say_where_a_file_came_from() {
        let claims = [("repository", "acme/app"), ("sha", "abc")];
        let build = sender(GITHUB, &claims);
        assert!(Build::of(&build).unwrap().known());
        // A sign-in service can send a person's identity with the same names in it.
        let person = Principal {
            human: true,
            ..build.clone()
        };
        assert_eq!(Build::of(&person), None);
        let token = Principal {
            credential_owner: Some("kim".into()),
            ..build.clone()
        };
        assert_eq!(Build::of(&token), None);
        let old_token = Principal {
            actor: format!("api:{}", Uuid::nil()),
            ..build
        };
        assert_eq!(Build::of(&old_token), None);
        // It was a build, and nothing was kept about which one.
        let unknown = Build::of(&sender(GITHUB, &[("sha", " ")])).unwrap();
        assert!(!unknown.known() && unknown.commit.is_none());
    }
    #[test]
    fn each_build_system_has_its_own_names_for_the_same_facts() {
        let github = Build::of(&sender(
            GITHUB,
            &[
                ("repository", "acme/app"),
                ("ref", "refs/tags/v1"),
                ("ref_type", "tag"),
                ("ref_protected", "false"),
                ("sha", "abc"),
                ("workflow", "Release"),
                (
                    "job_workflow_ref",
                    "acme/app/.github/workflows/r.yml@refs/tags/v1",
                ),
                ("run_id", "7"),
            ],
        ))
        .unwrap();
        assert_eq!(
            (github.system.as_str(), github.branch(), github.ref_type),
            ("GitHub", Some("v1"), Some("tag"))
        );
        assert_eq!(
            (github.ref_protected, github.environment),
            (Some(false), None)
        );
        let gitlab = Build::of(&sender(
            "https://gitlab.example",
            &[
                ("sub", "project_path:acme/app:ref_type:branch:ref:main"),
                ("project_path", "acme/app"),
                ("repository", "acme/app"),
                // A branch really can have this name.
                ("ref", "refs/tags/v1"),
                ("ref_type", "branch"),
                ("sha", "abc"),
                ("environment", "production"),
                (
                    "ci_config_ref_uri",
                    "gitlab.example/acme/app//.gitlab-ci.yml@x",
                ),
                ("pipeline_id", "77"),
            ],
        ))
        .unwrap();
        assert_eq!(
            (gitlab.system.as_str(), gitlab.branch(), gitlab.ref_type),
            ("GitLab", Some("refs/tags/v1"), Some("branch"))
        );
        assert_eq!(gitlab.run.as_deref(), Some("77"));
        assert!(gitlab.workflow_file.is_some() && gitlab.workflow.is_none());
        let azure = Build::of(&sender(
            AZURE,
            &[
                ("sub", "p://example/Internal tools/Sign / scripts"),
                (
                    "rpo_uri",
                    "https://example@dev.azure.com/example/Internal%20tools/_git/scripts",
                ),
                ("rpo_ref", "refs/heads/release/2"),
                ("rpo_ver", "abc"),
                ("def_id", "12"),
                ("run_id", "77"),
            ],
        ))
        .unwrap();
        assert_eq!(
            azure.repository.as_deref(),
            Some("https://dev.azure.com/example/Internal%20tools/_git/scripts")
        );
        assert_eq!(azure.workflow.as_deref(), Some("Sign / scripts"));
        assert_eq!(
            (
                azure.branch(),
                azure.pipeline.as_deref(),
                &azure.environment
            ),
            (Some("release/2"), Some("12"), &None)
        );
        // Neither a branch nor a tag.
        let pull = Build::of(&sender(GITHUB, &[("ref", "refs/pull/5/merge")])).unwrap();
        assert_eq!(
            (pull.branch(), pull.ref_type),
            (Some("refs/pull/5/merge"), None)
        );
        let other = Build::of(&sender("https://ci.example", &[("repository", "a/b")])).unwrap();
        assert_eq!(other.system, "https://ci.example");
    }
    #[test]
    fn provenance_extracts_verified_claims_across_ci_systems() {
        let gh = sender(
            GITHUB,
            &[
                ("iss", GITHUB),
                ("sub", "repo:acme/app:ref:refs/heads/main"),
                ("repository", "acme/app"),
                ("ref", "refs/heads/main"),
                ("sha", "abc"),
                ("workflow", "Sign"),
            ],
        );
        let p = Build::of(&gh).unwrap().provenance(&gh).unwrap();
        assert_eq!(p.issuer, GITHUB);
        assert_eq!(p.subject, "repo:acme/app:ref:refs/heads/main");
        assert_eq!(p.repository, "acme/app");
        assert_eq!(p.commit, "abc");
        assert_eq!(p.workflow, "Sign");
        assert_eq!(p.reference.as_deref(), Some("refs/heads/main"));

        let gl = sender(
            "https://gitlab.example",
            &[
                ("iss", "https://gitlab.example"),
                ("sub", "project_path:acme/app:ref_type:branch:ref:main"),
                ("project_path", "acme/app"),
                ("ref", "main"),
                ("ref_type", "branch"),
                ("sha", "def"),
                (
                    "ci_config_ref_uri",
                    "gitlab.example/acme/app//.gitlab-ci.yml@refs/heads/main",
                ),
            ],
        );
        let p = Build::of(&gl).unwrap().provenance(&gl).unwrap();
        assert_eq!(p.repository, "acme/app");
        assert_eq!(p.commit, "def");
        assert_eq!(
            p.workflow,
            "gitlab.example/acme/app//.gitlab-ci.yml@refs/heads/main"
        );

        let ado = sender(
            AZURE,
            &[
                ("iss", AZURE),
                ("sub", "p://example/Internal tools/Sign scripts"),
                (
                    "rpo_uri",
                    "https://example@dev.azure.com/example/Internal%20tools/_git/scripts",
                ),
                ("rpo_ref", "refs/heads/main"),
                ("rpo_ver", "123"),
            ],
        );
        let p = Build::of(&ado).unwrap().provenance(&ado).unwrap();
        assert_eq!(
            p.repository,
            "https://dev.azure.com/example/Internal%20tools/_git/scripts"
        );
        assert_eq!(p.commit, "123");
        assert_eq!(p.workflow, "Sign scripts");
        assert_eq!(p.reference.as_deref(), Some("refs/heads/main"));

        // Missing any required claim fails closed.
        for missing in ["iss", "sub", "repository", "sha", "workflow"] {
            let mut incomplete = gh.clone();
            incomplete.claims.remove(missing);
            assert!(
                Build::of(&incomplete)
                    .unwrap()
                    .provenance(&incomplete)
                    .is_none(),
                "missing {missing} should fail"
            );
        }
    }

    #[test]
    fn an_address_loses_only_who_it_is_for() {
        for (address, shown) in [
            ("https://a:b@host/x@y", "https://host/x@y"),
            ("https://host/x", "https://host/x"),
            ("https://a@host", "https://host"),
            ("acme/app", "acme/app"),
        ] {
            assert_eq!(without_user(address), shown);
        }
    }
}

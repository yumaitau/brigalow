//! Which build sent a file, for the people who decide on it and look into it later. `brigalow_core::build` says what counts.
use crate::{intake::visible_line, web::Result};
use brigalow_core::{
    build::{Build, System},
    rbac::Principal,
};
use brigalow_store::Tenant;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

const UNKNOWN: &str = "Not known";
pub(crate) struct Fact {
    pub label: &'static str,
    /// `None` if nobody said.
    pub value: Option<String>,
    /// A few words after it, such as whether the branch is protected.
    pub more: String,
    pub link: Option<String>,
}
pub(crate) struct Shown {
    pub system: String,
    /// None if nothing says which build it was.
    pub facts: Vec<Fact>,
    pub brief: String,
    /// How many files its folder has, if they all came from this build.
    pub folder: Option<i64>,
}
impl Shown {
    pub(crate) fn of(sender: &Principal) -> Option<Self> {
        let build = Build::of(sender)?;
        Some(Self {
            system: visible_line(&build.system),
            facts: match build.known() {
                true => facts(&build, sender),
                false => vec![],
            },
            brief: brief(&build),
            folder: None,
        })
    }
    /// Whether anything is missing.
    pub(crate) fn gaps(&self) -> bool {
        self.facts.iter().any(|f| f.value.is_none())
    }
}
fn facts(build: &Build, sender: &Principal) -> Vec<Fact> {
    let fact = |label, value: Option<&str>| Fact {
        label,
        value: value.map(visible_line),
        more: String::new(),
        link: None,
    };
    let protected = match build.ref_protected {
        Some(true) => Some("protected"),
        Some(false) => Some("not protected"),
        None => None,
    };
    let about: Vec<&str> = build.ref_type.into_iter().chain(protected).collect();
    let mut facts = vec![
        fact("Repository", build.repository.as_deref()),
        Fact {
            more: about.join(", "),
            ..fact("Branch or tag", build.branch())
        },
        Fact {
            link: commit_link(build, sender),
            ..fact("Commit", build.commit.as_deref())
        },
        fact("Environment", build.environment.as_deref()),
    ];
    if build.kind == System::AzureDevOps {
        facts.push(Fact {
            more: build
                .pipeline
                .iter()
                .map(|n| format!("number {}", visible_line(n)))
                .collect(),
            ..fact("Pipeline", build.workflow.as_deref())
        });
    } else if build.workflow.is_some() || build.workflow_file.is_none() {
        facts.push(fact("Workflow", build.workflow.as_deref()));
    }
    if let Some(file) = &build.workflow_file {
        facts.push(fact("Workflow file", Some(file)));
    }
    facts.push(fact("Run number", build.run.as_deref()));
    facts
}
/// Enough to recognise a build by, in one line. Whoever reads it already sees the repository's or pipeline's name.
fn brief(build: &Build) -> String {
    let branch = build.branch().map(|b| match build.ref_type {
        Some("tag") => format!("tag {b}"),
        _ => b.into(),
    });
    let commit = match &build.commit {
        Some(c) => format!("commit {}", c.chars().take(12).collect::<String>()),
        None => "commit not known".into(),
    };
    let run = build.run.as_ref().map(|r| format!("run {r}"));
    let parts: Vec<String> = branch.into_iter().chain([commit]).chain(run).collect();
    visible_line(&parts.join(", "))
}
/// The same, for a list.
pub(crate) fn in_brief(sender: &Principal) -> Option<String> {
    Build::of(sender).map(|b| brief(&b))
}
/// The commit's page on the build system. Only from what the build system signed, only on the build system's own site, and not
/// at all if any part looks odd.
fn commit_link(build: &Build, sender: &Principal) -> Option<String> {
    let commit = build.commit.as_deref()?;
    let hex = |c: char| matches!(c, '0'..='9' | 'a'..='f');
    if !matches!(commit.len(), 40 | 64) || !commit.chars().all(hex) {
        return None;
    }
    let repository = build.repository.as_deref()?;
    let plain = |part: &&str| {
        let fine = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        !matches!(*part, "" | "." | "..") && part.chars().all(fine)
    };
    let parts: Vec<&str> = repository.split('/').collect();
    let (site, path): (Url, Vec<&str>) = match build.kind {
        System::GitHub => {
            // A company's own GitHub has another address, and nothing in the identity says what it is.
            let rest = build
                .issuer
                .strip_prefix("https://token.actions.githubusercontent.com")?;
            if !(rest.is_empty() || rest.starts_with('/'))
                || parts.len() != 2
                || !parts.iter().all(plain)
            {
                return None;
            }
            (Url::parse("https://github.com").ok()?, parts)
        }
        // Whoever runs Brigalow gave this address, and GitLab's identities always have its own.
        System::GitLab if parts.len() >= 2 && parts.iter().all(plain) => (
            Url::parse(&build.issuer).ok()?,
            parts.into_iter().chain(["-"]).collect(),
        ),
        System::AzureDevOps => {
            let site = Url::parse(repository).ok()?;
            let organisation = sender.claims.get("sub")?.strip_prefix("p://")?;
            let organisation = organisation.split('/').next()?;
            let path: Vec<&str> = site.path_segments()?.collect();
            let of_git = path.iter().position(|p| *p == "_git");
            if site.host_str() != Some("dev.azure.com")
                || !path[0].eq_ignore_ascii_case(organisation)
                || !matches!(of_git, Some(1 | 2))
                || path.len() != of_git? + 2
                || path.contains(&"")
            {
                return None;
            }
            (site, vec![])
        }
        System::GitLab | System::Other => return None,
    };
    let odd = site.scheme() != "https"
        || !site.username().is_empty()
        || site.password().is_some()
        || site.query().is_some()
        || site.fragment().is_some();
    if odd {
        return None;
    }
    let mut link = site;
    link.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .extend(path)
        .extend(["commit", commit]);
    Some(link.into())
}
/// For programs. `null` unless a build system vouches for it, so free text can't be mistaken for it.
pub(crate) fn answer(sender: &Principal) -> Value {
    let Some(build) = Build::of(sender) else {
        return Value::Null;
    };
    let mut answer = serde_json::json!(build);
    answer["commit_url"] = commit_link(&build, sender).into();
    answer
}
pub(crate) const HEADINGS: &str = "\"Build system\",\"Repository\",\"Branch or tag\",\"Commit\",\"Environment\",\"Workflow or pipeline\",\"Run number\"";
/// The same facts for a spreadsheet, under `HEADINGS`. All empty for a person and an API token.
pub(crate) fn cells(sender: &Principal) -> [String; 7] {
    let Some(build) = Build::of(sender) else {
        return Default::default();
    };
    let or_not = |value: Option<&str>| visible_line(value.unwrap_or(UNKNOWN));
    let branch = build.branch().map(|b| match build.ref_type {
        Some(kind) => format!("{b} ({kind})"),
        None => b.into(),
    });
    let workflow = [&build.workflow, &build.workflow_file].map(|w| w.as_deref());
    let number = build.pipeline.as_ref().map(|n| format!("number {n}"));
    let workflow = workflow.into_iter().flatten().chain(number.as_deref());
    let workflow = workflow.collect::<Vec<_>>().join(", ");
    [
        visible_line(&build.system),
        or_not(build.repository.as_deref()),
        or_not(branch.as_deref()),
        or_not(build.commit.as_deref()),
        or_not(build.environment.as_deref()),
        or_not(Some(workflow.as_str()).filter(|w| !w.is_empty())),
        or_not(build.run.as_deref()),
    ]
}
/// The build that everything in a folder came from. `None` if it was more than one, or if nothing says which.
pub(crate) async fn of_folder(tenant: &Tenant, folder: Uuid) -> Result<Option<Shown>> {
    Ok(one(&tenant.senders(folder).await?))
}
fn one(senders: &[(Principal, i64)]) -> Option<Shown> {
    let (sender, _) = senders.first()?;
    let first = Build::of(sender).filter(Build::known)?;
    if senders
        .iter()
        .any(|(p, _)| Build::of(p).as_ref() != Some(&first))
    {
        return None;
    }
    Some(Shown {
        folder: Some(senders.iter().map(|(_, n)| n).sum()),
        ..Shown::of(sender)?
    })
}
/// What the audit log says about it. `build` is as it was kept there.
pub(crate) fn logged(build: &Value) -> Option<String> {
    let text = |name: &str| build[name].as_str();
    let commit = text("commit")?;
    let of = text("repository").map(|r| format!(" of {r}"));
    let run = text("run").map(|r| format!(", run {r}"));
    Some(visible_line(&format!(
        "Commit {commit}{}{}",
        of.unwrap_or_default(),
        run.unwrap_or_default()
    )))
}
#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "c291ea713801eb300054d353d279e7b02331f671";
    const GITHUB: &str = "https://token.actions.githubusercontent.com";
    const AZURE: &str = "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6";
    fn sender(issuer: &str, claims: &[(&str, &str)]) -> Principal {
        Principal {
            org_id: Uuid::nil(),
            credential_owner: None,
            actor: serde_json::json!([issuer, "x"]).to_string(),
            roles: vec![],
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
    fn link(sender: &Principal) -> Option<String> {
        commit_link(&Build::of(sender).unwrap(), sender)
    }
    #[test]
    fn at_id_11_a_link_only_goes_to_the_build_systems_own_site() {
        let github = |issuer: &str, repository: &str, commit: &str| {
            link(&sender(
                issuer,
                &[("repository", repository), ("sha", commit)],
            ))
        };
        let good = format!("https://github.com/acme/app.js/commit/{COMMIT}");
        assert_eq!(github(GITHUB, "acme/app.js", COMMIT), Some(good.clone()));
        // A company can have its own name at the end.
        let company = format!("{GITHUB}/acme");
        assert_eq!(github(&company, "acme/app.js", COMMIT), Some(good));
        for (issuer, repository, commit) in [
            (GITHUB, "acme/../login", COMMIT),
            (GITHUB, "acme/..", COMMIT),
            (GITHUB, "acme", COMMIT),
            (GITHUB, "//evil.example", COMMIT),
            (GITHUB, "acme/app?x=1", COMMIT),
            (GITHUB, "acme/app", "main"),
            (GITHUB, "acme/app", &COMMIT[..12]),
            (GITHUB, "acme/app", &COMMIT.to_uppercase()),
            // Somebody else's address that only starts like GitHub's, and a company's own GitHub.
            (
                "https://token.actions.githubusercontent.com.evil.example",
                "acme/app",
                COMMIT,
            ),
            ("https://token.actions.acme.ghe.com", "acme/app", COMMIT),
            ("https://ci.example", "acme/app", COMMIT),
        ] {
            assert_eq!(
                github(issuer, repository, commit),
                None,
                "{issuer} {repository} {commit}"
            );
        }
        let gitlab = |issuer: &str, project: &str| {
            let claims = [
                ("sub", "project_path:x"),
                ("project_path", project),
                ("sha", COMMIT),
            ];
            link(&sender(issuer, &claims))
        };
        assert_eq!(
            gitlab("https://git.example/gitlab/", "a/b/c").unwrap(),
            format!("https://git.example/gitlab/a/b/c/-/commit/{COMMIT}")
        );
        assert_eq!(gitlab("https://git.example", "a/../c"), None);
        assert_eq!(gitlab("https://git.example", "a"), None);
        let azure = |address: &str| {
            let claims = [
                ("sub", "p://Example/tools/build"),
                ("rpo_uri", address),
                ("rpo_ver", COMMIT),
            ];
            link(&sender(AZURE, &claims))
        };
        assert_eq!(
            azure("https://example@dev.azure.com/example/My%20tools/_git/scripts").unwrap(),
            format!("https://dev.azure.com/example/My%20tools/_git/scripts/commit/{COMMIT}")
        );
        assert!(azure("https://dev.azure.com/example/_git/tools").is_some());
        for address in [
            // Azure DevOps can build what's kept anywhere.
            "https://evil.example/example/tools/_git/scripts",
            "https://dev.azure.com.evil.example/example/tools/_git/scripts",
            "https://dev.azure.com/another/tools/_git/scripts",
            "http://dev.azure.com/example/tools/_git/scripts",
            "https://dev.azure.com/example/tools/_git/scripts?path=/x",
            "https://dev.azure.com/example/tools/_git/scripts/more",
            "https://dev.azure.com/example/tools/_git/",
            "https://dev.azure.com",
            "javascript:alert(1)",
            "scripts",
        ] {
            assert_eq!(azure(address), None, "{address}");
        }
    }
    #[test]
    fn a_branch_cant_hide_what_it_says_or_become_a_formula() {
        let odd = sender(
            GITHUB,
            &[("repository", "a/b"), ("ref", "refs/heads/ma\u{202e}in")],
        );
        let shown = Shown::of(&odd).unwrap();
        let hidden = "ma\u{27e8}U+202E\u{27e9}in";
        assert_eq!(shown.facts[1].value.as_deref(), Some(hidden));
        assert!(shown.brief.starts_with(hidden) && shown.brief.ends_with("commit not known"));
        assert_eq!(cells(&odd)[2], format!("{hidden} (branch)"));
        assert_eq!(cells(&odd)[3], "Not known");
        let person = Principal { human: true, ..odd };
        assert!(cells(&person).iter().all(String::is_empty) && answer(&person).is_null());
        assert_eq!(cells(&person).len(), HEADINGS.split(',').count());
    }
    #[test]
    fn a_folder_has_one_build_only_if_every_file_does() {
        let build = |run: &str| sender(GITHUB, &[("repository", "a/b"), ("run_id", run)]);
        let person = Principal {
            human: true,
            ..build("1")
        };
        // Two jobs of one build have different identities.
        let mut job = build("1");
        job.claims.insert("job_id".into(), "9".into());
        let same = one(&[(build("1"), 3), (job, 2)]).unwrap();
        assert!(same.brief.ends_with("run 1") && same.folder == Some(5));
        assert!(one(&[(build("1"), 3), (build("2"), 1)]).is_none());
        assert!(one(&[(build("1"), 3), (person, 1)]).is_none());
        assert!(one(&[(sender(GITHUB, &[]), 3)]).is_none() && one(&[]).is_none());
    }
}

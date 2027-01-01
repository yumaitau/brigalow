//! Step-by-step guides inside the product. A test checks that every button a guide names exists.
use crate::{
    users::{role_detail, role_name, Provider, EVERY},
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use brigalow_core::rbac::{Action, Principal};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

pub(crate) struct Topic {
    pub slug: &'static str,
    pub title: &'static str,
    /// What someone must be able to do for this guide to be theirs. `Read` means everyone.
    needs: Action,
}
impl Topic {
    /// Nobody needs a guide to something that's turned off.
    fn shown(&self, shell: &Shell) -> bool {
        match self.slug {
            "macros" => shell.takes.macros,
            "programs" => shell.takes.programs,
            "retention" | "owners" | "folders" | "azure-devops" | "github" => shell.scripts,
            "vs-code" => shell.scripts && shell.editor,
            _ => true,
        }
    }
}
pub(crate) const TOPICS: [Topic; 23] = [
    Topic {
        slug: "start",
        title: "How Brigalow works",
        needs: Action::Read,
    },
    Topic {
        slug: "sign-script",
        title: "Get a script signed",
        needs: Action::Submit,
    },
    Topic {
        slug: "not-signed",
        title: "Fix a script that wasn\u{2019}t signed",
        needs: Action::Submit,
    },
    Topic {
        slug: "vs-code",
        title: "Get a script signed from Visual Studio Code",
        needs: Action::Submit,
    },
    Topic {
        slug: "folders",
        title: "Get a folder of scripts signed",
        needs: Action::Submit,
    },
    Topic {
        slug: "owners",
        title: "Look after signed files",
        needs: Action::Read,
    },
    Topic {
        slug: "azure-devops",
        title: "Sign every script from Azure DevOps",
        needs: Action::Submit,
    },
    Topic {
        slug: "github",
        title: "Sign every script from GitHub",
        needs: Action::Submit,
    },
    Topic {
        slug: "review",
        title: "Review a script",
        needs: Action::Approve,
    },
    Topic {
        slug: "macros",
        title: "Sign Office macros",
        needs: Action::Read,
    },
    Topic {
        slug: "programs",
        title: "Sign programs and installers",
        needs: Action::Read,
    },
    Topic {
        slug: "people",
        title: "Manage people\u{2019}s access",
        needs: Action::ManageIdentity,
    },
    Topic {
        slug: "teams",
        title: "Keep teams apart",
        needs: Action::ManageIdentity,
    },
    Topic {
        slug: "certificate",
        title: "Get a signing certificate",
        needs: Action::ManageKey,
    },
    Topic {
        slug: "keys",
        title: "Manage signing keys and certificates",
        needs: Action::ManageKey,
    },
    Topic {
        slug: "policies",
        title: "Signing policies and release windows",
        needs: Action::ManageProject,
    },
    Topic {
        slug: "audit",
        title: "Use the audit log",
        needs: Action::Audit,
    },
    Topic {
        slug: "siem",
        title: "Check your SIEM is getting everything",
        needs: Action::Audit,
    },
    Topic {
        slug: "threats",
        title: "Understand threat lists",
        needs: Action::Audit,
    },
    Topic {
        slug: "retention",
        title: "How long files are kept",
        needs: Action::Audit,
    },
    Topic {
        slug: "email",
        title: "Emails from Brigalow",
        needs: Action::Read,
    },
    Topic {
        slug: "run-signed",
        title: "Run a signed script on Windows",
        needs: Action::Read,
    },
    Topic {
        slug: "statuses",
        title: "What everything means",
        needs: Action::Read,
    },
];
#[derive(Template)]
#[template(path = "help.html")]
pub(crate) struct IndexTemplate {
    pub shell: Shell,
    pub yours: Vec<&'static Topic>,
    pub others: Vec<&'static Topic>,
}
#[derive(Template)]
#[template(path = "help_topic.html")]
pub(crate) struct TopicTemplate {
    pub shell: Shell,
    pub topic: &'static Topic,
    pub next: Option<&'static Topic>,
    pub provider: &'static str,
    pub roles: Vec<(&'static str, &'static str)>,
    pub editor: Option<Editor>,
    pub build: Option<Build>,
}
/// What this site runs, and whose software is in it. An evaluator asks for both.
#[derive(Template)]
#[template(path = "about.html")]
pub(crate) struct AboutTemplate {
    pub shell: Shell,
    /// The commit it was built from, if whoever built the image passed it on.
    pub built_from: Option<&'static str>,
}
pub async fn about(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let (shell, _) = reader(&state, &headers, org).await?;
    let built_from = option_env!("BRIGALOW_COMMIT").filter(|c| !c.is_empty());
    html(AboutTemplate { shell, built_from }.render())
}
/// It has the exact version of every library, so it's only for people who can sign in.
pub async fn notices(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    reader(&state, &headers, org).await?;
    let text = include_str!("../static/notices.txt");
    Ok(([("content-type", "text/plain; charset=utf-8")], text).into_response())
}
/// Whether a guide is about something this person does, somewhere. The ones for auditors are about pages that are only for people
/// with a role in the whole organisation.
fn opened(topic: &Topic, p: &Principal) -> bool {
    match topic.needs {
        Action::Audit => p.allows(Action::Audit),
        needs => p.allows_somewhere(needs),
    }
}
pub(crate) fn index(shell: Shell, p: &Principal) -> IndexTemplate {
    let topics = TOPICS.iter().filter(|t| t.shown(&shell));
    let (yours, others) = topics.partition(|t| opened(t, p));
    IndexTemplate {
        shell,
        yours,
        others,
    }
}
pub(crate) fn topic(
    shell: Shell,
    p: &Principal,
    slug: &str,
    provider: &'static str,
    (editor, build): (Option<Editor>, Option<Build>),
) -> Option<TopicTemplate> {
    let at = TOPICS.iter().position(|t| t.slug == slug)?;
    Some(TopicTemplate {
        topic: &TOPICS[at],
        next: TOPICS[at + 1..]
            .iter()
            .find(|t| t.shown(&shell) && opened(t, p)),
        shell,
        provider,
        roles: EVERY
            .into_iter()
            .map(|r| (role_name(r), role_detail(r)))
            .collect(),
        editor,
        build,
    })
}
/// A pipeline that signs a whole repository.
pub(crate) struct Build {
    /// The whole file, with this organisation's details in it.
    pub pipeline: String,
    /// The project it sends to, if there are others.
    pub first: Option<String>,
}
impl Build {
    /// `None` if there's no project to send to, or it isn't a build system there's a page for.
    pub(crate) fn new(
        system: &str,
        site: &str,
        org: Uuid,
        projects: &[(Uuid, String)],
    ) -> Option<Self> {
        let (project, name) = projects.first()?;
        let pipeline = match system {
            "azure-devops" => format!(
                r#"# Gets everything in this repository signed by Brigalow.
trigger:
  - main
# Every half hour until a build passes, to collect approvals.
schedules:
  - cron: '*/30 * * * *'
    displayName: Collect approved files
    branches:
      include:
        - main
# Your own agents, because they have to reach Brigalow.
pool: Default
steps:
  - checkout: self
    clean: true
  - pwsh: >-
      ./.brigalow/{SENDER} -Pipeline
      -Folder "$(Build.SourcesDirectory)"
      -SignedFolder "$(Build.ArtifactStagingDirectory)/signed"
      -Server {site}
      -Organisation {org}
      -Project {project}
    displayName: Get everything signed
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  - publish: $(Build.ArtifactStagingDirectory)/signed
    artifact: signed
"#
            ),
            // The actions are named by commit, so nobody can swap what they do.
            "github" => format!(
                r#"# Gets everything in this repository signed by Brigalow.
name: Sign scripts
on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
  id-token: write
jobs:
  sign:
    # Your own runner, because it has to reach Brigalow.
    runs-on: self-hosted
    steps:
      # v7.0.1
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Get everything signed
        shell: pwsh
        run: >-
          ./.brigalow/{SENDER} -Pipeline
          -Folder "$env:GITHUB_WORKSPACE"
          -SignedFolder "$env:RUNNER_TEMP/signed"
          -Server {site}
          -Organisation {org}
          -Project {project}
      # v7.0.2
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
        with:
          name: signed
          path: ${{{{ runner.temp }}}}/signed
          include-hidden-files: true
          if-no-files-found: error
"#
            ),
            _ => return None,
        };
        Some(Self {
            pipeline,
            first: (projects.len() > 1).then(|| name.clone()),
        })
    }
}
// Visual Studio Code's own file of tasks, in the order people usually write one.
#[derive(Serialize)]
struct Tasks {
    version: &'static str,
    tasks: Vec<Task>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    label: String,
    #[serde(rename = "type")]
    kind: &'static str,
    command: &'static str,
    args: Vec<String>,
    group: Group,
    presentation: serde_json::Value,
    problem_matcher: Matcher,
}
#[derive(Serialize)]
struct Group {
    kind: &'static str,
    #[serde(rename = "isDefault")]
    default: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Matcher {
    owner: &'static str,
    source: &'static str,
    file_location: &'static str,
    pattern: serde_json::Value,
}
/// How `Send-ForSigning.ps1` writes each finding: the file, the line, the column, how bad it is and what it says.
const FINDING: &str = r"^(.+?)\((\d+),(\d+)\): (error|warning|info): (.+)$";
/// What Visual Studio Code needs to send a script here, as the person using it.
pub(crate) struct Editor {
    /// What to type to sign in to the Azure CLI.
    pub sign_in: String,
    /// A file of tasks, one for each project files can be uploaded to.
    pub tasks: String,
    /// The project the keyboard shortcut uses, if there are others.
    pub first: Option<String>,
}
impl Editor {
    /// `app` is Brigalow's own in Microsoft Entra, and `issuer` is where people sign in.
    pub(crate) fn new(
        site: &str,
        org: Uuid,
        projects: &[(Uuid, String)],
        app: &str,
        issuer: &str,
    ) -> Self {
        let tenant = issuer.strip_prefix("https://login.microsoftonline.com/");
        let tenant = tenant.and_then(|t| t.split('/').next());
        let task = |(at, (project, name)): (usize, &(Uuid, String))| {
            let mut args = vec![
                "-NoProfile".to_string(),
                // The script is somewhere other programs can change it. Group Policy can still say otherwise.
                "-ExecutionPolicy".into(),
                "AllSigned".into(),
                "-File".into(),
                format!("${{userHome}}\\Brigalow\\{SENDER}"),
                "-OneFile".into(),
                "${file}".into(),
                "-ForEditor".into(),
                "-Server".into(),
                site.into(),
                "-Organisation".into(),
                org.to_string(),
                "-Project".into(),
                project.to_string(),
                "-Application".into(),
                app.into(),
            ];
            args.extend(
                tenant
                    .iter()
                    .flat_map(|t| ["-Tenant".into(), t.to_string()]),
            );
            let label = match projects.len() {
                1 => "Get this script signed".to_string(),
                _ => format!("Get this script signed ({name})"),
            };
            Task {
                label,
                kind: "process",
                command: "powershell.exe",
                args,
                group: Group {
                    kind: "build",
                    default: at == 0,
                },
                presentation: json!({ "clear": true, "echo": false, "panel": "dedicated" }),
                problem_matcher: Matcher {
                    owner: "brigalow",
                    source: "Brigalow",
                    file_location: "absolute",
                    pattern: json!({ "regexp": FINDING, "file": 1, "line": 2, "column": 3, "severity": 4, "message": 5 }),
                },
            }
        };
        let tasks: Vec<_> = projects.iter().enumerate().map(task).collect();
        let tasks = Tasks {
            version: "2.0.0",
            tasks,
        };
        Self {
            sign_in: format!(
                "az login --allow-no-subscriptions --scope api://{app}/{SCOPE}{}",
                tenant.map(|t| format!(" --tenant {t}")).unwrap_or_default()
            ),
            tasks: serde_json::to_string_pretty(&tasks).unwrap_or_default(),
            first: match projects {
                [(_, name), _, ..] => Some(name.clone()),
                _ => None,
            },
        }
    }
    /// Nothing, unless people here can sign in with a command line.
    async fn load(state: &AppState, p: &Principal) -> Result<Option<Self>> {
        let org = p.org_id;
        let authorities = state.identity.iter().flat_map(|i| &i.config.authorities);
        let mut mine = authorities.filter(|a| a.org_id == org && a.name == PROVIDER);
        let Some((issuer, human)) = mine.find_map(|a| {
            let human = a.human.as_ref()?;
            human.cli.as_ref().filter(|c| c.scope == SCOPE)?;
            Some((&a.issuer, human))
        }) else {
            return Ok(None);
        };
        let projects = crate::intake::projects_to_read_about(state, p).await?;
        Ok(Some(Self::new(
            web::site(state)?,
            org,
            &projects,
            &human.client_id,
            issuer,
        )))
    }
}
/// The sign-in service that `Send-ForSigning.ps1` uses, and what it asks for.
const PROVIDER: &str = "entra";
const SCOPE: &str = "cli";
/// Whether `Send-ForSigning.ps1` can sign people in here.
pub(crate) fn editor(state: &AppState, org: Uuid) -> bool {
    let mut authorities = state.identity.iter().flat_map(|i| &i.config.authorities);
    authorities.any(|a| {
        let cli = a.human.as_ref().and_then(|h| h.cli.as_ref());
        a.org_id == org && a.name == PROVIDER && cli.is_some_and(|c| c.scope == SCOPE)
    })
}
pub async fn copy_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../static/copy.js"),
    )
}
pub async fn certificate_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../static/certificate.js"),
    )
}
const SENDER: &str = "Send-ForSigning.ps1";
/// The script itself, for anyone who can sign in, because administrators set up builds with it. It has no addresses, IDs or passwords in it.
pub async fn sender(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    // With Windows line endings, so that saving the signed copy can't break it.
    let script = include_str!("../../../scripts/windows/Send-ForSigning.ps1");
    let script = script.replace("\r\n", "\n").replace('\n', "\r\n");
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{SENDER}\""),
        ),
    ];
    Ok((headers, script).into_response())
}
fn html(page: std::result::Result<String, askama::Error>) -> Result<Html<String>> {
    page.map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
async fn reader(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<(Shell, Principal)> {
    let session = web::session(state, headers, org).await?;
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let shell = Shell::load(state, org, &session, "help").await?;
    Ok((shell, session.principal))
}
pub async fn index_page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let (shell, p) = reader(&state, &headers, org).await?;
    html(index(shell, &p).render())
}
pub async fn topic_page(
    State(state): State<AppState>,
    Path((org, slug)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let (shell, p) = reader(&state, &headers, org).await?;
    let provider = Provider::of(&state, org, &p.actor).name;
    let ready = match slug.as_str() {
        "vs-code" => (Editor::load(&state, &p).await?, None),
        "azure-devops" | "github" if shell.scripts => {
            let projects = crate::intake::projects_to_read_about(&state, &p).await?;
            (None, Build::new(&slug, web::site(&state)?, org, &projects))
        }
        _ => (None, None),
    };
    let page = topic(shell, &p, &slug, provider, ready).ok_or(WebError(StatusCode::NOT_FOUND))?;
    html(page.render().map(|text| only_open(&text, org, &p)))
}
/// Whether somebody can open one of our own pages. These are the same rules as the pages' own. **Signed files** opens for
/// everybody, and shows authors their own.
fn opens(page: &str, p: &Principal) -> bool {
    match page {
        "users" => p.allows(Action::ManageIdentity),
        "keys" | "policies" => crate::manage::may_see(p),
        "audit" | "siem" | "threats" | "email" | "retention" => p.allows(Action::Audit),
        // An auditor in a team sees the numbers and reviewer pairs for that team.
        "signed/numbers" | "signed/reviewers" => p.allows_somewhere(Action::Audit),
        _ => true,
    }
}
/// A guide can be about somebody else's job. Its links to pages that this person can't open become plain words, because
/// following one only says no, and writes that in the audit log.
fn only_open(text: &str, org: Uuid, p: &Principal) -> String {
    let ours = format!("href=\"/orgs/{org}/");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<a ") {
        let (before, link) = rest.split_at(start);
        out.push_str(before);
        rest = link;
        let (Some(open), Some(end)) = (link.find('>'), link.find("</a>")) else {
            break;
        };
        let page = link[..open].split(&ours).nth(1);
        let page = page.and_then(|l| l.split(['"', '?', '#']).next());
        match page.is_none_or(|page| opens(page, p)) {
            true => out.push_str(&link[..end + 4]),
            false => out.push_str(&link[open + 1..end]),
        }
        rest = &link[end + 4..];
    }
    out.push_str(rest);
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use brigalow_core::rbac::Role;

    /// AT-WEB-04: following a link in a guide never ends in a refusal.
    #[test]
    fn a_guide_only_links_to_pages_that_its_reader_can_open() {
        let org = Uuid::from_u128(1);
        let text = format!("Open <a href=\"/orgs/{org}/users\">Users</a>, <a data-slot=\"button\" href=\"/orgs/{org}/audit?q=a#b\">the <b>log</b></a>, <a href=\"/orgs/{org}/scripts#upload\">Scripts</a> or <a href=\"https://example.com/users\">theirs</a>. Done");
        let person = |role| Principal {
            org_id: org,
            credential_owner: None,
            actor: "a".into(),
            human: true,
            roles: [role].into_iter().collect(),
            claims: Default::default(),
            scope: None,
            in_projects: Default::default(),
            groups: Default::default(),
        };
        let seen = |role| only_open(&text, org, &person(role));
        assert_eq!(seen(Role::OrgAdmin), text);
        let sender = person(Role::Submitter);
        assert!(opens("signed", &sender) && !opens("signed/numbers", &sender));
        let author = seen(Role::Submitter);
        assert!(
            author.starts_with("Open Users, the <b>log</b>, <a href="),
            "{author}"
        );
        assert!(author.contains("/scripts#upload\">Scripts</a> or <a href=\"https://example.com/users\">theirs</a>. Done"));
        assert!(
            seen(Role::Auditor).contains("/audit?q=a#b")
                && seen(Role::Auditor).contains("Open Users,")
        );
        assert_eq!(
            only_open("no links <a broken", org, &person(Role::Submitter)),
            "no links <a broken"
        );
    }
}

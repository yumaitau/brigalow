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
    pub summary: &'static str,
    /// What someone must be able to do for this guide to be theirs. `Read` means everyone.
    needs: Action,
}
impl Topic {
    /// Nobody needs a guide to something that's turned off.
    fn shown(&self, shell: &Shell) -> bool {
        match self.slug {
            "macros" => shell.takes.macros,
            "programs" => shell.takes.programs,
            "retention" | "folders" | "azure-devops" | "github" => shell.scripts,
            "vs-code" => shell.scripts && shell.editor,
            _ => true,
        }
    }
}
pub(crate) const TOPICS: [Topic; 20] = [
    Topic {
        slug: "start",
        title: "How Brigalow works",
        summary: "What it\u{2019}s for, what happens to a script and who does what.",
        needs: Action::Read,
    },
    Topic {
        slug: "sign-script",
        title: "Get a script signed",
        summary: "Upload a script, wait for the result and use the signed copy.",
        needs: Action::Submit,
    },
    Topic {
        slug: "not-signed",
        title: "Fix a script that wasn\u{2019}t signed",
        summary: "Why it was blocked or rejected, and how to fix the common causes.",
        needs: Action::Submit,
    },
    Topic {
        slug: "vs-code",
        title: "Get a script signed from Visual Studio Code",
        summary: "Press a key while you\u{2019}re writing it, and see what needs fixing on the lines themselves.",
        needs: Action::Submit,
    },
    Topic {
        slug: "folders",
        title: "Get a folder of scripts signed",
        summary: "Send a whole folder at once, see what\u{2019}s risky and get signed copies back.",
        needs: Action::Submit,
    },
    Topic {
        slug: "azure-devops",
        title: "Sign every script from Azure DevOps",
        summary: "A pipeline that gets a whole repository signed each time someone changes it.",
        needs: Action::Submit,
    },
    Topic {
        slug: "github",
        title: "Sign every script from GitHub",
        summary: "A workflow that gets a whole repository signed each time someone changes it.",
        needs: Action::Submit,
    },
    Topic {
        slug: "review",
        title: "Review a script",
        summary: "What to read, what to ask yourself, and how to approve or reject it.",
        needs: Action::Approve,
    },
    Topic {
        slug: "macros",
        title: "Sign Office macros",
        summary:
            "Upload a Word, Excel or PowerPoint file, review its macros and use the signed copy.",
        needs: Action::Read,
    },
    Topic {
        slug: "programs",
        title: "Sign programs and installers",
        summary: "Upload an .exe, .dll, .ocx or .msi file, review it and use the signed copy.",
        needs: Action::Read,
    },
    Topic {
        slug: "people",
        title: "Manage people\u{2019}s access",
        summary: "Let someone in, change what they can do, or remove them.",
        needs: Action::ManageIdentity,
    },
    Topic {
        slug: "keys",
        title: "Manage signing keys and certificates",
        summary: "Add a key, get it a certificate, and replace it before it ends.",
        needs: Action::ManageKey,
    },
    Topic {
        slug: "policies",
        title: "Signing policies and release windows",
        summary: "Choose who approves, which pipelines can ask, and when offline keys can sign.",
        needs: Action::ManageProject,
    },
    Topic {
        slug: "audit",
        title: "Use the audit log",
        summary: "Find out who did what, and give an assessor evidence.",
        needs: Action::Audit,
    },
    Topic {
        slug: "siem",
        title: "Check your SIEM is getting everything",
        summary: "See whether Sentinel, Splunk or another system has every entry, and test it.",
        needs: Action::Audit,
    },
    Topic {
        slug: "threats",
        title: "Understand threat lists",
        summary: "What Brigalow compares scripts with, and what to do about a match.",
        needs: Action::Audit,
    },
    Topic {
        slug: "retention",
        title: "How long files are kept",
        summary: "What\u{2019}s deleted, what stays, and how to choose a period.",
        needs: Action::Audit,
    },
    Topic {
        slug: "email",
        title: "Emails from Brigalow",
        summary: "What it sends, when, and what to do if one doesn\u{2019}t arrive.",
        needs: Action::Read,
    },
    Topic {
        slug: "run-signed",
        title: "Run a signed script on Windows",
        summary: "Check a signature, run the script and understand what Windows says.",
        needs: Action::Read,
    },
    Topic {
        slug: "statuses",
        title: "What everything means",
        summary: "Every status and effect, and the words Brigalow uses.",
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
pub(crate) fn index(shell: Shell, p: &Principal) -> IndexTemplate {
    let topics = TOPICS.iter().filter(|t| t.shown(&shell));
    let (yours, others) = topics.partition(|t| p.allows(t.needs));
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
            .find(|t| t.shown(&shell) && p.allows(t.needs)),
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
    async fn load(state: &AppState, org: Uuid) -> Result<Option<Self>> {
        let authorities = state.identity.iter().flat_map(|i| &i.config.authorities);
        let mut mine = authorities.filter(|a| a.org_id == org && a.name == PROVIDER);
        let Some((issuer, human)) = mine.find_map(|a| {
            let human = a.human.as_ref()?;
            human.cli.as_ref().filter(|c| c.scope == SCOPE)?;
            Some((&a.issuer, human))
        }) else {
            return Ok(None);
        };
        let projects = crate::intake::projects(state, org).await?;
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
const SENDER: &str = "Send-ForSigning.ps1";
/// The script itself, for anyone who can upload. It has no addresses, IDs or passwords in it.
pub async fn sender(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows(Action::Submit) {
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
    if !session.principal.allows(Action::Read) {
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
        "vs-code" => (Editor::load(&state, org).await?, None),
        "azure-devops" | "github" if shell.scripts => {
            let projects = crate::intake::projects(&state, org).await?;
            (None, Build::new(&slug, web::site(&state)?, org, &projects))
        }
        _ => (None, None),
    };
    let page = topic(shell, &p, &slug, provider, ready).ok_or(WebError(StatusCode::NOT_FOUND))?;
    html(page.render())
}

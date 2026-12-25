//! Step-by-step guides inside the product. A test checks that every button a guide names exists.
use crate::{
    users::{role_detail, role_name, Provider, EVERY},
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Html,
};
use brigalow_core::rbac::{Action, Principal};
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
            "retention" | "folders" => shell.scripts,
            _ => true,
        }
    }
}
pub(crate) const TOPICS: [Topic; 17] = [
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
        slug: "folders",
        title: "Get a folder of scripts signed",
        summary: "Send a whole folder at once, see what\u{2019}s risky and get signed copies back.",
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
        summary: "Register keys, create CSRs, import certificate chains and watch for expiry.",
        needs: Action::ManageKey,
    },
    Topic {
        slug: "policies",
        title: "Signing policies and release windows",
        summary: "Bind keys to policies, require approvals or gates, and time-box offline keys.",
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
    })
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
    let page = topic(shell, &p, &slug, provider).ok_or(WebError(StatusCode::NOT_FOUND))?;
    html(page.render())
}

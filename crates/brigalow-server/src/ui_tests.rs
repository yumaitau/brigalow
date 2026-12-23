//! Renders every page with sample data. Set BRIGALOW_UI_DIR to also write the pages to a folder,
//! so they can be opened in a browser without a database or sign-in.
use crate::{
    approvals::{Pending, QueueTemplate, RequestTemplate},
    intake::{ListTemplate, PageTemplate, Reason, Row, Status, Summary},
    web::{CompleteTemplate, ErrorTemplate, HomeTemplate, ProjectTemplate, Shell, SignInTemplate},
};
use askama::Template;
use uuid::Uuid;

const CSS: &str = include_str!("../static/app.css");
const DIGEST: &str = "95193a6ecf24230e2cd96955f15a381c8a5b08e7a493b8480bfbec46da1bebd0";

/// Alex reviews. Sam writes scripts. The guides in the README follow the same two people.
fn shell(at: &'static str) -> Shell {
    Shell {
        at,
        org: Uuid::from_u128(1),
        org_name: "Department of Examples".into(),
        name: Some("Alex Chen".into()),
        role: "Submitter, Approver".into(),
        lab: false,
        scripts: true,
        can_upload: true,
        to_review: 1,
        csrf: "token".into(),
    }
}
fn developer() -> Shell {
    Shell {
        name: Some("Sam Riley".into()),
        role: "Submitter".into(),
        to_review: 0,
        ..shell("scripts")
    }
}
fn waiting(name: &str, who: &str, policy: &str, why_not: Option<&str>) -> Pending {
    Pending {
        href: "/orgs/x/scripts/y".into(),
        name: name.into(),
        who: who.into(),
        policy: policy.into(),
        why_not: why_not.map(Into::into),
    }
}
fn status(label: &'static str, tone: &'static str) -> Status {
    Status {
        label,
        tone,
        busy: tone.is_empty(),
    }
}
fn rows() -> Vec<Row> {
    [
        ("Get-Licence-Report.ps1", "You", status("Checking", "")),
        (
            "Restart-PrintSpooler.ps1",
            "Sam Riley",
            status("Needs review", "warn"),
        ),
        ("Get-LargeFiles.ps1", "You", status("Signed", "ok")),
        ("Get-Update.ps1", "Sam Riley", status("Blocked", "bad")),
        (
            "Get-DiskSpace.psm1",
            "You",
            status("Couldn\u{2019}t finish", "bad"),
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (name, who, status))| Row {
        id: Uuid::from_u128(10 + i as u128),
        name: name.into(),
        when: format!("22 Dec 2026, 1{}:15 UTC", 9 - i),
        who: who.into(),
        status,
    })
    .collect()
}
fn script(state: Status, headline: &'static str, advice: &'static str) -> PageTemplate {
    let reviewing = state.tone == "warn";
    let finding = |level, tone, detail: &str, line| Reason {
        level,
        tone,
        detail: detail.into(),
        line,
    };
    let (name, reasons, source) = match state.tone {
        "ok" => (
            "Get-LargeFiles.ps1",
            vec![],
            vec![
                "# Lists the ten largest files in a folder.",
                "param([string]$Path = '.')",
                "Get-ChildItem -Path $Path -File -Recurse |",
                "    Sort-Object Length -Descending |",
                "    Select-Object -First 10 Name, Length",
            ],
        ),
        "bad" => (
            "Get-Update.ps1",
            vec![
                finding(
                    "Stops signing",
                    "bad",
                    "Downloads code and runs it, so the signed script would not control what executes",
                    Some(2),
                ),
                finding("Needs review", "warn", "Runs text as code with Invoke-Expression", Some(2)),
                finding("Needs review", "warn", "Downloads from the network", Some(2)),
            ],
            vec![
                "# Gets the latest maintenance steps.",
                "Invoke-Expression (Invoke-WebRequest 'https://updates.example.com/steps.ps1').Content",
            ],
        ),
        _ => (
            "Restart-PrintSpooler.ps1",
            vec![finding(
                "Needs review",
                "warn",
                "Runs Restart-Service, which isn't on the list of commands known to be harmless",
                Some(3),
            )],
            vec![
                "# Restarts the print spooler on this computer.",
                "param([switch]$WhatIf)",
                "Restart-Service -Name Spooler -WhatIf:$WhatIf",
                "Write-Output \"Spooler restarted at $(Get-Date -Format o) on $env:COMPUTERNAME by the scheduled maintenance task\"",
            ],
        ),
    };
    let lines: Vec<String> = source.into_iter().map(String::from).collect();
    PageTemplate {
        shell: if reviewing {
            shell("scripts")
        } else {
            developer()
        },
        id: Uuid::from_u128(11),
        name: name.into(),
        when: "22 Dec 2026, 21:15 UTC".into(),
        who: if reviewing {
            "Sam Riley (sam.riley@example.gov.au)"
        } else {
            "You"
        }
        .into(),
        sha256: DIGEST.into(),
        size: lines.iter().map(|l| l.len() + 1).sum(),
        status: state,
        headline,
        advice: advice.into(),
        can_download: state.tone == "ok",
        can_decide: reviewing,
        reasons,
        checked: !state.busy,
        engine: "ClamAV 1.4.6".into(),
        lines,
    }
}
fn pages() -> Vec<(&'static str, String)> {
    let id = Uuid::from_u128(11);
    let empty = |rows| ListTemplate {
        shell: developer(),
        can_upload: true,
        all: false,
        projects: vec![(id, "Internal scripts".into())],
        busy: false,
        rows,
        errors: vec![],
        accepted: 0,
        max_files: 20,
    };
    let request = |is_script: bool| RequestTemplate {
        shell: Shell {
            lab: !is_script,
            ..shell("requests")
        },
        id,
        is_script,
        artifact: "Restart-PrintSpooler.ps1",
        requester: "Sam Riley (sam.riley@example.gov.au)".into(),
        digest: DIGEST.into(),
        status: "Needs review",
        tone: "warn",
        policy_name: "scripts-review",
        key_id: id.to_string(),
        algorithm: "RSA-3072",
        trust: "Private anchor",
        claims: vec![
            (
                "iss",
                "https://login.example.test/9f0c6f1a-1111-4222-8333-444455556666/v2.0",
            ),
            ("sub", "289ca2c4-aec1-4898-8069-c449d6797e03"),
        ],
        metadata: vec![("file_sha256", DIGEST), ("scan_result", "medium")],
        decisions: vec![("Jo Nguyen (jo.nguyen@example.gov.au)".into(), "Approved")],
        approval_summary:
            "Needs 2 of 3 named reviewers. One denial stops it. Closes 29 Dec 2026, 23:19 UTC."
                .into(),
        gates: vec![
            ("malware".into(), "Not run yet".into()),
            ("rebuild".into(), "Not run yet".into()),
        ],
        can_decide: true,
        why_not: None,
    };
    let render = |r: Result<String, askama::Error>| r.unwrap();
    vec![
        (
            "overview",
            render(
                HomeTemplate {
                    shell: shell("overview"),
                    request_id: id,
                    can_manage: true,
                    is_approver: true,
                    pending: 3,
                    uploads: Some(Summary {
                        total: 5,
                        busy: 1,
                        signed: 1,
                        stopped: 2,
                        all: true,
                        recent: rows(),
                    }),
                }
                .render(),
            ),
        ),
        (
            "overview-without-scripts",
            render(
                HomeTemplate {
                    shell: Shell {
                        scripts: false,
                        can_upload: false,
                        to_review: 0,
                        ..shell("overview")
                    },
                    request_id: id,
                    can_manage: false,
                    is_approver: false,
                    pending: 0,
                    uploads: None,
                }
                .render(),
            ),
        ),
        (
            "scripts",
            render(ListTemplate { busy: true, ..empty(rows()) }.render()),
        ),
        ("scripts-empty", render(empty(vec![]).render())),
        (
            "scripts-errors",
            render(
                ListTemplate {
                    errors: vec![
                        ("report.exe".into(), "Only PowerShell files can be signed: .ps1, .psm1 or .psd1.".into()),
                        ("legacy.ps1".into(), "Save the script as UTF-8 with BOM.".into()),
                    ],
                    accepted: 1,
                    ..empty(rows())
                }
                .render(),
            ),
        ),
        (
            "script-review",
            render(script(status("Needs review", "warn"), "Waiting for your decision", "Read the findings and the source, then choose Approve or Deny. The buttons stay at the bottom of the screen.").render()),
        ),
        (
            "script-signed",
            render(script(status("Signed", "ok"), "Your signed copy is ready", "Download it and use this copy, not your original. Editing it breaks the signature.").render()),
        ),
        (
            "script-blocked",
            render(script(status("Blocked", "bad"), "Not signed", "This script does something we don\u{2019}t sign. Ask whoever wrote it to change the items marked \u{201c}Stops signing\u{201d}.").render()),
        ),
        (
            "script-checking",
            render(script(status("Checking", ""), "Checking this script", "Scanning it for malware, then running it in a sealed sandbox. You can leave this page.").render()),
        ),
        (
            "script-own",
            render(PageTemplate { can_decide: false, shell: developer(), who: "You".into(), ..script(status("Needs review", "warn"), "Waiting for someone else to approve", "This is your own request, so you can\u{2019}t approve it. Alex Chen or Jo Nguyen can.") }.render()),
        ),
        (
            "approvals",
            render(
                QueueTemplate {
                    shell: shell("requests"),
                    is_approver: true,
                    mine: vec![waiting("Restart-PrintSpooler.ps1", "Sam Riley", "scripts-review", None)],
                    others: vec![
                        waiting("Remove-StaleProfiles.ps1", "You", "scripts-review", Some("This is your own request, so you can\u{2019}t approve it. Jo Nguyen can.")),
                        waiting("agent-2.4.1-x64-installer.msi", "Sam Riley", "release-windows", Some("You aren\u{2019}t one of its named reviewers. Jo Nguyen or Priya Shah can.")),
                    ],
                }
                .render(),
            ),
        ),
        (
            "approvals-empty",
            render(QueueTemplate { shell: Shell { to_review: 0, ..shell("requests") }, is_approver: true, mine: vec![], others: vec![] }.render()),
        ),
        ("request", render(request(false).render())),
        ("request-script", render(request(true).render())),
        (
            "project",
            render(ProjectTemplate { shell: shell(""), id, name: "Internal scripts" }.render()),
        ),
        (
            "sign-in",
            render(SignInTemplate { options: vec![("/auth/x/entra/login".into(), "Sign in".into())] }.render()),
        ),
        (
            "sign-in-elsewhere",
            render(SignInTemplate { options: vec![] }.render()),
        ),
        (
            "sign-in-complete",
            render(CompleteTemplate { org: id, provider: "entra", state: "s", code: "c" }.render()),
        ),
        (
            "error",
            render(
                ErrorTemplate {
                    heading: "Page not found",
                    advice: "It may not exist, or your account may not be allowed to see it.",
                    actions: vec![("/orgs/x".into(), "Back to Brigalow")],
                }
                .render(),
            ),
        ),
        (
            "sign-in-signed-out",
            render(
                ErrorTemplate {
                    heading: "You\u{2019}re signed out",
                    advice: "On a shared computer, sign out of your work account too.",
                    actions: vec![("/a".into(), "Sign in"), ("/b".into(), "Use a different account")],
                }
                .render(),
            ),
        ),
        (
            "sign-in-failed",
            render(
                ErrorTemplate {
                    heading: "Sign-in didn\u{2019}t finish",
                    advice: "Try again, or use a different account. If it still doesn\u{2019}t work, ask your administrator whether your account has access.",
                    actions: vec![("/a".into(), "Sign in again"), ("/b".into(), "Use a different account")],
                }
                .render(),
            ),
        ),
    ]
}
#[test]
fn every_page_uses_one_frame_and_no_inline_styles() {
    for (name, html) in pages() {
        if let Ok(dir) = std::env::var("BRIGALOW_UI_DIR") {
            std::fs::write(format!("{dir}/{name}.html"), &html).unwrap();
        }
        assert_eq!(html.matches("<h1>").count(), 1, "{name}: one page title");
        assert!(!html.contains(" style="), "{name}: blocked by our own CSP");
        let signed_in = !name.starts_with("sign-in") && name != "error";
        assert_eq!(html.contains("aria-label=\"Primary\""), signed_in, "{name}");
        assert_eq!(html.contains(">Sign out<"), signed_in, "{name}");
        // At most one solid button competes for attention, apart from one per row to act on.
        let solid = html.matches("data-variant=\"solid\"").count();
        let in_rows = html.matches(" data-row-action").count();
        assert!(solid - in_rows <= 1, "{name}");
    }
}
/// Consistent type is a rule in design.md, so it is checked instead of remembered.
#[test]
fn type_comes_only_from_the_shared_scale() {
    let sizes = CSS.lines().filter(|l| l.starts_with("  --text-")).count();
    assert_eq!(sizes, 4, "the scale has four sizes");
    for line in CSS.lines().map(str::trim) {
        let value = |name: &str| line.strip_prefix(name).map(str::trim);
        if let Some(size) = value("font-size:") {
            assert!(size.starts_with("var(--text-"), "{line}");
        }
        if let Some(weight) = value("font-weight:") {
            assert!(
                weight.starts_with("var(--weight-") || matches!(weight, "400;" | "100 700;"),
                "{line}"
            );
        }
        if let Some(family) = value("font-family:") {
            assert!(
                family.starts_with("var(--ui-font-") || family.starts_with("\"IBM Plex"),
                "{line}"
            );
        }
        assert!(
            !line.starts_with("font:") || line == "font: inherit;",
            "{line}"
        );
    }
}

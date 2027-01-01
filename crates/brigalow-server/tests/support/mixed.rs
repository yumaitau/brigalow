//! AT-TEN-09: people with two kinds of role. Whoever has two roles can do what somebody with the first can, and what somebody with the
//! second can, and nothing else. So each of them goes through every address, and so do two others who have one of the roles each.
//! A role that takes something away shows here as much as one that gives too much.
use super::sites::{with_both, Pass, Site, Team, A, B, HOUR};
use super::walk::{asks, nothing_wrong, turn, Aim, Answer};
use super::*;
use brigalow_core::rbac::Principal;
use brigalow_server::routes::{all, Rule};
use futures_util::future::join_all;
use std::collections::{BTreeMap, BTreeSet};

/// A role, and where: everywhere, or in one team's project.
type Part = (Role, Option<&'static Team>);
const PAIRS: [[Part; 2]; 11] = [
    [(Role::KeyCustodian, None), (Role::Auditor, Some(&B))],
    [(Role::KeyCustodian, None), (Role::ProjectAdmin, Some(&B))],
    [(Role::Approver, None), (Role::Auditor, Some(&B))],
    [(Role::Approver, None), (Role::ProjectAdmin, Some(&B))],
    [(Role::KeyCustodian, None), (Role::Submitter, Some(&B))],
    [(Role::Submitter, None), (Role::Approver, Some(&B))],
    [(Role::Submitter, None), (Role::Auditor, Some(&B))],
    [(Role::ProjectAdmin, None), (Role::Auditor, Some(&B))],
    [(Role::Approver, Some(&A)), (Role::Auditor, Some(&B))],
    [(Role::Submitter, Some(&A)), (Role::Approver, Some(&B))],
    [(Role::ProjectAdmin, Some(&A)), (Role::Auditor, Some(&B))],
];
/// Key custodians never upload or approve, whatever else they have and wherever they have it. It's the one role that takes something
/// away, on purpose: nobody should both look after a key and decide what it signs.
fn kept_apart(pair: &[Part]) -> bool {
    pair[0].0 == Role::KeyCustodian && matches!(pair[1].0, Role::Submitter | Role::Approver)
}
/// Where somebody with both roles sees more at once than either of them gives. It's all something that one of the two can open.
const TOGETHER_SHOWS_MORE: [(&str, &str); 9] = [
    ("/signed?q=", STOPPED_TOGETHER),
    ("/signed?read=blocked&q=", STOPPED_TOGETHER),
    ("/signed?key=", STOPPED_TOGETHER),
    ("/signed/export?q=", STOPPED_TOGETHER),
    ("/signed/export?read=blocked&q=", STOPPED_TOGETHER),
    ("/signed/export?key=", STOPPED_TOGETHER),
    (
        "/signed?code=",
        "it starts from a file in one project, and finds its code in the other",
    ),
    ("/signed/export?code=", "the same"),
    (
        "GET /orgs/{org}/scripts/{id} (",
        "it names a stopped file with the same code, from either project",
    ),
];
const STOPPED_TOGETHER: &str = "one team's copy was stopped with the other's, and whoever can open that one may read who did it";
/// Where another role can rightly leave something out. Nobody is refused there, and that's still compared.
const SAYS_LESS: [(&str, &str); 7] = [
    ("GET /orgs/{org} (", CUT),
    ("GET /orgs/{org}/requests (", CUT),
    ("GET /orgs/{org}/requests/{id} (", DECIDES),
    ("GET /orgs/{org}/scripts/{id} (", DECIDES),
    ("GET /v1/orgs/{org}/folders/{id} (", DECIDES),
    ("GET /orgs/{org}/folders/{id} (", DECIDES),
    ("GET /orgs/{org}/folders/{id}/report (", DECIDES),
];
const CUT: &str = "it has the last few, and with another project there are others";
const DECIDES: &str = "whoever can decide isn't told whom to ask";
fn called(parts: &[Part]) -> String {
    let each = parts.iter().map(|(role, there)| {
        let there = there.map_or("everywhere", |team| team.mark);
        format!("{} {there}", role.as_str())
    });
    each.collect::<Vec<_>>().join(" and ")
}
impl Site {
    /// Somebody new with these roles, in the organisation that both teams are in.
    async fn lets_in(&self, who: &str, wide: &[Role], here: &[(Role, Uuid)]) -> Pass {
        let (org, all) = (B.org(), self.tenant(B.org()));
        let login = format!("{who}@example.test");
        all.remember_person(who, who, Some(&login), wide)
            .await
            .unwrap();
        all.set_project_roles(&B.actor("admin"), who, here)
            .await
            .unwrap();
        let (secret, csrf) = (auth::random_secret(), auth::random_secret());
        let principal =
            json!({"org_id":org,"actor":who,"roles":wide,"scope":null,"human":true,"claims":{}});
        let principal: Principal = serde_json::from_value(principal).unwrap();
        let ends = auth::now() + 12 * HOUR;
        let hash = auth::hash(&secret);
        let made = all.issue_credential(&hash, &principal, Some(&csrf), ends, who);
        made.await.unwrap();
        (format!("__Host-brigalow={org}.{secret}"), csrf)
    }
}
/// What came back from one request: whether they were refused, and every word of either team's in it.
struct Got {
    status: u16,
    words: BTreeSet<String>,
}
impl Got {
    fn refused(&self) -> bool {
        matches!(self.status, 401 | 403 | 404)
    }
}
fn words(answer: &Answer) -> BTreeSet<String> {
    let text = answer.text.to_lowercase();
    let words = text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'));
    let theirs = |w: &&str| {
        [&A, &B]
            .iter()
            .any(|team| w.contains(team.mark) || w.starts_with(&team.ids()))
    };
    words.filter(theirs).map(String::from).collect()
}
/// Everything that somebody with these roles can see and do, on a site of their own.
async fn goes_everywhere(parts: Vec<Part>) -> BTreeMap<(usize, String), Got> {
    let site = Box::pin(with_both()).await;
    let wide: Vec<Role> = parts
        .iter()
        .filter(|p| p.1.is_none())
        .map(|p| p.0)
        .collect();
    let here = parts
        .iter()
        .filter_map(|(role, team)| Some((*role, team.as_ref()?.thing("project"))));
    let here: Vec<_> = here.collect();
    let pass = site.lets_in("visitor", &wide, &here).await;
    let mut routes: Vec<_> = all()
        .into_iter()
        .filter(|r| r.rule != Rule::Nothing)
        .collect();
    routes.sort_by_key(turn);
    let mut got = BTreeMap::new();
    for route in &routes {
        for team in [&A, &B] {
            for (n, one) in asks(route, B.org(), Aim::At(team)).iter().enumerate() {
                let answer = site.ask_with(&site.router, Some((&pass, false)), one).await;
                let name = format!(
                    "{} {} ({}, {n}) {}",
                    route.method, route.path, team.mark, one.path
                );
                // The form's own random parts aren't in the address, so this is the same for everybody.
                let words = words(&answer);
                got.insert(
                    (got.len(), name),
                    Got {
                        status: answer.status,
                        words,
                    },
                );
            }
        }
    }
    site.close().await;
    got
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_ten_09_two_roles_are_both_of_them_and_nothing_else() {
    let mut everybody: BTreeMap<String, Vec<Part>> = BTreeMap::new();
    for pair in PAIRS {
        for parts in [vec![pair[0]], vec![pair[1]], pair.to_vec()] {
            everybody.insert(called(&parts), parts);
        }
    }
    let mut seen = BTreeMap::new();
    let all: Vec<_> = everybody.into_iter().collect();
    for some in all.chunks(6) {
        let each = some.iter().map(|(name, parts)| {
            let parts = parts.clone();
            async move { (name.clone(), Box::pin(goes_everywhere(parts)).await) }
        });
        seen.extend(join_all(each).await);
    }
    let mut wrong = vec![];
    for pair in PAIRS {
        let (name, one, other) = (called(&pair), called(&pair[..1]), called(&pair[1..]));
        // The menu says which roles somebody has, and in which project.
        let own = pair
            .iter()
            .filter_map(|(_, team)| Some(team.as_ref()?.word("project")));
        let own: BTreeSet<String> = own.collect();
        let pages = [&one, &other].into_iter().flat_map(|who| &seen[who]);
        let pages = pages.filter(|(at, _)| at.1.starts_with("GET "));
        let anywhere: BTreeSet<String> = pages.flat_map(|(_, got)| got.words.clone()).collect();
        for (at, got) in &seen[&name] {
            let (one, other) = (&seen[&one][at], &seen[&other][at]);
            let apart = kept_apart(&pair) && !at.1.starts_with("GET ");
            if got.refused() != (one.refused() && (other.refused() || apart)) {
                wrong.push(format!(
                    "{}: {} as {name}. With only the first role {}, and with only the second {}",
                    at.1, got.status, one.status, other.status
                ));
            }
            let is = |all: &[(&str, &str)]| all.iter().any(|(path, _)| at.1.contains(path));
            let both: BTreeSet<_> = one.words.union(&other.words).cloned().collect();
            let may = match !at.1.starts_with("GET ") || is(&TOGETHER_SHOWS_MORE) {
                true => &anywhere,
                false => &both,
            };
            let more = got
                .words
                .iter()
                .filter(|w| !may.contains(*w) && !own.contains(*w));
            let more: Vec<_> = more.collect();
            if !more.is_empty() {
                wrong.push(format!("{}: as {name}, it names {more:?}", at.1));
            }
            let less: Vec<_> = both.difference(&got.words).collect();
            // What still waits is never cut off.
            let waits = |w: &&&String| {
                [&A, &B].iter().any(|t| {
                    ["artifact", "cliwaiting"]
                        .iter()
                        .any(|what| ***w == t.word(what))
                })
            };
            if at.1.contains("GET /orgs/{org}/requests (") && less.iter().any(|w| waits(&w)) {
                wrong.push(format!(
                    "{}: as {name}, somebody waits and isn't there: {less:?}",
                    at.1
                ));
            }
            if at.1.starts_with("GET ") && !less.is_empty() && !is(&SAYS_LESS) && !kept_apart(&pair)
            {
                wrong.push(format!("{}: as {name}, it leaves out {less:?}", at.1));
            }
        }
    }
    nothing_wrong(wrong);
}

//! AT-TEN-02: asks for every address in the router's own list, as everybody in one team, and looks for anything of another
//! team's. `sites.rs` has the two sites, and says what to change once a team is a project and not an organisation.
use super::sites::{
    both, insiders, outsiders, people, Person, Site, Team, A, B, NOTHING, SAME, SHARED,
};
use super::*;
use brigalow_server::routes::{all, Route, Rule};
use futures_util::future::join_all;

/// What one request asks for, and sends.
pub(crate) struct Ask {
    pub method: String,
    pub path: String,
    pub sends: Sends,
}
#[derive(Clone)]
pub(crate) enum Sends {
    Nothing,
    Form(Vec<(&'static str, String)>),
    Json(Value),
    /// A file, with the fields of its form.
    File(Vec<(&'static str, String)>),
    Plain,
}
/// What came back: the status, the headers, and the text. A zip's files are unpacked.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    pub status: u16,
    pub text: String,
}
impl Answer {
    /// Every word or ID of a team's that's in it.
    pub(crate) fn marks(&self, team: &Team) -> Vec<String> {
        let text = self.text.to_lowercase();
        let mut found = vec![];
        for mark in [team.mark.to_string(), team.ids()] {
            for (at, _) in text.match_indices(&mark) {
                let start = text[..at]
                    .char_indices()
                    .rev()
                    .nth(30)
                    .map_or(0, |(i, _)| i);
                let end = text[at..]
                    .char_indices()
                    .nth(50)
                    .map_or(text.len(), |(i, _)| at + i);
                found.push(text[start..end].replace('\n', " "));
            }
        }
        found
    }
    /// The same, with what whoever asked typed themselves taken out.
    fn without(mut self, typed: &[String]) -> Self {
        for word in typed.iter().filter(|w| !w.is_empty()) {
            self.text = self.text.replace(word.as_str(), "TYPED");
        }
        self
    }
    /// What's different each time evened out: IDs that the server has just made up, times from just now, and what depends on
    /// those. An older time stays, because another team may be why it's another one.
    pub(crate) fn even(mut self) -> Self {
        let known = [A.ids(), B.ids(), NOTHING.to_string()[..8].to_string()];
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+');
        let recent = |seconds: i64| seconds > auth::now() - 600;
        let clock = |t: &str| {
            // Postgres says how far it is from UTC as well.
            let t = t.split('+').next().unwrap_or_default();
            let parts: Vec<&str> = t.split(':').collect();
            (2..4).contains(&parts.len()) && parts.iter().all(|p| p.parse::<f32>().is_ok())
        };
        let even = |t: &str| {
            let hex = t.bytes().all(|b| b.is_ascii_hexdigit());
            let ours = known.iter().any(|k| t.starts_with(k));
            let rfc = &time::format_description::well_known::Rfc3339;
            match t.len() {
                36 if t.parse::<Uuid>().is_ok() => (!ours).then_some("NEW-ID"),
                64 if hex => Some("HASH"),
                // The start of an ID, for people.
                8 if hex && !ours && t.bytes().any(|b| b.is_ascii_digit()) => Some("NEW-ID"),
                // In seconds, or in thousandths of one.
                10 | 13 if t.parse::<i64>().is_ok() => {
                    let seconds = t[..10].parse().unwrap();
                    recent(seconds).then_some("TIME")
                }
                _ if clock(t) => Some("TIME"),
                _ => {
                    let time = time::OffsetDateTime::parse(t, rfc).ok()?;
                    recent(time.unix_timestamp()).then_some("TIME")
                }
            }
        };
        let text = std::mem::take(&mut self.text);
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            let (word, after) = rest.split_at(end);
            let bare = word.trim_matches([':', '.', '-', '+']);
            // Something like `blocked:<id>:<time>:<who>` is several in one.
            let parts = || bare.split(':').map(|p| even(p).unwrap_or(p));
            let new = match even(bare) {
                Some(even) => even.to_string(),
                None => parts().collect::<Vec<_>>().join(":"),
            };
            match bare.is_empty() {
                true => self.text.push_str(word),
                false => self.text.push_str(&word.replace(bare, &new)),
            }
            let next = after.chars().next().map_or(0, char::len_utf8);
            self.text.push_str(&after[..next]);
            rest = &after[next..];
        }
        self
    }
}
/// The first place where two answers differ, for a message.
pub(crate) fn difference(one: &Answer, other: &Answer) -> String {
    let same = one
        .text
        .bytes()
        .zip(other.text.bytes())
        .take_while(|(a, b)| a == b);
    let at = same.count();
    let part = |text: &str| {
        let from = at.saturating_sub(80);
        String::from_utf8_lossy(&text.as_bytes()[from..text.len().min(at + 160)]).into_owned()
    };
    format!(
        "{} and {}\n--- {}\n+++ {}",
        one.status,
        other.status,
        part(&one.text),
        part(&other.text)
    )
}
fn unpacked(bytes: &[u8]) -> String {
    use std::io::Read;
    let Ok(mut zip) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    let mut text = String::new();
    for n in 0..zip.len() {
        let mut file = zip.by_index(n).unwrap();
        let mut content = vec![];
        file.read_to_end(&mut content).unwrap();
        text += &format!(
            "{}\n{}\n",
            file.name().unwrap(),
            String::from_utf8_lossy(&content)
        );
    }
    text
}
impl Site {
    pub(crate) async fn ask(&self, who: Option<&Person>, ask: &Ask) -> Answer {
        let mut request = Request::builder()
            .method(&*ask.method)
            .uri(&ask.path)
            .header("origin", "https://brigalow.test");
        let mut csrf = String::new();
        if let Some(who) = who {
            let pass = self.pass(who);
            csrf.clone_from(&pass.1);
            request = match who.token() {
                true => request.header("authorization", format!("Bearer {}", pass.0)),
                false => request
                    .header("cookie", &pass.0)
                    .header("x-csrf-token", &pass.1),
            };
        }
        let form = |fields: &[(&str, String)]| {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("csrf", &csrf);
            for (name, value) in fields {
                form.append_pair(name, value);
            }
            form.finish()
        };
        let (kind, body) = match &ask.sends {
            Sends::Nothing => (None, String::new()),
            Sends::Form(fields) => (Some("application/x-www-form-urlencoded"), form(fields)),
            Sends::Json(value) => (Some("application/json"), value.to_string()),
            Sends::Plain => (Some("application/octet-stream"), "Get-Date\r\n".into()),
            Sends::File(fields) => {
                let mut body = String::new();
                let csrf = ("csrf", csrf.clone());
                for (name, value) in std::iter::once(&csrf).chain(fields) {
                    body += &format!(
                        "--B\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                    );
                }
                body += "--B\r\ncontent-disposition: form-data; name=\"file\"; filename=\"Sent.ps1\"\r\n\r\nGet-Date\r\n\r\n--B--\r\n";
                (Some("multipart/form-data; boundary=B"), body)
            }
        };
        if let Some(kind) = kind {
            request = request.header("content-type", kind);
        }
        let request = request.body(Body::from(body)).unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let mut headers = response.headers().clone();
        // It changes with each of the things that are evened out.
        headers.remove("content-length");
        let headers = format!("{headers:?}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let text = format!("{headers}\n{}", unpacked(&bytes));
        Answer { status, text }
    }
    /// Every row that names a team's words or IDs, as text.
    pub(crate) async fn rows_of(&self, team: &Team) -> std::collections::BTreeSet<String> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname='brigalow' ORDER BY 1",
        )
        .fetch_all(&self.admin)
        .await
        .unwrap();
        let each = tables.iter().map(|table| {
            format!(
                "SELECT '{table} '||t::text AS line FROM brigalow.{table} t WHERE t::text ~* $1"
            )
        });
        let all = each.collect::<Vec<_>>().join(" UNION ALL ");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(all))
            .bind(format!("{}|{}", team.mark, team.ids()))
            .fetch_all(&self.admin)
            .await
            .unwrap();
        rows.into_iter().collect()
    }
    /// What has happened to a team's rows since. Somebody else's log can have an ID that they typed themselves.
    async fn touched(
        &self,
        team: &Team,
        before: &std::collections::BTreeSet<String>,
    ) -> Vec<String> {
        let now = self.rows_of(team).await;
        let theirs = format!("audit_entries ({},", team.org());
        let typed = |row: &&String| {
            row.starts_with("audit_entries ") && (A.org() == B.org() || !row.starts_with(&theirs))
        };
        let new = now.difference(before).filter(|row| !typed(row));
        new.chain(before.difference(&now)).cloned().collect()
    }
}
/// Whose things a request names.
#[derive(Clone, Copy)]
enum Aim {
    At(&'static Team),
    /// IDs that nothing has.
    Nothing,
}
impl Aim {
    fn thing(self, what: &str) -> Uuid {
        match self {
            Self::At(team) => team.thing(what),
            Self::Nothing => NOTHING,
        }
    }
    fn person(self, who: &str) -> String {
        match self {
            Self::At(team) => auth::hash(&team.actor(who)),
            Self::Nothing => auth::hash("nobody"),
        }
    }
    /// Everything of theirs that `asks` can put in a request, to take out of what comes back.
    fn typed(self, ask: &Ask) -> Vec<String> {
        let sent = match &ask.sends {
            Sends::Form(fields) | Sends::File(fields) => {
                fields.iter().map(|(_, v)| v.clone()).collect()
            }
            Sends::Json(value) => vec![value.to_string()],
            Sends::Nothing | Sends::Plain => vec![],
        };
        let all = format!("{} {}", ask.path, sent.join(" "));
        let mut typed = vec![];
        for (at, _) in all.match_indices(|c: char| c.is_ascii_hexdigit()) {
            let id = all.get(at..at + 36).filter(|t| t.parse::<Uuid>().is_ok());
            typed.extend(id.map(String::from));
        }
        typed.retain(|id| *id != B.org().to_string());
        typed.extend([self.person("sender"), self.person("owner")]);
        typed
    }
}
/// The kind of thing that an address has the ID of, by the word before it.
fn kind(path: &str) -> Option<&str> {
    let (before, _) = path
        .split_once("/{id}")
        .or_else(|| path.split_once("/{key}"))?;
    before.rsplit('/').next()
}
/// The things to ask about at an address with an ID in it. A file's own page is about every file, because each shows
/// something else. Anything that's done to a file needs one where it can be done.
fn things(route: &Route) -> Vec<&'static str> {
    let path = route.path;
    let Some(kind) = kind(path) else {
        return vec![""];
    };
    let ends = |end: &str| path.ends_with(end);
    match kind {
        "scripts" if ends("/scripts/{id}") => Team::files().collect(),
        "scripts" if ends("/mistake") => vec!["rejected"],
        "scripts" if ends("/decisions") || ends("/withdraw") || ends("/now") => vec!["waiting"],
        "scripts" if ends("/needed") => vec!["overdue"],
        "scripts" if ends("/read") => vec!["unread"],
        "scripts" if ends("/original") => vec!["signed", "listed"],
        "scripts" if ends("/downloads") => vec!["collected", "signed"],
        // Two people can't both stop it.
        "scripts" if ends("/stop") => vec!["signed"],
        "scripts" => vec!["collected"],
        "folders" => vec!["folder", "donefolder"],
        "requests" if ends("/withdraw") => vec!["waiting"],
        "requests" if route.method == "GET" => vec!["artifact", "waiting", "nobody"],
        "requests" => vec!["artifact"],
        "keys" if ends("/windows") => vec!["offline"],
        "keys" => vec!["certificate", "offline"],
        "policies" if route.method == "POST" => vec!["proposal"],
        "policies" => vec!["review"],
        // Nobody can close one twice.
        "windows" if path.starts_with("/orgs/") => vec!["otherwindow"],
        "windows" => vec!["window"],
        "projects" => vec!["project"],
        "tokens" => vec!["token"],
        "users" => vec!["sender", "owner"],
        other => panic!("say what to ask about at {path}: nothing here knows {other}"),
    }
}
/// The address, filled in.
fn address(route: &Route, org: Uuid, aim: Aim, what: &str) -> String {
    let id = match what {
        "" => String::new(),
        "token" => match aim {
            Aim::At(team) => team.token().to_string(),
            Aim::Nothing => NOTHING.to_string(),
        },
        _ if route.path.contains("{key}") => aim.person(what),
        _ => aim.thing(what).to_string(),
    };
    let name = match aim {
        _ if route.path.contains("/fonts/") => "inter.woff2".into(),
        Aim::At(team) => team.word("review"),
        Aim::Nothing => A.word("review"),
    };
    let path = route.path.replace("{org}", &org.to_string());
    path.replace("{id}", &id)
        .replace("{key}", &id)
        .replace("{name}", &name)
        .replace("{provider}", "valid")
        .replace("{topic}", "github")
}
/// What to send to an address, so that it gets as far as looking for the thing. Whoever adds a route that takes something has to
/// say here what that is.
fn sends(route: &Route, aim: Aim) -> Sends {
    if route.method == "GET" || route.method == "DELETE" {
        return Sends::Nothing;
    }
    let form = |fields: &[(&'static str, &str)]| {
        let fields = fields.iter().map(|(n, v)| (*n, (*v).to_string()));
        Sends::Form(fields.collect())
    };
    let project = aim.thing("project").to_string();
    let key = aim.thing("certificate").to_string();
    let why = "Because the test says so";
    let now = auth::now();
    match route.path {
        "/v1/orgs/{org}/projects" => {
            Sends::Json(json!({"name":"Made here","request_id":Uuid::new_v4()}))
        }
        "/v1/orgs/{org}/tokens" => Sends::Json(
            json!({"project":project,"policy":aim.thing("auto"),"expires_at":now + 600}),
        ),
        "/v1/orgs/{org}/projects/{id}/keys" => {
            Sends::Json(json!({"algorithm":"p256","purpose":"test","offline":false}))
        }
        path if path.starts_with("/v1/orgs/{org}/keys/{id}/") && path.ends_with("/windows") => {
            Sends::Json(
                json!({"name":"Made here","starts_at":now + 600_000,"ends_at":now + 600_060,"cap":1}),
            )
        }
        path if path.starts_with("/v1/orgs/{org}/keys/{id}/") => Sends::Json(json!({})),
        "/v1/orgs/{org}/projects/{id}/policies" => Sends::Json(
            json!({"name":"made-here","key":key,"purpose":"intake","claims":{},
            "algorithms":["rsa3072"],"timestamp":"disabled"}),
        ),
        "/v1/orgs/{org}/projects/{id}/sign-requests" => Sends::Json(
            json!({"request_id":Uuid::new_v4(),"policy":aim.thing("auto"),
            "digest_alg":"sha256","digest":vec![3; 32],"artifact_name":"Sent.bin","format":"raw"}),
        ),
        "/v1/orgs/{org}/requests/{id}/decisions" => {
            Sends::Json(json!({"decision":"deny","reason":why}))
        }
        "/v1/orgs/{org}/windows/{id}/close" => Sends::Nothing,
        "/v1/orgs/{org}/projects/{id}/scripts" => Sends::Plain,
        "/v1/orgs/{org}/projects/{id}/scripts/known" => {
            let sha256 = auth::hash(SAME);
            Sends::Json(json!({"files":[{"name":SHARED,"sha256":sha256}]}))
        }
        "/v1/orgs/{org}/projects/{id}/folders" => {
            Sends::Json(json!({"name":"Made here","files":1}))
        }
        "/v1/orgs/{org}/folders/{id}" => Sends::Json(json!({"files":1})),
        "/v1/orgs/{org}/folders/{id}/files" => Sends::Plain,
        "/orgs/{org}/scripts" => Sends::File(vec![("project", project)]),
        "/orgs/{org}/folders/{id}/files" => Sends::File(vec![("path", "Sent.ps1".into())]),
        "/orgs/{org}/folders" => {
            form(&[("project", &project), ("name", "Made here"), ("files", "1")])
        }
        "/orgs/{org}/folders/{id}" => form(&[("files", "1")]),
        "/orgs/{org}/signed/hand-over" => form(&[
            ("file", &aim.thing("collected").to_string()),
            ("to", &aim.person("owner")),
        ]),
        "/orgs/{org}/threats" => {
            let listed = match aim {
                Aim::At(team) => format!("cleared.{}.example", team.word("address")),
                Aim::Nothing => "nothing.example".into(),
            };
            form(&[
                ("feed", super::sites::FEED),
                ("listed", &listed),
                ("reason", why),
            ])
        }
        "/orgs/{org}/retention" => form(&[("signed", "90"), ("other", "45")]),
        "/orgs/{org}/retention/review" => form(&[("months", "2")]),
        "/orgs/{org}/users/{key}" => form(&[
            ("do", "save"),
            ("role", "submitter"),
            ("type", "ps1"),
            ("projects", "chosen"),
            ("project_role", &format!("{project}:approver")),
        ]),
        "/orgs/{org}/keys" => form(&[
            ("project", &project),
            ("purpose", "test"),
            ("algorithm", "p256"),
        ]),
        "/orgs/{org}/keys/{id}" => form(&[("do", "disable")]),
        "/orgs/{org}/policies" => form(&[
            ("project", &project),
            ("key", &key),
            ("name", "made-there"),
            ("purpose", "intake"),
            ("timestamp", "disabled"),
            ("review", "none"),
        ]),
        "/orgs/{org}/windows" => form(&[
            ("key", &aim.thing("offline").to_string()),
            ("name", "Made here"),
            ("duration_hours", "1"),
        ]),
        "/orgs/{org}/projects" => form(&[
            ("name", "Made there"),
            ("request_id", &Uuid::new_v4().to_string()),
        ]),
        path if path.ends_with("/decisions") => form(&[("decision", "deny"), ("reason", why)]),
        path if path.ends_with("/withdraw") || path.ends_with("/mistake") => {
            form(&[("reason", why)])
        }
        path if path.ends_with("/needed") || path.ends_with("/stop") => form(&[("reason", why)]),
        path if path.ends_with("/hold") => form(&[("do", "hold"), ("reason", why)]),
        path if path.ends_with("/read") => form(&[("do", "fine"), ("found", "1")]),
        path if path.ends_with("/check-again")
            || path.ends_with("/close")
            || path.ends_with("/test") =>
        {
            form(&[])
        }
        path if path.ends_with("/confirm")
            || path.ends_with("/remove")
            || path.ends_with("/logout") =>
        {
            form(&[])
        }
        path if path.starts_with("/auth/") => form(&[("state", "wrong"), ("code", "wrong")]),
        path => panic!("say what to send to {path}"),
    }
}
/// What to add to an address, because a page shows more with it. A search or a filter can say what a list doesn't.
fn queries(route: &Route, aim: Aim) -> Vec<String> {
    let each = |all: &[&str]| all.iter().map(|q| (*q).to_string()).collect::<Vec<_>>();
    // Part of every word of Payroll's. A page repeats what somebody searched for, and this isn't one of their words.
    let mark = &A.mark[1..];
    match (route.method.as_str(), route.path) {
        ("GET", "/orgs/{org}/scripts") => {
            let mut all = each(&[
                "",
                "?show=review",
                "?show=busy",
                "?show=signed",
                "?show=stopped",
            ]);
            all.extend([
                format!("?q={mark}"),
                format!("?q={SHARED}"),
                format!("?q={}", "d".repeat(64)),
            ]);
            all
        }
        ("GET", "/orgs/{org}/signed" | "/orgs/{org}/signed/export") => {
            let mut all = each(&[
                "",
                "?read=yes",
                "?read=no",
                "?read=review",
                "?read=blocked",
                "?read=due",
                "?read=overdue",
            ]);
            all.extend(each(&[
                "?owner=me",
                "?owner=none",
                "?timestamp=no",
                "?choose=true",
            ]));
            all.extend([
                format!("?q={mark}"),
                format!("?owner={mark}"),
                format!("?person={}", aim.person("owner")),
            ]);
            all.extend([
                format!("?key={}", aim.thing("certificate")),
                format!("?code={}", aim.thing("signed")),
            ]);
            all
        }
        ("GET", "/orgs/{org}/audit") => {
            let mut all = each(&["", "?show=scripts", "?show=decisions", "?show=access"]);
            all.extend([
                format!("?q={mark}"),
                "?before=40".into(),
                "?before=80".into(),
            ]);
            all
        }
        ("GET", "/orgs/{org}/audit/export") => each(&["?format=csv", "?format=jsonl"]),
        ("GET", "/orgs/{org}/users") => vec![
            String::new(),
            format!("?q={mark}"),
            format!("?project={}", aim.thing("project")),
        ],
        ("GET", "/orgs/{org}/folders/{id}") => each(&["", "?show=left_out", "?show=review"]),
        ("GET", "/orgs/{org}/folders/{id}/signed") => {
            let name = match aim {
                Aim::At(team) => format!("{}.ps1", team.word("foldersigned")),
                Aim::Nothing => "Nothing.ps1".into(),
            };
            vec![format!("?from={name}&to={name}")]
        }
        ("POST", "/v1/orgs/{org}/projects/{id}/scripts") => each(&["?name=Sent.ps1"]),
        ("POST", "/v1/orgs/{org}/folders/{id}/files") => each(&["?path=Sent.ps1"]),
        _ => each(&[""]),
    }
}
/// Every request for one address.
fn asks(route: &Route, org: Uuid, aim: Aim) -> Vec<Ask> {
    let mut all = vec![];
    for what in things(route) {
        for query in queries(route, aim) {
            all.push(Ask {
                method: route.method.to_string(),
                path: address(route, org, aim, what) + &query,
                sends: sends(route, aim),
            });
        }
    }
    // The help pages with something of the organisation's in them.
    if route.path.ends_with("{topic}") {
        for topic in ["azure-devops", "vs-code"] {
            let path = route.path.replace("{org}", &org.to_string());
            all.push(Ask {
                method: "GET".into(),
                path: path.replace("{topic}", topic),
                sends: Sends::Nothing,
            });
        }
    }
    all
}
/// Whether a request names anything that can be another team's, in its address or in what it sends.
fn names_something(route: &Route) -> bool {
    kind(route.path).is_some()
        || matches!(route.rule, Rule::One(_))
        || matches!(
            route.path,
            "/v1/orgs/{org}/tokens"
                | "/orgs/{org}/keys"
                | "/orgs/{org}/windows"
                | "/orgs/{org}/threats"
                | "/orgs/{org}/signed/hand-over"
        ) && route.method == "POST"
        // In what comes after the address.
        || matches!(route.path, "/orgs/{org}/signed" | "/orgs/{org}/signed/export")
        || (route.path == "/orgs/{org}/users" && route.method == "GET")
}
/// What one person can find out at one address. Returns what's wrong, and whether any of their own team's things were there.
async fn look(with: &Site, without: &Site, who: &Person, route: &Route) -> (Vec<String>, bool) {
    let (mut wrong, mut opened) = (vec![], false);
    let say = |what: &str, ask: &Ask, detail: String| {
        format!(
            "{} {} as {}: {what}\n{detail}",
            ask.method, ask.path, who.who
        )
    };
    let refused = who.limited() && matches!(route.rule, Rule::Closed(_));
    let name = names_something(route);
    if name {
        // With each of Payroll's IDs, the answer is the same as with one that nothing has.
        let (theirs, none) = (
            asks(route, B.org(), Aim::At(&A)),
            asks(route, B.org(), Aim::Nothing),
        );
        for (one, other) in theirs.iter().zip(&none) {
            let found = with.ask(Some(who), one).await;
            let nothing = with.ask(Some(who), other).await;
            let found = found.without(&Aim::At(&A).typed(one)).even();
            let nothing = nothing.without(&Aim::Nothing.typed(other)).even();
            if found != nothing {
                wrong.push(say(
                    "it's not the same as for something that doesn't exist",
                    one,
                    difference(&found, &nothing),
                ));
            }
            if !found.marks(&A).is_empty() {
                wrong.push(say("it names", one, found.marks(&A).join("\n")));
            }
            if refused && !matches!(found.status, 403 | 404) {
                wrong.push(say("it isn't refused", one, String::new()));
            }
        }
    }
    if !name || route.method == "GET" {
        // And whatever else it shows is the same on a site that never had Payroll.
        for one in asks(route, B.org(), Aim::At(&B)) {
            let mut last = None;
            for _ in 0..3 {
                let (here, there) =
                    tokio::join!(with.ask(Some(who), &one), without.ask(Some(who), &one));
                let (here, there) = (here.even(), there.even());
                let same = here == there;
                last = Some((here, there));
                // A page can say how long ago something was, and that can change between the two.
                if same || route.method != "GET" {
                    break;
                }
            }
            let (here, there) = last.unwrap();
            if here != there {
                wrong.push(say(
                    "the page isn't the same without the other team",
                    &one,
                    difference(&here, &there),
                ));
            }
            let status = here.status;
            opened |= status < 300;
            let found = here.marks(&A);
            if !found.is_empty() {
                wrong.push(say("it names", &one, found.join("\n")));
            }
            if refused && !matches!(status, 403 | 404) {
                wrong.push(say("it isn't refused", &one, String::new()));
            }
            // A link that only says no is a hint that there's something there.
            let link = address(route, B.org(), Aim::At(&B), "");
            if refused && route.method == "GET" {
                let home = format!("/orgs/{}", B.org());
                let menu = Ask {
                    method: "GET".into(),
                    path: home,
                    sends: Sends::Nothing,
                };
                if with
                    .ask(Some(who), &menu)
                    .await
                    .text
                    .contains(&format!("href=\"{link}\""))
                {
                    wrong.push(say("the menu has a link to it", &one, String::new()));
                }
            }
        }
    }
    (wrong, opened)
}
/// Somebody in another organisation, at this one's own addresses. That stays as it is when teams are projects.
async fn look_next_door(with: &Site, who: &Person, route: &Route) -> Vec<String> {
    let mut wrong = vec![];
    let (theirs, none) = (
        asks(route, A.org(), Aim::At(&A)),
        asks(route, A.org(), Aim::Nothing),
    );
    for (one, other) in theirs.iter().zip(&none) {
        let found = with.ask(Some(who), one).await;
        let nothing = with.ask(Some(who), other).await;
        let found = found.without(&Aim::At(&A).typed(one)).even();
        let nothing = nothing.without(&Aim::Nothing.typed(other)).even();
        let what = match found.marks(&A) {
            _ if found != nothing => difference(&found, &nothing),
            marks if !marks.is_empty() => marks.join("\n"),
            _ if found.status < 300 => "it's let in".into(),
            _ => continue,
        };
        wrong.push(format!(
            "{} {} as {} from next door: {what}",
            one.method, one.path, who.who
        ));
    }
    wrong
}
/// Stops with everything that's wrong, not only the first.
pub(crate) fn nothing_wrong(wrong: Vec<String>) {
    let many = wrong.len();
    let first: Vec<String> = wrong.into_iter().take(25).collect();
    assert!(many == 0, "{many} wrong:\n\n{}", first.join("\n\n"));
}

/// AT-TEN-02: nobody in one team can find out anything about another, at any address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_ten_02_no_address_says_anything_about_another_team() {
    let (with, without) = Box::pin(both()).await;
    let (team, routes) = (outsiders(), all());
    // Team A looks at everything of its own first, on the same server. Whatever that leaves in memory is there when team B asks.
    let theirs = people(&A);
    for some in routes
        .iter()
        .filter(|r| r.method == "GET" && r.rule != Rule::Nothing)
        .collect::<Vec<_>>()
        .chunks(8)
    {
        let asks = some.iter().flat_map(|r| asks(r, A.org(), Aim::At(&A)));
        let asks: Vec<Ask> = asks.collect();
        let each = asks.iter().flat_map(|one| {
            let with = &with;
            theirs
                .iter()
                .map(move |who| Box::pin(with.ask(Some(who), one)))
        });
        join_all(each).await;
    }
    let before = with.rows_of(&A).await;
    let mut wrong = vec![];
    // First everything that only shows something, then what changes something. That way both sites go through the same things
    // in the same order, and stay alike.
    let (shows, changes): (Vec<_>, Vec<_>) = routes
        .iter()
        .filter(|r| r.rule != Rule::Nothing)
        .partition(|r| r.method == "GET");
    let mut opened = std::collections::BTreeSet::new();
    // The log has who was refused and who downloaded what, in the order that it happened. So the pages that show or count it come
    // first, one at a time, as whoever can open them.
    let (log, shows): (Vec<_>, Vec<_>) = shows.into_iter().partition(|r| {
        ["/audit", "/audit/export", "/siem", "/downloads"]
            .iter()
            .any(|end| r.path.ends_with(end))
    });
    for route in &log {
        for who in team.iter().filter(|p| matches!(p.who, "admin" | "auditor")) {
            let (more, yes) = Box::pin(look(&with, &without, who, route)).await;
            wrong.extend(more);
            if yes {
                opened.insert(route.path);
            }
        }
    }
    for route in &log {
        for who in team
            .iter()
            .filter(|p| !matches!(p.who, "admin" | "auditor"))
        {
            wrong.extend(Box::pin(look(&with, &without, who, route)).await.0);
        }
        if A.org() != B.org() {
            for who in &team {
                wrong.extend(Box::pin(look_next_door(&with, who, route)).await);
            }
        }
    }
    for some in shows.chunks(4) {
        let each = some.iter().flat_map(|route| {
            let (with, without) = (&with, &without);
            team.iter().map(move |who| {
                Box::pin(async move {
                    let (mut wrong, opened) = look(with, without, who, route).await;
                    if A.org() != B.org() {
                        wrong.extend(look_next_door(with, who, route).await);
                    }
                    (route.path, wrong, opened)
                })
            })
        });
        for (path, more, yes) in join_all(each).await {
            wrong.extend(more);
            if yes {
                opened.insert(path);
            }
        }
    }
    // Or everybody was only told to sign in, and the same answer everywhere says nothing.
    for route in log.iter().chain(&shows) {
        // Once they share an organisation, nobody here may open what's closed.
        let closed = A.org() == B.org() && matches!(route.rule, Rule::Closed(_));
        if !closed && !opened.contains(route.path) {
            wrong.push(format!("{} didn't open for anybody", route.path));
        }
    }
    let touched = with.touched(&A, &before).await;
    if !touched.is_empty() {
        wrong.push(format!("a page changed {touched:#?}"));
    }
    let mut before = with.rows_of(&A).await;
    for route in changes {
        for who in &team {
            wrong.extend(Box::pin(look(&with, &without, who, route)).await.0);
            if A.org() != B.org() {
                wrong.extend(Box::pin(look_next_door(&with, who, route)).await);
            }
        }
        let touched = with.touched(&A, &before).await;
        if !touched.is_empty() {
            wrong.push(format!(
                "{} {} changed {touched:#?}",
                route.method, route.path
            ));
            before = with.rows_of(&A).await;
        }
    }
    // What shows nothing can't name anybody, whoever asks. A browser that nobody has signed in with is enough.
    for route in routes.iter().filter(|r| r.rule == Rule::Nothing) {
        for one in asks(route, B.org(), Aim::At(&B)) {
            let found = with.ask(None, &one).await.marks(&A);
            if !found.is_empty() {
                wrong.push(format!("{} {}: {found:?}", one.method, one.path));
            }
        }
    }
    nothing_wrong(wrong);
    with.close().await;
    without.close().await;
}

/// AT-TEN-03: the walk can find everything. Without this, a page that nobody asks for would look as if it had no leak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_ten_03_the_walk_finds_every_word_as_somebody_who_may_see_it() {
    let (with, without) = Box::pin(both()).await;
    without.close().await;
    let (team, routes) = (insiders(), all());
    // Whoever sees the whole organisation.
    let whole: Vec<&Person> = team
        .iter()
        .filter(|p| matches!(p.who, "admin" | "auditor" | "custodian"))
        .collect();
    let mut seen = String::new();
    for route in routes.iter().filter(|r| r.method == "GET") {
        let asks = asks(route, A.org(), Aim::At(&A));
        let each = asks.iter().flat_map(|one| {
            let with = &with;
            whole
                .iter()
                .map(move |who| Box::pin(with.ask(Some(who), one)))
        });
        for answer in join_all(each).await {
            seen += &answer.text;
        }
    }
    let seen = seen.to_lowercase();
    let missing: Vec<String> = A
        .words()
        .into_iter()
        .filter(|w| !seen.contains(w))
        .collect();
    assert!(
        missing.is_empty(),
        "nothing that was walked shows {missing:?}"
    );

    // And at each address that names something, it's there for somebody: what's sent is good enough to get that far.
    let mut wrong = vec![];
    let mut each: Vec<_> = routes.iter().filter(|r| names_something(r)).collect();
    // What ends somebody's session or turns the key off comes last, or nothing after it would work.
    each.sort_by_key(|r| {
        let ends = r.path.contains("/users/")
            || ["/keys/{id}", "/disable", "/retire"]
                .iter()
                .any(|e| r.path.ends_with(e));
        (r.method != "GET", ends)
    });
    for route in each {
        let (theirs, none) = (
            asks(route, A.org(), Aim::At(&A)),
            asks(route, A.org(), Aim::Nothing),
        );
        let mut told = false;
        for (one, other) in theirs.iter().zip(&none) {
            for who in &team {
                let nothing = with.ask(Some(who), other).await;
                let found = with.ask(Some(who), one).await;
                told |= found.without(&Aim::At(&A).typed(one)).even()
                    != nothing.without(&Aim::Nothing.typed(other)).even();
            }
        }
        if !told {
            wrong.push(format!(
                "{} {} says the same about something real as about nothing, to everybody",
                route.method, route.path
            ));
        }
    }
    nothing_wrong(wrong);
    with.close().await;
}

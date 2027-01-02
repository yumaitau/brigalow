//! Turns stored actors into names people recognise. Display only: permissions and approval
//! exclusions compare actors, because names can change and two people can share one.
use crate::AppState;
use brigalow_core::approvals::{
    group_entry, group_of, group_parts, Approval, Rule, ANY_REVIEWER, GROUP_PREFIX,
};
use brigalow_store::{access::Approvers, people::Person, Error, Tenant};
use std::collections::HashMap;
use uuid::Uuid;

/// Trims a name from the identity provider and drops characters that could disguise it.
pub(crate) fn clean(value: &str, max: usize) -> Option<String> {
    let visible: String = value
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !brigalow_core::text::disguises(*c))
        .collect();
    let joined = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    let short: String = joined.chars().take(max).collect();
    (!short.is_empty()).then_some(short)
}
/// The repository or pipeline behind a build system's identity.
fn repository(issuer: &str, subject: &str) -> Option<String> {
    // The issuer comes from the server's own settings, and its signature was checked.
    if issuer.starts_with("https://token.actions.") {
        let (owner, name) = subject
            .strip_prefix("repo:")?
            .split(':')
            .next()?
            .split_once('/')?;
        let plain = |part: &str| part.split('@').next().and_then(|p| clean(p, 100));
        return Some(format!("{}/{} on GitHub", plain(owner)?, plain(name)?));
    }
    // "p://organisation/project/pipeline". The names can have spaces in them.
    if issuer.starts_with("https://vstoken.dev.azure.com/") {
        let mut parts = subject.strip_prefix("p://")?.splitn(3, '/');
        let mut next = || parts.next().and_then(|p| clean(p, 100));
        let (organisation, project, pipeline) = (next()?, next()?, next()?);
        // Brigalow adds the pipeline's number, to tell apart two with the same name.
        let pipeline = pipeline
            .rsplit_once('#')
            .map_or(&*pipeline, |(name, _)| name);
        return Some(format!(
            "{pipeline} in {organisation}/{project} on Azure DevOps"
        ));
    }
    // Any GitLab, because most organisations run their own at an address of their choice.
    let rest = subject.strip_prefix("project_path:")?;
    let (path, tail) = rest.split_once(":ref_type:")?;
    let (ref_type, ref_name) = tail.split_once(":ref:")?;
    if !matches!(ref_type, "branch" | "tag") || ref_name.is_empty() {
        return None;
    }
    let parts: Vec<String> = path
        .split('/')
        .map(|part| clean(part, 100))
        .collect::<Option<Vec<_>>>()?;
    if parts.len() < 2 {
        return None;
    }
    Some(format!("{} on GitLab", parts.join("/")))
}
/// OIDC actors are stored as a JSON [issuer, subject] pair. Show just enough to tell people apart.
pub(crate) fn short_id(actor: &str) -> String {
    let (issuer, subject) = serde_json::from_str::<(String, String)>(actor)
        .unwrap_or_else(|_| (String::new(), actor.into()));
    if let Some(pipeline) = repository(&issuer, &subject) {
        return pipeline;
    }
    if subject.chars().count() > 12 {
        format!("{}\u{2026}", subject.chars().take(12).collect::<String>())
    } else {
        subject
    }
}
/// The sign-in services that an organisation's people use: each one's issuer, and the name on its sign-in button. A directory group
/// belongs to one of them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Services(pub Vec<(String, String)>);
impl Services {
    pub(crate) fn of(state: &AppState, org: Uuid) -> Self {
        let all = state.identity.iter().flat_map(|i| &i.config.authorities);
        let mut services: Vec<(String, String)> = vec![];
        for a in all.filter(|a| a.org_id == org && a.human.is_some()) {
            if !services.iter().any(|(issuer, _)| *issuer == a.issuer) {
                services.push((a.issuer.clone(), a.name.clone()));
            }
        }
        Self(services)
    }
    pub(crate) fn has(&self, issuer: &str) -> bool {
        self.0.iter().any(|(known, _)| known == issuer)
    }
    /// The name of each, if there's more than one. Otherwise nobody has to know that there is such a thing.
    pub(crate) fn several(&self) -> Vec<String> {
        match self.0.len() {
            0 | 1 => vec![],
            _ => self.0.iter().map(|(_, name)| name.clone()).collect(),
        }
    }
    /// What to call the group with this key: its ID or name, and where it's from if it could be from somewhere else.
    pub(crate) fn group(&self, key: &str) -> String {
        let Some((issuer, id)) = group_parts(key) else {
            return key.into();
        };
        match self.0.iter().find(|(known, _)| *known == issuer) {
            Some((_, name)) if self.0.len() > 1 => format!("{id} ({name})"),
            None if !self.0.is_empty() => {
                format!("{id} (from a sign-in service that isn\u{2019}t set up here)")
            }
            _ => id,
        }
    }
    pub(crate) fn groups(&self, rule: &Rule) -> Vec<String> {
        rule.groups().map(|key| self.group(key)).collect()
    }
    /// Writes each group in `approvers` the one way it's compared, because JSON can have spaces in it. False if one isn't a group of
    /// one of these services.
    pub(crate) fn write_groups(&self, approvers: &mut [String]) -> bool {
        approvers.iter_mut().all(|entry| {
            let Some(key) = entry.strip_prefix(GROUP_PREFIX) else {
                return true;
            };
            match serde_json::from_str::<(String, String)>(key) {
                Ok((issuer, id)) if self.has(&issuer) => {
                    *entry = group_entry(&issuer, &id);
                    true
                }
                _ => false,
            }
        })
    }
}
pub(crate) struct People {
    services: Services,
    viewer: String,
    known: HashMap<String, Person>,
    /// Everyone with the Approver role and where they have it, if anything here can be decided by whoever has it.
    approvers: Approvers,
}
impl People {
    pub(crate) async fn load<'a>(
        tenant: &Tenant,
        viewer: &str,
        actors: impl Iterator<Item = &'a str>,
    ) -> Result<Self, Error> {
        let mut wanted: Vec<String> = actors.map(String::from).collect();
        let groups = wanted.iter().filter_map(|a| group_of(a));
        let mut groups: Vec<String> = groups.map(String::from).collect();
        groups.sort_unstable();
        groups.dedup();
        let approvers = match !groups.is_empty() || wanted.iter().any(|a| a == ANY_REVIEWER) {
            true => tenant.approvers(&groups).await?,
            false => Approvers::default(),
        };
        wanted.retain(|a| a != ANY_REVIEWER && group_of(a).is_none());
        wanted.extend(approvers.everybody().cloned());
        wanted.sort_unstable();
        wanted.dedup();
        Ok(Self {
            services: Services::default(),
            viewer: viewer.into(),
            known: tenant.people(&wanted).await?,
            approvers,
        })
    }
    /// For pages that name directory groups.
    pub(crate) fn with(mut self, services: Services) -> Self {
        self.services = services;
        self
    }
    /// What to call the directory groups of this rule.
    pub(crate) fn groups(&self, rule: &Rule) -> Vec<String> {
        self.services.groups(rule)
    }
    pub(crate) fn viewer(&self) -> &str {
        &self.viewer
    }
    /// `full`, for the middle of a sentence.
    /// What to call the API token that sent something, such as "an API token made by Kim Walker". `None` for anyone else.
    pub(crate) fn token(&self, actor: &str) -> Option<String> {
        let called = actor.starts_with("api:").then(|| self.mention(actor))?;
        Some(match called.starts_with("API token made by ") {
            true => format!("an {called}"),
            false => "an API token".into(),
        })
    }
    pub(crate) fn mention(&self, actor: &str) -> String {
        if actor == self.viewer {
            "you".into()
        } else {
            self.full(actor)
        }
    }
    #[cfg(test)]
    pub(crate) fn sample(viewer: &str, known: &[(&str, &str, &str)]) -> Self {
        Self {
            services: Services::default(),
            viewer: viewer.into(),
            approvers: Approvers::default(),
            known: known
                .iter()
                .map(|(actor, name, login)| {
                    let person = Person {
                        name: (*name).into(),
                        login: Some((*login).into()),
                        shared: false,
                        address_moved: false,
                    };
                    ((*actor).to_string(), person)
                })
                .collect(),
        }
    }
    /// For lists: the name, plus the login only where the name alone could mislead.
    pub(crate) fn short(&self, actor: &str) -> String {
        if let Some(key) = group_of(actor) {
            return format!("group {}", self.services.group(key));
        }
        match self.known.get(actor) {
            _ if actor == self.viewer => "You".into(),
            _ if actor == ANY_REVIEWER => "another reviewer".into(),
            Some(p) if !p.shared && !p.name.eq_ignore_ascii_case("you") => p.name.clone(),
            _ => self.full(actor),
        }
    }
    /// Who else could still decide this, by name: only people who can in its own project. Someone in a hurry has to know whom to
    /// call.
    fn others<'a>(&'a self, approval: &'a Approval, project: Uuid) -> Vec<&'a String> {
        let mut who = vec![];
        if approval.rule.any_reviewer() || approval.rule.has_groups() {
            who.extend(
                self.approvers
                    .of_for(project, &approval.rule)
                    .filter(|a| approval.independent_of(a) && !approval.decisions.contains_key(*a)),
            );
        }
        for one in approval
            .remaining()
            .filter(|a| a.as_str() != ANY_REVIEWER && group_of(a).is_none())
        {
            if !who.contains(&one) {
                who.push(one);
            }
        }
        who.retain(|a| **a != self.viewer);
        who
    }
    /// In a few words, for a list or the middle of a sentence.
    pub(crate) fn who_can(&self, approval: &Approval, project: Uuid) -> Option<String> {
        self.any_of(self.others(approval, project).into_iter())
            .or_else(|| {
                // It may be somebody who hasn't signed in yet.
                if approval.rule.any_reviewer() {
                    Some("another reviewer".into())
                } else if approval.rule.has_groups() {
                    Some(match self.groups(&approval.rule).as_slice() {
                        [only] => format!("someone in group {only}"),
                        _ => "someone in the approver groups".into(),
                    })
                } else {
                    None
                }
            })
    }
    /// Whether there's anybody else to name. `whom_to_ask` says what to do if there isn't.
    pub(crate) fn knows_others(&self, approval: &Approval, project: Uuid) -> bool {
        !self.others(approval, project).is_empty()
    }
    /// For the page of the file itself, with how to reach them.
    pub(crate) fn whom_to_ask(&self, approval: &Approval, project: Uuid) -> Option<String> {
        const MOST: usize = 6;
        let who = self.others(approval, project);
        let reach = |a: &String| match self.known.get(a) {
            Some(p) if p.address_moved => p.name.clone(),
            _ => self.full(a),
        };
        let mut names: Vec<_> = who.iter().take(MOST).map(|a| reach(a)).collect();
        if let Some(more) = who.len().checked_sub(MOST).filter(|&n| n > 0) {
            names.push(format!("{more} more"));
        }
        match names.pop() {
            Some(only) if names.is_empty() => Some(only),
            Some(last) => Some(format!("{} or {last}", names.join(", "))),
            None if approval.rule.any_reviewer() && self.approvers.in_teams() => {
                Some("Someone else who\u{2019}s an approver in this project. Nobody else is one yet, so ask your administrator to add one".into())
            }
            None if approval.rule.any_reviewer() => {
                Some("Someone else with the Approver role. Nobody else who has it has signed in yet, so ask your administrator who can".into())
            }
            None if approval.rule.has_groups() => {
                let where_in = match self.groups(&approval.rule).as_slice() {
                    [only] => format!("group {only}"),
                    _ => "the policy\u{2019}s approver groups".into(),
                };
                Some(format!("Someone else in {where_in} with the Approver role. Brigalow doesn\u{2019}t know of anybody else who has both, so ask your administrator"))
            }
            None => None,
        }
    }
    /// Who a policy means by anyone. With teams, an approver in another project isn't one here.
    pub(crate) fn anyone(&self) -> &'static str {
        match self.approvers.in_teams() {
            true => "anyone with the Approver role for its project",
            false => "anyone with the Approver role",
        }
    }
    /// "Alex Chen", "Alex Chen or Sam Riley", "Alex Chen, Sam Riley or 3 others".
    pub(crate) fn any_of<'a>(&self, actors: impl Iterator<Item = &'a String>) -> Option<String> {
        let mut names: Vec<String> = actors.map(|a| self.short(a)).collect();
        if names.len() > 3 {
            let others = names.len() - 2;
            names.truncate(2);
            names.push(format!("{others} others"));
        }
        let last = names.pop()?;
        Some(if names.is_empty() {
            last
        } else {
            format!("{} or {last}", names.join(", "))
        })
    }
    /// For evidence and decisions: the name and the login.
    /// The same in two parts: the name, and the sign-in name.
    pub(crate) fn apart(&self, actor: &str) -> (String, String) {
        let full = self.full(actor);
        match full.rsplit_once(" (") {
            Some((name, login)) => (name.into(), login.trim_end_matches(')').into()),
            None => (full, String::new()),
        }
    }
    pub(crate) fn full(&self, actor: &str) -> String {
        match self.known.get(actor) {
            _ if actor == self.viewer => "You".into(),
            // Someone whose provider sends no name is stored under their short ID.
            Some(p) if p.login.is_none() && p.name == short_id(actor) => p.name.clone(),
            Some(p) => format!(
                "{} ({})",
                p.name,
                p.login.clone().unwrap_or_else(|| short_id(actor))
            ),
            None => short_id(actor),
        }
    }
    pub(crate) fn login(&self, actor: &str) -> String {
        self.known
            .get(actor)
            .and_then(|p| p.login.clone())
            .unwrap_or_else(|| actor.into())
    }
}
/// Names at the start of a sentence. Only our own words get a capital: a sign-in ID is shown as it is.
pub(crate) fn starting(names: &str) -> String {
    if names == "you" || names.starts_with("another reviewer") || names.starts_with("someone in ") {
        sentence(names)
    } else {
        names.into()
    }
}
/// For the start of a sentence.
pub(crate) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn person(name: &str, login: Option<&str>, shared: bool) -> Person {
        Person {
            name: name.into(),
            login: login.map(Into::into),
            shared,
            address_moved: false,
        }
    }
    #[test]
    fn names_never_hide_who_someone_is() {
        let people = People {
            services: Services::default(),
            viewer: "me".into(),
            approvers: Approvers::default(),
            known: HashMap::from([
                ("me".into(), person("Alex Chen", Some("alex@x"), false)),
                ("a".into(), person("Sam Lee", Some("sam@x"), false)),
                ("b".into(), person("Kim Tran", Some("kim.t@x"), true)),
                ("c".into(), person("You", None, false)),
            ]),
        };
        assert_eq!(people.short("me"), "You");
        assert_eq!(people.short("a"), "Sam Lee");
        assert_eq!(people.full("a"), "Sam Lee (sam@x)");
        assert_eq!(people.short("b"), "Kim Tran (kim.t@x)");
        // Naming yourself "You" must not make your upload look like the reader's own.
        assert_eq!(people.short("c"), "You (c)");
        let all = ["a", "b", "c", "d"].map(String::from);
        assert_eq!(people.any_of(all[..0].iter()), None);
        assert_eq!(people.any_of(all[..1].iter()).unwrap(), "Sam Lee");
        assert_eq!(
            people.any_of(all[..2].iter()).unwrap(),
            "Sam Lee or Kim Tran (kim.t@x)"
        );
        assert_eq!(
            people.any_of(all.iter()).unwrap(),
            "Sam Lee, Kim Tran (kim.t@x) or 2 others"
        );
        let unknown = r#"["https://idp.test","289ca2c4-aec1-4898-8069-c449d6797e03"]"#;
        assert_eq!(people.short(unknown), "289ca2c4-aec\u{2026}");
    }
    #[test]
    fn whoever_is_waiting_is_told_whom_to_ask() {
        use brigalow_core::approvals::{Decision, Rule};
        let known = [
            ("sam", "Sam Riley", "sam@example.test"),
            ("alex", "Alex Chen", "alex@example.test"),
            ("jo", "Jo Nguyen", "jo@example.test"),
        ];
        let mut people = People::sample("sam", &known);
        let rule = Rule {
            approvers: vec![ANY_REVIEWER.into()],
            required: 2,
            ttl_seconds: 600,
        };
        let mut approval = Approval::new(rule, "sam".into(), 1).unwrap();
        // Nobody is known yet, which isn't the same as nobody being able to.
        assert_eq!(
            people.who_can(&approval, Uuid::nil()).unwrap(),
            "another reviewer"
        );
        let asked = people.whom_to_ask(&approval, Uuid::nil()).unwrap();
        assert!(asked.starts_with("Someone else with the Approver role"));
        // So a refusal doesn't say "You can ask", and then that there's nobody.
        assert!(!people.knows_others(&approval, Uuid::nil()));
        // Never the author, even if they have the role, or anyone who has already decided.
        people.approvers = Approvers::everywhere(["sam", "jo", "alex"].map(String::from).to_vec());
        assert_eq!(
            people.who_can(&approval, Uuid::nil()).unwrap(),
            "Jo Nguyen or Alex Chen"
        );
        assert!(people.knows_others(&approval, Uuid::nil()));
        assert_eq!(
            people.whom_to_ask(&approval, Uuid::nil()).unwrap(),
            "Jo Nguyen (jo@example.test) or Alex Chen (alex@example.test)"
        );
        approval.decisions.insert("jo".into(), Decision::Approve);
        assert_eq!(people.who_can(&approval, Uuid::nil()).unwrap(), "Alex Chen");
        // A long list ends with how many more there are.
        people.approvers = Approvers::everywhere((0..9).map(|n| format!("p{n}")).collect());
        assert!(people
            .whom_to_ask(&approval, Uuid::nil())
            .unwrap()
            .ends_with(" or 3 more"));
    }
    /// AT-APR-09: where a group is from only matters to people if there's more than one place.
    #[test]
    fn a_group_says_where_it_is_from_only_if_there_are_several_places() {
        let (entra, okta) = ("https://entra.test", "https://okta.test");
        let service = |issuer: &str, name: &str| (issuer.to_string(), name.to_string());
        let one = Services(vec![service(entra, "entra")]);
        let two = Services(vec![service(entra, "entra"), service(okta, "okta")]);
        let here = brigalow_core::approvals::group_key(entra, "CN=Reviewers,OU=Groups");
        let there = brigalow_core::approvals::group_key(okta, "reviewers");
        assert_eq!(one.group(&here), "CN=Reviewers,OU=Groups");
        assert!(one.several().is_empty());
        assert_eq!(two.group(&here), "CN=Reviewers,OU=Groups (entra)");
        assert_eq!(two.group(&there), "reviewers (okta)");
        assert_eq!(two.several(), ["entra", "okta"]);
        // Its service was taken out of the settings. The issuer is still nobody's business.
        let gone = one.group(&there);
        assert!(
            gone.starts_with("reviewers (") && !gone.contains("okta"),
            "{gone}"
        );

        let mut fine = [
            "alice".to_string(),
            ANY_REVIEWER.into(),
            r#"group:["https://okta.test", "reviewers"]"#.into(),
        ];
        assert!(two.write_groups(&mut fine));
        assert_eq!(fine[2], group_entry(okta, "reviewers"));
        assert!(!one.write_groups(&mut fine));
        for wrong in [
            "group:reviewers",
            "group:",
            r#"group:["https://okta.test"]"#,
        ] {
            assert!(!two.write_groups(&mut [wrong.into()]), "{wrong}");
        }
    }
    #[test]
    fn a_pipeline_is_named_after_its_repository() {
        let named = |issuer: &str, subject: &str| {
            short_id(&serde_json::to_string(&(issuer, subject)).unwrap())
        };
        let github = "https://token.actions.githubusercontent.com";
        for subject in [
            "repo:acme/scripts:ref:refs/heads/main",
            "repo:acme@12/scripts@34:ref:refs/heads/main",
            "repo:acme/scripts:environment:release",
        ] {
            assert_eq!(named(github, subject), "acme/scripts on GitHub");
        }
        // Anything else keeps its ID, so nobody else's sign-in service can borrow the name.
        let subject = "repo:acme/scripts:ref:refs/heads/main";
        assert_eq!(named("https://idp.test", subject), "repo:acme/sc\u{2026}");
        assert_eq!(named(github, "environment:release"), "environment:\u{2026}");
        assert_eq!(named(github, "repo:acme"), "repo:acme");

        let azure = "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6";
        assert_eq!(
            named(azure, "p://example/Internal tools/Sign scripts#271ef6f7/12"),
            "Sign scripts in example/Internal tools on Azure DevOps"
        );
        assert_eq!(
            named(azure, "p://example/tools/C# build#271ef6f7/13"),
            "C# build in example/tools on Azure DevOps"
        );
        assert_eq!(
            named(azure, "sc://example/tools/connection"),
            "sc://example\u{2026}"
        );
        // GitLab CI (gitlab.com and self-hosted gitlab.* issuers), including nested subgroups.
        for gitlab in [
            "https://gitlab.com",
            "https://gitlab.internal.example",
            "https://git.example.gov.au",
        ] {
            assert_eq!(
                named(
                    gitlab,
                    "project_path:acme/payments:ref_type:branch:ref:main"
                ),
                "acme/payments on GitLab"
            );
            assert_eq!(
                named(
                    gitlab,
                    "project_path:acme/platform/payments:ref_type:tag:ref:v1.2.3"
                ),
                "acme/platform/payments on GitLab"
            );
        }
        assert_eq!(
            named(
                "https://gitlab.com",
                "project_path:onlyone:ref_type:branch:ref:main"
            ),
            "project_path\u{2026}"
        );
    }
    #[test]
    fn disguising_characters_are_removed() {
        assert_eq!(
            clean("  Sam\u{202e}\u{200b} \n Lee\0 ", 200).as_deref(),
            Some("Sam Lee")
        );
        assert_eq!(clean("\u{200b} \t", 200), None);
        assert_eq!(clean(&"a".repeat(300), 200).unwrap().len(), 200);
    }
}

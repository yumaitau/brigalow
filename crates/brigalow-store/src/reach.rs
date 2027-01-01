//! How much of an organisation a question may see. There are two ways to ask: as somebody, and then the database leaves out what
//! they can't reach, or about everything, and then the program has to say why. See migration 0043.
use crate::{Error, Store};
use brigalow_core::rbac::{Action, Principal, Reach};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Why something has to see the whole organisation. Each of these would give a wrong answer, or leave work undone, if the database
/// left some of it out, because a row that's left out looks exactly like one that isn't there. A test lists where each is used, so
/// that a new use gets looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Why {
    WhoIsAsking,
    SigningIn,
    RateLimits,
    Blocked,
    SameBytes,
    BlockList,
    ThreatLists,
    Keys,
    Certificates,
    SetUp,
    History,
    Downloads,
    Retention,
    AuditLog,
    Evidence,
    Siem,
    Email,
    Webhooks,
    Overview,
    HandOver,
    Collected,
    Checking,
    LookingAgain,
    Signing,
    Sweeping,
    StillNeeded,
    Settings,
    /// Only in test builds, which look at what the program did from outside.
    #[cfg(feature = "integration")]
    Tests,
}
impl Why {
    pub const EVERY: &'static [Self] = &[
        Self::WhoIsAsking,
        Self::SigningIn,
        Self::RateLimits,
        Self::Blocked,
        Self::SameBytes,
        Self::BlockList,
        Self::ThreatLists,
        Self::Keys,
        Self::Certificates,
        Self::SetUp,
        Self::History,
        Self::Downloads,
        Self::Retention,
        Self::AuditLog,
        Self::Evidence,
        Self::Siem,
        Self::Email,
        Self::Webhooks,
        Self::Overview,
        Self::HandOver,
        Self::Collected,
        Self::Checking,
        Self::LookingAgain,
        Self::Signing,
        Self::Sweeping,
        Self::StillNeeded,
        Self::Settings,
        #[cfg(feature = "integration")]
        Self::Tests,
    ];
    /// The reason, for whoever reads the code or the list of uses.
    pub fn reason(self) -> &'static str {
        match self {
            Self::WhoIsAsking => "Nobody knows yet who's asking. This finds their session or token, or only which project something is in.",
            Self::SigningIn => "Somebody signs in or out, so there are no limits for them yet, or any more.",
            Self::RateLimits => "It counts what one person or address sent, and names no file.",
            Self::Blocked => "A file can only be used if nothing in the whole organisation says it's harmful.",
            Self::SameBytes => "A stop is for every copy of a file, whichever project it's in.",
            Self::BlockList => "Computers would run any file that's missing from the list.",
            Self::ThreatLists => "A listed file is blocked in every project, and an entry is cleared for all of them.",
            Self::Keys => "Whether a key works, and what still waits for it, can't depend on who asks. Turning one off can't be undone.",
            Self::Certificates => "The log says which certificates were revoked, and a key with one mustn't sign.",
            Self::SetUp => "Signing is set up if anything was ever signed, in any project.",
            Self::History => "The log has no project. It's asked about one file or setting that this person may already see.",
            Self::Downloads => "The log says who has a copy. What's shown is only about files that this person may see.",
            Self::Retention => "Files are kept or deleted by one rule for the whole organisation.",
            Self::AuditLog => "The audit log is one chain for the whole organisation, and only for people with a role in all of it.",
            Self::Evidence => "With an entry missing, the log proves nothing.",
            Self::Siem => "The organisation's own security team gets every entry, in order and without gaps.",
            Self::Email => "One job writes everybody's email. Each kind has a rule for who may get it.",
            Self::Webhooks => "One queue for the organisation's other system, which hears about every project.",
            Self::Overview => "Administrators look for trouble anywhere, such as a sandbox that has stopped.",
            Self::HandOver => "An administrator gives away everything that somebody looks after, wherever it is.",
            Self::Collected => "A build's copy has to be kept while builds use it.",
            Self::Checking => "A new file is compared with every file that somebody stopped.",
            Self::LookingAgain => "Each signed file is looked at again every day, whoever sent it.",
            Self::Signing => "If this couldn't see the request, the key would sign and nobody could save it.",
            Self::Sweeping => "Work that ran out of time is closed, and old files are deleted, in every project.",
            Self::StillNeeded => "The list of files to ask about is made for everybody, and anything missing is taken off it.",
            Self::Settings => "The rules the server runs with are for the whole organisation.",
            #[cfg(feature = "integration")]
            Self::Tests => "A test looks at everything from outside.",
        }
    }
}
/// One organisation, as far as whoever is asking can reach.
#[derive(Clone)]
pub struct Tenant {
    pub(crate) pool: PgPool,
    pub(crate) org_id: Uuid,
    pub(crate) reach: Reach,
}
/// The whole of one organisation. What's only right when nothing is left out can only be asked here, so that the compiler refuses
/// to ask it for somebody who's limited.
#[derive(Clone)]
pub struct Whole {
    tenant: Tenant,
    why: Why,
}
impl std::ops::Deref for Whole {
    type Target = Tenant;
    fn deref(&self) -> &Tenant {
        &self.tenant
    }
}
impl Whole {
    pub(crate) fn of(pool: PgPool, org_id: Uuid, why: Why) -> Self {
        let reach = Reach::Everything;
        let tenant = Tenant {
            pool,
            org_id,
            reach,
        };
        Self { tenant, why }
    }
    pub fn why(&self) -> Why {
        self.why
    }
}
impl Store {
    /// What this person, build or token can reach in their organisation. Only call it with somebody that the server itself has
    /// identified.
    pub fn acting_for(&self, principal: &Principal) -> Tenant {
        Tenant {
            pool: self.pool.clone(),
            org_id: principal.org_id,
            reach: principal.reach(),
        }
    }
    /// Everything in an organisation. Whoever asks has to make sure that nobody hears more of the answer than they may.
    pub fn whole(&self, org_id: Uuid, why: Why) -> Whole {
        Whole::of(self.pool.clone(), org_id, why)
    }
}
#[cfg(feature = "integration")]
impl Store {
    /// How far a connection reaches before anybody has said so, for a test.
    pub async fn starts_at(&self) -> Result<String, Error> {
        Ok(
            sqlx::query_scalar("SELECT current_setting('brigalow.reach')")
                .fetch_one(&self.pool)
                .await?,
        )
    }
}
impl Tenant {
    /// The same, but only the projects where they may do this, and nothing just because they sent it. For numbers, which have to be
    /// about whole projects. Seeing every file isn't enough: an approver for everything who audits one project gets that one.
    pub fn only_where(mut self, principal: &Principal, action: Action) -> Self {
        if principal.allows(action) && principal.scope.is_none() {
            return self;
        }
        let projects = match &principal.scope {
            Some(scope) => vec![scope.project],
            None => principal.in_projects.keys().copied().collect(),
        };
        let may = |project: &Uuid| principal.allows_in(action, *project);
        self.reach = Reach::Only {
            projects: projects.into_iter().filter(may).collect(),
            person: String::new(),
            requests: false,
        };
        self
    }
    /// The organisation everything here is limited to.
    pub fn org(&self) -> Uuid {
        self.org_id
    }
    pub(crate) async fn begin(&self) -> Result<Transaction<'static, Postgres>, Error> {
        let mut tx = self.pool.begin().await?;
        self.say(&mut tx, &self.reach).await?;
        Ok(tx)
    }
    /// Lets the rest of this transaction see everything. It's for one step that would be wrong without that, such as adding to the
    /// log, and `narrow` has to come straight after it.
    pub(crate) async fn widen(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
        match self.reach {
            Reach::Everything => Ok(()),
            Reach::Only { .. } => self.say(tx, &Reach::Everything).await,
        }
    }
    pub(crate) async fn narrow(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
        match self.reach {
            Reach::Everything => Ok(()),
            Reach::Only { .. } => self.say(tx, &self.reach).await,
        }
    }
    /// Tells the database how far this transaction may reach.
    async fn say(&self, tx: &mut Transaction<'_, Postgres>, reach: &Reach) -> Result<(), Error> {
        let (how, projects, person, requests) = match reach {
            Reach::Everything => ("all", String::new(), "", "all"),
            Reach::Only {
                projects,
                person,
                requests,
            } => {
                let ids: Vec<String> = projects.iter().map(Uuid::to_string).collect();
                let requests = if *requests { "all" } else { "theirs" };
                let projects = format!("{{{}}}", ids.join(","));
                ("limited", projects, person.as_str(), requests)
            }
        };
        sqlx::query(
            "SELECT set_config('brigalow.org_id', $1, true), set_config('brigalow.reach', $2, true),
                    set_config('brigalow.projects', $3, true), set_config('brigalow.person', $4, true),
                    set_config('brigalow.requests', $5, true)",
        )
        .bind(self.org_id.to_string())
        .bind(how)
        .bind(projects)
        .bind(person)
        .bind(requests)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_reason_is_a_sentence_of_its_own() {
        let mut seen = std::collections::BTreeSet::new();
        for why in Why::EVERY {
            let reason = why.reason();
            assert!(reason.ends_with('.') && reason.len() > 30, "{why:?}");
            assert!(seen.insert(reason), "{why:?} has another one's reason");
        }
    }
}

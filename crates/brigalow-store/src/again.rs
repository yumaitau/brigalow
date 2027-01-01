//! Which signed files to look at again, and what was found.
use crate::*;
use brigalow_core::{
    again::{Concern, Later},
    intake::{Intake, OnWindows, Starts},
};
use std::collections::HashMap;

/// What's kept about a file that a person stopped, when nothing else was found.
const STOPPED: Later = Later {
    concern: Concern::Stopped,
    reasons: vec![],
};
/// A signed file to look at again.
#[derive(Clone)]
pub struct Due {
    pub id: Uuid,
    pub name: String,
    pub project: Uuid,
    pub sha256: String,
    pub size: i64,
    /// Whether a person approved it.
    pub read: bool,
    /// The Windows commands that were tried on Windows before it was signed.
    pub tried: Vec<String>,
    /// How many looks in a row haven't finished.
    pub unfinished: i32,
    /// When it was last looked at, exactly. If that's changed by the time this look ends, another server got there first.
    pub seen: Option<i64>,
}
/// How a look at one file ended.
pub enum Look<'a> {
    /// With these rules and this list of malware.
    Finished(&'a str),
    Unfinished,
}
/// Something found since a file was signed.
pub struct LaterFile {
    pub intake: Uuid,
    pub name: String,
    pub sha256: String,
    pub project: Uuid,
    pub uploader: String,
    /// Who the uploader was working for, if it was a token.
    pub owner: Option<String>,
    pub found_at: i64,
    pub later: Later,
    /// Who has read it since, and when.
    pub read: Option<(String, i64)>,
    /// Why they said not to use it, if they did.
    pub stopped: Option<String>,
    /// They said it about this other file, and this one was stopped because it's the same. Only for people who can open that one.
    pub copied_from: Option<Uuid>,
}
/// What somebody hears about one that they can't open. They may have a copy of it from before.
pub const THIS_FILE: &str =
    "Somebody stopped this file after it was signed. Ask an administrator why";
/// What everybody else hears about one that was stopped like that.
pub const SAME_FILE: &str =
    "This same file was stopped after it was signed. Ask an administrator why";
impl LaterFile {
    /// Whether nobody should use it any more.
    pub fn blocked(&self) -> bool {
        self.later.concern == Concern::Harmful || self.stopped.is_some()
    }
    /// When it got to be how it is now.
    pub fn changed_at(&self) -> i64 {
        let read = self.read.as_ref().map(|(_, at)| *at);
        read.map_or(self.found_at, |at| at.max(self.found_at))
    }
    /// Whether this person had nothing to do with uploading it. As for approving a request, a token acts for whoever
    /// made it.
    pub fn independent_of(&self, actor: &str) -> bool {
        self.uploader != actor
            && self.owner.as_deref() != Some(actor)
            && (!self.uploader.starts_with("api:")
                || self.owner.as_deref().is_some_and(|o| !o.is_empty()))
    }
}
/// The last daily look at one signed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastLook {
    pub at: i64,
    pub finished: bool,
}
/// Columns for a `LastLook`. Stopping a file makes a row too, and that isn't a look at it.
macro_rules! last_look {
    () => {
        "CASE WHEN c.kit IS NOT NULL OR c.unfinished > 0 THEN floor(extract(epoch FROM c.checked_at))::bigint END, c.kit IS NOT NULL"
    };
}
pub(crate) use last_look;
impl LastLook {
    pub(crate) fn of(at: Option<i64>, finished: Option<bool>) -> Option<Self> {
        let finished = finished.unwrap_or(false);
        at.map(|at| Self { at, finished })
    }
}
/// Which files to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// This one, whatever's happened to it since.
    One(Uuid),
    /// Ones nobody should use, that changed in the last two weeks.
    Blocked,
    /// Ones that need a reviewer, while Brigalow still has them.
    Unread,
}
/// What the daily look at signed files has found, among the ones that whoever asks may see.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Looked {
    /// Files that were blocked after they were signed, in the last two weeks.
    pub blocked: i64,
    /// Files nobody has read, that a reviewer should. Brigalow still has its copy of each.
    pub unread: i64,
}

/// How to find a file's name in a script as Postgres shows its bytes: something that has to be there, which is quick to look for,
/// and a pattern for the whole name. A letter with an accent is shown as numbers there, in small and in capital letters, and in
/// each way that Windows writes a script.
fn in_code(name: &str) -> (String, String) {
    let one = |b: u8| match b {
        0 => String::new(),
        b if b >= 0x80 => format!("\\\\{b:03o}"),
        b if b.is_ascii_alphanumeric() => char::from(b).to_ascii_lowercase().to_string(),
        // Everything else is written as its number, so that nothing in it means something in a pattern.
        b => format!("\\x{b:02x}"),
    };
    let shown = |bytes: Vec<u8>| bytes.into_iter().map(one).collect::<String>();
    let mut pattern = String::new();
    for c in name.chars() {
        if c.is_ascii() {
            pattern += &shown(vec![c as u8]);
            continue;
        }
        let mut ways = std::collections::BTreeSet::new();
        for form in [
            c.to_lowercase().collect::<String>(),
            c.to_uppercase().collect(),
        ] {
            let wide = || form.encode_utf16();
            ways.insert(shown(form.clone().into_bytes()));
            ways.insert(shown(wide().flat_map(u16::to_le_bytes).collect()));
            ways.insert(shown(wide().flat_map(u16::to_be_bytes).collect()));
        }
        pattern += &format!("({})", Vec::from_iter(ways).join("|"));
    }
    let sure = name.split(|c: char| !c.is_ascii());
    let sure = sure.max_by_key(|p| p.len()).unwrap_or_default();
    let before = "(^|[^[:alnum:]_.-]|\\\\[0-3][0-7][0-7])";
    (sure.into(), format!("{before}{pattern}($|[^[:alnum:]_-])"))
}
/// A copy's project, uploader, token's owner, and whoever it was handed to.
pub type Copied = (Uuid, String, Option<String>, Option<String>);
/// A script that may load another file.
pub struct Loader {
    pub intake: Intake,
    /// Whether a person has approved it. It may still be waiting for its signature.
    pub approved: bool,
    pub signed: Option<i64>,
    /// Whether the script itself has the other file's name in it.
    pub named: bool,
}
/// The newest signed file in one place.
pub struct NamedFile {
    pub id: Uuid,
    /// Where it was in its folder, or its name if it came by itself.
    pub place: String,
    /// Whether a person has read exactly this file.
    pub read: bool,
}
/// One that someone has said nobody should use.
pub struct StoppedFile {
    pub id: Uuid,
    pub name: String,
    pub reason: String,
    pub at: i64,
    pub content: Vec<u8>,
    /// They said it about this other file. See `LaterFile::copied_from`.
    pub copied_from: Option<Uuid>,
}
impl Whole {
    /// Files that haven't been looked at with the newest rules, the longest ago first. Once a day some are due whatever
    /// happens, because that's how anyone finds out the rules have changed. One that didn't finish is due again after
    /// an hour, then two, and so on up to a day, behind any that haven't had a turn.
    ///
    /// If a reviewer has asked for some, it's those, whenever they were last looked at.
    pub async fn due_again(&self, limit: i64, asked: &[Uuid]) -> Result<Vec<Due>, Error> {
        type Row = (
            Uuid,
            String,
            Uuid,
            String,
            i64,
            bool,
            i32,
            Option<i64>,
            Option<Json<OnWindows>>,
        );
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(
            "WITH latest AS (SELECT kit, checked_at FROM brigalow.rechecks WHERE org_id=$1 AND kit IS NOT NULL ORDER BY checked_at DESC LIMIT 1)
             SELECT i.id, i.record->>'name', i.project_id, i.record->>'sha256', (i.record->>'size')::bigint, r.by_a_person,
                    coalesce(c.unfinished,0), (extract(epoch FROM c.checked_at)*1000000)::bigint, i.record->'report'->'windows'
             FROM brigalow.script_intakes i
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed'
             LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
             WHERE i.org_id=$1 AND i.deleted_at IS NULL AND i.content IS NOT NULL
               AND CASE WHEN cardinality($3::uuid[]) > 0 THEN i.id=ANY($3) ELSE
                   r.closed_at < clock_timestamp() - interval '20 hours'
                   AND (c.intake_id IS NULL
                    OR (c.unfinished > 0 AND c.checked_at < clock_timestamp() - make_interval(hours => least(c.unfinished, 24)))
                    OR (c.unfinished = 0 AND c.checked_at < clock_timestamp() - interval '20 hours' AND (
                        c.kit IS DISTINCT FROM (SELECT kit FROM latest)
                        OR (SELECT checked_at FROM latest) < clock_timestamp() - interval '23 hours'))) END
             ORDER BY coalesce(c.unfinished,0), c.checked_at NULLS FIRST, r.closed_at, i.id LIMIT $2",
        )
        .bind(self.org_id)
        .bind(limit)
        .bind(asked)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let due = |(id, name, project, sha256, size, read, unfinished, seen, windows): Row| Due {
            id,
            name,
            project,
            sha256,
            size,
            read,
            tried: windows.map_or(vec![], |w| w.0.tried().to_vec()),
            unfinished,
            seen,
        };
        Ok(rows.into_iter().map(due).collect())
    }
    /// Keeps what the last look at a file found, and says whether that's new. A look that didn't finish never clears
    /// anything. `starts` is what it said about the files that a script starts, if the first check may not have. It's kept
    /// beside that one, which never changes.
    pub async fn save_again(
        &self,
        file: &Due,
        look: Look<'_>,
        later: Option<&Later>,
        starts: Option<&Starts>,
    ) -> Result<bool, Error> {
        type Saved = (Option<Json<Later>>, Option<i64>, bool, i64);
        let id = file.id;
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let before: Option<Saved> = sqlx::query_as(
            "SELECT found, floor(extract(epoch FROM read_at))::bigint, stopped_reason IS NOT NULL,
                    (extract(epoch FROM checked_at)*1000000)::bigint
             FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=$2 FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        // If another server has looked since, perhaps with newer rules, this only counts if it found something harmful.
        let stale = before.as_ref().map(|b| b.3) != file.seen;
        if stale && later.is_none_or(|l| l.concern != Concern::Harmful) {
            return Ok(false);
        }
        let (known, read_at, stopped, _) = before.unwrap_or_default();
        let known = known.map(|k| k.0);
        let (kit, finished) = match look {
            Look::Finished(kit) => (Some(kit), true),
            Look::Unfinished => (None, false),
        };
        if !stale {
            sqlx::query(
                "INSERT INTO brigalow.rechecks AS c (org_id,intake_id,kit,unfinished) VALUES ($1,$2,$3,$4)
                 ON CONFLICT (org_id,intake_id) DO UPDATE SET kit=excluded.kit, checked_at=clock_timestamp(),
                     unfinished=CASE WHEN excluded.unfinished=0 THEN 0 ELSE c.unfinished+1 END",
            )
            .bind(self.org_id)
            .bind(id)
            .bind(kit)
            .bind(i32::from(!finished))
            .execute(&mut *tx)
            .await?;
            if let Some(starts) = starts.filter(|_| finished) {
                sqlx::query("UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{starts}',$3) WHERE org_id=$1 AND id=$2 AND state='submitted'")
                    .bind(self.org_id)
                    .bind(id)
                    .bind(Json(starts))
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let new = match (later, &known) {
            // A person has said not to use it. Something harmful is still news, because people may have copies.
            _ if stopped && later.is_none_or(|l| l.concern != Concern::Harmful) => false,
            (None, None) => false,
            (None, Some(_)) if !finished => false,
            (None, Some(_)) => {
                sqlx::query("UPDATE brigalow.rechecks SET found=NULL, found_at=NULL WHERE org_id=$1 AND intake_id=$2")
                    .bind(self.org_id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                if read_at.is_none() {
                    let details = serde_json::json!({});
                    self.append(
                        &mut tx,
                        "system",
                        "script.cleared_later",
                        &id.to_string(),
                        details,
                    )
                    .await?;
                }
                false
            }
            (Some(later), known) => {
                let new = known.as_ref().is_none_or(|k| later.adds_to(k));
                if new {
                    sqlx::query(
                        "UPDATE brigalow.rechecks SET found=$3, found_at=clock_timestamp(),
                             read_by=CASE WHEN stopped_reason IS NOT NULL THEN read_by END,
                             read_at=CASE WHEN stopped_reason IS NOT NULL THEN read_at END
                         WHERE org_id=$1 AND intake_id=$2",
                    )
                    .bind(self.org_id)
                    .bind(id)
                    .bind(Json(later))
                    .execute(&mut *tx)
                    .await?;
                    let why = later.reasons.iter().take(5);
                    let why: Vec<&str> = why.map(|r| r.detail.as_str()).collect();
                    let details = serde_json::json!({ "concern": later.concern, "reasons": why });
                    self.append(
                        &mut tx,
                        "system",
                        "script.found_later",
                        &id.to_string(),
                        details,
                    )
                    .await?;
                }
                new
            }
        };
        tx.commit().await?;
        Ok(new)
    }
}
impl Tenant {
    /// What's been found since files were signed, newest first.
    pub async fn found_later(&self, which: Which) -> Result<Vec<LaterFile>, Error> {
        type Row = (
            Uuid,
            String,
            String,
            Uuid,
            String,
            Option<String>,
            i64,
            Json<Later>,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<Uuid>,
        );
        let (one, group) = match which {
            Which::One(id) => (Some(id), "one"),
            Which::Blocked => (None, "blocked"),
            Which::Unread => (None, "unread"),
        };
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT c.intake_id, i.record->>'name', i.record->>'sha256', i.project_id, i.submitter, i.record->'principal'->>'credential_owner',
                    floor(extract(epoch FROM c.found_at))::bigint, c.found,
                    c.read_by, floor(extract(epoch FROM c.read_at))::bigint, c.stopped_reason, c.copied_from
             FROM brigalow.rechecks c JOIN brigalow.script_intakes i ON i.org_id=c.org_id AND i.id=c.intake_id
             WHERE c.org_id=$1 AND c.found IS NOT NULL AND CASE $3
                 WHEN 'one' THEN c.intake_id=$2
                 WHEN 'blocked' THEN (c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL)
                     AND greatest(c.read_at, c.found_at) > clock_timestamp() - interval '14 days'
                 ELSE c.found->>'concern'='unread' AND c.read_at IS NULL AND i.deleted_at IS NULL
                     AND NOT EXISTS (SELECT 1 FROM brigalow.sign_requests r JOIN brigalow.signing_keys k ON k.org_id=r.org_id AND k.id=(r.record->'policy'->>'key')::uuid
                         WHERE r.org_id=c.org_id AND r.id=c.intake_id AND k.record->>'state' IN ('disabled','retired')) END
             ORDER BY c.found_at DESC, c.intake_id LIMIT 1000",
        )
        .bind(self.org_id)
        .bind(one)
        .bind(group)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let file = |(
            intake,
            name,
            sha256,
            project,
            uploader,
            owner,
            found_at,
            later,
            by,
            at,
            stopped,
            copied_from,
        ): Row| {
            LaterFile {
                intake,
                name,
                sha256,
                project,
                uploader,
                owner,
                found_at,
                later: later.0,
                read: by.zip(at),
                stopped,
                copied_from,
            }
        };
        Ok(rows.into_iter().map(file).collect())
    }
    /// The last daily look at this file, if there's been one.
    pub async fn last_look(&self, id: Uuid) -> Result<Option<LastLook>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<(Option<i64>, Option<bool>)> = sqlx::query_as(concat!(
            "SELECT ",
            last_look!(),
            " FROM brigalow.rechecks c WHERE c.org_id=$1 AND c.intake_id=$2"
        ))
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.and_then(|(at, finished)| LastLook::of(at, finished)))
    }
    /// Which of these files were blocked after they were signed.
    pub async fn blocked_since(&self, files: &[Uuid]) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT intake_id FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=ANY($2) AND found IS NOT NULL
             AND (found->>'concern'='harmful' OR stopped_reason IS NOT NULL)",
        )
        .bind(self.org_id)
        .bind(files)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// For every page an administrator, reviewer or auditor opens, so it only reads the few files with something found.
    pub async fn looked_again(&self) -> Result<Looked, Error> {
        let mut tx = self.begin().await?;
        let (blocked, unread) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE (c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL)
                                       AND greatest(c.read_at, c.found_at) > clock_timestamp() - interval '14 days'),
                    count(*) FILTER (WHERE c.found->>'concern'='unread' AND c.read_at IS NULL AND i.deleted_at IS NULL
                     AND NOT EXISTS (SELECT 1 FROM brigalow.sign_requests r JOIN brigalow.signing_keys k ON k.org_id=r.org_id AND k.id=(r.record->'policy'->>'key')::uuid
                         WHERE r.org_id=c.org_id AND r.id=c.intake_id AND k.record->>'state' IN ('disabled','retired')))
             FROM brigalow.rechecks c JOIN brigalow.script_intakes i ON i.org_id=c.org_id AND i.id=c.intake_id
             WHERE c.org_id=$1 AND c.found IS NOT NULL",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Looked { blocked, unread })
    }
}
impl Whole {
    /// Keeps what a file is known by after it's signed.
    pub async fn save_fingerprint(&self, id: Uuid, value: [u8; 32]) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO brigalow.fingerprints (org_id,intake_id,value) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(self.org_id)
            .bind(id)
            .bind(value.as_slice())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Files that passed their checks before Brigalow kept fingerprints. It needs the file itself to work one out.
    pub async fn without_fingerprints(&self) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT i.id FROM brigalow.script_intakes i
             WHERE i.org_id=$1 AND i.state='submitted' AND i.content IS NOT NULL AND NOT EXISTS (
                 SELECT 1 FROM brigalow.fingerprints f WHERE f.org_id=i.org_id AND f.intake_id=i.id)",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// The same for many files, for a list. Only what was said, by the file it's about to be shown with.
    pub async fn why_stopped_before(&self, ids: &[Uuid]) -> Result<HashMap<Uuid, String>, Error> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT DISTINCT ON (a.intake_id) a.intake_id, c.stopped_reason FROM brigalow.fingerprints a
             JOIN brigalow.fingerprints b ON b.org_id=a.org_id AND b.value=a.value AND b.intake_id<>a.intake_id
             JOIN brigalow.rechecks c ON c.org_id=b.org_id AND c.intake_id=b.intake_id AND c.stopped_reason IS NOT NULL
             WHERE a.org_id=$1 AND a.intake_id=ANY($2) ORDER BY a.intake_id, c.copied_from IS NULL DESC, c.read_at DESC",
        )
        .bind(self.org_id)
        .bind(ids)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
    /// The file that somebody stopped and that's the same as this one, if there is one, and why they did.
    pub async fn stopped_before(&self, id: Uuid) -> Result<Option<(Uuid, String)>, Error> {
        let mut tx = self.begin().await?;
        let reason = sqlx::query_as(
            "SELECT coalesce(c.copied_from, c.intake_id), c.stopped_reason FROM brigalow.fingerprints a
             JOIN brigalow.fingerprints b ON b.org_id=a.org_id AND b.value=a.value AND b.intake_id<>a.intake_id
             JOIN brigalow.rechecks c ON c.org_id=b.org_id AND c.intake_id=b.intake_id AND c.stopped_reason IS NOT NULL
             WHERE a.org_id=$1 AND a.intake_id=$2 ORDER BY c.copied_from IS NULL DESC, c.read_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(reason)
    }
    /// Scripts and Office files that someone has stopped, the last stopped first, to compare a new one's code with. Big ones
    /// and ones that Brigalow has deleted are left out.
    pub async fn stopped_files(&self, but: Uuid) -> Result<Vec<StoppedFile>, Error> {
        let mut tx = self.begin().await?;
        type Row = (Uuid, String, String, i64, Vec<u8>, Option<Uuid>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT i.id, i.record->>'name', c.stopped_reason, floor(extract(epoch FROM c.read_at))::bigint, i.content, c.copied_from
             FROM brigalow.rechecks c JOIN brigalow.script_intakes i ON i.org_id=c.org_id AND i.id=c.intake_id
             WHERE c.org_id=$1 AND c.stopped_reason IS NOT NULL AND i.id<>$2 AND octet_length(i.content) <= 262144
             -- Someone could stop many of their own, to push the ones a reviewer stopped off the end.
             ORDER BY c.read_by IS NOT DISTINCT FROM i.submitter, c.read_at DESC, i.id LIMIT 100",
        )
        .bind(self.org_id)
        .bind(but)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let file = |(id, name, reason, at, content, copied_from)| StoppedFile {
            id,
            name,
            reason,
            at,
            content,
            copied_from,
        };
        Ok(rows.into_iter().map(file).collect())
    }
}
impl Tenant {
    /// Scripts in a project that may load a file with this name: a person approved them or is being asked to, and either what the
    /// checks said or the script itself mentions it. The caller reads what the checks really said.
    pub async fn may_load(
        &self,
        project: Uuid,
        but: Uuid,
        name: &str,
    ) -> Result<Vec<Loader>, Error> {
        let name = name.to_lowercase();
        let stem = name
            .rsplit_once('.')
            .map_or(name.as_str(), |(stem, _)| stem);
        let (sure, pattern) = in_code(&name);
        let mut tx = self.begin().await?;
        // Text is stored as it was sent. In one that uses two bytes for a letter, every other byte is nothing.
        let rows: Vec<(Json<Intake>, bool, Option<i64>, bool)> = sqlx::query_as(
            "SELECT i.record - 'report', r.state<>'awaiting_approval',
                    CASE WHEN r.state='signed' THEN floor(extract(epoch FROM r.closed_at))::bigint END, t.named
             FROM brigalow.script_intakes i
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
             JOIN brigalow.script_intakes n ON n.org_id=i.org_id AND n.id=$3
             CROSS JOIN LATERAL (SELECT replace(replace(lower(encode(coalesce(i.content,''),'escape')),'\\000',''),'`','') AS code,
                                        replace(lower(concat(i.record->'verdict'->'reasons', i.record->'starts')),'`','') AS said) x
             CROSS JOIN LATERAL (SELECT CASE WHEN strpos(x.code,$4)=0 THEN false
                 ELSE x.code ~ $5 END AS named) t
             WHERE i.org_id=$1 AND i.project_id=$2 AND i.id<>$3
               -- An older version of the same file may mention its own name.
               AND lower(coalesce(i.folder_path,i.record->>'name'))<>lower(coalesce(n.folder_path,n.record->>'name'))
               AND ((r.by_a_person AND r.state IN ('signed','signing','gating')) OR r.state='awaiting_approval')
               AND lower(i.record->>'name') ~ '[.]ps(1|m1|d1)$'
               AND c.stopped_reason IS NULL AND c.found->>'concern' IS DISTINCT FROM 'harmful'
               AND (t.named OR strpos(x.said,$6)>0 OR x.said ~ '(another (file|module|copy)|other code)[^\n]*([*?]|[.][.][.])')
             ORDER BY t.named DESC, r.state='signed' DESC, r.closed_at DESC, i.id LIMIT 1000",
        )
        .bind(self.org_id)
        .bind(project)
        .bind(but)
        .bind(&sure)
        .bind(&pattern)
        .bind(stem)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let loader =
            |(intake, approved, signed, named): (Json<Intake>, bool, Option<i64>, bool)| Loader {
                intake: intake.0,
                approved,
                signed,
                named,
            };
        Ok(rows.into_iter().map(loader).collect())
    }
}
impl Whole {
    /// Whether this file is nothing new under its name, and whether another one was signed in its place before. It's nothing new if
    /// a person has read exactly this file, or if it's the newest one signed in the same place.
    pub async fn known_under_its_name(&self, id: Uuid) -> Result<(bool, bool), Error> {
        let mut tx = self.begin().await?;
        let row = sqlx::query_as(
            "WITH before AS (
                 SELECT i.record->>'sha256'=n.record->>'sha256' AS same, r.by_a_person OR (c.read_at IS NOT NULL AND c.stopped_reason IS NULL) AS read,
                        lower(coalesce(i.folder_path,i.record->>'name'))=lower(coalesce(n.folder_path,n.record->>'name')) AS here, i.created_at, i.id
                 FROM brigalow.script_intakes n
                 JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id AND i.id<>n.id
                      AND lower(i.record->>'name')=lower(n.record->>'name')
                 JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed'
                 LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
                 WHERE n.org_id=$1 AND n.id=$2)
             SELECT coalesce((SELECT bool_or(same AND read) FROM before), false)
                    OR coalesce((SELECT same FROM before WHERE here ORDER BY created_at DESC, id DESC LIMIT 1), false),
                    EXISTS (SELECT 1 FROM before WHERE here AND NOT same)",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }
}
impl Tenant {
    /// The newest signed file with each of these names, in each place in a project except where `of` is. Whether a person has read exactly that file
    /// goes for every copy of it with that name.
    pub async fn newest_named(
        &self,
        project: Uuid,
        of: Uuid,
        names: &[String],
    ) -> Result<Vec<NamedFile>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String, bool)> = sqlx::query_as(
            "WITH all_named AS (
                 SELECT i.id, lower(i.record->>'name') AS name, coalesce(i.folder_path, i.record->>'name') AS place, i.created_at,
                        bool_or(r.by_a_person OR c.read_at IS NOT NULL)
                            OVER (PARTITION BY lower(i.record->>'name'), i.record->>'sha256') AS read,
                        c.stopped_reason IS NOT NULL OR c.found->>'concern'='harmful' AS bad
                 FROM brigalow.script_intakes i
                 JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed'
                 LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
                 WHERE i.org_id=$1 AND i.project_id=$2 AND lower(i.record->>'name')=ANY($3))
             SELECT DISTINCT ON (lower(place)) id, place, read FROM all_named WHERE bad IS NOT TRUE
               AND lower(place) <> (SELECT lower(coalesce(n.folder_path,n.record->>'name')) FROM brigalow.script_intakes n WHERE n.org_id=$1 AND n.id=$4)
             ORDER BY lower(place), created_at DESC, id DESC LIMIT 200",
        )
        .bind(self.org_id)
        .bind(project)
        .bind(names)
        .bind(of)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let file = |(id, place, read)| NamedFile { id, place, read };
        Ok(rows.into_iter().map(file).collect())
    }
    /// Signed manifests in a project that mention a file with this name, by their own names. Nobody may have read them.
    pub async fn manifests_naming(&self, project: Uuid, name: &str) -> Result<Vec<String>, Error> {
        let (sure, pattern) = in_code(&name.to_lowercase());
        let mut tx = self.begin().await?;
        let names = sqlx::query_scalar(
            "SELECT DISTINCT lower(i.record->>'name') FROM brigalow.script_intakes i
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state IN ('signed','signing','gating')
             WHERE i.org_id=$1 AND i.project_id=$2 AND lower(i.record->>'name') LIKE '%.psd1' AND i.content IS NOT NULL
               AND CASE WHEN strpos(replace(replace(lower(encode(i.content,'escape')),'\\000',''),'`',''), $3)=0 THEN false ELSE replace(replace(lower(encode(i.content,'escape')),'\\000',''),'`','') ~ $4 END
             ORDER BY 1 LIMIT 50",
        )
        .bind(self.org_id)
        .bind(project)
        .bind(&sure)
        .bind(&pattern)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(names)
    }
}
impl Whole {
    /// Whether this is exactly a version that was signed before, and a different one that was sent later has been signed
    /// under its name.
    /// Signing this would bring the old one back. A person is asked about each file only once: after they've said yes, only
    /// a version that's new since then counts. Nor is a build asked about its own file, which it may send every time, just
    /// because somebody else has one with the same name.
    pub async fn replaced(&self, id: Uuid) -> Result<bool, Error> {
        use crate::register::{versions, Named};
        let (files, signed) = self.named(&[id], None, &[]).await?;
        let Some(file) = files.first() else {
            return Ok(false);
        };
        let signed: Vec<&Named> = signed
            .iter()
            .filter(|o| o.id != id && file.like(o))
            .collect();
        let versions = versions(signed.iter().copied());
        let Some(before) = versions.iter().find(|v| v.sha256 == file.sha256) else {
            return Ok(false);
        };
        fn of<'a>(all: &'a [&'a Named], sha256: &'a str) -> impl Iterator<Item = &'a Named> {
            all.iter().copied().filter(move |o| o.sha256 == sha256)
        }
        let build = self.sent_by_a_build(id).await?;
        let its_own = |sha256: &str| of(&signed, sha256).any(|o| o.submitter == file.submitter);
        let asked = of(&signed, &file.sha256)
            .filter(|o| o.asked)
            .map(|o| o.sent)
            .max();
        Ok(versions
            .iter()
            .filter(|v| v.sha256 != file.sha256 && v.place > before.place)
            .any(|v| {
                let first = of(&signed, &v.sha256).map(|o| o.sent).min();
                (asked.is_none() || first > asked)
                    && (its_own(&v.sha256) || !(build && its_own(&file.sha256)))
            }))
    }
    async fn sent_by_a_build(&self, id: Uuid) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let human: Option<bool> = sqlx::query_scalar(
            "SELECT (record->'principal'->>'human')::boolean FROM brigalow.script_intakes WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        tx.commit().await?;
        Ok(human == Some(false))
    }
}
impl Tenant {
    /// Whether this is a signed file whose key nobody has turned off.
    pub async fn signed_with_a_working_key(&self, id: Uuid) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let works = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.sign_requests r
             JOIN brigalow.signing_keys k ON k.org_id=r.org_id AND k.id=(r.record->'policy'->>'key')::uuid
             WHERE r.org_id=$1 AND r.id=$2 AND r.state='signed' AND k.record->>'state'='active')",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(works)
    }
}
impl Whole {
    /// When a person last approved a file that's exactly this one, after being told it was like one that had been stopped.
    pub async fn approved_like_stopped(&self, id: Uuid) -> Result<Option<i64>, Error> {
        let mut tx = self.begin().await?;
        let at = sqlx::query_scalar(concat!(
            // Going by the approval: something may have been stopped while this waited to be signed.
            "SELECT floor(extract(epoch FROM max(",
            crate::register::ready_at!(),
            ")))::bigint FROM brigalow.script_intakes n
             JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id AND i.id<>n.id
                  AND i.record->>'sha256'=n.record->>'sha256' AND lower(i.record->>'name')=lower(n.record->>'name')
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed' AND r.by_a_person
             WHERE n.org_id=$1 AND n.id=$2 AND i.record->'verdict'->'reasons' @> '[{\"rule\":\"like-a-stopped-one\"}]'"
        ))
        .bind(self.org_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(at)
    }
    /// The project and uploader of this file, and of every other one that's the same and is signed, or still could be. Then who
    /// else it belongs to: the token's owner, and whoever it was handed to.
    pub async fn copies(&self, id: Uuid) -> Result<Vec<Copied>, Error> {
        let mut tx = self.begin().await?;
        let copies = sqlx::query_as(
            "SELECT DISTINCT i.project_id, i.submitter, i.record->'principal'->>'credential_owner',
                    (SELECT o.owner FROM brigalow.file_owners o WHERE o.org_id=i.org_id AND o.intake_id=i.id)
             FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.state NOT IN ('rejected','failed','expired') AND (r.id=$2 OR r.id IN (
                 SELECT b.intake_id FROM brigalow.fingerprints a
                 JOIN brigalow.fingerprints b ON b.org_id=a.org_id AND b.value=a.value
                 WHERE a.org_id=$1 AND a.intake_id=$2))",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(copies)
    }
    /// Someone has said nobody should use a signed file any more, whoever approved it. That goes for every signed copy of
    /// it. The caller checks that they can stop them all. It works after Brigalow has deleted its copy too, because the
    /// file may still be on computers.
    pub async fn stop_signed(&self, actor: &str, id: Uuid, reason: &str) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let done = sqlx::query(
            "INSERT INTO brigalow.rechecks AS c (org_id,intake_id,found,found_at,read_by,read_at,stopped_reason)
             SELECT r.org_id, r.id, $5, now(), $3, now(), $4
             FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.id=$2 AND r.state='signed'
             ON CONFLICT (org_id,intake_id) DO UPDATE SET found=coalesce(c.found,excluded.found),
                 found_at=coalesce(c.found_at,excluded.found_at), read_by=excluded.read_by, read_at=excluded.read_at,
                 stopped_reason=excluded.stopped_reason
             WHERE c.stopped_reason IS NULL AND c.found->>'concern' IS DISTINCT FROM 'harmful'",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(actor)
        .bind(reason)
        .bind(Json(STOPPED))
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let details = serde_json::json!({ "reason": reason });
        self.append(&mut tx, actor, "script.stopped", &id.to_string(), details)
            .await?;
        self.stop_the_same(&mut tx, actor, None).await?;
        tx.commit().await?;
        Ok(())
    }
    /// Stops every signed file that's the same as one a person has stopped, or only `one` of them.
    pub(crate) async fn stop_the_same(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        actor: &str,
        one: Option<Uuid>,
    ) -> Result<(), Error> {
        let stopped: Vec<(Uuid, String)> = sqlx::query_as(
            "INSERT INTO brigalow.rechecks AS c (org_id,intake_id,found,found_at,read_by,read_at,stopped_reason,copied_from)
             SELECT DISTINCT ON (r.id) r.org_id, r.id, $3, now(), s.read_by, now(), s.stopped_reason, coalesce(s.copied_from, s.intake_id)
             FROM brigalow.rechecks s
             JOIN brigalow.fingerprints a ON a.org_id=s.org_id AND a.intake_id=s.intake_id
             JOIN brigalow.fingerprints b ON b.org_id=a.org_id AND b.value=a.value AND b.intake_id<>a.intake_id
             JOIN brigalow.sign_requests r ON r.org_id=b.org_id AND r.id=b.intake_id AND r.state='signed'
             WHERE s.org_id=$1 AND s.stopped_reason IS NOT NULL AND ($2::uuid IS NULL OR r.id=$2)
             ORDER BY r.id, s.copied_from IS NULL DESC, s.read_at DESC
             ON CONFLICT (org_id,intake_id) DO UPDATE SET found=coalesce(c.found,excluded.found),
                 found_at=coalesce(c.found_at,excluded.found_at), read_by=excluded.read_by, read_at=excluded.read_at,
                 stopped_reason=excluded.stopped_reason, copied_from=excluded.copied_from
             WHERE c.stopped_reason IS NULL
             RETURNING c.intake_id, c.stopped_reason",
        )
        .bind(self.org_id)
        .bind(one)
        .bind(Json(STOPPED))
        .fetch_all(&mut **tx)
        .await?;
        for (id, reason) in stopped {
            let details = serde_json::json!({ "reason": reason, "same_file": true });
            self.append(tx, actor, "script.stopped", &id.to_string(), details)
                .await?;
        }
        Ok(())
    }
    /// The same, after fingerprints have been filled in for files that didn't have one.
    pub async fn stop_copies(&self) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        self.stop_the_same(&mut tx, "system", None).await?;
        tx.commit().await?;
        Ok(())
    }
    /// The name of every signed file nobody should use any more, and what it's known by, if Brigalow could work that out
    /// before it deleted the file. `listed` are ones a threat list names.
    pub async fn blocked_files(
        &self,
        listed: &[Uuid],
    ) -> Result<Vec<(String, Option<Vec<u8>>)>, Error> {
        let mut tx = self.begin().await?;
        let files = sqlx::query_as(
            "SELECT i.record->>'name', f.value
             FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             LEFT JOIN brigalow.fingerprints f ON f.org_id=r.org_id AND f.intake_id=r.id
             WHERE r.org_id=$1 AND r.state='signed' AND r.id IN (
                 SELECT c.intake_id FROM brigalow.rechecks c WHERE c.org_id=$1 AND c.found IS NOT NULL
                     AND (c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL)
                 UNION ALL SELECT unnest($2::uuid[]))
             ORDER BY r.closed_at DESC, r.id",
        )
        .bind(self.org_id)
        .bind(listed)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(files)
    }
    /// When Brigalow last looked at any signed file again. For somebody who's limited, going by their own files would say that it
    /// had stopped.
    pub async fn looked_at(&self) -> Result<Option<i64>, Error> {
        let mut tx = self.begin().await?;
        let at = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM checked_at))::bigint FROM brigalow.rechecks
             WHERE org_id=$1 AND kit IS NOT NULL ORDER BY checked_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(at)
    }
}
impl Tenant {
    /// When the oldest signed file that's still here was signed, for noticing that nothing has ever been looked at again.
    pub async fn signed_since(&self) -> Result<Option<i64>, Error> {
        let mut tx = self.begin().await?;
        let at = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM min(r.closed_at)))::bigint FROM brigalow.sign_requests r
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id AND i.deleted_at IS NULL
             WHERE r.org_id=$1 AND r.state='signed'",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(at)
    }
    /// Someone has read a file that nobody read before it was signed, and says it's fine. `found_at` is what they were
    /// shown, so they can't be taken to accept something found since. The caller checks that they're a reviewer who had
    /// nothing to do with uploading it.
    pub async fn read_later(&self, actor: &str, id: Uuid, found_at: i64) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let done = sqlx::query(
            "UPDATE brigalow.rechecks c SET read_by=$3, read_at=clock_timestamp()
             FROM brigalow.script_intakes i
             WHERE c.org_id=$1 AND c.intake_id=$2 AND i.org_id=c.org_id AND i.id=c.intake_id
               AND i.deleted_at IS NULL AND c.found->>'concern'='unread' AND c.stopped_reason IS NULL
               AND floor(extract(epoch FROM c.found_at))::bigint=$4 AND c.read_at IS NULL",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(actor)
        .bind(found_at)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let details = serde_json::json!({});
        self.append(
            &mut tx,
            actor,
            "script.read_later",
            &id.to_string(),
            details,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

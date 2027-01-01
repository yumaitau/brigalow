//! Threat feeds, what they list, and which scripts mention any of it.
use crate::*;
use brigalow_core::intel::{parents, within, Kind, Match, Observable};
use std::collections::{BTreeMap, BTreeSet};

/// One indicator, already in the form scripts are compared in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indicator {
    pub id: String,
    pub kind: Kind,
    pub value: String,
    pub name: String,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
}
/// An ATT&CK technique, from a feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Technique {
    /// The feed's own ID for it.
    pub id: String,
    /// Such as "T1059.001".
    pub technique: String,
    pub name: String,
    pub tactics: Vec<String>,
}
/// How a feed is going. Times are Unix seconds.
#[derive(Debug, Clone, Default)]
pub struct ThreatFeed {
    /// Where to carry on from, exactly as the server gave it.
    pub added_after: Option<String>,
    pub checked_at: Option<i64>,
    /// The last try, whether or not it worked.
    pub tried_at: Option<i64>,
    pub failing_since: Option<i64>,
    pub problem: Option<String>,
    pub unused: i64,
    pub indicators: i64,
}
/// A signed script that a feed listed afterwards.
#[derive(Debug, Clone)]
pub struct LateMatch {
    pub intake: Uuid,
    pub script: String,
    pub found_at: i64,
    pub found: Match,
    /// Something else in this script was listed before, so people may have heard about that and not this.
    pub again: bool,
    /// The list has taken the entry out since. One that only ran out is still there, and isn't this.
    pub withdrawn: bool,
}
/// Somebody who was emailed about a match and asked to wait.
#[derive(Debug, Clone)]
pub struct Told {
    pub actor: String,
    pub file: Uuid,
    /// What that email was for, so nobody hears twice that it's over.
    pub reason: String,
    pub details: serde_json::Value,
}
/// Whether an administrator has said since that this match doesn't count, because the list took the entry out. The website
/// can't change or remove a match, so that's a row of its own: the same match, with who said so. A version from before this
/// sees one more match, and goes on refusing the file.
macro_rules! cleared {
    () => {
        "(l.match ? 'cleared' OR EXISTS (SELECT 1 FROM brigalow.late_matches c
            WHERE c.org_id=l.org_id AND c.intake_id=l.intake_id AND c.match ? 'cleared' AND c.found_at>l.found_at
              AND c.match->>'feed'=l.match->>'feed' AND c.match->>'listed'=l.match->>'listed'))"
    };
}
macro_rules! withdrawn {
    () => {
        "NOT EXISTS (SELECT 1 FROM brigalow.indicators i WHERE i.org_id=l.org_id AND i.feed=l.match->>'feed'
            AND i.kind=l.match->>'kind' AND i.value=l.match->>'listed')"
    };
}
/// Only indicators that apply today.
macro_rules! current {
    () => {
        "(i.valid_from IS NULL OR i.valid_from<=clock_timestamp()) AND (i.valid_until IS NULL OR i.valid_until>clock_timestamp())"
    };
}

impl Whole {
    /// Remembers what a script mentions. Doing it twice changes nothing.
    pub async fn save_observables(&self, intake: Uuid, all: &[Observable]) -> Result<(), Error> {
        let kinds: Vec<_> = all.iter().map(|o| o.kind.as_str().to_string()).collect();
        let values: Vec<_> = all.iter().map(|o| o.value.clone()).collect();
        let lines: Vec<_> = all
            .iter()
            .map(|o| o.line.and_then(|l| i32::try_from(l).ok()))
            .collect();
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO brigalow.script_observables (org_id,intake_id,kind,value,line)
             SELECT $1,$2,k,v,l FROM unnest($3::text[],$4::text[],$5::integer[]) AS t(k,v,l) ON CONFLICT DO NOTHING",
        )
        .bind(self.org_id)
        .bind(intake)
        .bind(&kinds)
        .bind(&values)
        .bind(&lines)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Tenant {
    /// What the named feeds list, out of what a script mentions. Exact matches come first.
    pub async fn listed(&self, feeds: &[String], all: &[Observable]) -> Result<Vec<Match>, Error> {
        // The first line that mentions each thing we look up, and what the script really says.
        let mut wanted: BTreeMap<(Kind, String), (&Observable, bool)> = BTreeMap::new();
        for o in all {
            wanted.insert((o.kind, o.value.clone()), (o, true));
        }
        for o in all.iter().filter(|o| o.kind == Kind::Domain) {
            for parent in parents(&o.value) {
                wanted
                    .entry((Kind::Domain, parent.to_string()))
                    .or_insert((o, false));
            }
        }
        let kinds: Vec<_> = wanted.keys().map(|(k, _)| k.as_str().to_string()).collect();
        let values: Vec<_> = wanted.keys().map(|(_, v)| v.clone()).collect();
        let mut tx = self.begin().await?;
        type Row = (String, String, String, String, String);
        let rows: Vec<Row> = sqlx::query_as(concat!(
"SELECT i.feed, i.id, i.name, i.kind, i.value FROM brigalow.indicators i
             JOIN (SELECT DISTINCT k, v FROM unnest($3::text[],$4::text[]) AS t(k,v)) t ON i.kind=t.k AND i.value=t.v
             WHERE i.org_id=$1 AND i.feed=ANY($2) AND ",
current!(),
" ORDER BY i.feed, i.kind, i.value, i.id LIMIT 500"
))
        .bind(self.org_id)
        .bind(feeds)
        .bind(&kinds)
        .bind(&values)
        .fetch_all(&mut *tx)
        .await?;
        let ranges: Vec<Row> = if all.iter().any(|o| o.kind == Kind::Ip) {
            sqlx::query_as(concat!(
                "SELECT i.feed, i.id, i.name, i.kind, i.value FROM brigalow.indicators i
                 WHERE i.org_id=$1 AND i.feed=ANY($2) AND i.kind='range' AND ",
                current!(),
                " ORDER BY i.feed, i.value LIMIT 100000"
            ))
            .bind(self.org_id)
            .bind(feeds)
            .fetch_all(&mut *tx)
            .await?
        } else {
            vec![]
        };
        tx.commit().await?;
        let mut out: Vec<(bool, Match)> = vec![];
        for (feed, indicator, name, kind, listed) in rows {
            let Some(kind) = Kind::parse(&kind) else {
                continue;
            };
            if let Some((o, exact)) = wanted.get(&(kind, listed.clone())) {
                out.push((
                    !exact,
                    Match {
                        feed,
                        indicator,
                        name,
                        kind,
                        listed,
                        found: o.value.clone(),
                        line: o.line,
                    },
                ));
            }
        }
        for (feed, indicator, name, _, listed) in ranges {
            for o in all.iter().filter(|o| o.kind == Kind::Ip) {
                if out.len() < 500 && within(&listed, &o.value) {
                    out.push((
                        false,
                        Match {
                            feed: feed.clone(),
                            indicator: indicator.clone(),
                            name: name.clone(),
                            kind: Kind::Range,
                            listed: listed.clone(),
                            found: o.value.clone(),
                            line: o.line,
                        },
                    ));
                }
            }
        }
        out.sort_by_key(|(under, _)| *under);
        Ok(out.into_iter().map(|(_, m)| m).collect())
    }
    /// Stores one page from a feed. Each object replaces what it said before, so a changed or
    /// withdrawn indicator stops matching.
    pub async fn save_indicators(
        &self,
        feed: &str,
        seen: &[String],
        keep: &[Indicator],
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query("DELETE FROM brigalow.indicators WHERE org_id=$1 AND feed=$2 AND id=ANY($3)")
            .bind(self.org_id)
            .bind(feed)
            .bind(seen)
            .execute(&mut *tx)
            .await?;
        let text = |f: fn(&Indicator) -> String| keep.iter().map(f).collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO brigalow.indicators (org_id,feed,id,kind,value,name,valid_from,valid_until)
             SELECT $1,$2,id,kind,value,name,to_timestamp(f::double precision),to_timestamp(u::double precision)
             FROM unnest($3::text[],$4::text[],$5::text[],$6::text[],$7::bigint[],$8::bigint[]) AS t(id,kind,value,name,f,u)
             ON CONFLICT DO NOTHING",
        )
        .bind(self.org_id)
        .bind(feed)
        .bind(text(|i| i.id.clone()))
        .bind(text(|i| i.kind.as_str().into()))
        .bind(text(|i| i.value.clone()))
        .bind(text(|i| i.name.clone()))
        .bind(keep.iter().map(|i| i.valid_from).collect::<Vec<_>>())
        .bind(keep.iter().map(|i| i.valid_until).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Stores one page of techniques. Like indicators, each object replaces what it said before.
    pub async fn save_techniques(
        &self,
        feed: &str,
        seen: &[String],
        keep: &[Technique],
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query("DELETE FROM brigalow.techniques WHERE org_id=$1 AND feed=$2 AND id=ANY($3)")
            .bind(self.org_id)
            .bind(feed)
            .bind(seen)
            .execute(&mut *tx)
            .await?;
        for t in keep {
            sqlx::query("INSERT INTO brigalow.techniques (org_id,feed,id,technique,name,tactics) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
                .bind(self.org_id)
                .bind(feed)
                .bind(&t.id)
                .bind(&t.technique)
                .bind(&t.name)
                .bind(&t.tactics)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// The named techniques that the named feeds still have.
    pub async fn techniques(
        &self,
        feeds: &[String],
        wanted: &[&str],
    ) -> Result<Vec<Technique>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String, String, Vec<String>)> = sqlx::query_as(
            "SELECT DISTINCT ON (technique) id, technique, name, tactics FROM brigalow.techniques
             WHERE org_id=$1 AND feed=ANY($2) AND technique=ANY($3) ORDER BY technique, feed, id",
        )
        .bind(self.org_id)
        .bind(feeds)
        .bind(wanted)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|(id, technique, name, tactics)| Technique {
                id,
                technique,
                name,
                tactics,
            })
            .collect())
    }
    pub async fn threat_feed(&self, name: &str) -> Result<ThreatFeed, Error> {
        let mut tx = self.begin().await?;
        type Row = (
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            i64,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT added_after, floor(extract(epoch FROM checked_at))::bigint, floor(extract(epoch FROM tried_at))::bigint,
                    floor(extract(epoch FROM failing_since))::bigint, problem, unused
             FROM brigalow.threat_feeds WHERE org_id=$1 AND name=$2",
        )
        .bind(self.org_id)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        let indicators: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(DISTINCT id) FROM brigalow.indicators WHERE org_id=$1 AND feed=$2)
                  + (SELECT count(*) FROM brigalow.techniques WHERE org_id=$1 AND feed=$2)",
        )
        .bind(self.org_id)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let (added_after, checked_at, tried_at, failing_since, problem, unused) =
            row.unwrap_or_default();
        Ok(ThreatFeed {
            added_after,
            checked_at,
            tried_at,
            failing_since,
            problem,
            unused,
            indicators,
        })
    }
    /// `Ok` moves the feed on. `Err` keeps its place and says what's wrong.
    pub async fn threat_feed_checked(
        &self,
        name: &str,
        result: Result<(Option<&str>, i64), &str>,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        match result {
            Ok((added_after, unused)) => sqlx::query(
                "INSERT INTO brigalow.threat_feeds AS f (org_id,name,added_after,checked_at,tried_at,unused)
                 VALUES ($1,$2,$3,clock_timestamp(),clock_timestamp(),$4)
                 ON CONFLICT (org_id,name) DO UPDATE SET added_after=coalesce(excluded.added_after,f.added_after),
                     checked_at=excluded.checked_at, tried_at=excluded.tried_at, unused=f.unused+excluded.unused, failing_since=NULL, problem=NULL",
            )
            .bind(self.org_id)
            .bind(name)
            .bind(added_after)
            .bind(unused),
            Err(problem) => sqlx::query(
                "INSERT INTO brigalow.threat_feeds AS f (org_id,name,tried_at,failing_since,problem) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),$3)
                 ON CONFLICT (org_id,name) DO UPDATE SET failing_since=coalesce(f.failing_since,excluded.failing_since),
                     tried_at=excluded.tried_at, problem=excluded.problem",
            )
            .bind(self.org_id)
            .bind(name)
            .bind(problem),
        }
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Whole {
    /// Scripts from before there were threat feeds, so nothing is known about what they mention.
    pub async fn unread_scripts(&self) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT s.id FROM brigalow.script_intakes s WHERE s.org_id=$1 AND s.state='submitted' AND s.deleted_at IS NULL
             AND NOT EXISTS (SELECT 1 FROM brigalow.script_observables o WHERE o.org_id=s.org_id AND o.intake_id=s.id)
             ORDER BY s.created_at DESC LIMIT 20",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// Finds signed scripts that a feed has listed since, and records one match for each, up to 100 at a time.
    /// List entries that a script's reviewer was shown aren't news, but any other one it matches is. Ignored
    /// matches are skipped so they can't mask a real match on the same script. If the recorded one is ignored
    /// later, or its feed is gone, the script is looked at again, because it may match something else too.
    pub async fn find_late_matches(
        &self,
        feeds: &[String],
        ignored: impl Fn(&Match) -> bool,
    ) -> Result<Vec<LateMatch>, Error> {
        if feeds.is_empty() {
            return Ok(vec![]);
        }
        type Row = (
            Uuid,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<i32>,
            i64,
        );
        const PAGE: usize = 2000;
        const MOST: usize = 100;
        let mut tx = self.begin().await?;
        // This reads everything that every signed file mentions, so it can take a while on a large site. It holds nothing
        // that anyone else needs.
        sqlx::query("SELECT set_config('statement_timeout', '1h', true)")
            .execute(&mut *tx)
            .await?;
        // Where the last page ended. One script can fill several pages, and all of it has to be read: the entries
        // that come first may be ignored ones.
        let mut after = (Uuid::nil(), [const { String::new() }; 4]);
        let mut best: BTreeMap<Uuid, LateMatch> = BTreeMap::new();
        // Scripts whose every recorded match has stopped counting.
        let known: Vec<(Json<Match>, bool, Vec<Uuid>)> = sqlx::query_as(concat!(
            "SELECT match, gone, array_agg(intake_id) FROM (SELECT l.match, l.intake_id, ",
            cleared!(),
            " AS gone FROM brigalow.late_matches l WHERE l.org_id=$1) m GROUP BY match, gone",
        ))
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        let (counts, rest): (Vec<_>, Vec<_>) = known
            .into_iter()
            .partition(|(m, gone, _)| !gone && feeds.contains(&m.feed) && !ignored(m));
        let counts: BTreeSet<Uuid> = counts.into_iter().flat_map(|(.., ids)| ids).collect();
        let rest: BTreeSet<Uuid> = rest.into_iter().flat_map(|(.., ids)| ids).collect();
        let reopened: Vec<Uuid> = rest.difference(&counts).copied().collect();
        // Reading needs no lock, and usually finds nothing. A listed domain covers the ones under it, so each
        // domain in a script is also looked up by its parents. That way an index does the work.
        while best.len() < MOST {
            let rows: Vec<Row> = sqlx::query_as(concat!(
                "WITH said AS (
                     SELECT o.intake_id, o.kind, o.value, o.line, s.record->>'name' AS script,
                            CASE WHEN f.flagged THEN s.record->'compared'->'matches' ELSE '[]'::jsonb END AS seen
                     FROM brigalow.script_observables o
                     JOIN brigalow.sign_requests r ON r.org_id=o.org_id AND r.id=o.intake_id AND r.state='signed'
                     JOIN brigalow.script_intakes s ON s.org_id=o.org_id AND s.id=o.intake_id
                     CROSS JOIN LATERAL (SELECT coalesce(s.record->'verdict'->'reasons', '[]'::jsonb) @> '[{\"rule\":\"threat-list\"}]'::jsonb AS flagged) f
                     WHERE o.org_id=$1 AND o.intake_id>=$3
                       AND (NOT f.flagged OR s.record->'compared'->'matches' IS NOT NULL)
                       AND (o.intake_id IN (SELECT unnest($4::uuid[]))
                            OR NOT EXISTS (SELECT 1 FROM brigalow.late_matches l WHERE l.org_id=o.org_id AND l.intake_id=o.intake_id))
                 ), looked AS (
                     SELECT intake_id, script, line, value, kind, seen, value AS wanted FROM said
                     UNION ALL
                     SELECT d.intake_id, d.script, d.line, d.value, d.kind, d.seen, array_to_string(d.parts[n:], '.')
                     FROM (SELECT said.*, string_to_array(value, '.') AS parts FROM said WHERE kind='domain') d
                     CROSS JOIN LATERAL generate_series(2, cardinality(d.parts) - 1) n
                 ), hits AS (
                     SELECT a.intake_id, a.script, i.feed, i.id, i.name, i.kind, i.value AS listed, a.value, a.line
                     FROM looked a JOIN brigalow.indicators i ON i.kind=a.kind AND i.value=a.wanted
                     WHERE i.org_id=$1 AND i.feed=ANY($2) AND NOT a.seen @> jsonb_build_array(jsonb_build_object('listed', i.value)) AND ",
                current!(),
                "    UNION ALL
                     SELECT a.intake_id, a.script, i.feed, i.id, i.name, i.kind, i.value, a.value, a.line
                     FROM said a JOIN brigalow.indicators i ON i.kind='range' AND a.kind='ip'
                     WHERE i.org_id=$1 AND i.feed=ANY($2) AND NOT a.seen @> jsonb_build_array(jsonb_build_object('listed', i.value))
                       AND CASE WHEN i.kind='range' AND a.kind='ip' THEN a.value::inet<<=i.value::inet ELSE false END AND ",
                current!(),
                "
                 )
                 SELECT DISTINCT ON (intake_id, feed, kind, listed, value)
                        intake_id, script, feed, id, name, kind, listed, value, line,
                        floor(extract(epoch FROM clock_timestamp()))::bigint
                 FROM hits WHERE (intake_id, feed, kind, listed, value) > ($3, $5, $6, $7, $8)
                 ORDER BY intake_id, feed, kind, listed, value, id LIMIT 2000"
            ))
            .bind(self.org_id)
            .bind(feeds)
            .bind(after.0)
            .bind(&reopened)
            .bind(&after.1[0])
            .bind(&after.1[1])
            .bind(&after.1[2])
            .bind(&after.1[3])
            .fetch_all(&mut *tx)
            .await?;
            let more = rows.len() == PAGE;
            let Some((script, _, feed, _, _, kind, listed, said, ..)) = rows.last() else {
                break;
            };
            after = (*script, [feed, kind, listed, said].map(String::clone));
            for (intake, script, feed, indicator, name, kind, listed, said, line, found_at) in rows
            {
                let Some(kind) = Kind::parse(&kind) else {
                    continue;
                };
                let found = Match {
                    feed,
                    indicator,
                    name,
                    kind,
                    listed,
                    found: said,
                    line: line.and_then(|l| u32::try_from(l).ok()),
                };
                if ignored(&found) {
                    continue;
                }
                // An exact match says more than one for a domain or range it's in.
                let order = |m: &Match| (m.listed != m.found, m.feed.clone(), m.indicator.clone());
                if best
                    .get(&intake)
                    .is_some_and(|b| order(&b.found) <= order(&found))
                {
                    continue;
                }
                let again = reopened.contains(&intake);
                let item = LateMatch {
                    intake,
                    script,
                    found_at,
                    found,
                    again,
                    withdrawn: false,
                };
                best.insert(intake, item);
            }
            if !more {
                break;
            }
        }
        let found: Vec<_> = best.into_values().take(MOST).collect();
        // The limit on a query was only lifted for reading. Nobody else should wait long for the lock.
        tx.commit().await?;
        if found.is_empty() {
            return Ok(vec![]);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let mut out = vec![];
        for item in found {
            // Another server may have recorded it since this one looked.
            let new = sqlx::query(concat!(
                "INSERT INTO brigalow.late_matches (org_id,intake_id,match) SELECT $1,$2,$3
                 WHERE NOT EXISTS (SELECT 1 FROM brigalow.late_matches l
                     WHERE l.org_id=$1 AND l.intake_id=$2 AND l.match=$3 AND NOT ",
                cleared!(),
                ")"
            ))
            .bind(self.org_id)
            .bind(item.intake)
            .bind(Json(&item.found))
            .execute(&mut *tx)
            .await?;
            if new.rows_affected() != 1 {
                continue;
            }
            self.append(
                &mut tx,
                "system",
                "threat.found_later",
                &item.intake.to_string(),
                serde_json::json!({"feed":item.found.feed,"indicator":item.found.indicator,"listed":item.found.listed,"found":item.found.found}),
            )
            .await?;
            out.push(item);
        }
        tx.commit().await?;
        Ok(out)
    }
}
impl Tenant {
    /// The newest first, up to `most`. With `files`, every one of theirs.
    pub async fn late_matches(
        &self,
        files: Option<&[Uuid]>,
        most: i64,
    ) -> Result<Vec<LateMatch>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String, i64, Json<Match>, bool, bool)> = sqlx::query_as(concat!(
            "SELECT l.intake_id, s.record->>'name', floor(extract(epoch FROM l.found_at))::bigint, l.match,
                    EXISTS (SELECT 1 FROM brigalow.late_matches e WHERE e.org_id=l.org_id AND e.intake_id=l.intake_id AND e.found_at<l.found_at), ",
            withdrawn!(),
            " FROM brigalow.late_matches l JOIN brigalow.script_intakes s ON s.org_id=l.org_id AND s.id=l.intake_id
             WHERE l.org_id=$1 AND ($2::uuid[] IS NULL OR l.intake_id=ANY($2)) AND NOT ",
            cleared!(),
            " ORDER BY l.found_at DESC, l.intake_id LIMIT $3",
        ))
        .bind(self.org_id)
        .bind(files)
        .bind(files.is_none().then_some(most))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(
                |(intake, script, found_at, found, again, withdrawn)| LateMatch {
                    intake,
                    script,
                    found_at,
                    found: found.0,
                    again,
                    withdrawn,
                },
            )
            .collect())
    }
}
impl Whole {
    /// An administrator agrees that an entry was wrong, now that its list has taken it out. The files it blocked aren't
    /// blocked by it any more. If the list names it again, that counts as new. Returns those files, or `Conflict` if the
    /// entry is still there or never blocked anything.
    pub async fn clear_withdrawn(
        &self,
        actor: &str,
        feed: &str,
        listed: &str,
        reason: &str,
    ) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let files: Vec<Uuid> = sqlx::query_scalar(concat!(
            "INSERT INTO brigalow.late_matches (org_id,intake_id,match)
             SELECT DISTINCT ON (l.intake_id) l.org_id, l.intake_id, l.match || jsonb_build_object('cleared', $4::text)
             FROM brigalow.late_matches l
             WHERE l.org_id=$1 AND l.match->>'feed'=$2 AND l.match->>'listed'=$3 AND NOT ",
            cleared!(),
            " AND ",
            withdrawn!(),
            " ORDER BY l.intake_id, l.found_at DESC RETURNING intake_id"
        ))
        .bind(self.org_id)
        .bind(feed)
        .bind(listed)
        .bind(actor)
        .fetch_all(&mut *tx)
        .await?;
        if files.is_empty() {
            return Err(Error::Conflict);
        }
        for file in &files {
            let details = serde_json::json!({"feed":feed,"listed":listed,"reason":reason});
            self.append(&mut tx, actor, "threat.cleared", &file.to_string(), details)
                .await?;
        }
        tx.commit().await?;
        Ok(files)
    }
    /// Everyone who was emailed that a file they hold is on a list, and hasn't heard since that it's over. Each of them once
    /// for each file, however many entries it was about. Not administrators, who decide about it.
    pub async fn told_to_wait(&self) -> Result<Vec<Told>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String, String, serde_json::Value)> = sqlx::query_as(
            "SELECT DISTINCT ON (o.actor, o.subject) o.actor, o.subject, o.reason, o.details FROM brigalow.outbox o
             WHERE o.org_id=$1 AND o.kind='threat' AND o.details->>'holder'='true' AND o.outcome='sent'
               AND NOT EXISTS (SELECT 1 FROM brigalow.outbox n WHERE n.org_id=o.org_id AND n.kind='threat-over'
                   AND n.actor=o.actor AND n.subject=o.subject AND n.created_at>o.created_at)
             ORDER BY o.actor, o.subject, o.created_at DESC, o.id",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .filter_map(|(actor, file, reason, details)| {
                let file = file.parse().ok()?;
                Some(Told {
                    actor,
                    file,
                    reason,
                    details,
                })
            })
            .collect())
    }
}

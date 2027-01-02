pub mod oidc;
pub mod workload;
use crate::config::Mode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use brigalow_core::rbac::{Principal, Role, Scope};
pub use oidc::{Completed, Resume};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

pub fn default_scope() -> String {
    "openid groups".into()
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanConfig {
    pub client_id: String,
    /// Microsoft Entra ID rejects a `groups` scope: use `openid` and enable its groups claim.
    #[serde(default = "default_scope")]
    pub scope: String,
    pub authorization_url: String,
    pub token_url: String,
    /// Where the provider signs somebody out, called `end_session_endpoint` in its OpenID Connect settings.
    #[serde(default)]
    pub logout_url: Option<String>,
    #[serde(default)]
    pub group_roles: BTreeMap<String, Role>,
    /// Groups that give a role in one project only. They have a list of their own, because an older version would take anything in
    /// `group_roles` to be for the whole organisation. It doesn't know this one, and won't start with it.
    #[serde(default)]
    pub group_projects: Vec<GroupProject>,
    /// The claim that identifies a person. Entra's `sub` can differ between applications, so
    /// `oid` (which needs the `profile` scope) is required before command-line sign-in.
    #[serde(default = "default_subject_claim")]
    pub subject_claim: String,
    /// None unless the operator lets people sign in with another tool's access token.
    #[serde(default)]
    pub cli: Option<CliConfig>,
}
/// Everybody in `group` has `role` in `project`, and nowhere else.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupProject {
    pub group: String,
    pub role: Role,
    pub project: Uuid,
}
/// More than any organisation needs: 500 projects with four groups each.
const MOST_GROUP_PROJECTS: usize = 2000;
impl HumanConfig {
    /// What's wrong with the groups, if anything. It never repeats a group's name or ID.
    fn wrong_groups(&self) -> Option<String> {
        let all = &self.group_projects;
        if all.len() > MOST_GROUP_PROJECTS {
            return Some(format!(
                "human.group_projects can have at most {MOST_GROUP_PROJECTS} entries"
            ));
        }
        for (n, one) in (1..).zip(all) {
            let why = if one.group.trim().is_empty() || one.group.chars().any(char::is_control) {
                "has no group, or one with a character it can't have"
            } else if one.project.is_nil() {
                "has a project that's all zeros"
            } else if !one.role.fits_a_project() {
                "has a role that can't be for one project. It can be submitter, approver, auditor or project_admin"
            } else if self.group_roles.contains_key(&one.group) {
                "has a group that's in human.group_roles too. That gives everybody in it the role for the whole organisation, so they'd see every project. Keep the group in one of the two"
            } else if all[..n - 1].contains(one) {
                "is the same as one before it"
            } else {
                continue;
            };
            return Some(format!("entry {n} in human.group_projects {why}"));
        }
        None
    }
}
pub fn default_subject_claim() -> String {
    "sub".into()
}
/// Command-line sign-in: which clients may ask, and the permission their token must carry.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    pub scope: String,
    pub clients: Vec<String>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRule {
    pub project: Uuid,
    pub policy: Uuid,
    pub claims: BTreeMap<String, String>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub org_id: Uuid,
    pub name: String,
    pub issuer: String,
    pub jwks_url: String,
    pub human: Option<HumanConfig>,
    #[serde(default)]
    pub workloads: Vec<WorkloadRule>,
}
/// A verified person. The name and login are for display; `principal.actor` decides everything.
pub struct SignedIn {
    pub principal: Principal,
    pub expires: i64,
    /// When the sign-in service said who they are and what groups they're in.
    pub confirmed: i64,
    pub name: Option<String>,
    pub login: Option<String>,
    /// Roles in single projects that their groups give them.
    pub group_projects: Vec<(Role, Uuid)>,
    /// The keys of every directory group in their token. The store only keeps the ones that a policy names.
    pub groups: Vec<String>,
    /// The provider wouldn't list this person's groups, because there are too many. They have no roles from them.
    pub groups_left_out: bool,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    pub public_url: String,
    pub ca_file: Option<std::path::PathBuf>,
    pub authorities: Vec<Authority>,
}
#[derive(Debug, thiserror::Error)]
#[error("identity verification failed")]
pub struct AuthError;
struct CachedKeys {
    expires: Instant,
    value: serde_json::Value,
}
pub struct Identity {
    pub config: IdentityConfig,
    http: reqwest::Client,
    keys: Mutex<HashMap<(Uuid, String), CachedKeys>>,
    pending: Mutex<HashMap<String, oidc::Pending>>,
}
pub fn hash(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}
pub fn random_secret() -> String {
    let mut value = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut value);
    URL_SAFE_NO_PAD.encode(value)
}
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs() as i64
}
impl Identity {
    /// The error says what to fix. It names fields and counts entries, but never repeats what's in them.
    pub fn new(config: IdentityConfig, _mode: Mode) -> Result<Arc<Self>, String> {
        fn valid(url: &str) -> bool {
            url::Url::parse(url).is_ok_and(|u| {
                u.scheme() == "https"
                    && u.host_str().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.fragment().is_none()
            })
        }
        const ADDRESS: &str = "has to be an https:// address, with no password or # in it";
        let public = url::Url::parse(&config.public_url).ok();
        if !valid(&config.public_url)
            || public.is_none_or(|u| u.path() != "/" || u.query().is_some())
        {
            return Err(
                "public_url has to be just https:// and a name, such as https://signing.example"
                    .into(),
            );
        }
        if config.authorities.len() > 100 {
            return Err("authorities can have at most 100 entries".into());
        }
        let mut names = std::collections::HashSet::new();
        for (n, a) in (1..).zip(&config.authorities) {
            let no = |why: &str| Err(format!("entry {n} in authorities: {why}"));
            if a.org_id.is_nil() {
                return no("org_id is all zeros");
            }
            for (field, url) in [("issuer", &a.issuer), ("jwks_url", &a.jwks_url)] {
                if !valid(url) {
                    return no(&format!("{field} {ADDRESS}"));
                }
            }
            if a.name.is_empty()
                || a.name.len() > 64
                || !a
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return no("name has to be 1 to 64 letters, numbers, - or _");
            }
            if !names.insert((a.org_id, a.name.clone())) {
                return no("another entry for the same organisation has this name");
            }
            if let Some(h) = &a.human {
                let addresses = [
                    ("authorization_url", &h.authorization_url),
                    ("token_url", &h.token_url),
                ];
                for (field, url) in addresses {
                    if !valid(url) {
                        return no(&format!("human.{field} {ADDRESS}"));
                    }
                }
                if h.client_id.is_empty() || h.client_id.chars().any(char::is_control) {
                    return no("human.client_id is empty, or has a character it can't have");
                }
                if h.scope.chars().any(char::is_control)
                    || !h.scope.split(' ').any(|s| s == "openid")
                {
                    return no("human.scope has to include openid, with a space between each one");
                }
                if let Some(why) = h.wrong_groups() {
                    return no(&why);
                }
                if !["sub", "oid"].contains(&h.subject_claim.as_str()) {
                    return no("human.subject_claim has to be sub or oid");
                }
                if let Some(c) = &h.cli {
                    if h.subject_claim != "oid" {
                        return no("human.cli needs human.subject_claim to be oid");
                    }
                    if c.scope.is_empty()
                        || c.scope
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control())
                    {
                        return no("human.cli.scope is empty, or has a space or another character it can't have");
                    }
                    if c.clients.is_empty()
                        || c.clients
                            .iter()
                            .any(|cl| cl.is_empty() || cl.chars().any(char::is_control))
                    {
                        return no(
                            "human.cli.clients needs at least one ID, and none can be empty or have odd characters",
                        );
                    }
                }
                // One person must be one actor however they sign in, or they could submit as
                // one identity and approve as the other.
                if config.authorities.iter().any(|b| {
                    b.org_id == a.org_id
                        && b.issuer == a.issuer
                        && b.human
                            .as_ref()
                            .is_some_and(|other| other.subject_claim != h.subject_claim)
                }) {
                    return no("another entry for the same organisation and issuer has a different human.subject_claim, so one person could count as two");
                }
            }
            if !workload::strict_enough(a) {
                return no("an Azure DevOps entry needs its issuer exactly as Azure DevOps gives it, no human section, and rules that each name one pipeline and that same organisation. See the pipelines guide");
            }
            for r in &a.workloads {
                if r.project.is_nil() || r.policy.is_nil() {
                    return no("a rule in workloads has a project or policy that's all zeros");
                }
                if r.claims.is_empty() || r.claims.iter().any(|(k, v)| k.is_empty() || v.is_empty())
                {
                    return no("a rule in workloads has no claims, or an empty one");
                }
            }
        }
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        if let Some(path) = &config.ca_file {
            builder = crate::config::add_ca_bundle(builder, path)
                .map_err(|_| "ca_file can't be read, or isn't a PEM certificate")?;
        }
        Ok(Arc::new(Self {
            config,
            http: builder
                .build()
                .map_err(|_| "can't start a secure connection: check the certificate in ca_file")?,
            keys: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        }))
    }
    pub fn authority(&self, org: Uuid, name: &str) -> Result<&Authority, AuthError> {
        self.config
            .authorities
            .iter()
            .find(|a| a.org_id == org && a.name == name)
            .ok_or(AuthError)
    }
    pub async fn json_response(
        response: reqwest::Response,
    ) -> Result<serde_json::Value, AuthError> {
        use futures_util::StreamExt;
        if !response.status().is_success() {
            return Err(AuthError);
        }
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| AuthError)?;
            if body.len().saturating_add(chunk.len()) > 1_048_576 {
                return Err(AuthError);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| AuthError)
    }
    async fn jwks(&self, a: &Authority) -> Result<serde_json::Value, AuthError> {
        // Fixed issuer set bounds cache cardinality. Unknown kid does not bypass the TTL.
        let key = (a.org_id, a.name.clone());
        {
            let cache = self.keys.lock().await;
            if let Some(entry) = cache.get(&key) {
                if entry.expires > Instant::now() {
                    return Ok(entry.value.clone());
                }
            }
        }
        let value = Self::json_response(
            self.http
                .get(&a.jwks_url)
                .send()
                .await
                .map_err(|_| AuthError)?,
        )
        .await?;
        let keys = value
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or(AuthError)?;
        if keys.is_empty() || keys.len() > 32 {
            return Err(AuthError);
        }
        self.keys.lock().await.insert(
            key,
            CachedKeys {
                expires: Instant::now() + Duration::from_secs(60),
                value: value.clone(),
            },
        );
        Ok(value)
    }
    /// Checks who signed a token, then whatever else `validation` asks for.
    async fn decoded(
        &self,
        a: &Authority,
        token: &str,
        validation: &jsonwebtoken::Validation,
    ) -> Result<serde_json::Value, AuthError> {
        use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey};
        if token.len() > 16384 {
            return Err(AuthError);
        }
        let header = decode_header(token).map_err(|_| AuthError)?;
        if header.alg != Algorithm::RS256
            || header.crit.is_some()
            || header.cty.is_some()
            || header.typ.as_deref().is_some_and(|typ| {
                !typ.eq_ignore_ascii_case("JWT") && !typ.eq_ignore_ascii_case("application/jwt")
            })
        {
            return Err(AuthError);
        }
        let keys = self.jwks(a).await?;
        let set: JwkSet = serde_json::from_value(keys).map_err(|_| AuthError)?;
        let kid = header.kid.ok_or(AuthError)?;
        let mut matching = set
            .keys
            .iter()
            .filter(|key| key.common.key_id.as_deref() == Some(&kid));
        let key = matching.next().ok_or(AuthError)?;
        use jsonwebtoken::jwk::{KeyAlgorithm, KeyOperations, PublicKeyUse};
        if matching.next().is_some()
            || key
                .common
                .public_key_use
                .as_ref()
                .is_some_and(|usage| *usage != PublicKeyUse::Signature)
            || key
                .common
                .key_algorithm
                .is_some_and(|alg| alg != KeyAlgorithm::RS256)
            || key
                .common
                .key_operations
                .as_ref()
                .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
        {
            return Err(AuthError);
        }
        Ok(decode::<serde_json::Value>(
            token,
            &DecodingKey::from_jwk(key).map_err(|_| AuthError)?,
            validation,
        )
        .map_err(|_| AuthError)?
        .claims)
    }
    fn exact_audience(claims: &serde_json::Value, audience: &str) -> bool {
        match &claims["aud"] {
            serde_json::Value::String(aud) => aud == audience,
            serde_json::Value::Array(aud) => aud.len() == 1 && aud[0].as_str() == Some(audience),
            _ => false,
        }
    }
    pub(crate) async fn verified(
        &self,
        a: &Authority,
        token: &str,
        audience: &str,
    ) -> Result<serde_json::Value, AuthError> {
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.set_issuer(&[&a.issuer]);
        validation.set_audience(&[audience]);
        validation.leeway = 0;
        // Checked below, with the same allowance as the time it was made. The library's own applies to its end as well.
        validation.validate_nbf = false;
        validation.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
        let claims = self.decoded(a, token, &validation).await?;
        if !Self::exact_audience(&claims, audience)
            || !begun(&claims["nbf"], now())
            || claims["sub"].as_str().is_none_or(str::is_empty)
            || claims["exp"].as_i64().is_none_or(|t| t <= now())
        {
            return Err(AuthError);
        }
        Ok(claims)
    }
}
/// How many seconds behind the sign-in service this server's clock may be. Without it, a server two seconds slow would
/// refuse everybody, because a new identity starts at the moment it's made.
pub(super) const CLOCK_ALLOWANCE: i64 = 30;
/// Whether an identity's own start time has come. One that doesn't say has, and one that can't be read hasn't.
pub(super) fn begun(start: &serde_json::Value, now: i64) -> bool {
    start.is_null()
        || start
            .as_i64()
            .is_some_and(|t| t <= now.saturating_add(CLOCK_ALLOWANCE))
}
/// What a pipeline's claims are recorded as once a rule has let it in. GitLab and Azure DevOps have their own names, and
/// policies and build records use GitHub's. A claim in the token always wins. Never use this to decide who gets in.
pub(super) fn raw_claim<'a>(
    claims: &'a serde_json::Value,
    name: &str,
) -> Option<&'a serde_json::Value> {
    if let Some(value) = claims.get(name) {
        return Some(value);
    }
    // GitLab's names, then Azure DevOps'.
    let also: &[&str] = match name {
        "repository" => &["project_path", "rpo_uri"],
        "workflow" => &["ci_config_ref_uri"],
        "run_id" => &["pipeline_id"],
        "ref" => &["rpo_ref"],
        "sha" => &["rpo_ver"],
        _ => &[],
    };
    also.iter().find_map(|name| claims.get(*name))
}

const KEPT_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "repository",
    "project_path",
    "namespace_path",
    "ref",
    "ref_type",
    "workflow",
    "ci_config_ref_uri",
    "environment",
    "environment_protected",
    "sha",
    "job_workflow_ref",
    "run_id",
    "pipeline_id",
    "job_id",
    "pipeline_source",
    "ref_protected",
    "runner_environment",
    "org_id",
    "prj_id",
    "def_id",
    "rpo_id",
    "rpo_uri",
    "rpo_ref",
    "rpo_ver",
];

impl Identity {
    fn principal(
        a: &Authority,
        claims: &serde_json::Value,
        roles: Vec<Role>,
        scope: Option<Scope>,
        human: Option<&HumanConfig>,
    ) -> Result<Principal, AuthError> {
        let subject = human.map_or("sub", |h| h.subject_claim.as_str());
        let sub = claims[subject]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(AuthError)?;
        let is_workload = human.is_none();
        let sub = if is_workload {
            workload::subject(a, sub, claims)
        } else {
            sub.into()
        };
        Ok(Principal {
            org_id: a.org_id,
            credential_owner: None,
            actor: serde_json::to_string(&(&a.issuer, sub)).map_err(|_| AuthError)?,
            roles,
            scope,
            human: human.is_some(),
            claims: KEPT_CLAIMS
                .iter()
                // A person's sign-in can have an org_id of its own, which means something else.
                .filter(|name| is_workload || **name != "org_id")
                .filter_map(|&name| {
                    let value = if is_workload {
                        raw_claim(claims, name)
                    } else {
                        claims.get(name)
                    };
                    value
                        .and_then(|v| match v {
                            serde_json::Value::String(s) => Some(s.clone()),
                            serde_json::Value::Bool(b) => Some(b.to_string()),
                            _ => None,
                        })
                        .map(|v| (name.to_string(), v))
                })
                .collect(),
            in_projects: Default::default(),
            groups: Default::default(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn human(
        groups: serde_json::Value,
        projects: serde_json::Value,
    ) -> Result<HumanConfig, String> {
        let all = serde_json::json!({"client_id":"a","authorization_url":"https://a.test","token_url":"https://a.test",
            "group_roles":groups,"group_projects":projects});
        serde_json::from_value(all).map_err(|e| e.to_string())
    }
    /// AT-TEAM-11: a mistake in the list stops the server, because the wider role would win without anybody noticing.
    #[test]
    fn a_group_gives_a_role_for_everything_or_for_projects_and_not_both() {
        let project = Uuid::from_u128(1);
        let one = |group: &str, role: &str| serde_json::json!({"group":group,"role":role,"project":project});
        let wrong = |projects: serde_json::Value| {
            human(
                serde_json::json!({"admins":"org_admin","secret-name":"approver"}),
                projects,
            )
            .unwrap()
            .wrong_groups()
        };
        assert_eq!(wrong(serde_json::json!([])), None);
        let fine = [
            one("pay", "approver"),
            one("pay", "submitter"),
            one("fin", "approver"),
        ];
        assert_eq!(wrong(fine.clone().into()), None);
        for (entry, why) in [
            (one("secret-name", "approver"), "in human.group_roles too"),
            (one("secret-name", "submitter"), "in human.group_roles too"),
            (one("x", "org_admin"), "can't be for one project"),
            (one("x", "key_custodian"), "can't be for one project"),
            (one(" ", "approver"), "has no group"),
            (one("pay", "approver"), "the same as one before it"),
            (
                serde_json::json!({"group":"x","role":"approver","project":Uuid::nil()}),
                "all zeros",
            ),
        ] {
            let mut all = fine.to_vec();
            all.push(entry);
            let said = wrong(all.into()).unwrap();
            assert!(
                said.starts_with("entry 4 in human.group_projects") && said.contains(why),
                "{said}"
            );
            assert!(!said.contains("secret-name"), "{said}");
        }
        assert!(
            wrong(vec![one("x", "approver"); MOST_GROUP_PROJECTS + 1].into())
                .unwrap()
                .contains("at most")
        );
        // A role that nobody knows, and something else in an entry.
        assert!(human(
            serde_json::json!({}),
            serde_json::json!([one("x", "owner")])
        )
        .is_err());
        let more =
            serde_json::json!([{"group":"x","role":"approver","project":project,"name":"Payroll"}]);
        assert!(human(serde_json::json!({}), more).is_err());
    }
}

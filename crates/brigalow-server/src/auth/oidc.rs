use super::*;

/// RFC 7636 S256 code challenge: BASE64URL-NOPAD(SHA-256(ASCII(verifier))).
fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Authorization-code request parameters set by Brigalow. A configured
/// authorization URL must not pre-set any of them.
const AUTHORIZE_PARAMS: [&str; 8] = [
    "response_type",
    "client_id",
    "state",
    "code_challenge",
    "code_challenge_method",
    "redirect_uri",
    "scope",
    "nonce",
];

fn authorize_url(
    authorization_url: &str,
    client_id: &str,
    redirect: &str,
    state: &str,
    challenge: &str,
    nonce: &str,
    scope: &str,
) -> Result<url::Url, AuthError> {
    url::Url::parse(redirect).map_err(|_| AuthError)?;
    let mut url = url::Url::parse(authorization_url).map_err(|_| AuthError)?;
    if url.cannot_be_a_base()
        || url
            .query_pairs()
            .any(|(k, _)| AUTHORIZE_PARAMS.contains(&k.as_ref()))
    {
        return Err(AuthError);
    }
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("redirect_uri", redirect)
        .append_pair("scope", scope)
        .append_pair("nonce", nonce);
    Ok(url)
}
/// What a sign-in's `state` starts with, if something they sent is waiting for it.
pub const AGAIN: &str = "again-";
pub(super) struct Pending {
    org: Uuid,
    provider: String,
    browser_hash: String,
    nonce: String,
    pkce: String,
    expires: Instant,
    /// The page to return to. It stays here, so the identity provider never sees or sets it.
    next: Option<String>,
    resume: Option<Resume>,
    /// The person has to have signed in with everything after this moment.
    fresh_since: Option<i64>,
}
/// Something a person sent that waits until they've signed in again. It never leaves this server until then.
#[derive(Clone)]
pub struct Resume {
    pub actor: String,
    /// What they could do when they sent it, for everything and in single projects.
    pub roles: Vec<Role>,
    pub in_projects: std::collections::BTreeMap<Uuid, Vec<Role>>,
    pub path: String,
    pub fields: Vec<(String, String)>,
    /// Their other tabs have this in them, so the new session keeps it.
    pub csrf: String,
}
/// Someone who has just signed in, and where they were going.
pub struct Completed {
    pub person: SignedIn,
    pub next: Option<String>,
    pub resume: Option<Resume>,
}
pub struct Login {
    pub url: String,
    pub browser: String,
}
impl Identity {
    fn redirect(&self, a: &Authority) -> String {
        format!(
            "{}/auth/{}/{}/callback",
            self.config.public_url.trim_end_matches('/'),
            a.org_id,
            a.name
        )
    }
    /// `next` must already be checked as one of this organisation's pages. `choose` makes the
    /// identity provider ask which account to use.
    pub async fn login(
        &self,
        org: Uuid,
        provider: &str,
        next: Option<String>,
        choose: bool,
        fresh: bool,
    ) -> Result<Login, AuthError> {
        let prompt = match (fresh, choose) {
            (true, _) => Some("login"),
            (_, true) => Some("select_account"),
            _ => None,
        };
        self.start(org, provider, next, prompt, None, None).await
    }
    /// Where to send a browser so that the sign-in service forgets it too, if that's been set up.
    /// Without an `actor`, nobody knows who it was, so it's the only one the organisation has.
    pub fn sign_out(&self, org: Uuid, actor: Option<&str>) -> Option<String> {
        let issuer = actor.and_then(|a| serde_json::from_str::<(String, String)>(a).ok());
        let all = self.config.authorities.iter();
        let people: Vec<_> = all
            .filter(|a| a.org_id == org && a.human.is_some())
            .filter(|a| issuer.as_ref().is_none_or(|(i, _)| *i == a.issuer))
            .collect();
        let human = match people.as_slice() {
            [one] => one.human.as_ref()?,
            [first, ..] if issuer.is_some() => first.human.as_ref()?,
            _ => return None,
        };
        let mut url = url::Url::parse(human.logout_url.as_deref()?).ok()?;
        url.query_pairs_mut()
            .append_pair("client_id", &human.client_id)
            .append_pair(
                "post_logout_redirect_uri",
                &format!("{}/orgs/{org}/signed-out", self.config.public_url),
            );
        Some(url.into())
    }
    /// Signs in someone who already is, with the service that vouched for them, before `resume` is used.
    pub async fn again(
        &self,
        org: Uuid,
        login: Option<&str>,
        resume: Resume,
    ) -> Result<Login, AuthError> {
        let (issuer, _): (String, String) =
            serde_json::from_str(&resume.actor).map_err(|_| AuthError)?;
        let provider = self
            .config
            .authorities
            .iter()
            .find(|a| a.org_id == org && a.human.is_some() && a.issuer == issuer)
            .ok_or(AuthError)?;
        self.start(org, &provider.name, None, None, login, Some(resume))
            .await
    }
    /// What the sign-in that this browser is in the middle of will carry on with.
    pub async fn waiting(&self, state: &str, browser: &str) -> Option<String> {
        let pending = self.pending.lock().await;
        let p = pending.get(&hash(state))?;
        (p.browser_hash == hash(browser))
            .then(|| p.resume.as_ref().map(|r| r.path.clone()))
            .flatten()
    }
    async fn start(
        &self,
        org: Uuid,
        provider: &str,
        next: Option<String>,
        prompt: Option<&str>,
        login: Option<&str>,
        resume: Option<Resume>,
    ) -> Result<Login, AuthError> {
        let a = self.authority(org, provider)?;
        let h = a.human.as_ref().ok_or(AuthError)?;
        let pkce = random_secret();
        let nonce = random_secret();
        // It says which kind of sign-in this is, even if a restart or another tab means that nothing else here can.
        let mark = resume.as_ref().map_or("", |_| AGAIN);
        let state = format!("{mark}{}", random_secret());
        let mut url = authorize_url(
            &h.authorization_url,
            &h.client_id,
            &self.redirect(a),
            &state,
            &pkce_s256(&pkce),
            &nonce,
            &h.scope,
        )?;
        if let Some(prompt) = prompt.filter(|_| !url.query_pairs().any(|(k, _)| k == "prompt")) {
            url.query_pairs_mut().append_pair("prompt", prompt);
        }
        if let Some(login) = login.filter(|_| !url.query_pairs().any(|(k, _)| k == "login_hint")) {
            url.query_pairs_mut().append_pair("login_hint", login);
        }
        let browser = random_secret();
        let mut pending = self.pending.lock().await;
        pending.retain(|_, p| p.expires > Instant::now());
        // One for each person, so nobody can fill this up. A browser can only finish its latest one anyway.
        if let Some(new) = &resume {
            pending.retain(|_, p| p.resume.as_ref().is_none_or(|r| r.actor != new.actor));
        }
        make_room(&mut pending, MOST_PENDING)?;
        pending.insert(
            hash(&state),
            Pending {
                org,
                provider: provider.into(),
                browser_hash: hash(&browser),
                nonce,
                pkce,
                // Long enough for a second factor, for someone who's in the middle of something.
                expires: Instant::now()
                    + Duration::from_secs(if resume.is_some() { 900 } else { 300 }),
                next,
                resume,
                fresh_since: (prompt == Some("login")).then(now),
            },
        );
        Ok(Login {
            url: url.into(),
            browser,
        })
    }
    pub async fn complete(
        &self,
        org: Uuid,
        provider: &str,
        state: &str,
        code: &str,
        browser: &str,
    ) -> Result<Completed, AuthError> {
        use subtle::ConstantTimeEq;
        if state.len() > 256 || code.len() > 4096 || browser.len() > 256 {
            return Err(AuthError);
        }
        let mut pending = self.pending.lock().await;
        let key = hash(state);
        let p = pending.get(&key).ok_or(AuthError)?;
        if p.expires <= Instant::now() {
            pending.remove(&key);
            return Err(AuthError);
        }
        if p.org != org
            || p.provider != provider
            || !bool::from(p.browser_hash.as_bytes().ct_eq(hash(browser).as_bytes()))
        {
            return Err(AuthError);
        }
        let p = pending.remove(&key).ok_or(AuthError)?;
        drop(pending);
        let a = self.authority(org, provider)?;
        let h = a.human.as_ref().ok_or(AuthError)?;
        let response = self
            .http
            .post(&h.token_url)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", h.client_id.as_str()),
                ("redirect_uri", self.redirect(a).as_str()),
                ("code_verifier", p.pkce.as_str()),
            ])
            .send()
            .await
            .map_err(|_| AuthError)?;
        let response = Self::json_response(response).await?;
        let token = response["id_token"].as_str().ok_or(AuthError)?;
        let claims = self.verified(a, token, &h.client_id).await?;
        validate_id_claims(&claims, &h.client_id, &p.nonce, now())?;
        // A provider that says when they last did is held to it. `prompt` is only a request, which a browser could take out.
        let signed_in = claims["auth_time"].as_i64();
        if p.fresh_since
            .zip(signed_in)
            .is_some_and(|(asked, at)| at < asked - 60)
        {
            return Err(AuthError);
        }
        let mut person = Self::person(a, h, &claims)?;
        // It has this sign-in's own nonce in it, so it was made just now, whatever the other computer's clock says.
        person.confirmed = now();
        Ok(Completed {
            person,
            next: p.next,
            resume: p.resume,
        })
    }
    /// Signs a person in with an access token that an approved tool, such as the Azure CLI,
    /// obtained for Brigalow. It grants exactly what browser sign-in would.
    pub async fn cli(&self, org: Uuid, provider: &str, token: &str) -> Result<SignedIn, AuthError> {
        let a = self.authority(org, provider)?;
        let h = a.human.as_ref().ok_or(AuthError)?;
        let cli = h.cli.as_ref().ok_or(AuthError)?;
        let claims = self.verified(a, token, &h.client_id).await?;
        validate_cli_claims(&claims, &h.client_id, cli, now())?;
        Self::person(a, h, &claims)
    }
    fn person(
        a: &Authority,
        h: &HumanConfig,
        claims: &serde_json::Value,
    ) -> Result<SignedIn, AuthError> {
        // No groups, or too many for the provider to list, means no roles or memberships from them. The caller decides whether
        // the person has any other way in.
        let groups: std::collections::BTreeSet<&str> = claims["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .collect();
        // Microsoft Entra ID says that it left them out, and where a program could ask. Brigalow has no permission to.
        let groups_left_out = !claims["groups"].is_array()
            && (claims["_claim_names"]["groups"].is_string() || claims["hasgroups"] == true);
        let mut roles = Vec::new();
        for role in groups.iter().filter_map(|g| h.group_roles.get(*g)) {
            if !roles.contains(role) {
                roles.push(*role);
            }
        }
        // Never among the ones above, which are for the whole organisation. The store leaves out a project that it doesn't have.
        let inside = h
            .group_projects
            .iter()
            .filter(|one| groups.contains(one.group.as_str()));
        let group_projects = inside.map(|one| (one.role, one.project)).collect();
        let key = |id: &&str| brigalow_core::approvals::group_key(&a.issuer, id);
        let groups = groups.iter().map(key).collect();
        let text = |name: &str, max| {
            claims[name]
                .as_str()
                .and_then(|v| crate::people::clean(v, max))
        };
        Ok(SignedIn {
            principal: Self::principal(a, claims, roles, None, Some(h))?,
            expires: claims["exp"].as_i64().ok_or(AuthError)?.min(now() + 3600),
            // The Azure CLI can keep one for over an hour, and it says who they were when it was made.
            confirmed: claims["iat"].as_i64().ok_or(AuthError)?.min(now()),
            name: text("name", 200),
            login: text("preferred_username", 320).or_else(|| text("email", 320)),
            group_projects,
            groups,
            groups_left_out,
        })
    }
}

/// Delegated access tokens only, after JWT signature/issuer/audience/time validation. `scp` is
/// absent from ID tokens and app-only tokens, so neither can be replayed here.
fn validate_cli_claims(
    claims: &serde_json::Value,
    client: &str,
    cli: &CliConfig,
    now: i64,
) -> Result<(), AuthError> {
    let issued = claims["iat"].as_i64().ok_or(AuthError)?;
    let expires = claims["exp"].as_i64().ok_or(AuthError)?;
    let allowed = |value: &str| cli.clients.iter().any(|c| c == value);
    if claims["aud"].as_str() != Some(client)
        || !claims["azp"].as_str().is_some_and(allowed)
        || !claims["scp"]
            .as_str()
            .is_some_and(|s| s.split(' ').any(|s| s == cli.scope))
        || claims["idtyp"].as_str() == Some("app")
        || issued < 0
        || issued > now + 30
        || issued >= expires
    {
        return Err(AuthError);
    }
    Ok(())
}

/// How many sign-ins can be under way at once. Starting one needs no account, so anyone who can open the site can start as
/// many as they like. Each takes under a kilobyte.
const MOST_PENDING: usize = 20_000;
/// Gives up the oldest sign-in when there are too many, never the new one. Turning new ones away would let one person keep
/// everybody else out. To push out somebody who takes half a minute to sign in, they'd have to start 700 a second.
/// Something a person already sent isn't given up, because only people who are signed in can have one waiting.
fn make_room(
    pending: &mut std::collections::HashMap<String, Pending>,
    most: usize,
) -> Result<(), AuthError> {
    while pending.len() >= most {
        let oldest = pending
            .iter()
            .filter(|(_, p)| p.resume.is_none())
            .min_by_key(|(_, p)| p.expires)
            .map(|(key, _)| key.clone())
            .ok_or(AuthError)?;
        pending.remove(&oldest);
    }
    Ok(())
}

/// Narrow OIDC authorization-code profile, after JWT signature/issuer/time validation.
/// As before, additional audiences are untrusted; implicit/hybrid flows are unsupported.
fn validate_id_claims(
    claims: &serde_json::Value,
    client: &str,
    expected_nonce: &str,
    now: i64,
) -> Result<(), AuthError> {
    use subtle::ConstantTimeEq;
    let nonce = claims["nonce"].as_str().ok_or(AuthError)?;
    let issued = claims["iat"].as_i64().ok_or(AuthError)?;
    let expires = claims["exp"].as_i64().ok_or(AuthError)?;
    if claims
        .get("azp")
        .is_some_and(|azp| azp.as_str() != Some(client))
        || issued < 0
        || issued > now + 30
        || issued >= expires
        || !bool::from(
            hash(nonce)
                .as_bytes()
                .ct_eq(hash(expected_nonce).as_bytes()),
        )
    {
        return Err(AuthError);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_can_keep_others_out_by_starting_sign_ins() {
        let one = |started: u64, resume: bool| Pending {
            fresh_since: None,
            org: Uuid::nil(),
            provider: "test".into(),
            browser_hash: String::new(),
            nonce: String::new(),
            pkce: String::new(),
            expires: Instant::now() + Duration::from_secs(started),
            next: None,
            resume: resume.then(|| Resume {
                actor: "alex".into(),
                roles: vec![],
                in_projects: Default::default(),
                path: String::new(),
                fields: vec![],
                csrf: String::new(),
            }),
        };
        // The one with something in it is the oldest, and it stays.
        let mut pending = std::collections::HashMap::from([("sent".to_string(), one(0, true))]);
        for n in 1..=9 {
            make_room(&mut pending, 4).unwrap();
            pending.insert(n.to_string(), one(n, false));
        }
        let mut left: Vec<_> = pending.keys().map(String::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["7", "8", "9", "sent"]);
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b() {
        assert_eq!(
            pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn authorize_url_sets_code_flow_parameters_once() {
        let url = authorize_url(
            "https://idp.test/authorize?tenant=a",
            "client",
            "https://brigalow.test/auth/x/y/callback",
            "st",
            "ch",
            "no",
            "openid groups",
        )
        .unwrap();
        let q: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let get = |k: &str| {
            let v: Vec<_> = q.iter().filter(|(n, _)| n == k).collect();
            assert_eq!(v.len(), 1, "{k}");
            v[0].1.clone()
        };
        assert_eq!(get("tenant"), "a");
        assert_eq!(get("response_type"), "code");
        assert_eq!(get("client_id"), "client");
        assert_eq!(get("state"), "st");
        assert_eq!(get("code_challenge"), "ch");
        assert_eq!(get("code_challenge_method"), "S256");
        assert_eq!(
            get("redirect_uri"),
            "https://brigalow.test/auth/x/y/callback"
        );
        assert_eq!(get("scope"), "openid groups");
        assert_eq!(get("nonce"), "no");
    }

    #[test]
    fn authorize_url_rejects_reserved_or_invalid_urls() {
        let redirect = "https://brigalow.test/cb";
        for bad in [
            "https://idp.test/authorize?state=fixed",
            "https://idp.test/authorize?code_challenge_method=plain",
            "https://idp.test/authorize?nonce=x",
            "not a url",
            "mailto:idp@test",
        ] {
            assert!(
                authorize_url(bad, "c", redirect, "s", "ch", "n", "openid").is_err(),
                "{bad}"
            );
        }
        assert!(authorize_url(
            "https://idp.test/a",
            "c",
            "relative",
            "s",
            "ch",
            "n",
            "openid"
        )
        .is_err());
    }

    #[test]
    fn cli_claims_require_valid_exp_after_iat_and_delegated_scope() {
        let cli = CliConfig {
            clients: vec!["az-cli".into()],
            scope: "user_impersonation".into(),
        };
        let valid = serde_json::json!({
            "aud": "client-1",
            "azp": "az-cli",
            "scp": "openid user_impersonation",
            "iat": 1000,
            "exp": 4600,
        });
        assert!(validate_cli_claims(&valid, "client-1", &cli, 1010).is_ok());

        let mut inverted = valid.clone();
        inverted["exp"] = serde_json::json!(1000);
        assert!(validate_cli_claims(&inverted, "client-1", &cli, 1010).is_err());

        let mut app_only = valid.clone();
        app_only["idtyp"] = serde_json::json!("app");
        assert!(validate_cli_claims(&app_only, "client-1", &cli, 1010).is_err());

        let mut wrong_client = valid.clone();
        wrong_client["azp"] = serde_json::json!("other");
        assert!(validate_cli_claims(&wrong_client, "client-1", &cli, 1010).is_err());

        let mut missing_exp = valid.clone();
        missing_exp.as_object_mut().unwrap().remove("exp");
        assert!(validate_cli_claims(&missing_exp, "client-1", &cli, 1010).is_err());
    }

    #[test]
    fn roles_come_from_the_whole_list_however_long_it_is() {
        let project = Uuid::from_u128(1);
        let h = HumanConfig {
            client_id: "c".into(),
            scope: default_scope(),
            authorization_url: "https://idp.test/a".into(),
            token_url: "https://idp.test/t".into(),
            logout_url: None,
            group_roles: BTreeMap::from([("g-000".into(), Role::Approver)]),
            group_projects: vec![GroupProject {
                group: "g-001".into(),
                role: Role::Submitter,
                project,
            }],
            subject_claim: "sub".into(),
            cli: None,
        };
        let a = Authority {
            org_id: Uuid::from_u128(1),
            name: "idp".into(),
            issuer: "https://idp.test".into(),
            jwks_url: "https://idp.test/jwks".into(),
            human: Some(h.clone()),
            workloads: vec![],
        };
        // The ones that give a role come last.
        let mut many: Vec<String> = (2..250).map(|i| format!("g-{i:03}")).collect();
        many.extend(["g-000".into(), "g-001".into()]);

        let base = |groups: serde_json::Value| {
            serde_json::json!({
                "sub": "alice",
                "iat": now(),
                "exp": now() + 600,
                "groups": groups,
            })
        };
        let person =
            |a: &Authority, claims: &serde_json::Value| Identity::person(a, &h, claims).unwrap();
        let all = person(&a, &base(serde_json::json!(many)));
        assert!(!all.groups_left_out);
        assert_eq!(all.principal.roles, vec![Role::Approver]);
        assert_eq!(all.group_projects, vec![(Role::Submitter, project)]);
        assert_eq!(all.groups.len(), 250);
        assert!(all
            .groups
            .contains(&r#"["https://idp.test","g-249"]"#.to_string()));

        // A group of the same name from another service is another group.
        let mut elsewhere = a.clone();
        elsewhere.issuer = "https://other.test".into();
        let there = person(&elsewhere, &base(serde_json::json!(many)));
        assert!(!there.groups.iter().any(|g| all.groups.contains(g)));

        // Entra ID didn't list them, so nobody knows which they are.
        let mut left_out = base(serde_json::Value::Null);
        left_out["hasgroups"] = true.into();
        let nobody_knows = person(&a, &left_out);
        assert!(nobody_knows.groups_left_out && nobody_knows.groups.is_empty());
        assert!(nobody_knows.principal.roles.is_empty());
        assert!(nobody_knows.group_projects.is_empty());
    }
}

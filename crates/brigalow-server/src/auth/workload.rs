use super::*;

fn claim_matches(value: Option<&serde_json::Value>, expected: &str) -> bool {
    match value {
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Bool(b)) => (if *b { "true" } else { "false" }) == expected,
        _ => false,
    }
}

fn rule_matches(rule: &WorkloadRule, claims: &serde_json::Value) -> bool {
    rule.claims
        .iter()
        .all(|(k, v)| claim_matches(claims.get(k), v))
}

/// Azure DevOps signs every organisation's identities with the same keys, so the address says whose they are.
const AZURE_DEVOPS: &str = "https://vstoken.dev.azure.com/";
/// Azure DevOps puts this in every identity, whoever it's for, and nobody can change it. So one that a pipeline made
/// for something else would pass here too, for the few minutes it lasts. That's why a rule has to name the exact
/// organisation, project, pipeline, repository and branch.
const AZURE_DEVOPS_AUDIENCE: &str = "api://AzureADTokenExchange";
const AZURE_DEVOPS_CLAIMS: [&str; 5] = ["org_id", "prj_id", "def_id", "rpo_id", "rpo_ref"];

fn from_azure_devops(issuer: &str) -> bool {
    issuer
        .get(..AZURE_DEVOPS.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(AZURE_DEVOPS))
}
/// Whether an authority's rules are strict enough for the build system it's for.
pub(super) fn strict_enough(a: &Authority) -> bool {
    if !from_azure_devops(&a.issuer) {
        return true;
    }
    let organisation = a.issuer.strip_prefix(AZURE_DEVOPS).unwrap_or_default();
    Uuid::parse_str(organisation).is_ok_and(|id| !id.is_nil() && id.to_string() == organisation)
        && a.human.is_none()
        && a.workloads.iter().all(|rule| {
            AZURE_DEVOPS_CLAIMS
                .iter()
                .all(|claim| rule.claims.contains_key(*claim))
                && rule.claims["org_id"] == organisation
        })
}
/// Who an identity from this build system has to be made for.
fn audience(a: &Authority) -> String {
    if from_azure_devops(&a.issuer) {
        AZURE_DEVOPS_AUDIENCE.into()
    } else {
        format!("brigalow:{}", a.org_id)
    }
}
/// Whose identity this is. Azure DevOps only gives names here, and two pipelines can have the same one, or take it
/// from each other. Their numbers can't be reused, so those go on the end.
pub(super) fn subject(a: &Authority, sub: &str, claims: &serde_json::Value) -> String {
    if !from_azure_devops(&a.issuer) {
        return sub.into();
    }
    let id = |name: &str| kept(claims, name).unwrap_or_default();
    format!("{sub}#{}/{}", id("prj_id"), id("def_id"))
}
/// Azure DevOps also makes identities for its service connections (`sc://`). Those aren't a pipeline's own.
fn is_a_pipeline(a: &Authority, claims: &serde_json::Value) -> bool {
    !from_azure_devops(&a.issuer)
        || claims["sub"]
            .as_str()
            .is_some_and(|sub| sub.starts_with("p://"))
}

/// Why a pipeline was turned away. For the audit log only: it never lets anyone in.
pub(crate) struct Refusal {
    pub actor: String,
    pub reason: &'static str,
    /// What didn't match the closest rule, as the pipeline sent it.
    pub claims: BTreeMap<String, String>,
    pub run: Option<String>,
}
/// Claims come from someone Brigalow has just refused, so they're short and plain before they're kept.
fn kept(claims: &serde_json::Value, name: &str) -> Option<String> {
    match claims.get(name)? {
        serde_json::Value::String(s) => crate::people::clean(s, 300),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

impl Identity {
    /// Says who a refused identity belongs to, and why it was refused. None unless the build system
    /// really signed it, because then nobody can say who sent it.
    pub(crate) async fn refusal(&self, org: Uuid, token: &str) -> Option<Refusal> {
        let a = self.workload_authority(org, token).ok()?;
        let mut signature_only = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        signature_only.set_issuer(&[&a.issuer]);
        signature_only.set_required_spec_claims(&["iss", "sub"]);
        signature_only.validate_aud = false;
        signature_only.validate_exp = false;
        signature_only.validate_nbf = false;
        let claims = self.decoded(a, token, &signature_only).await.ok()?;
        let closest = a
            .workloads
            .iter()
            .map(|rule| {
                let wrong = rule.claims.iter();
                wrong
                    .filter(|(k, v)| !claim_matches(claims.get(*k), v))
                    .map(|(k, _)| k)
                    .collect::<Vec<_>>()
            })
            .min_by_key(Vec::len)?;
        let time = |name: &str| claims[name].as_i64();
        let expired = time("exp").is_none_or(|t| t <= now());
        let odd = time("iat").is_none_or(|t| {
            let lasts = time("exp").and_then(|exp| exp.checked_sub(t));
            t < 0 || t > now() + CLOCK_ALLOWANCE || !lasts.is_some_and(|l| (1..=3600).contains(&l))
        }) || !begun(&claims["nbf"], now());
        let reason = if !closest.is_empty() {
            "not_trusted"
        } else if !Self::exact_audience(&claims, &audience(a)) || !is_a_pipeline(a, &claims) {
            "audience"
        } else if expired {
            "expired"
        } else if odd {
            "lifetime"
        } else {
            // Nothing's wrong with it, so the build system's keys couldn't be fetched the first time.
            return None;
        };
        let subject = subject(a, &kept(&claims, "sub")?, &claims);
        Some(Refusal {
            actor: serde_json::to_string(&(&a.issuer, subject)).ok()?,
            reason,
            claims: closest
                .into_iter()
                .map(|name| (name.clone(), kept(&claims, name).unwrap_or_default()))
                .collect(),
            // GitLab calls it something else.
            run: kept(&claims, "run_id").or_else(|| kept(&claims, "pipeline_id")),
        })
    }
    pub async fn workload(
        &self,
        org: Uuid,
        token: &str,
        scope: &Scope,
    ) -> Result<Principal, AuthError> {
        let principal = self.verify_workload(org, token, Some(scope)).await?;
        if !principal.permits_scope(scope.project, Some(scope.policy)) {
            return Err(AuthError);
        }
        Ok(principal)
    }
    fn workload_authority(&self, org: Uuid, token: &str) -> Result<&Authority, AuthError> {
        if token.len() > 16384 {
            return Err(AuthError);
        }
        // Unverified issuer only selects from pinned configuration; it never selects a network URL.
        let raw = token.split('.').nth(1).ok_or(AuthError)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(raw).map_err(|_| AuthError)?)
                .map_err(|_| AuthError)?;
        let issuer = claims["iss"].as_str().ok_or(AuthError)?;
        self.config
            .authorities
            .iter()
            .find(|a| a.org_id == org && a.issuer == issuer && !a.workloads.is_empty())
            .ok_or(AuthError)
    }
    async fn workload_claims(
        &self,
        org: Uuid,
        token: &str,
    ) -> Result<(&Authority, serde_json::Value), AuthError> {
        let a = self.workload_authority(org, token)?;
        let claims = self.verified(a, token, &audience(a)).await?;
        if !is_a_pipeline(a, &claims) {
            return Err(AuthError);
        }
        // CI identity must be short-lived; an exp-only, arbitrarily long token is insufficient.
        let issued = claims["iat"].as_i64().ok_or(AuthError)?;
        let expires = claims["exp"].as_i64().ok_or(AuthError)?;
        let lifetime = expires.checked_sub(issued).ok_or(AuthError)?;
        if issued < 0 || issued > now() + CLOCK_ALLOWANCE || !(1..=3600).contains(&lifetime) {
            return Err(AuthError);
        }
        Ok((a, claims))
    }

    pub async fn verify_workload(
        &self,
        org: Uuid,
        token: &str,
        scope: Option<&Scope>,
    ) -> Result<Principal, AuthError> {
        let (a, claims) = self.workload_claims(org, token).await?;
        // Prefer the rule matching the target scope; fall back to any matching rule so
        // callers return a uniform 404 via permits_scope rather than leaking existence via 401.
        let rule = scope
            .and_then(|scope| {
                a.workloads.iter().find(|r| {
                    r.project == scope.project
                        && r.policy == scope.policy
                        && rule_matches(r, &claims)
                })
            })
            .or_else(|| a.workloads.iter().find(|r| rule_matches(r, &claims)))
            .ok_or(AuthError)?;
        Self::principal(
            a,
            &claims,
            vec![Role::Submitter],
            Some(Scope {
                project: rule.project,
                policy: rule.policy,
            }),
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn azure_devops_needs_a_rule_for_exactly_one_pipeline() {
        const ORGANISATION: &str = "0ca3ddd9-f0b0-4635-a98c-5866526961b6";
        let rule = WorkloadRule {
            project: Uuid::from_u128(1),
            policy: Uuid::from_u128(2),
            claims: AZURE_DEVOPS_CLAIMS
                .map(|c| (c.to_string(), "1".to_string()))
                .into_iter()
                .chain([("org_id".to_string(), ORGANISATION.to_string())])
                .collect(),
        };
        let made = |issuer: &str, rule: &WorkloadRule| Authority {
            org_id: Uuid::from_u128(3),
            name: "azure-devops".into(),
            issuer: issuer.into(),
            jwks_url: "https://vstoken.dev.azure.com/.well-known/jwks".into(),
            human: None,
            workloads: vec![rule.clone()],
        };
        let issuer = format!("{AZURE_DEVOPS}{ORGANISATION}");
        assert!(strict_enough(&made(&issuer, &rule)));
        assert_eq!(audience(&made(&issuer, &rule)), AZURE_DEVOPS_AUDIENCE);
        for claim in AZURE_DEVOPS_CLAIMS {
            let mut loose = rule.clone();
            loose.claims.remove(claim);
            assert!(!strict_enough(&made(&issuer, &loose)), "{claim}");
        }
        let mut another = rule.clone();
        another
            .claims
            .insert("org_id".into(), Uuid::from_u128(9).to_string());
        assert!(!strict_enough(&made(&issuer, &another)));
        // Written differently, it's still Azure DevOps, so it doesn't get past the check.
        for odd in [
            AZURE_DEVOPS.to_string(),
            format!("{issuer}/"),
            format!("{AZURE_DEVOPS}{}", ORGANISATION.to_uppercase()),
            issuer.replace("vstoken", "VSTOKEN"),
        ] {
            assert!(!strict_enough(&made(&odd, &rule)), "{odd}");
        }
        // Nobody else gets the shared audience.
        for other in [
            "https://token.actions.githubusercontent.com",
            "https://vstoken.dev.azure.com.example/x",
        ] {
            assert_eq!(
                audience(&made(other, &rule)),
                format!("brigalow:{}", Uuid::from_u128(3))
            );
        }
    }
    #[test]
    fn workload_claim_matching_accepts_strings_and_booleans() {
        assert!(claim_matches(
            Some(&serde_json::json!("acme/app")),
            "acme/app"
        ));
        assert!(claim_matches(Some(&serde_json::json!(true)), "true"));
        assert!(claim_matches(Some(&serde_json::json!(false)), "false"));
        assert!(!claim_matches(Some(&serde_json::json!(false)), "true"));
        assert!(!claim_matches(Some(&serde_json::json!(1)), "1"));
        assert!(!claim_matches(None, "true"));
    }

    #[test]
    fn gitlab_ci_claims_normalize_without_overwriting_explicit_claims() {
        let gitlab = serde_json::json!({
            "iss": "https://gitlab.example",
            "sub": "project_path:acme/payments:ref_type:branch:ref:main",
            "project_path": "acme/payments",
            "namespace_path": "acme",
            "ref": "main",
            "ref_type": "branch",
            "ref_protected": "true",
            "environment": "production",
            "environment_protected": "true",
            "pipeline_source": "push",
            "ci_config_ref_uri": "gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main",
            "pipeline_id": "4201",
            "job_id": "9901",
            "sha": "0123456789abcdef0123456789abcdef01234567"
        });
        assert_eq!(
            raw_claim(&gitlab, "repository").and_then(|v| v.as_str()),
            Some("acme/payments")
        );
        assert_eq!(
            raw_claim(&gitlab, "workflow").and_then(|v| v.as_str()),
            Some("gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main")
        );
        assert_eq!(
            raw_claim(&gitlab, "run_id").and_then(|v| v.as_str()),
            Some("4201")
        );

        let rule = WorkloadRule {
            project: Uuid::from_u128(1),
            policy: Uuid::from_u128(2),
            claims: BTreeMap::from([
                ("project_path".into(), "acme/payments".into()),
                ("ref".into(), "main".into()),
                ("ref_type".into(), "branch".into()),
                ("ref_protected".into(), "true".into()),
                ("pipeline_source".into(), "push".into()),
                ("environment_protected".into(), "true".into()),
            ]),
        };
        assert!(rule_matches(&rule, &gitlab));
        // A rule says exactly which claims to look at. One that names GitHub's claims doesn't start to match GitLab's.
        for (name, value) in [
            ("repository", "acme/payments"),
            ("run_id", "4201"),
            (
                "workflow",
                "gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main",
            ),
        ] {
            let named = WorkloadRule {
                claims: BTreeMap::from([(name.into(), value.into())]),
                ..rule.clone()
            };
            assert!(!rule_matches(&named, &gitlab), "{name}");
        }

        // Explicit claim always takes precedence over alias (even when empty).
        let explicit_empty = serde_json::json!({
            "repository": "",
            "project_path": "acme/payments"
        });
        assert_eq!(
            raw_claim(&explicit_empty, "repository").and_then(|v| v.as_str()),
            Some("")
        );
        assert!(!claim_matches(
            raw_claim(&explicit_empty, "repository"),
            "acme/payments"
        ));

        let authority = Authority {
            org_id: Uuid::from_u128(1),
            name: "gitlab".into(),
            issuer: "https://gitlab.example".into(),
            jwks_url: "https://gitlab.example/oauth/discovery/keys".into(),
            human: None,
            workloads: vec![rule],
        };
        let principal = Identity::principal(
            &authority,
            &gitlab,
            vec![Role::Submitter],
            Some(Scope {
                project: Uuid::from_u128(1),
                policy: Uuid::from_u128(2),
            }),
            None,
        )
        .unwrap();
        assert_eq!(
            principal.claims.get("repository").map(String::as_str),
            Some("acme/payments")
        );
        assert_eq!(
            principal.claims.get("workflow").map(String::as_str),
            Some("gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main")
        );
        assert_eq!(
            principal.claims.get("pipeline_source").map(String::as_str),
            Some("push")
        );
        assert_eq!(
            principal.claims.get("ref_type").map(String::as_str),
            Some("branch")
        );
        assert_eq!(
            principal.claims.get("run_id").map(String::as_str),
            Some("4201")
        );
    }

    #[test]
    fn a_mistake_in_the_identity_file_is_named_but_not_repeated() {
        let good = serde_json::json!({
            "public_url": "https://brigalow.test",
            "authorities": [
                {"org_id": Uuid::from_u128(1), "name": "github", "issuer": "https://ci.test", "jwks_url": "https://ci.test/jwks"},
                {"org_id": Uuid::from_u128(1), "name": "entra", "issuer": "https://id.test", "jwks_url": "https://id.test/jwks",
                 "human": {"client_id": "c", "authorization_url": "https://id.test/a", "token_url": "https://id.test/t",
                           "subject_claim": "oid", "cli": {"scope": "s", "clients": ["az"]}},
                 "workloads": [{"project": Uuid::from_u128(2), "policy": Uuid::from_u128(3), "claims": {"repository": "acme/app"}}]}
            ]
        });
        let load = |value: &serde_json::Value| {
            Identity::new(serde_json::from_value(value.clone()).unwrap(), Mode::Lab).err()
        };
        assert_eq!(load(&good), None);
        let odd = "http://what-was-typed";
        let nil = Uuid::nil().to_string();
        for (place, value, words) in [
            ("/public_url", odd, "public_url"),
            (
                "/authorities/0/org_id",
                &nil,
                "entry 1 in authorities: org_id",
            ),
            (
                "/authorities/0/issuer",
                odd,
                "entry 1 in authorities: issuer",
            ),
            (
                "/authorities/1/jwks_url",
                odd,
                "entry 2 in authorities: jwks_url",
            ),
            ("/authorities/1/name", "github", "has this name"),
            (
                "/authorities/1/name",
                "what was typed",
                "entry 2 in authorities: name",
            ),
            (
                "/authorities/1/human/authorization_url",
                odd,
                "human.authorization_url",
            ),
            ("/authorities/1/human/token_url", odd, "human.token_url"),
            ("/authorities/1/human/client_id", "", "human.client_id"),
            (
                "/authorities/1/human/subject_claim",
                "what-was-typed",
                "human.subject_claim has to be",
            ),
            (
                "/authorities/1/human/subject_claim",
                "sub",
                "human.cli needs",
            ),
            (
                "/authorities/1/human/cli/scope",
                "what was typed",
                "human.cli.scope",
            ),
            (
                "/authorities/1/human/cli/clients/0",
                "",
                "human.cli.clients",
            ),
            ("/authorities/1/workloads/0/policy", &nil, "all zeros"),
            (
                "/authorities/1/workloads/0/claims/repository",
                "",
                "no claims",
            ),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(place).unwrap() = value.into();
            let why = load(&bad).unwrap_or_else(|| panic!("{place} was accepted"));
            assert!(why.contains(words), "{place}: {why}");
            assert!(
                !why.contains("what") && !why.contains(".test"),
                "{place}: {why}"
            );
        }
        let mut scope = good.clone();
        scope["authorities"][1]["human"]["scope"] = "profile".into();
        assert!(load(&scope).unwrap().contains("human.scope"));
        let mut two = good.clone();
        let mut again = two["authorities"][1].clone();
        again["name"] = "other".into();
        again["human"]["subject_claim"] = "sub".into();
        again["human"]["cli"] = serde_json::Value::Null;
        two["authorities"].as_array_mut().unwrap().push(again);
        assert!(load(&two).unwrap().contains("count as two"));
    }

    #[test]
    fn identity_rejects_public_url_with_query_or_path() {
        for bad in [
            "https://brigalow.test/?x=1",
            "https://brigalow.test/prefix",
            "http://brigalow.test",
        ] {
            assert!(Identity::new(
                IdentityConfig {
                    public_url: bad.into(),
                    ca_file: None,
                    authorities: vec![],
                },
                Mode::Lab
            )
            .is_err());
        }
    }

    #[test]
    fn identity_rejects_empty_workload_claim_keys_or_values() {
        for claims in [
            BTreeMap::new(),
            BTreeMap::from([("".into(), "acme/app".into())]),
            BTreeMap::from([("repository".into(), "".into())]),
        ] {
            assert!(Identity::new(
                IdentityConfig {
                    public_url: "https://brigalow.test".into(),
                    ca_file: None,
                    authorities: vec![Authority {
                        org_id: Uuid::from_u128(1),
                        name: "github".into(),
                        issuer: "https://token.actions.githubusercontent.com".into(),
                        jwks_url: "https://token.actions.githubusercontent.com/.well-known/jwks"
                            .into(),
                        human: None,
                        workloads: vec![WorkloadRule {
                            project: Uuid::from_u128(2),
                            policy: Uuid::from_u128(3),
                            claims,
                        }],
                    }],
                },
                Mode::Lab
            )
            .is_err());
        }
    }

    #[test]
    fn identity_rejects_oversized_provider_names_and_nil_ids() {
        let base_authority = |org_id: Uuid, name: String, project: Uuid, policy: Uuid| Authority {
            org_id,
            name,
            issuer: "https://token.actions.githubusercontent.com".into(),
            jwks_url: "https://token.actions.githubusercontent.com/.well-known/jwks".into(),
            human: None,
            workloads: vec![WorkloadRule {
                project,
                policy,
                claims: BTreeMap::from([("repository".into(), "acme/app".into())]),
            }],
        };
        let valid_id = Uuid::from_u128(1);
        for authority in [
            base_authority(Uuid::nil(), "github".into(), valid_id, valid_id),
            base_authority(valid_id, "a".repeat(65), valid_id, valid_id),
            base_authority(valid_id, "github".into(), Uuid::nil(), valid_id),
            base_authority(valid_id, "github".into(), valid_id, Uuid::nil()),
        ] {
            assert!(Identity::new(
                IdentityConfig {
                    public_url: "https://brigalow.test".into(),
                    ca_file: None,
                    authorities: vec![authority],
                },
                Mode::Lab
            )
            .is_err());
        }
    }
}

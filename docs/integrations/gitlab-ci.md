# GitLab CI OIDC integration

Brigalow verifies short-lived GitLab CI ID tokens directly against GitLab's JWKS endpoint using audience `brigalow:<org>`. No static signing token or API key needs to be stored in CI variables.

## 1. Configure the GitLab authority on Brigalow

Pin the exact project path, numeric project ID, protected ref, ref type, and pipeline trigger in `brigalow.toml` (or `pipelines.json` for `deploy/azure/deploy.py`):

```toml
[[identity.authorities]]
org_id = "<organisation UUID>"
name = "gitlab"
issuer = "https://gitlab.com" # or https://gitlab.internal.example
jwks_url = "https://gitlab.com/oauth/discovery/keys"

[[identity.authorities.workloads]]
project = "<project UUID>"
policy = "<policy UUID>"
[identity.authorities.workloads.claims]
project_path = "acme/payments"
project_id = "9981"
ref = "main"
ref_type = "branch"
ref_protected = "true"
pipeline_source = "push"
environment = "production"
environment_protected = "true"
```

Security requirements:
- Always pin `ref_protected = "true"` and `ref_type` (`"branch"` or `"tag"`) so an unprotected tag or branch with the same name cannot impersonate a release ref.
- Always pin `pipeline_source` (for example `"push"`) so merge-request pipelines from forks (`"merge_request_event"`) cannot reach release signing policies.
- Pin `project_id` on shared `gitlab.com` so a renamed or deleted project path cannot be re-registered by another namespace.

Brigalow preserves GitLab's native claims (`project_path`, `namespace_path`, `ref_type`, `ref_protected`, `pipeline_source`, `ci_config_ref_uri`, `environment_protected`, `pipeline_id`, `job_id`, `runner_environment`) and maps absent canonical names (`repository` from `project_path`, `workflow` from `ci_config_ref_uri`, `run_id` from `pipeline_id`) without ever overwriting an explicit claim in the verified JWT. Release policies and SLSA v1 provenance attestations therefore work identically to GitHub Actions.

## 2. Request an ID token in `.gitlab-ci.yml`

Use GitLab's built-in `id_tokens` block with `aud: "brigalow:${BRIGALOW_ORG}"`, keeping the token strictly in `BRIGALOW_TOKEN` (never argv or job logs):

```yaml
sign_release:
  stage: release
  environment:
    name: production
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true" && $CI_PIPELINE_SOURCE == "push"'
  id_tokens:
    BRIGALOW_TOKEN:
      aud: "brigalow:${BRIGALOW_ORG}"
  script:
    - brig sign \
        --server "${BRIGALOW_SERVER}" \
        --org "${BRIGALOW_ORG}" \
        --project "${BRIGALOW_PROJECT}" \
        --policy "release-sign" \
        --format cms \
        --sbom dist/bom.cdx.json \
        --output dist/app.bin.p7s \
        dist/app.bin
```

If Brigalow uses an internal HTTPS CA, pass `--ca-file /path/to/ca.pem`; TLS verification is never disabled.

If a policy enables `attestation = true`, `brig sign` writes the SLSA provenance envelope (`dist/app.bin.p7s.intoto.jsonl`) and, when `--sbom` is supplied, the signed CycloneDX/SPDX DSSE envelope (`dist/app.bin.p7s.sbom.dsse.json`). Both can be verified offline with `brig attestation verify`.

## 3. Audit trail and refusals

In the Brigalow audit log, verified GitLab CI pipelines display as `<group>/<project> on GitLab` alongside their full `[issuer, sub]` actor identity. Refused jobs (such as an unprotected branch or a `merge_request_event`) log `auth.refused` with the mismatched claim values and the GitLab `pipeline_id`.

Automated acceptance tests (`at_id_06_gitlab_ci_oidc_protected_ref_and_pipeline_source`) verify this end to end against a local mock GitLab OIDC issuer and local PostgreSQL + SoftHSM2/software backend; they do not contact `gitlab.com` or enrol with a public CA.

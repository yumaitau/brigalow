# Sign a file by its fingerprint from GitLab

This is for release files that don't go through the portal's checks. To send PowerShell scripts, Office files or programs to the portal, see [the pipeline guide](../guides/pipelines.md).

`brig sign` works out the file's fingerprint, sends only that, and saves the signature. [The pipeline guide](../guides/pipelines.md#trust-a-gitlab-pipeline) says how to make Brigalow trust the project. Put the release policy's ID in `policy`.

A release policy needs to know the environment too, so add these two lines to its `trust` block:

```json
"environment": "production",
"environment_protected": "true"
```

Protected environments need GitLab Premium or Ultimate. Then:

```yaml
sign-release:
  stage: release
  timeout: 15 minutes
  environment: production
  rules:
    - if: $CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_REF_PROTECTED == "true"
  id_tokens:
    BRIGALOW_TOKEN:
      aud: brigalow:$BRIGALOW_ORG
  script:
    - brig sign --server "$BRIGALOW_SERVER" --org "$BRIGALOW_ORG" --project "$BRIGALOW_PROJECT"
      --policy release-sign --format cms --output dist/app.bin.p7s dist/app.bin
  artifacts:
    paths: [dist/app.bin.p7s*]
```

If your Brigalow server's certificate comes from your own organisation, add `--ca-file`. If the policy keeps build records, the record is saved next to the signature.

Policies and build records use the same names for every build system, so Brigalow records GitLab's `project_path` as `repository`, `ci_config_ref_uri` as `workflow` and `pipeline_id` as `run_id`. A rule under `trust` always uses GitLab's own names.

The automated test is `at_id_06`. It uses a stand-in for GitLab. We've only tried sending scripts to the portal with [a real GitLab server](../proof/gitlab/README.md).

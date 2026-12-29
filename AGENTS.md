# Instructions for coding agents

Read these before writing code, in this order:

1. `docs/product/scope.md` (trust tiers and non-goals are binding)
2. `docs/architecture.md`
3. `docs/threat-model.md`
4. `docs/acceptance-tests.md`
5. `ROADMAP.md`, and the issues on GitHub (one per phase)

## Rules

- Work phase by phase. A phase is done only when its acceptance tests are automated and passing in CI.
- Security controls ship with the feature they protect.
- Never hand-roll cryptography. Use the crates named in `docs/decisions/0002-stack.md` or HSM mechanisms.
- Never add a private key export path, a bulk approve action, or a silent HSM-to-software fallback.
- Never claim public trust, FIPS validation or compliance certification in code, UI or docs.
- No real CA enrolment, certificate purchase, cloud account, production deployment or outbound messages. Use local test CAs, SoftHSM2, mock IdPs and mock services.
- Keep secrets out of the repo, logs and test fixtures (generate test keys at test time).
- Keep `brigalow-core` free of I/O.
- Commit in small, reviewable steps with clear messages. No force pushes or history rewrites on `main`.
- Pin GitHub Actions to full commit SHAs.

## Documentation

- A feature or change lands with its documentation, in the same batch: what it does and for whom, how to use it, each setting and its default, who may do it, its limits, what to do when it goes wrong, and what changes on an upgrade. Add it to the version history, rebuild the documents, and replace pictures that no longer match.
- Follow the steps in the running product before calling them done. The review checks the documentation against the change.
- If nobody using or running Brigalow would notice a change, a line in the version history or the architecture notes is enough.

## Before `main` moves

- Every check has to pass on a clean checkout of the exact commit, not on your working folder. One batch at a time.
- If `main` is ever broken, fix that before anything else.
- GitHub runs `.github/workflows/ci.yml` on a temporary branch at that commit. `main` moves to it only when every job has passed. Rebuild the documents first if their text changed.
- These can't run on a Mac, so only GitHub proves them: the Windows sandbox, the signing report, the folder tool, the read-only commands and the App Control block list.

## Where things are

- The code's home is Entire: `et/jusso-dev/brigalow`. Push `main` and other branches there.
- GitHub only runs the tests, from temporary branches. Its `main` is no longer updated. The issues and old pull requests are still there.
- Never upload agent sessions. The repository is public, and sessions can hold private details. Use `--skip-push-sessions` with `entire enable`.

## Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

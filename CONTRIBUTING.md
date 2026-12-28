# Contributing

1. Read `AGENTS.md` (the same rules apply to people).
2. The code is on [Entire](https://entire.com/et/jusso-dev/brigalow). Anyone signed in there can read it. To send a change, ask for write access and push a branch.
3. Run fmt, clippy and tests before pushing. [The commands](README.md#build)
4. GitHub's computers run the full suite before anything reaches `main`. To run it first, use `scripts/e2e.sh --context <your Docker context>`. It needs more than 8 GB free in Docker.
5. Every change to a trust boundary updates `docs/threat-model.md`.
6. If you changed what people see, update the guides in **Help** and in [`docs`](docs/documents/README.md).

By contributing you agree your work is licensed under Apache-2.0.

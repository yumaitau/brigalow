# Contributing

1. Read `AGENTS.md` (the same rules apply to people).
2. Open or pick an issue; link it in your pull request.
3. Run fmt, clippy and tests before pushing. [The commands](README.md#build)
4. GitHub runs the full suite on every change. To run it first, use `scripts/e2e.sh --context <your Docker context>`. It needs more than 8 GB free in Docker.
5. Every change to a trust boundary updates `docs/threat-model.md`.
6. If you changed what people see, update the guides in **Help** and in [`docs`](docs/documents/README.md).

By contributing you agree your work is licensed under Apache-2.0.

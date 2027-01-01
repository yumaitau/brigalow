# 0021: One version number

Date: 1 January 2027. Status: **proposed. Nothing has changed, and the owner decides.**

## The problem

Brigalow has two numbers. When this was written, the documents and the website said 1.119. The programs say 0.0.1, which nobody has changed since the start. Somebody who runs `brig --version` can't tell which release it came from, and a buyer who sees 0.0.1 may take it for an early draft.

| Where | What it says |
| --- | --- |
| `docs/documents/documents.json`, and every document made from it | 1.119 |
| `docs/changes.md` | 1.119 |
| The website: the Help and About pages, from `VERSION` in `crates/brigalow-server/src/lib.rs` | 1.119 |
| Tags, `docs/releases/<version>`, and the folder from `offline.py` with its image tags | The same number, such as `v1.105` |
| `Cargo.toml`, for all seven crates, and so `brig --version` | **0.0.1** |
| `Cargo.lock`, `fuzz/Cargo.lock` and `oracles/rust-driver/Cargo.lock` | **0.0.1** |
| `appVersion` in `deploy/helm/brigalow/Chart.yaml` | **0.0.1** |
| The line "Describes Brigalow 0.0.1" in every document and every Confluence start page, from `documents.json` | **0.0.1** |

The Helm chart's own `version`, 0.1.0, is the number of the chart and not of Brigalow. It can stay.

## The options

| | For | Against |
| --- | --- | --- |
| **A. Keep both,** and say so in the documents | No work | The first thing that a careful buyer asks about. `brig --version` stays useless for support |
| **B. Give the programs the release's number.** 1.119 becomes `1.119.0`, because Cargo wants three parts | One number everywhere. The tags, the list of changes and every link stay right. A test can keep them the same | Each version changes `Cargo.toml`, three lock files and the chart. Libraries are built again |
| **C. Start again,** at 1.0.0 or 0.9.0, for the first signed release | It looks like a first release | A lower number after a higher one. There are tags up to `v1.105` already, and people who run 1.105 couldn't tell which is newer. The documents and the list of changes would have to explain it |

## What we recommend

**Option B, from the next version on.** It's the only one where everybody reads the same number, and it changes no number that people already have.

- People go on seeing two parts, such as 1.118. Cargo and Helm get `1.118.0`. If a release ever needs a small fix by itself, it's 1.118.1, and everybody sees all three parts.
- The test that compares the website's number with the documents would compare the programs and the chart too.
- `scripts/release.py` only mentions the difference today. It would stop instead.
- Older versions aren't changed.

**The number promises nothing by itself.** It doesn't mean that anyone outside has reviewed Brigalow, or how long a version gets fixes. [Who is responsible for what](../assurance/responsibilities.md) says what isn't agreed yet.

## What has to be decided

1. A, B or C.
2. Which version is the first one that's signed. That also needs a certificate, and somebody who signs: [Where a signature would come from](../assurance/releases.md#where-a-signature-would-come-from).

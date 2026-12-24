# Solution Design 1 - Introduction

## 1.1 Purpose

This document describes how Brigalow’s script portal is designed: what it has to do, how it’s built, what it depends on, and what’s still open. It’s for people deciding whether to use it, and for people who’ll look after it.

## 1.2 What’s covered

| Covered here | Covered elsewhere |
|----|----|
| The script portal on Azure | Installing it: *Azure Deployment Guide* |
| Signing keys, policies and approvals | Threats and tests in detail: *Security* |
| Records, integrations and identity | Daily use: *User Guide* and *Administrator Guide* |
| Limits, risks and decisions | Procedures: *Standard Operating Procedures* |

The portal can also take Word, Excel and PowerPoint files with macros, and Windows programs and installers. Each is off unless you turn it on. Sections 5 and 6 cover both.

Brigalow can sign any other file by its fingerprint, from build pipelines and signing tools. Section 6 covers that briefly.

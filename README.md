# OwnSetup Kit (`ownsetup-helper` v0.1.0)

Auditable, zero-dependency local helper CLI and starter templates for **[OwnSetup](https://ownsetup.com)** — self-hosted AI infrastructure & outcome blueprints that run on your own machine or VPS with zero subscriptions.

This public repository contains **only** the exact files users and coding agents download and audit.

## Quick Install (SHA-256 Verified)

```sh
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/ownsetup-kit/main/install.sh | sh
```

`https://ownsetup.com/install.sh` serves an identical mirror of the same helper bundle.

Initialize your durable `~/ownsetup/` home directory and verify health:

```sh
"$HOME/ownsetup/bin/ownsetup-helper" init
"$HOME/ownsetup/bin/ownsetup-helper" doctor
```

## What `~/ownsetup/` Contains

Running `ownsetup-helper init` idempotently scaffolds (and never overwrites existing customized files or secrets):

- `~/ownsetup/bin/ownsetup-helper` — Single-file, zero-dependency Node CLI (`init`, `vault`, `doctor`, `status`, `backup`, `restore`, `push`).
- `~/ownsetup/stack.json` — Modular inventory of your installed outcomes, OSS services, BYOK APIs, and agent harnesses.
- `~/ownsetup/targets.yaml` & `~/ownsetup/preferences.yaml` — Compute target config and shadow-mode approval preferences.
- `~/ownsetup/.vault/.env` — Local-only credential store (`chmod 700` directory, `chmod 600` file, gitignored).
- `~/ownsetup/dashboard/server.mjs` — Zero-dependency starter dashboard bound strictly to `127.0.0.1:${OWNSETUP_DASHBOARD_PORT:-4111}`.
- `~/ownsetup/workflows/_lib/checkpoint.mjs` — Zero-dependency atomic JSON checkpoint helper (`readCheckpoint`, `writeCheckpoint`) for crash-resilient scheduled workflows.
- `~/ownsetup/skills/`, `~/ownsetup/workflows/`, `~/ownsetup/services/` — Shared workspace directories for your coding agents.

## Security & Audit Guarantees

- **Zero Telemetry:** `ownsetup-helper` makes zero outbound network calls (except explicit `--check-url` endpoints you pass to `doctor`).
- **Zero External Dependencies:** Every JavaScript file uses only built-in `node:*` modules — readable end to end in minutes.
- **SHA-256 Verified Install:** `install.sh` downloads both `bin/ownsetup-helper.mjs` and `CHECKSUMS.txt` and verifies the SHA-256 digest before installing. You can also verify locally:
  ```sh
  sha256sum -c CHECKSUMS.txt
  ```
- **Strict Loopback Binding:** Both the local Vault UI (`127.0.0.1:4112`) and starter dashboard (`127.0.0.1:4111`) bind strictly to `127.0.0.1` — never `0.0.0.0`.
- **Zero-Leak Vault:** `ownsetup-helper vault --status-only` reports only `configured` / `missing` status and never prints secret values.

## Repository Contents

| Path | Purpose |
| --- | --- |
| `install.sh` | POSIX installer with Node >= 18 check and SHA-256 verification |
| `bin/ownsetup-helper.mjs` | Standalone zero-dependency helper CLI |
| `templates/dashboard/server.mjs` | Human-inspectable copy of the starter local dashboard |
| `templates/workflows/checkpoint.mjs` | Human-inspectable copy of the atomic JSON checkpoint helper |
| `CHECKSUMS.txt` | SHA-256 checksums for `bin/ownsetup-helper.mjs` and templates |
| `LICENSE` | MIT License |

Learn more and generate blueprints at **[https://ownsetup.com](https://ownsetup.com)**.

# GitHub Actions Security & CI-Cost Guard

100% offline **GitHub Actions workflow security & CI-cost auditor** for VS Code and Cursor. Zero external dependencies, zero telemetry, zero network calls.

## Features
- **Automatic Activation:** Activates on YAML files under `.github/workflows/` (or any workflow YAML containing `on:` and `jobs:`).
- **20 Security & CI-Cost Rules:**
  - Script injection via untrusted `github.event.*` / `github.head_ref` inside `run:`
  - `pull_request_target` pwn requests checking out untrusted PR head
  - Unpinned third-party actions (mutable tags instead of 40-char commit SHAs)
  - Overly broad `permissions: write-all` or missing top-level `permissions:`
  - Secret interpolation in shell commands, `curl | sh`, and self-hosted runners on PRs
  - Runaway CI bill traps: missing `timeout-minutes`, unguarded macOS/Windows runners, missing `concurrency` cancel-in-progress, missing dependency caches, and `fetch-depth: 0`
- **Inline Diagnostics:** Errors for Critical findings, Warnings for High & Cost findings, with exact fix hints.
- **Status Bar Grade Badge:** Live `A`–`F` score badge with Critical/High/Warn counts.

## Commands
- `GHA Security Guard: Show Workflow Audit Summary`
- `GHA Security Guard: Open Browser Checker`

## Links
- **Free Browser Checker:** [gha-workflow-checker.html](https://tlf2232003-lgtm.github.io/dev-finance-tools/gha-workflow-checker.html)
- **Python CLI:** [gha-security-guard on GitHub](https://github.com/tlf2232003-lgtm/gha-security-guard)
- **Pro Enterprise Toolkit:** [GitHub Actions Security & CI-Cost Auditor Pro v1.0](https://soldevtools.sell.app/product/gha-security-ci-pro-v10)

## License
MIT

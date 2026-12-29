---
name: cagey
description: >-
  Reference guide for working inside cagey's per-command macOS Seatbelt sandbox,
  compounding per-project trust profiles, L7 synthetic credential bindings
  (gcloud, AWS SigV4, gh, dotenv, ssh), and request_* MCP tools.
---

# Working Effectively Inside `cagey`

## Compounding Per-Project Trust
When the operator approves `request_network_access`, `request_sandbox_mount`, `request_localhost_access`, `request_credential_binding`, or a 3rd-party MCP tool, `cagey` saves that grant into `~/.config/cagey/private/projects/<workspace-id>.yaml`:
- Shared across future `agy`, `claude`, `codex`, `omp`, and `pi` sessions in the same repository.
- Never promoted globally — brand-new directories always start at zero-trust.
- Kernel `.sb` updates (`request_sandbox_mount`, `request_localhost_access`) apply immediately to the very next command without restarting the agent; restart any already-running background daemon process if it needs the newly granted mount or loopback capability.

## Synthetic L7 Credential Bindings & Git Signing
- **`gh`**: `request_credential_binding(provider="gh", profile="default", hosts=["api.github.com", "github.com"], rationale="...")` projects `GH_TOKEN` / `GITHUB_TOKEN` (`ghp_cagey_*`).
- **`gcloud` / ADC**: `request_credential_binding(provider="gcloud", profile="default", hosts=["*.googleapis.com"], rationale="...")` projects `CLOUDSDK_CONFIG` and `GOOGLE_APPLICATION_CREDENTIALS` (`ya29.cagey_*`).
- **`aws` (SigV4)**: `request_credential_binding(provider="aws", profile="default", hosts=["*.amazonaws.com"], rationale="...")` projects `AKIACAGEY*` synthetic credentials and recomputes real `AWS4-HMAC-SHA256` SigV4 headers at L7.
- **`.env` keys**: `request_credential_binding(provider="dotenv", profile="OPENAI_API_KEY", hosts=["api.openai.com"], rationale="...")` keeps `.env` unreadable inside the sandbox while swapping the real host `.env` value on requests to `api.openai.com`.
- **Git SSH & Hardware Commit Signing**: `SSH_AUTH_SOCK` points to `cagey`'s filtered `ssh-agent` proxy exposing only the repository's `user.signingkey`. `git commit` triggers a non-blocking hardware-tap HUD banner; `git push` always prompts the operator for explicit confirmation.

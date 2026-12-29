---
title: Credentials & .env Files
type: docs
weight: 2
prev: /how-it-works/sandbox-and-network
next: /how-it-works/ssh-and-git
---

Giving an AI coding agent a real cloud token or `.env` file means that secret sits in process memory, child environments, debug logs, and potentially model context for the rest of the session. If a prompt injection or buggy script sends an environment dump to another endpoint, the real secret is gone.

`cagey` avoids that by keeping real credentials inside `cagey daemon` and giving sandboxed commands realistic-looking placeholder tokens instead.

## How Placeholder Token Swapping Works

```mermaid
sequenceDiagram
  participant S as Sandboxed Command
  participant P as Local Proxy (127.0.0.1:11111)
  participant A as External API
  S->>P: HTTPS request with placeholder (ya29.cagey_...)
  Note over P: Checks project rules & pinned hosts for this token
  P->>A: Forwards over TLS with real credential
  A-->>P: API response
  P-->>S: Response returned (real secret never enters sandbox)
```

When a credential profile is bound to a project, `cagey exec` injects a session-scoped placeholder into the sandbox environment (such as `ya29.cagey_...`, `ghp_cagey_...`, `AKIACAGEY...`, or `cagey_env_...`) along with lightweight CLI shims where needed (`gcloud`, `aws`).

When a tool inside the sandbox makes an HTTPS request through the local proxy:

1. The proxy verifies that the destination host, method, and path are allowed for the current project.
2. It checks that the destination host is pinned to that specific credential binding.
3. Only if both match does the proxy replace the placeholder with the real credential over the upstream TLS connection.

In `cagey-ui` and `traffic.db`, sensitive headers are recorded as redacted SHA-256 fingerprints (`[REDACTED sha256:8f3a1c2b binding=gcloud:default]`) rather than plaintext secrets.

### AWS SigV4 Re-Signing

Static header replacement does not work for AWS APIs because the `aws` CLI and AWS SDKs compute an `AWS4-HMAC-SHA256` signature over the request headers and body using the secret key inside the client process.

To support AWS without exposing real credentials to the sandbox, `cagey` injects synthetic `AKIACAGEY...` credentials into the sandboxed process. The AWS CLI or SDK signs the request normally using those synthetic keys. At the local proxy, `cagey` verifies the request targets an approved AWS host for that binding and re-signs the request (`Authorization`, `X-Amz-Date`, `X-Amz-Security-Token`, and payload SHA-256) in memory using your real host AWS credentials before forwarding it upstream.

## What Happens If a Placeholder Token Leaks

Because every placeholder token follows a recognizable `cagey` format and is tracked in memory per session, the local proxy scans outbound URLs, query strings, headers, and text bodies on all requests.

If a placeholder token shows up in a request to **any** host other than the hosts pinned to that binding (even a host that is otherwise allowed for general HTTP traffic), `cagey` blocks the request with `403`, never swaps in the real secret, and records a critical security alert in `cagey-ui`:

![Blocked placeholder token leak in cagey-ui](/images/ui/credential-leak-blocked.png)

## Protecting `.env` Files

Inside your workspace, `.env` and `.env.*` files are blocked at the macOS Seatbelt layer by default (while `.env.example`, `.env.sample`, and `.env.template` remain readable so agents can still see what variables an app expects).

You have two ways to let an agent work with `.env` values:

1. **Bind individual keys to specific API hosts (recommended).** From the **Project Trust** view in `cagey-ui` (or when an agent calls `request_credential_binding` with `provider: "dotenv"`), bind a key like `STRIPE_API_KEY` from `.env` to `api.stripe.com`. The sandbox receives a `cagey_env_...` placeholder in `$STRIPE_API_KEY`, `.env` stays unreadable on disk, and the real key is only swapped in on requests to `api.stripe.com`.
2. **Allow direct file reads for local-only configs.** If a local framework genuinely has to parse a `.env.test` file directly from disk and those values aren't sensitive cloud tokens, you can grant a per-file `direct-read` (or `direct-read-write`) exception for that file in `cagey-ui` under **Project Trust**.

## Configuring Host Credential Providers

Host credential sources are defined in `~/.config/cagey/private/credentials.yaml` (`0600`, unreadable from inside any sandbox). Defining a provider in `credentials.yaml` does **not** expose it to agents automatically; a project still has to be granted a binding before any placeholder is projected.

`cagey init` writes a starter file with `gcloud:default`, `gh:default`, and `aws:default`:

```yaml
version: 1
providers:
  "gcloud:default":
    type: gcloud
    default_hosts: ["*.googleapis.com", "googleapis.com"]
    ttl_seconds: 300

  "gh:default":
    type: gh
    default_hosts: ["api.github.com", "github.com", "uploads.github.com"]
    ttl_seconds: 300

  "aws:default":
    type: aws
    profile: default
    region: us-east-1
    default_hosts: ["*.amazonaws.com", "amazonaws.com"]
    ttl_seconds: 300
```

Supported provider types in `credentials.yaml`:

| Type | How `cagey daemon` resolves the secret on the host |
| --- | --- |
| `gcloud` | Minting short-lived access tokens from your host `gcloud` configuration (supports `profile`, `account`, `exclude_account`, and `project_id`). |
| `aws` | Resolving credentials for the configured AWS `profile` and `region` on the host and re-signing SigV4 requests in the proxy. |
| `gh` | Reading the active token from your host `gh auth token` setup. |
| `dotenv` | Reading a single `env_var` key from a relative `dotenv_file` (defaults to `.env`) inside the project workspace. |
| `command` | Running an explicit `command_argv` binary and argument list on the host (for example, fetching a secret from `op` or `security`) and caching it for `ttl_seconds`. |

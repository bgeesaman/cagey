---
title: SSH & Git
type: docs
weight: 3
prev: /how-it-works/credentials
next: /reference/cli
---

Coding agents use `git` constantly, which creates an awkward tradeoff on developer machines: you want agents to commit cleanly (including signed commits) and occasionally fetch over SSH, without giving them raw access to `~/.ssh` or letting them quietly push code or hijack your `ssh-agent` to log into production boxes.

`cagey` separates local Git signing, remote SSH connections, and `git push` into distinct checks.

## Filtered `ssh-agent` Socket

Inside Seatbelt, `~/.ssh` is permanently unreadable and your real host `SSH_AUTH_SOCK` is never exposed. Instead, `cagey` mounts a per-session Unix socket at `~/.config/cagey/private/convs/<session>/public/ssh-agent.sock` and points `SSH_AUTH_SOCK` inside the sandbox at that socket.

That proxy speaks the OpenSSH agent protocol directly and enforces three rules:

1. **Key filtering.** When a sandboxed command lists identities (`SSH_AGENTC_REQUEST_IDENTITIES`), `cagey` filters the visible keys down to the repository's configured `git config user.signingkey` (or an SSH key explicitly bound to that project) instead of advertising every key loaded in your host agent.
2. **Read-only agent state.** Any attempt from inside the sandbox to add keys, delete keys, or lock/unlock your host agent (`SSH_AGENTC_ADD_IDENTITY`, `REMOVE_*`, `LOCK`) is rejected immediately.
3. **Separate handling for Git signatures vs SSH logins.** `cagey` parses every `SSH_AGENTC_SIGN_REQUEST` payload before forwarding anything to your host agent.

## Hardware-Key Commit Signing

When `git commit -S` or `git tag -s` signs with an SSH key, OpenSSH formats the payload with the `"SSHSIG"` magic header and `namespace == "git"`.

Because a `"SSHSIG"` payload with the `git` namespace cannot be used to authenticate an SSH login session to a remote server, `cagey` forwards matching Git signature requests to your host agent (such as a YubiKey `ed25519-sk` key or Secure Enclave agent) and displays a non-blocking banner in the top-right corner of your screen so you know why your hardware key is blinking:

![Hardware key tap banner in cagey-ui](/images/ui/ssh-tap-toast.png)

## Remote SSH Connections

If a sign request inside `ssh-agent` is **not** a `"SSHSIG"` Git signature (meaning it is an SSH authentication challenge for a remote server), `cagey` checks whether that session currently has an active, approved `cagey ssh-proxy` tunnel open to the target host.

If there is no active approved SSH tunnel for that session, `cagey` blocks the signature request and raises a security alert. That prevents a background command inside the sandbox from waiting until you're about to tap your YubiKey and slipping in an authentication challenge for another server.

When an agent legitimately needs SSH access to a host like `github.com:22` for `git fetch`, `cagey exec` sets `GIT_SSH_COMMAND` to route SSH through `cagey ssh-proxy`, which enforces your project's approved `ssh_hosts` list.

## `git push` Always Asks

Allowing `github.com` for reading, cloning, or `git fetch` (whether over HTTPS or SSH) never grants automatic permission to push.

`cagey hook` inspects every shell command for `git push` and `git send-pack`. Every push pauses and opens an interactive confirmation prompt in `cagey-ui` showing the exact command and repository before anything leaves your machine.

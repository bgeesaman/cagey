---
title: How It Works
weight: 2
sidebar:
  open: true
---

These pages cover how `cagey` isolates agent commands on macOS, proxies network calls, handles credentials without putting real tokens in the agent's environment, and protects SSH keys and `git push`.

- **[Sandbox & Network](/how-it-works/sandbox-and-network/)**: Command hooks, Seatbelt filesystem rules, `localhost` test ports, and per-project network permissions.
- **[Credentials & `.env` Files](/how-it-works/credentials/)**: Placeholder tokens, AWS SigV4 re-signing, `.env` protection, and blocking leaked tokens.
- **[SSH & Git](/how-it-works/ssh-and-git/)**: Filtered `ssh-agent` sockets, hardware key commit signing, and `git push` confirmation.

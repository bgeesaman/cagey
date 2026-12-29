---
title: Why cagey?
type: docs
weight: 1
breadcrumbs: false
toc: true
prev: /
next: /guide/getting-started
---

Coding agents are, unsurprisingly, geared toward software development iteration speed. Plenty of people also use them for adjacent work (security, cloud and infrastructure operations, or consulting across separate client environments) where speed still matters, balanced against never losing control. Most coding agent CLIs don't deliver that balance out of the box, though they do offer clean integration points where we can step in and get that control back.

However, most implementations of containment or sandboxing insert so much friction into the user experience that they aren't worth the frustration. Whenever an agent hits something blocked, they often force you to learn and manually edit policy files or restart your containment setup for changes to take effect. What you actually want is a way to decide interactively in the moment (*"I don't know what a project will need ahead of time, but I can say yes or no when I see it"*) and have the project's policy update automatically from those choices so you only make each decision once.

## Linux Containers and MicroVMs

Running agents inside Docker, devcontainers, Lima, or a microVM gives you strong isolation from your host OS. That works well in CI pipelines or when a project is already packaged for Linux and its dependencies rarely change.

For day-to-day local work on a Mac, though, changing permissions mid-task breaks your flow. Adding a missing host folder mount means stopping and recreating the container or VM, and updating policy or network proxy rules usually means dropping out of your session to edit config files by hand. You also give up direct access to native Mac tools (Swift, Xcode, macOS SDKs) and end up building workarounds to bridge hardware SSH keys and host credentials into Linux.

## Built-in CLI and Desktop App Sandboxes

Several coding apps and CLIs include their own sandboxing, either through a bundled Linux VM on macOS or built-in OS process restrictions. The upside is zero extra setup when a tool includes one.

In practice, those built-in setups leave big gaps. Policies are mostly fixed when a session starts and awkward to adjust on the fly, so when a build or test hits a blocked resource, CLIs routinely let the AI ask to rerun that command outside the sandbox. Network and secret controls vary wildly from tool to tool, and lightweight CLIs like `pi` and `omp` don't ship any built-in sandboxing at all.

## Why One Consistent Workflow Across Every CLI Matters

Most people using terminal coding agents don't stick to one CLI forever. You might try `claude` on one task, `codex` or `agy` on another, and `pi` or `omp` in another tab as models leapfrog each other week to week. When every CLI has different defaults, different blind spots, and its own style of terminal prompts, it seems overwhelming trying to get them all to work the way you want.

`cagey` puts the same guardrails and the same macOS approval UI underneath `claude`, `codex`, `agy`, `pi`, and `omp`, so switching CLIs never changes what an agent is allowed to touch in your project.

| Capability / Risk | `claude` | `codex` | `agy` | `pi` / `omp` | With `cagey` |
| --- | --- | --- | --- | --- | --- |
| [**Command sandboxing**](#command-sandboxing) | Off by default | On by default | On by default | None | Always on |
| [**AI skipping the sandbox**](#ai-skipping-the-sandbox) | Allowed to ask by default | Allowed to ask | Allowed to ask | No sandbox | Blocked |
| [**Reading other repos & personal folders**](#reading-other-repos-and-personal-folders) | Reads most folders on Mac | Reads most folders on Mac | Scoped to repo + caches | Full access to your Mac | Hidden until you allow a folder |
| [**Reading `.env` secret files**](#reading-env-secret-files) | Readable by default | Readable by default | Blocked | Readable | Blocked (fake keys optional) |
| [**Touching real cloud & API tokens**](#touching-real-cloud-and-api-tokens) | Real tokens in environment | Real tokens in environment | Real tokens in environment | Real tokens in environment | Fake tokens only; swapped outside |
| [**Calling external websites & APIs**](#calling-external-websites-and-apis) | Domain list (when sandbox on) | Off, all-on, or config file | Off or config file | Unrestricted internet | Per repo: domain, action, & path |
| [**Commit signing & hardware-key tap alerts**](#commit-signing-and-hardware-key-tap-alerts) | Raw SSH agent; no tap alert | Raw SSH agent; no tap alert | Raw SSH agent; no tap alert | Full SSH access | Signing key only + screen alert |
| [**`git push` confirmation**](#git-push-confirmation) | Not separate once git allowed | Not separate once git allowed | Not separate once git allowed | Pushes freely | Always pauses for approval |
| [**Approving new access mid-task**](#approving-new-access-mid-task) | Claude terminal only | Edit config or skip sandbox | Antigravity terminal only | None | One macOS popup & log for all 5 |

## Why Each Control Matters

### Command sandboxing

Coding agents get work done by running real shell commands, test suites, and package install scripts on your laptop. When one tool defaults to running unsandboxed (like `claude` until you turn its sandbox on) and others ship without a sandbox at all (like `pi` and `omp`), your protection changes depending on which terminal tab you typed in. Wrapping every shell command automatically across all five tools means you get the same baseline isolation no matter which agent you launch.

### AI skipping the sandbox

A sandbox only helps if it stays on when a command fails. Built-in CLI sandboxes often let the model ask for an unsandboxed retry the moment a build hits a missing cache folder or blocked network call, training you to click yes on autopilot just to unblock the task. Instead of letting the AI drop the sandbox, bypass flags get stripped before execution and the agent is guided to request just the specific folder or website it actually needs.

### Reading other repos and personal folders

Many built-in sandboxes focus on stopping an agent from *overwriting* files outside your current project while still letting commands *read* almost anywhere on your Mac. That leaves other client projects, `~/Downloads`, and personal folders open to accidental reads or bad package scripts. Keeping everything outside the active project folder hidden by default (until you explicitly share a folder with that project) closes that gap across every CLI.

### Reading `.env` secret files

Most local apps store database URLs, webhook secrets, and third-party API keys in a `.env` file right inside the project folder, where an agent with normal project access can read them straight into model context and logs. Blocking `.env` files even inside your active project (while leaving `.env.example` templates readable) keeps local secrets out of sight, with the option to pass safe dummy values when an app expects an environment variable to exist.

### Touching real cloud and API tokens

Even when files on disk are locked down, putting real AWS, Google Cloud, or GitHub tokens in an agent's environment means any script inside that session can read them from memory. Giving the sandbox fake stand-in tokens instead keeps real credentials out of the agent's reach, while the local proxy swaps the real login in over HTTPS only when talking to the specific service it belongs to.

### Calling external websites and APIs

Once an agent needs internet access to download packages or hit an API, an all-or-nothing network switch (or allowing all of `github.com` for every action) gives scripts inside the sandbox an open way to send data out. Starting every project with external web access turned off lets you open up only the domains, HTTP actions (such as reads without writes), and URL paths that project actually uses.

### Commit signing and hardware-key tap alerts

If you sign Git commits with a YubiKey or other hardware SSH key, exposing your full SSH keychain lets background commands see every loaded key and potentially slip in a server login right when you expect to tap your key. Limiting visibility to the project's commit-signing key, blocking unapproved SSH logins, and showing a screen banner whenever a commit is genuinely waiting on your tap makes hardware-key signing safe and predictable across every CLI.

### `git push` confirmation

Allowing an agent to fetch packages or pull branches from GitHub shouldn't let it push commits to a shared branch or public repository whenever it thinks it's done. Pausing every `git push` for an explicit confirmation (showing the exact command and project regardless of which CLI ran it) keeps publishing code a human decision.

### Approving new access mid-task

Security rules get turned off when changing them forces you to stop working, hunt down a config file, and restart your session. Routing permission requests from `claude`, `codex`, `agy`, `pi`, and `omp` into one Mac popup and one live activity log lets you say yes in a single click and have it work on the very next command.

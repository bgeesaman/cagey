---
linkTitle: Overview
type: docs
toc: true
next: /why-cagey
cascade:
  type: docs
---

<div class="cagey-hero-logo" style="margin: 1rem auto 2rem; max-width: 440px;">

![cagey — Put the sand back in the sandbox](/images/cagey-logo.png)
![cagey — Put the sand back in the sandbox](/images/cagey-logo-dark.png)

</div>
<style>
  .cagey-hero-logo p { margin: 0; }
  .cagey-hero-logo img { display: block; width: 100%; height: auto; margin: 0 auto; }
  .cagey-hero-logo img[src$="cagey-logo-dark.png"] { display: none; }
  html.dark .cagey-hero-logo img[src$="cagey-logo.png"] { display: none; }
  html.dark .cagey-hero-logo img[src$="cagey-logo-dark.png"] { display: block; }
</style>

Most popular CLI coding agents implement sandboxing in a way that can allow (and sometimes encourage!) commands to run outside the sandbox during a normal coding session, and they also take a casual view on allowing models to handle credentials and access external sites with them in hand. While this optimizes for a streamlined coding experience, it's a non-starter for folks wanting to leverage the benefits of running local CLI agents while keeping control over their system.

I saw this firsthand watching a coding CLI bump into its own sandbox on a normal command, add a flag to rerun that command outside the sandbox, and carry right on. Had I not been watching closely, I would have easily missed that the sandbox had just been bypassed. That didn't sit well with me, so after not finding exactly the solution I wanted, I built my own.

## What is `cagey`?

`cagey` lets security-minded users harness the power of CLI coding agents natively on macOS while staying in control with minimal friction.

- **Gives you visibility and one place to manage every project's rules.** Instead of trying to catch risky commands in a scrolling terminal or juggling separate settings in each coding tool, you get a single dashboard to inspect live agent activity and review, change, or revoke what any project is allowed to access.

  ![cagey-ui live activity timeline across CLI coding agents](/images/ui/timeline-overview.png)

- **Say yes or no in one click, without breaking your flow.** Everything outside your project starts locked down until an agent asks for a specific folder, website, or login in a quick Mac popup. Approve it once and the agent keeps right on working, with no config files to edit and no restarting your session.

  ![One-click folder approval popup in cagey-ui](/images/ui/approval-mount-prompt.png)

- **Keep your native local development workflow without container or VM overhead.** Everything runs directly on macOS instead of inside a separate Linux guest, hooking straight into `claude`, `codex`, `agy`, `pi`, and `omp` so your normal terminal habits and local builds don't change.
- **Actually enforces the sandbox the way you'd expect.** Commands stay locked inside your active project folder even when a build fails and the AI tries to ask for an unsandboxed retry. Your other client projects, saved browser data, and personal files stay off-limits.

  ![Blocked run_command with BypassSandbox: true stripped and enforced inside Seatbelt](/images/ui/bypass-sandbox-blocked.png)

- **Agents only talk to the websites you allow.** Internet calls start completely off in every new project, so a tricked prompt or bad package script can't quietly phone home with private source code or local data. Only the specific websites you approve for that project are reachable, with fine-grained control.

  ![Website approval popup with granular host, method, and path controls](/images/ui/approval-prompt.png)

- **Real logins and secret files stay out of the AI's hands.** Local secret files (like `.env`) and cloud credential folders remain hidden on disk, and commands only ever receive safe dummy tokens. Your real API keys and cloud logins get filled in outside the sandbox, and only when talking to the service they belong to.
- **Your SSH keys and `git push` stay under your control.** Only the commit-signing key for that project is visible instead of your full SSH keychain, preventing background scripts from slipping in a server login when your hardware key blinks. You get a clear screen alert when a tap is needed to sign a commit, and every `git push` pauses for your OK first.

  ![Hardware key tap banner when signing a Git commit](/images/ui/ssh-tap-toast.png)

## What It's Not

`cagey` is not a virtual machine, a malware detonation box, or a 100% inescapable sandbox.

Commands still share your Mac's kernel, and anything inside the active project folder or on a website you've already approved remains reachable by design. If you need hard isolation for untrusted code you wouldn't run on your laptop at all, use a dedicated VM or a disposable remote machine.

## Where to Start

- **[Why `cagey`?](/why-cagey/)**: How `cagey` compares to containers, VMs, and built-in CLI sandboxes across all five supported agents.
- **[Getting Started](/guide/getting-started/)**: Install `cagey` on macOS, run `cagey init`, and see how your first approval prompt works.
- **[Supported Agents](/guide/supported-agents/)**: Check what `cagey` configures for Claude Code, Codex CLI, Antigravity CLI, Pi, and Oh My Pi.
- **[Sandbox & Network](/how-it-works/sandbox-and-network/)**: See what Seatbelt allows and blocks on disk, on `localhost`, and over HTTPS.
- **[Credentials & `.env` Files](/how-it-works/credentials/)**: Keep `gcloud`, `aws`, `gh`, and `.env` secrets out of the agent environment.
- **[SSH & Git](/how-it-works/ssh-and-git/)**: How filtered `ssh-agent` signing, hardware-key tap banners, and `git push` approvals work.

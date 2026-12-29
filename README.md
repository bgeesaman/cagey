<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/static/images/cagey-logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/static/images/cagey-logo.png">
    <img alt="cagey — Put the sand back in the sandbox" src="docs/static/images/cagey-logo.png" width="440">
  </picture>
</p>

Most popular CLI coding agents implement sandboxing in a way that can allow (and sometimes encourage!) commands to run outside the sandbox during a normal coding session, and they also take a casual view on allowing models to handle credentials and access external sites with them in hand. While this optimizes for a streamlined coding experience, it's a non-starter for folks wanting to leverage the benefits of running local CLI agents while keeping control over their system.

I saw this firsthand watching a coding CLI bump into its own sandbox on a normal command, add a flag to rerun that command outside the sandbox, and carry right on. Had I not been watching closely, I would have easily missed that the sandbox had just been bypassed. That didn't sit well with me, so after not finding exactly the solution I wanted, I built my own.

`cagey` lets security-minded users harness the power of CLI coding agents natively on macOS while staying in control with minimal friction.

- **Gives you visibility and one place to manage every project's rules.** Instead of trying to catch risky commands in a scrolling terminal or juggling separate settings in each coding tool, you get a single dashboard to inspect live agent activity and review, change, or revoke what any project is allowed to access.
- **Say yes or no in one click, without breaking your flow.** Everything outside your project starts locked down until an agent asks for a specific folder, website, or login in a quick Mac popup. Approve it once and the agent keeps right on working, with no config files to edit and no restarting your session.
- **Keep your native local development workflow without container or VM overhead.** Everything runs directly on macOS instead of inside a separate Linux guest, hooking straight into `claude`, `codex`, `agy`, `pi`, and `omp` so your normal terminal habits and local builds don't change.
- **Actually enforces the sandbox the way you'd expect.** Commands stay locked inside your active project folder even when a build fails and the AI tries to ask for an unsandboxed retry. Your other client projects, saved browser data, and personal files stay off-limits.
- **Agents only talk to the websites you allow.** Internet calls start completely off in every new project, so a tricked prompt or bad package script can't quietly phone home with private source code or local data. Only the specific websites you approve for that project are reachable, with fine-grained control.
- **Real logins and secret files stay out of the AI's hands.** Local secret files (like `.env`) and cloud credential folders remain hidden on disk, and commands only ever receive safe dummy tokens. Your real API keys and cloud logins get filled in outside the sandbox, and only when talking to the service they belong to.
- **Your SSH keys and `git push` stay under your control.** Only the commit-signing key for that project is visible instead of your full SSH keychain, preventing background scripts from slipping in a server login when your hardware key blinks. You get a clear screen alert when a tap is needed to sign a commit, and every `git push` pauses for your OK first.

## Quickstart

Requires macOS 14 or newer.

```sh
brew install bgeesaman/tap/cagey
brew services start cagey
cagey init
```

`cagey init` sets up a local Root CA in your macOS Login Keychain, starts the `cagey-ui` menu bar app, and wires hooks into the supported agent CLIs installed on your machine (keeping backups of your existing configs). Run `cagey uninstall` at any time to remove the hooks and restore your previous settings.

## Supported Agents

- **Claude Code** (`claude`)
- **OpenAI Codex CLI** (`codex`)
- **Google Antigravity CLI** (`agy`)
- **Pi** (`pi`)
- **Oh My Pi** (`omp`)

## Documentation

Full guides, architecture notes, credential setup, and CLI reference live at **[bgeesaman.github.io/cagey](https://bgeesaman.github.io/cagey/)**:

- [Why `cagey`?](https://bgeesaman.github.io/cagey/why-cagey/)
- [Getting Started](https://bgeesaman.github.io/cagey/guide/getting-started/)
- [Supported Agents](https://bgeesaman.github.io/cagey/guide/supported-agents/)
- [Sandbox & Network](https://bgeesaman.github.io/cagey/how-it-works/sandbox-and-network/)
- [Credentials & `.env` Files](https://bgeesaman.github.io/cagey/how-it-works/credentials/)
- [SSH & Git](https://bgeesaman.github.io/cagey/how-it-works/ssh-and-git/)
- [CLI Commands](https://bgeesaman.github.io/cagey/reference/cli/)

## Disclaimer

`cagey` is an independent open-source project and is not affiliated with, endorsed by, or sponsored by any of the companies or maintainers behind the coding tools it integrates with.

## License

[Apache-2.0](LICENSE)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/static/images/cagey-logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/static/images/cagey-logo.png">
    <img alt="cagey — Put the sand back in the sandbox" src="docs/static/images/cagey-logo.png" width="440">
  </picture>
</p>

Most popular CLI coding agents implement sandboxing in a way that can allow (and sometimes encourage!) commands to run outside the sandbox during a normal coding session, and they also take a casual view on allowing models to handle credentials and access external sites with them in hand. While this optimizes for a streamlined coding experience, it's a non-starter for folks wanting to leverage the benefits of running local CLI agents while keeping control over their system.

`cagey` wraps every agent command in a macOS Seatbelt (`sandbox-exec`) profile, strips sandbox-bypass flags before execution, and blocks direct network access, `.env` files, `~/.ssh`, and cloud credential directories by default. Outbound traffic runs through a local proxy that only reaches hosts you approve for that project and swaps real tokens in for placeholder values outside the sandbox.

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

- [Getting Started](https://bgeesaman.github.io/cagey/guide/getting-started/)
- [Supported Agents](https://bgeesaman.github.io/cagey/guide/supported-agents/)
- [Sandbox & Network](https://bgeesaman.github.io/cagey/how-it-works/sandbox-and-network/)
- [Credentials & `.env` Files](https://bgeesaman.github.io/cagey/how-it-works/credentials/)
- [SSH & Git](https://bgeesaman.github.io/cagey/how-it-works/ssh-and-git/)
- [CLI Commands](https://bgeesaman.github.io/cagey/reference/cli/)

## License

[Apache-2.0](LICENSE)

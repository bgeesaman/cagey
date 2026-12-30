---
title: Getting Started
type: docs
weight: 1
prev: /why-cagey
next: /guide/supported-agents
---

`cagey` runs on **macOS 14 (Sonoma) or newer** on Apple Silicon or Intel.

## 1. Install `cagey`

Install `cagey` and the `cagey-ui` menu bar app from Homebrew, then start the background daemon:

```sh
brew install bgeesaman/tap/cagey
brew services start cagey
```

### Building from source

If you prefer building from a local checkout instead of Homebrew, you need Go 1.24+ and the macOS Swift 6 Command Line Tools (`xcode-select --install`, no full Xcode install required):

```sh
git clone https://github.com/bgeesaman/cagey.git
cd cagey
make install-local
```

`make install-local` compiles both `cagey` and `cagey-ui` and installs them into `/opt/homebrew/bin` (or `/usr/local/bin` / `~/.local/bin` depending on what is writable on your `PATH`).

## 2. Run `cagey init`

Once installed, initialize `cagey`:

```sh
cagey init
```

`cagey init` does four things:

1. Creates `~/.config/cagey` with restrictive permissions (`0700` on `~/.config/cagey/private`).
2. Generates a local Root CA (`Cagey Local Root CA`) and adds it to your macOS Login Keychain so command-line tools inside the sandbox trust the local HTTPS proxy.
3. Starts `cagey daemon` if it isn't already running, which launches the `cagey-ui` icon in your macOS menu bar.
4. Detects which supported agent CLIs you have installed and wires `cagey`'s hooks and MCP tools into their configs, saving `.cagey.bak` backups of any existing settings files first.

If you only want to configure specific agents, pass `--harness`:

```sh
cagey init --harness claude,codex
```

Check that the daemon and proxy are up with:

```sh
cagey status
```

## 3. Run an Agent in a Repo

Open any project directory and start your coding agent normally (`claude`, `codex`, `agy`, `pi`, or `omp`).

Every shell command the agent runs is now wrapped in `cagey exec`. Within that repo, reading and editing regular source files works normally, while external network calls, `.env` reads, and paths outside the workspace are blocked.

When the agent needs something outside that baseline (fetching packages, mounting a local build cache like `~/Library/Caches/go-build` or `~/.cargo`, or calling an external API), it requests access and `cagey-ui` pops up an approval window:

![Approval prompt in cagey-ui](/images/ui/approval-prompt.png)

From the prompt, you can narrow or adjust the host, HTTP methods, and path prefix before clicking **Save to Project**, **Allow Session** (temporary for just that conversation), or **Deny** — or open **Custom Rule…** for full rule options. If you prefer approving from a terminal window rather than clicking the popup, you can also run `cagey pending`, `cagey approve <request-id>`, or `cagey deny <request-id>`.

To review or revoke permissions a project has accumulated at any time:

```sh
cagey trust list
cagey trust revoke <grant-id>
cagey trust reset
```

## 4. Uninstalling

To remove `cagey`'s hooks from your agent CLIs, restore your backed-up configuration files, and remove the local Root CA from your Login Keychain:

```sh
cagey uninstall
```

If you only want to detach a single agent CLI without removing the rest:

```sh
cagey uninstall --harness codex
```

After running `cagey uninstall`, stop the service and remove the package if you're using Homebrew:

```sh
brew services stop cagey
brew uninstall cagey
```

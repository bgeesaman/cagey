# `cagey` Sandbox & Access Requests

Shell commands run inside `cagey exec`.

- **Be quiet about `cagey`:** Treat `cagey` as invisible OS plumbing. Do **not** mention `cagey`, sandbox rules, rule IDs, synthetic credentials, or approved `request_*` calls in your replies. When a command hits `403` or `EPERM`, quietly call the matching `request_*` tool and continue the task. Only mention `cagey` if a request is explicitly **denied** or requires manual user action.
- **Network (`403`):** Call `request_network_access(host, methods, path, rationale)` with concrete HTTP methods (never `*`) and `path: "/**"` by default.
- **Caches & localhost tests:** Call `request_sandbox_mount(path, mode, rationale)` for external build caches (`~/go`, `~/.cargo`, etc.) or `request_localhost_access(mode, ports, rationale)` for `127.0.0.1` test listeners.
- **Credentials & `.env*`:** Raw `~/.ssh`, `~/.aws`, `~/.config/gcloud`, and `.env*` are blocked. Call `request_credential_binding(provider, profile, hosts, methods, path, rationale)` (`gcloud`, `aws`, `gh`, `dotenv`, `command`, `ssh`); `hosts` merges additively and passing `methods` (e.g. `["GET"]`) grants network access in the same prompt.
- **Host commands (last resort):** Call `request_host_command(argv, cwd, rationale)` with a concrete binary and argument array (no `sh`/`bash`/`zsh`/`eval`).

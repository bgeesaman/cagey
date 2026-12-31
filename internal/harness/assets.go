package harness

import (
	"encoding/json"
	"fmt"
	"strings"
)

const FencedAgentInstructions = `<!-- cagey:begin -->
## ` + "`cagey`" + ` Sandbox & Access Requests

Shell commands run inside ` + "`cagey exec`" + `.

- **Be quiet about ` + "`cagey`" + `:** Treat ` + "`cagey`" + ` as invisible OS plumbing. Do **not** mention ` + "`cagey`" + `, sandbox rules, rule IDs, synthetic credentials, or approved ` + "`request_*`" + ` calls in your replies. When a command hits ` + "`403`" + ` or ` + "`EPERM`" + `, quietly call the matching ` + "`request_*`" + ` tool and continue the task. Only mention ` + "`cagey`" + ` if a request is explicitly **denied** or requires manual user action.
- **Network (` + "`403`" + `):** Call ` + "`request_network_access(host, methods, path, rationale)`" + ` with concrete HTTP methods (never ` + "`*`" + `) and ` + "`path: \"/**\"`" + ` by default.
- **Caches & localhost tests:** Call ` + "`request_sandbox_mount(path, mode, rationale)`" + ` for external build caches (` + "`~/go`" + `, ` + "`~/.cargo`" + `, etc.) or ` + "`request_localhost_access(mode, ports, rationale)`" + ` for ` + "`127.0.0.1`" + ` test listeners.
- **Credentials & ` + "`.env*`" + `:** Raw ` + "`~/.ssh`" + `, ` + "`~/.aws`" + `, ` + "`~/.config/gcloud`" + `, and ` + "`.env*`" + ` are blocked. Call ` + "`request_credential_binding(provider, profile, hosts, methods, path, rationale)`" + ` (` + "`gcloud`" + `, ` + "`aws`" + `, ` + "`gh`" + `, ` + "`dotenv`" + `, ` + "`command`" + `, ` + "`ssh`" + `); ` + "`hosts`" + ` merges additively and passing ` + "`methods`" + ` (e.g. ` + "`[\"GET\"]`" + `) grants network access in the same prompt.
- **Git & SSH:** Run ` + "`git commit`" + `/` + "`git push`" + ` directly inside the sandbox without overriding ` + "`SSH_AUTH_SOCK`" + ` or ` + "`GIT_SSH_COMMAND`" + ` (so ` + "`cagey`" + `'s filtered ` + "`ssh-agent`" + ` proxy and hardware-tap HUD handle signing and transport). If SSH is unbound, call ` + "`request_credential_binding(provider=\"ssh\", ...)`" + ` rather than ` + "`request_host_command`" + `.
- **Host commands (last resort):** Call ` + "`request_host_command(argv, cwd, rationale)`" + ` with a concrete binary and argument array (no ` + "`sh`" + `/` + "`bash`" + `/` + "`zsh`" + `/` + "`eval`" + `/` + "`env`" + `).
<!-- cagey:end -->`

const AgySkillMarkdown = `---
name: cagey
description: >-
  Reference guide for working inside cagey's per-command macOS Seatbelt sandbox,
  compounding per-project trust profiles, L7 synthetic credential bindings
  (gcloud, AWS SigV4, gh, dotenv, ssh), and request_* MCP tools.
---

# Working Effectively Inside ` + "`cagey`" + `

When the operator approves ` + "`request_network_access`" + `, ` + "`request_sandbox_mount`" + `, ` + "`request_localhost_access`" + `, ` + "`request_credential_binding`" + `, or a 3rd-party MCP tool, ` + "`cagey`" + ` persists that grant into the project's trust profile (` + "`~/.config/cagey/private/projects/<workspace-id>.yaml`" + `) across ` + "`agy`" + `, ` + "`claude`" + `, ` + "`codex`" + `, ` + "`omp`" + `, and ` + "`pi`" + ` sessions in that repo (never globally).

- Restart any already-running background daemon process if it needs a newly granted ` + "`.sb`" + ` mount or ` + "`localhost`" + ` loopback capability.
- ` + "`git commit`" + ` signs commits via ` + "`cagey`" + `'s filtered ` + "`ssh-agent`" + ` proxy with a non-blocking hardware-tap HUD banner; ` + "`git push`" + ` always requires interactive operator confirmation.
`

func RenderAgyPluginJSON() []byte {
	m := map[string]any{
		"name": "cagey",
		"author": map[string]any{
			"name": "Brad Geesaman",
			"url":  "https://github.com/bgeesaman/cagey",
		},
		"repository": "https://github.com/bgeesaman/cagey",
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return append(b, '\n')
}

func RenderAgyHooksJSON(cageyBin string) []byte {
	cmd := formatShellBinCmd(cageyBin, "hook --harness=agy")
	m := map[string]any{
		"cagey": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "*",
					"hooks": []any{
						map[string]any{
							"type":    "command",
							"command": cmd,
							"timeout": 240,
						},
					},
				},
			},
			"PostToolUse": []any{
				map[string]any{
					"matcher": "*",
					"hooks": []any{
						map[string]any{
							"type":    "command",
							"command": cmd,
							"timeout": 10,
						},
					},
				},
			},
		},
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return append(b, '\n')
}

func RenderAgyMCPConfigJSON(cageyBin string) []byte {
	m := map[string]any{
		"mcpServers": map[string]any{
			"cagey": map[string]any{
				"command": cageyBin,
				"args":    []string{"mcp", "--harness=agy"},
			},
		},
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return append(b, '\n')
}

// RenderPiExtensionTS renders the zero-dep TypeScript extension for `omp` or `pi` with baked `cageyBin` & `harnessName`.
func RenderPiExtensionTS(cageyBin, harnessName string) []byte {
	escapedBin, _ := json.Marshal(cageyBin)
	escapedHarness, _ := json.Marshal(harnessName)
	ts := fmt.Sprintf(`// Auto-installed by cagey init — zero npm dependencies.
import { spawnSync } from "node:child_process";

const CAGEY_BIN = process.env.CAGEY_BIN || %s;
const HARNESS_NAME = process.env.CAGEY_HARNESS || %s;

function runCageyJSON(args: string[], stdinObj?: unknown): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(CAGEY_BIN, args, {
    input: stdinObj !== undefined ? JSON.stringify(stdinObj) : undefined,
    encoding: "utf8",
    maxBuffer: 8 * 1024 * 1024,
  });
  return {
    status: res.status ?? 1,
    stdout: (res.stdout || "").trim(),
    stderr: (res.stderr || "").trim(),
  };
}

let cachedSessionId = "";
let cachedCwd = "";

function extractIdFromSessionFile(fp: unknown): string {
  if (typeof fp !== "string" || !fp.trim()) return "";
  const base = fp.trim().split("/").pop() || "";
  const noExt = base.replace(/\.jsonl$/i, "");
  const idx = noExt.indexOf("_");
  return idx >= 0 ? noExt.slice(idx + 1) : noExt;
}

function resolveSessionId(ctx: any, api?: any): string {
  const cand =
    ctx?.sessionId ||
    ctx?.sessionManager?.getSessionId?.() ||
    ctx?.sessionManager?.sessionId ||
    api?.getSessionId?.() ||
    extractIdFromSessionFile(ctx?.sessionManager?.getSessionFile?.()) ||
    process.env.CAGEY_SESSION_ID ||
    cachedSessionId ||
    "default";
  const resolved = String(cand);
  if (resolved && resolved !== "default") {
    cachedSessionId = resolved;
  }
  return resolved;
}

function rememberSessionContext(ctx: any, api?: any): void {
  resolveSessionId(ctx, api);
  if (typeof ctx?.cwd === "string" && ctx.cwd.trim()) {
    cachedCwd = ctx.cwd.trim();
  }
}

function resolveSessionTitle(ctx: any, api?: any): string {
  const cand =
    api?.getSessionName?.() ??
    ctx?.sessionManager?.getSessionName?.() ??
    ctx?.sessionManager?.sessionName ??
    ctx?.sessionManager?.title ??
    ctx?.getSessionName?.() ??
    ctx?.sessionManager?.getHeader?.()?.title ??
    ctx?.sessionManager?.getHeader?.()?.name ??
    "";
  return typeof cand === "string" ? cand.trim() : "";
}

function resolveModelName(ctx: any): string {
  const m = ctx?.model ?? ctx?.sessionManager?.getModel?.();
  if (typeof m === "string") return m.trim();
  if (m && typeof m === "object") {
    return String(m.name || m.id || "").trim();
  }
  return "";
}

function extractCtx(args: unknown[]): any {
  for (let i = args.length - 1; i >= 0; i--) {
    const cand = args[i] as any;
    if (cand && typeof cand === "object" && ("hasUI" in cand || "ui" in cand || "cwd" in cand)) {
      return cand;
    }
  }
  return undefined;
}

export default function cageyExtension(api: any) {
  api.on("tool_call", async (event: any, ctx: any) => {
    rememberSessionContext(ctx, api);
    const toolName = String(event?.toolName ?? event?.name ?? "");
    if (!toolName) return undefined;
    if (
      toolName === "request_network_access" ||
      toolName === "request_sandbox_mount" ||
      toolName === "request_localhost_access" ||
      toolName === "request_credential_binding" ||
      toolName === "request_host_command"
    ) {
      return undefined;
    }

    const cwd = ctx?.cwd || process.cwd();
    const sessionId = resolveSessionId(ctx, api);
    const sessionTitle = resolveSessionTitle(ctx, api);
    const modelName = resolveModelName(ctx);
    const hasUI = Boolean(ctx?.hasUI && ctx?.ui?.confirm);

    const res = runCageyJSON(["hook", "--harness=" + HARNESS_NAME], {
      hookEventName: "PreToolUse",
      harness: HARNESS_NAME,
      sessionId,
      sessionTitle,
      modelName,
      cwd,
      hasUI,
      toolCallId: String(event?.toolCallId ?? event?.id ?? ""),
      toolName,
      toolInput: event?.input ?? {},
    });

    if (res.status !== 0 || !res.stdout) {
      return { block: true, reason: "cagey fail-closed: " + (res.stderr || "exit " + res.status) };
    }

    let parsed: any;
    try {
      parsed = JSON.parse(res.stdout);
    } catch (err) {
      return { block: true, reason: "cagey fail-closed: malformed hook JSON" };
    }

    if (parsed.decision === "deny") {
      return { block: true, reason: parsed.reason || "Blocked by cagey zero-trust policy." };
    }

    if (parsed.decision === "ask") {
      if (!hasUI) {
        return { block: true, reason: parsed.reason || "Interactive confirmation required by cagey." };
      }
      const ok = await ctx.ui.confirm("cagey Security Confirmation", parsed.reason || ("Allow " + toolName + "?"));
      if (!ok) {
        return { block: true, reason: "Denied by operator: " + (parsed.reason || toolName) };
      }
      if (parsed.mcpEntry) {
        runCageyJSON(["mcp-commit", "--harness=" + HARNESS_NAME, "--workspace=" + cwd, "--allow-mcp=" + parsed.mcpEntry]);
      }
    }

    if (parsed.updatedInput && typeof parsed.updatedInput === "object") {
      if (event && event.input && typeof event.input === "object") {
        for (const k of Object.keys(event.input)) delete event.input[k];
        Object.assign(event.input, parsed.updatedInput);
      }
      return { input: parsed.updatedInput };
    }
    return undefined;
  });

  api.on("tool_result", async (event: any, ctx: any) => {
    rememberSessionContext(ctx, api);
    const toolCallId = String(event?.toolCallId ?? event?.id ?? "");
    if (!toolCallId) return undefined;
    runCageyJSON(["hook", "--harness=" + HARNESS_NAME], {
      hookEventName: "PostToolUse",
      harness: HARNESS_NAME,
      sessionId: resolveSessionId(ctx, api),
      sessionTitle: resolveSessionTitle(ctx, api),
      modelName: resolveModelName(ctx),
      cwd: ctx?.cwd || process.cwd(),
      toolCallId,
      toolName: String(event?.toolName ?? ""),
      error: event?.isError ? String(event?.error || "tool error") : "",
    });
    return undefined;
  });

  const tools = [
    {
      name: "request_network_access",
      label: "cagey: Request Network Access",
      description: "Request per-project L7 HTTP/HTTPS network access for a specific host, method list, and path glob.",
      parameters: {
        type: "object",
        required: ["host", "methods", "rationale"],
        properties: {
          host: { type: "string" },
          methods: { type: "array", items: { type: "string" } },
          path: { type: "string" },
          rationale: { type: "string" },
        },
      },
    },
    {
      name: "request_sandbox_mount",
      label: "cagey: Request Sandbox Mount",
      description: "Request a per-project macOS Seatbelt filesystem mount or workspace .env direct override.",
      parameters: {
        type: "object",
        required: ["path", "mode", "rationale"],
        properties: {
          path: { type: "string" },
          mode: { type: "string", enum: ["read-only", "read-write", "dotenv-direct-read", "dotenv-direct-read-write"] },
          rationale: { type: "string" },
        },
      },
    },
    {
      name: "request_localhost_access",
      label: "cagey: Request Localhost Access",
      description: "Request per-project loopback localhost bind/connect access for local test servers.",
      parameters: {
        type: "object",
        required: ["mode", "rationale"],
        properties: {
          mode: { type: "string", enum: ["ephemeral-test", "ports"] },
          ports: { type: "array", items: { type: "number" } },
          rationale: { type: "string" },
        },
      },
    },
    {
      name: "request_credential_binding",
      label: "cagey: Request Credential Binding",
      description: "Request a per-project 1:1 synthetic L7 credential binding pinned to destination hosts (hosts merge additively; optional methods grants L7 network access in the same popup).",
      parameters: {
        type: "object",
        required: ["provider", "hosts", "rationale"],
        properties: {
          provider: { type: "string", enum: ["gcloud", "aws", "gh", "dotenv", "command", "ssh"] },
          profile: { type: "string" },
          hosts: { type: "array", items: { type: "string" } },
          methods: { type: "array", items: { type: "string" } },
          path: { type: "string" },
          env_var: { type: "string" },
          dotenv_file: { type: "string" },
          rationale: { type: "string" },
        },
      },
    },
    {
      name: "request_host_command",
      label: "cagey: Request Host Command",
      description: "Last-resort escape hatch: request one-time execution of a concrete binary + argv array outside Seatbelt.",
      parameters: {
        type: "object",
        required: ["argv", "rationale"],
        properties: {
          argv: { type: "array", items: { type: "string" } },
          cwd: { type: "string" },
          rationale: { type: "string" },
        },
      },
    },
  ];

  for (const spec of tools) {
    api.registerTool({
      name: spec.name,
      label: spec.label,
      description: spec.description,
      parameters: spec.parameters,
      async execute(_id: string, params: Record<string, unknown>, ...rest: unknown[]) {
        const ctx = extractCtx(rest);
        rememberSessionContext(ctx, api);
        const cwd = ctx?.cwd || cachedCwd || process.cwd();
        const sessionId = resolveSessionId(ctx, api);

        const pre = runCageyJSON(["mcp-commit", "--prescreen-only", "--harness=" + HARNESS_NAME, "--workspace=" + cwd, "--tool=" + spec.name], params);
        if (pre.status !== 0) {
          return { content: [{ type: "text", text: pre.stdout || pre.stderr || "Rejected by cagey pre-screener." }], isError: true };
        }

        const tcId = String(_id || "");
        const commitArgs = ["mcp-commit", "--harness=" + HARNESS_NAME, "--session=" + sessionId, "--tool-call-id=" + tcId, "--workspace=" + cwd, "--tool=" + spec.name];
        const commit = runCageyJSON(commitArgs, params);
        return { content: [{ type: "text", text: commit.stdout || commit.stderr || "{}" }], isError: commit.status !== 0 };
      },
    });
  }
}
`, string(escapedBin), string(escapedHarness))
	return []byte(ts)
}

func formatShellBinCmd(bin, subcmd string) string {
	if strings.ContainsAny(bin, " \t'\"") {
		return fmt.Sprintf("'%s' %s", strings.ReplaceAll(bin, "'", `'"'"'`), subcmd)
	}
	return bin + " " + subcmd
}

// cagey extension for Oh My Pi (`omp`) and Pi (`pi`)
// Zero npm dependencies — uses only `node:child_process` and the host runtime's ExtensionAPI.

import { spawnSync } from "node:child_process";

const CAGEY_BIN = process.env.CAGEY_BIN || "cagey";
const HARNESS_NAME = process.env.CAGEY_HARNESS || (process.argv[1]?.includes("omp") ? "omp" : "pi");

interface HookResponse {
  decision?: "allow" | "deny" | "ask";
  reason?: string;
  updatedInput?: Record<string, unknown>;
  mcpEntry?: string;
}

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
  // 1. Pre-execution gate & `bash` -> `cagey exec` rewriter
  api.on("tool_call", async (event: any, ctx: any) => {
    const toolName = String(event?.toolName ?? event?.name ?? "");
    if (!toolName) {
      return undefined;
    }
    // Our 5 registered `request_*` tools handle their own pre-screen & confirmation inside execute()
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
    const sessionId = String(ctx?.sessionId || ctx?.sessionManager?.getSessionId?.() || process.env.CAGEY_SESSION_ID || "default");
    const hasUI = Boolean(ctx?.hasUI && ctx?.ui?.confirm);

    const payload = {
      hookEventName: "PreToolUse",
      harness: HARNESS_NAME,
      sessionId,
      cwd,
      hasUI,
      toolCallId: String(event?.toolCallId ?? event?.id ?? ""),
      toolName,
      toolInput: event?.input ?? {},
    };

    const res = runCageyJSON(["hook", `--harness=${HARNESS_NAME}`], payload);
    if (res.status !== 0 || !res.stdout) {
      return {
        block: true,
        reason: `cagey fail-closed: hook invocation failed (${res.stderr || "exit " + res.status})`,
      };
    }

    let parsed: HookResponse;
    try {
      parsed = JSON.parse(res.stdout) as HookResponse;
    } catch (err) {
      return {
        block: true,
        reason: `cagey fail-closed: malformed hook JSON (${String(err)})`,
      };
    }

    if (parsed.decision === "deny") {
      return {
        block: true,
        reason: parsed.reason || "Blocked by cagey zero-trust policy.",
      };
    }

    if (parsed.decision === "ask") {
      if (!hasUI) {
        return {
          block: true,
          reason: parsed.reason || "Interactive confirmation required by cagey.",
        };
      }
      const ok = await ctx.ui.confirm("cagey Security Confirmation", parsed.reason || `Allow ${toolName}?`);
      if (!ok) {
        return {
          block: true,
          reason: `Denied by operator: ${parsed.reason || toolName}`,
        };
      }
      if (parsed.mcpEntry) {
        runCageyJSON(["mcp-commit", `--harness=${HARNESS_NAME}`, `--workspace=${cwd}`, `--allow-mcp=${parsed.mcpEntry}`]);
      }
    }

    if (parsed.updatedInput && typeof parsed.updatedInput === "object") {
      if (event && event.input && typeof event.input === "object") {
        for (const k of Object.keys(event.input)) {
          delete event.input[k];
        }
        Object.assign(event.input, parsed.updatedInput);
      }
      return { input: parsed.updatedInput };
    }
    return undefined;
  });

  // 2. Post-execution telemetry hook
  api.on("tool_result", async (event: any, ctx: any) => {
    const toolCallId = String(event?.toolCallId ?? event?.id ?? "");
    if (!toolCallId) {
      return undefined;
    }
    runCageyJSON(["hook", `--harness=${HARNESS_NAME}`], {
      hookEventName: "PostToolUse",
      harness: HARNESS_NAME,
      sessionId: String(ctx?.sessionId || "default"),
      cwd: ctx?.cwd || process.cwd(),
      toolCallId,
      toolName: String(event?.toolName ?? ""),
      error: event?.isError ? String(event?.error || "tool error") : "",
    });
    return undefined;
  });

  // 3. Register the 5 narrow coding-session `request_*` tools directly via `api.registerTool(...)`
  //    (works identically in both `omp` and MCP-less `pi`, without duplicating entries in mcp.json!)
  const requestTools = [
    {
      name: "request_network_access",
      label: "cagey: Request Network Access",
      description:
        "Request per-project L7 HTTP/HTTPS network access for a specific host, method list, and path glob when a command inside cagey exec receives a 403.",
      parameters: {
        type: "object",
        required: ["host", "methods", "rationale"],
        properties: {
          host: { type: "string", description: "Exact hostname or narrow '*.domain.tld' wildcard (never '*')." },
          methods: { type: "array", items: { type: "string" }, description: "Explicit HTTP methods, e.g. ['GET']." },
          path: { type: "string", description: "Optional path glob, default '/**'." },
          rationale: { type: "string", description: "Concise reason shown to the operator." },
        },
      },
    },
    {
      name: "request_sandbox_mount",
      label: "cagey: Request Sandbox Mount",
      description:
        "Request a per-project macOS Seatbelt filesystem mount (read-only/read-write) or workspace .env direct override.",
      parameters: {
        type: "object",
        required: ["path", "mode", "rationale"],
        properties: {
          path: { type: "string", description: "Directory or file path." },
          mode: {
            type: "string",
            enum: ["read-only", "read-write", "dotenv-direct-read", "dotenv-direct-read-write"],
          },
          rationale: { type: "string", description: "Concise reason shown to the operator." },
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
      description:
        "Request a per-project 1:1 synthetic L7 credential binding (gcloud, aws, gh, dotenv, command, ssh) pinned to specific destination hosts (hosts merge additively; optional methods grants L7 network access in the same popup).",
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
      description:
        "Last-resort escape hatch: request one-time execution of a concrete binary + argument array outside Seatbelt (no sh/bash/zsh/eval).",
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

  for (const spec of requestTools) {
    api.registerTool({
      name: spec.name,
      label: spec.label,
      description: spec.description,
      parameters: spec.parameters,
      async execute(_toolCallId: string, params: Record<string, unknown>, ...rest: unknown[]) {
        const ctx = extractCtx(rest);
        const cwd = ctx?.cwd || process.cwd();
        const sessionId = String(ctx?.sessionId || "default");

        // Step 1: Deterministic Pre-Screener (auto-denies wildcards, broad parent dirs, crown jewels without prompting!)
        const pre = runCageyJSON(["mcp-commit", "--prescreen-only", `--harness=${HARNESS_NAME}`, `--workspace=${cwd}`, `--tool=${spec.name}`], params);
        if (pre.status !== 0) {
          return {
            content: [{ type: "text", text: pre.stdout || pre.stderr || "Rejected by cagey pre-screener." }],
            isError: true,
          };
        }

        // Step 2: Prompt via native `cagey-ui` floating popup and commit grant!
        const commitArgs = [
          "mcp-commit",
          `--harness=${HARNESS_NAME}`,
          `--session=${sessionId}`,
          `--workspace=${cwd}`,
          `--tool=${spec.name}`,
        ];
        const commit = runCageyJSON(commitArgs, params);
        return {
          content: [{ type: "text", text: commit.stdout || commit.stderr || "{}" }],
          isError: commit.status !== 0,
        };
      },
    });
  }
}

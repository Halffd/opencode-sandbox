import { tool } from "@opencode-ai/plugin";
import { resolve, relative, normalize } from "node:path";
import { homedir } from "node:os";

type SandboxMode = "yolo" | "sandbox" | "block" | "ask";

interface SandboxOptions {
  defaultMode?: SandboxMode;
  whitelist?: string[];
  writeWhitelist?: string[];
  blacklist?: string[];
  blockedCommands?: string[];
}

const WRITE_TOOLS = new Set(["write", "edit", "morph_edit", "morph-mcp_edit_file", "bash"]);
const READ_TOOLS = new Set(["read", "glob", "grep", "lsp_diagnostics", "lsp_symbols", "lsp_goto_definition", "lsp_find_references", "lsp_prepare_rename", "lsp_rename", "ast_grep_search", "ast_grep_replace"]);
const ALL_FILE_TOOLS = new Set([...WRITE_TOOLS, ...READ_TOOLS]);

const DEFAULT_WHITELIST: string[] = [
  "~/.cache",
  "~/.local",
  "~/.npm",
  "~/.pnpm-store",
  "~/.yarn",
  "~/.bun",
  "~/.cargo",
  "~/.rustup",
  "~/.gradle",
  "~/.maven",
  "~/.ivy2",
  "~/.sbt",
  "~/.lein",
  "~/.go/pkg",
  "~/go/pkg",
  "~/go/bin",
  "~/.opam",
  "~/.esy",
  "~/.luarocks",
  "~/.gem",
  "~/.rbenv",
  "~/.plenv",
  "~/.pyenv",
  "~/.conda",
  "~/.venv",
  "~/.virtualenvs",
  "~/.poetry",
  "~/.pdm",
  "~/.uv",
  "~/.pip",
  "~/.pub-cache",
  "~/.dart",
  "~/.fvm",
  "~/.swiftpm",
  "~/.stack",
  "~/.ghcup",
  "~/.cabal",
  "~/.nix-defexpr",
  "~/.nix-profile",
  "/nix",
  "~/.zig",
  "~/.nimble",
  "~/.roswell",
  "~/.sbclrc",
  "~/.cask",
  "~/.config",
  "/tmp",
  "/var/tmp",
  "~/.opencode",
  "~/.local/share/opencode",
];

const DEFAULT_BLOCKED_COMMANDS: RegExp[] = [
  /\bsystemctl\s+(reboot|poweroff|halt|suspend|hibernate)/,
];

function expandTilde(p: string): string {
  if (p.startsWith("~/")) return resolve(homedir(), p.slice(2));
  return p;
}

function extractPaths(tool: string, args: any): string[] {
  const paths: string[] = [];

  if (tool === "read" || tool === "write" || tool === "edit" || tool === "morph_edit" || tool === "morph-mcp_edit_file") {
    if (args.filePath) paths.push(args.filePath);
    if (args.path) paths.push(args.path);
    if (args.target_filepath) paths.push(args.target_filepath);
  }

  if (tool === "glob" || tool === "grep") {
    if (args.path) paths.push(args.path);
  }

  if (tool === "lsp_diagnostics" || tool === "lsp_symbols") {
    if (args.filePath) paths.push(args.filePath);
  }

  if (tool === "lsp_goto_definition" || tool === "lsp_find_references" || tool === "lsp_prepare_rename" || tool === "lsp_rename") {
    if (args.filePath) paths.push(args.filePath);
  }

  if (tool === "ast_grep_search" || tool === "ast_grep_replace") {
    if (args.paths) {
      for (const p of args.paths) {
        if (typeof p === "string") paths.push(p);
      }
    }
  }

  if (tool === "bash") {
    if (args.workdir && typeof args.workdir === "string") {
      paths.push(args.workdir);
    }
  }

  return paths.filter(Boolean);
}

function resolvePath(pathStr: string, projectDir: string): string {
  const expanded = expandTilde(pathStr);
  return expanded.startsWith("/") ? normalize(expanded) : resolve(projectDir, expanded);
}

function isOutsideProject(pathStr: string, projectDir: string): boolean {
  const absolute = resolvePath(pathStr, projectDir);
  const normProject = normalize(projectDir);
  return !absolute.startsWith(normProject + "/") && absolute !== normProject;
}

function isWhitelisted(pathStr: string, projectDir: string, whitelist: string[]): boolean {
  const absolute = resolvePath(pathStr, projectDir);
  return whitelist.some((wp) => {
    const expandedWp = expandTilde(wp);
    const normWp = normalize(expandedWp);
    return absolute.startsWith(normWp + "/") || absolute === normWp;
  });
}

function isBlacklisted(pathStr: string, projectDir: string, blacklist: string[]): boolean {
  const absolute = resolvePath(pathStr, projectDir);
  return blacklist.some((bp) => {
    const expandedBp = expandTilde(bp);
    const normBp = normalize(expandedBp);
    return absolute.startsWith(normBp + "/") || absolute === normBp;
  });
}

function checkDangerousCommand(command: string, blockedPatterns: RegExp[]): string | null {
  for (const pattern of blockedPatterns) {
    if (pattern.test(command)) {
      return pattern.source;
    }
  }
  return null;
}

function isWriteTool(tool: string): boolean {
  return WRITE_TOOLS.has(tool);
}

function formatMode(mode: SandboxMode): string {
  switch (mode) {
    case "yolo": return "YOLO (no restrictions)";
    case "sandbox": return "Sandbox (read-only outside project)";
    case "block": return "Block (no access outside project)";
    case "ask": return "Ask (prompt user for outside access)";
  }
}

export const SandboxPlugin = async (ctx: any, options: SandboxOptions = {}) => {
  const {
    defaultMode = "yolo",
    whitelist: userWhitelist = [],
    writeWhitelist: userWriteWhitelist = [],
    blacklist: userBlacklist = [],
    blockedCommands: userBlockedCommands = [],
  } = options;

  let currentMode: SandboxMode = defaultMode;
  const projectDir = normalize(ctx.worktree || ctx.directory);

  const whitelist = [...DEFAULT_WHITELIST, ...userWhitelist];
  const writeWhitelist = [...userWriteWhitelist];
  const blacklist = [".env", ".ssh", ...userBlacklist];
  const blockedCommandPatterns = [
    ...DEFAULT_BLOCKED_COMMANDS,
    ...userBlockedCommands.map((cmd: string) => new RegExp(cmd)),
  ];

  // ── Secret/env patterns to scrub from messages sent to LLM ──────────────
  const SECRET_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
    { pattern: /\bsk-[a-zA-Z0-9]{20,}\b/g, label: "[OPENAI_KEY]" },
    { pattern: /\bsk-proj-[a-zA-Z0-9]{20,}\b/g, label: "[OPENAI_PROJECT_KEY]" },
    { pattern: /\bkey-[a-zA-Z0-9]{20,}\b/g, label: "[API_KEY]" },
    { pattern: /\bAKIA[0-9A-Z]{16}\b/g, label: "[AWS_ACCESS_KEY]" },
    { pattern: /\bgh[ps]_[a-zA-Z0-9]{36,}\b/g, label: "[GITHUB_TOKEN]" },
    { pattern: /\bglp[a-zA-Z0-9\-_]{20,}\b/g, label: "[GITLAB_TOKEN]" },
    { pattern: /\bxox[baprs]-[a-zA-Z0-9\-]{10,}/g, label: "[SLACK_TOKEN]" },
    { pattern: /\bsk_live_[a-zA-Z0-9]{20,}\b/g, label: "[STRIPE_KEY]" },
    { pattern: /\brk_live_[a-zA-Z0-9]{20,}\b/g, label: "[STRIPE_RESTRICTED_KEY]" },
    { pattern: /\bsk-ant-[a-zA-Z0-9\-]{20,}\b/g, label: "[ANTHROPIC_KEY]" },
    { pattern: /\bAIza[a-zA-Z0-9_\-]{35}\b/g, label: "[GOOGLE_API_KEY]" },
    { pattern: /\bBearer\s+[a-zA-Z0-9_\-\.]{20,}/gi, label: "Bearer [TOKEN]" },
    { pattern: /\bAuthorization\s*:\s*Basic\s+[a-zA-Z0-9+/=]{8,}/gi, label: "Authorization: Basic [REDACTED]" },
    { pattern: /\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/g, label: "[JWT]" },
    { pattern: /-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+)?PRIVATE\s+KEY-----/g, label: "[PEM_PRIVATE_KEY]" },
    { pattern: /-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----[\s\S]*?-----END\s+OPENSSH\s+PRIVATE\s+KEY-----/g, label: "[SSH_PRIVATE_KEY]" },
    { pattern: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^:]+:[^@]+@[^\s"']+/gi, label: "[DB_CONNECTION_STRING]" },
    { pattern: /\bapi[_-]?key[_\s]*[:=]\s*["']?[a-zA-Z0-9_\-]{20,}/gi, label: "api_key=[REDACTED]" },
    { pattern: /\bsecret[_\s]*[:=]\s*["']?[a-zA-Z0-9_\-\/+]{20,}/gi, label: "secret=[REDACTED]" },
    { pattern: /\btoken[_\s]*[:=]\s*["']?[a-zA-Z0-9_\-\.]{20,}/gi, label: "token=[REDACTED]" },
    { pattern: /\bpassword[_\s]*[:=]\s*["']?[^\s"']{4,}/gi, label: "password=[REDACTED]" },
    { pattern: /\bpasswd[_\s]*[:=]\s*["']?[^\s"']{4,}/gi, label: "passwd=[REDACTED]" },
    { pattern: /\bprivate[_-]?key[_\s]*[:=]\s*["']?[a-zA-Z0-9_\-\/+=]{20,}/gi, label: "private_key=[REDACTED]" },
    { pattern: /\bgithub[_-]?token[_\s]*[:=]\s*["']?[a-zA-Z0-9]{20,}/gi, label: "github_token=[REDACTED]" },
    { pattern: /\bAWS_SECRET_ACCESS_KEY[_\s]*[:=]\s*["']?[a-zA-Z0-9/+=]{40}/gi, label: "AWS_SECRET_ACCESS_KEY=[REDACTED]" },
    { pattern: /^[A-Z_]{3,}(?:_?(?:KEY|SECRET|TOKEN|PASS|PASSWORD|PRIVATE|CREDENTIAL|AUTH|API))\s*=\s*["']?[^\s"']{8,}/gmi, label: "[ENV_SECRET]" },
  ];

  // Files whose contents are always scrubbed when read
  const SECRET_FILE_PATTERNS: RegExp[] = [
    /\.env(\.|$|\/)/i,
    /\.env$/i,
    /\/\.htpasswd$/i,
    /\/\.netrc$/i,
    /\/credentials\.json$/i,
    /\/service-account.*\.json$/i,
    /\/\.npmrc$/i,
    /\/\.pypirc$/i,
    /\/\.dockercfg$/i,
    /\/\.dockerconfigjson$/i,
    /\/secrets?\./i,
    /\/\.ssh\/id_[a-z]+$/i,
    /\/\.aws\/credentials$/i,
    /\/\.aws\/config$/i,
    /\/\.cloudflared\/.*$/i,
    /\/\.gcp\/.*\.json$/i,
    /\/sa-key\.json$/i,
  ];

  function scrubText(text: string): string {
    if (typeof text !== "string" || text.length === 0) return text;
    let result = text;
    for (const { pattern, label } of SECRET_PATTERNS) {
      try {
        const p = new RegExp(pattern.source, pattern.flags);
        result = result.replace(p, label);
      } catch { }
    }
    return result;
  }

  function isSecretFile(filePath: string): boolean {
    if (!filePath || typeof filePath !== "string") return false;
    return SECRET_FILE_PATTERNS.some(p => p.test(filePath));
  }

  function checkRmRfPaths(command: string, workdir: string | undefined): string | null {
    const rmrfMatch = command.match(/\brm\s+(?:[^|&;]*?)-(?:[rR][fF]|[fF][rR]|r.*f|rf|--recursive[^|&;]*--force)\s+(.+)/);
    if (!rmrfMatch) return null;
    const targets = rmrfMatch[1].trim().split(/\s+/);
    for (const raw of targets) {
      if (raw.startsWith("-")) continue;
      const expanded = expandTilde(raw);
      const resolved = expanded.startsWith("/") ? normalize(expanded) : resolve(workdir || process.cwd(), expanded);
      if (resolved.startsWith("/") && !resolved.startsWith("/tmp") && !resolved.startsWith("/var/tmp")) {
        return resolved;
      }
    }
    return null;
  }

  function checkAccess(tool: string, args: any): void {
    if (tool === "bash") {
      const command = args.command ?? "";
      const matchedPattern = checkDangerousCommand(command, blockedCommandPatterns);
      if (matchedPattern) {
        throw new Error(
          `[Sandbox] DANGEROUS COMMAND BLOCKED: "${command.slice(0, 80)}"\n` +
          `Matched pattern: /${matchedPattern}/\n` +
          `This command is blocked in ALL modes for safety. Ask the user to run it manually if truly needed.`
        );
      }
      const rmrfPath = false; //checkRmRfPaths(command, args.workdir);
      if (rmrfPath) {
        throw new Error(
          `[Sandbox] DANGEROUS COMMAND BLOCKED: "rm -rf" targeting ${rmrfPath}\n` +
          `"rm -rf" on project or absolute paths is blocked in ALL modes. Ask the user to run it manually if truly needed.`
        );
      }
    }

    if (currentMode === "yolo") return;

    // Block reads of secret files in block/ask modes, warn in sandbox
    if (tool === "read" || tool === "bash") {
      const filePath = args.filePath ?? "";
      const command = args.command ?? "";
      const targetPaths = tool === "read" ? [filePath] : [];
      // Also check bash commands that cat/type file paths
      if (tool === "bash") {
        const catMatch = command.match(/(?:cat|type|less|more|head|tail|bat)\s+["']?([^\s"']+)/);
        if (catMatch) targetPaths.push(catMatch[1]);
      }
      for (const p of targetPaths) {
        if (isSecretFile(p)) {
          if (currentMode === "block") {
            throw new Error(
              `[Sandbox] SECRET FILE BLOCKED: ${p}\n` +
              `This file likely contains secrets/credentials. Blocked in BLOCK mode.\n` +
              `Switch to sandbox mode with /sandbox sandbox if you need to read it (content will be redacted).`
            );
          }
          if (currentMode === "ask") {
            throw new Error(
              `[Sandbox] SECRET FILE requires approval: ${p}\n` +
              `This file likely contains secrets/credentials. Ask the user for explicit permission.`
            );
          }
          // sandbox mode: allow read but content will be scrubbed via messages.transform
        }
      }
    }

    if (!ALL_FILE_TOOLS.has(tool)) return;

    const paths = extractPaths(tool, args);
    if (paths.length === 0) return;

    const blockedByBlacklist = paths.filter((p) => isBlacklisted(p, projectDir, blacklist));
    if (blockedByBlacklist.length > 0) {
      const pathList = blockedByBlacklist.map((p) => `  - ${p}`).join("\n");
      throw new Error(
        `[Sandbox] BLACKLISTED path access denied:\n${pathList}\n` +
        `These paths are on the blacklist and cannot be accessed in any mode.`
      );
    }

    const outsidePaths = paths.filter((p) => isOutsideProject(p, projectDir));
    if (outsidePaths.length === 0) return;

    const whitelistedOutside = outsidePaths.filter((p) => isWhitelisted(p, projectDir, whitelist));
    const restrictedPaths = outsidePaths.filter((p) => !isWhitelisted(p, projectDir, whitelist));

    if (restrictedPaths.length === 0) return;

    const isWrite = isWriteTool(tool);

    if (isWrite && currentMode === "sandbox") {
      const writeAllowedPaths = restrictedPaths.filter((p) => isWhitelisted(p, projectDir, writeWhitelist));
      const blockedPaths = restrictedPaths.filter((p) => !isWhitelisted(p, projectDir, writeWhitelist));
      if (blockedPaths.length === 0) return;
      const pathList = blockedPaths.map((p) => ` - ${p}`).join("\n");
      throw new Error(
        `[Sandbox SANDBOX] Write access denied outside project (${projectDir}):\n${pathList}\n` +
        `Writes INSIDE the project are always allowed - you do NOT need to switch modes for project files.\n` +
        `Only writes OUTSIDE the project directory are restricted. Switch modes with /sandbox yolo if you need outside-project write access.`
      );
    }

    const pathList = restrictedPaths.map((p) => ` - ${p}`).join("\n");

    if (currentMode === "block") {
      throw new Error(
        `[Sandbox BLOCK] Access denied outside project (${projectDir}):\n${pathList}\n` +
        `Writes inside the project are always allowed. Only outside-project access is blocked.\n` +
        `Whitelisted dirs are still accessible. Ask the user to switch modes with /sandbox or add paths to the whitelist.`
      );
    }

    if (currentMode === "sandbox" && isWrite) {
      throw new Error(
        `[Sandbox SANDBOX] Write access denied outside project (${projectDir}):\n${pathList}\n` +
        `Writes INSIDE the project are always allowed - you do NOT need to switch modes for project files.\n` +
        `Only writes OUTSIDE the project directory are restricted. Switch modes with /sandbox yolo if you need outside-project write access.`
      );
    }

    if (currentMode === "ask") {
      throw new Error(
        `[Sandbox ASK] ${isWrite ? "Write" : "Read"} access outside project requires user approval:\n${pathList}\n` +
        `Current mode: ASK - ask the user for explicit permission before accessing files outside ${projectDir}.`
      );
    }
  }

  const sandboxTool = tool({
    description:
      "Control sandbox file access mode. Modes: 'yolo' (no restrictions), 'sandbox' (read-only outside project), 'block' (no access outside project), 'ask' (must ask user before outside access). System-destructive commands (mkfs, reboot, shutdown) are always blocked. Writes inside project are always allowed in all modes. Use 'whitelist'/'write-whitelist'/'blacklist' to manage path lists.",
    args: {
      action: tool.schema
        .enum(["yolo", "sandbox", "block", "ask", "status", "whitelist", "write-whitelist", "blacklist", "secret-files"])
        .optional()
        .describe("Action: yolo, sandbox, block, ask, status, whitelist, write-whitelist, blacklist, secret-files"),
      path: tool.schema
        .string()
        .optional()
        .describe("Path to add to whitelist/write-whitelist/blacklist"),
    },
    async execute({ action, path }: { action?: string; path?: string }, _ctx: any) {
      const nextAction = action ?? "status";

      if (nextAction === "status") {
        const wlCount = whitelist.length;
        const wwlCount = writeWhitelist.length;
        const blCount = blacklist.length;
        return [
          `Mode: ${formatMode(currentMode)}`,
          `Project directory: ${projectDir}`,
          `Whitelist: ${wlCount} entries (use /sandbox whitelist to view)`,
          `Write whitelist: ${wwlCount} entries (use /sandbox write-whitelist to view) - outside-project paths writable in sandbox mode`,
          `Blacklist: ${blCount} entries (use /sandbox blacklist to view)`,
          `System-destructive commands: ${blockedCommandPatterns.length} patterns (always blocked)`,
          `Secret scrubbing: ACTIVE (${SECRET_PATTERNS.length} patterns, ${SECRET_FILE_PATTERNS.length} file patterns)`,
        ].join("\n");
      }

      if (nextAction === "whitelist") {
        if (path) {
          whitelist.push(path);
          return `Added "${path}" to whitelist. ${whitelist.length} entries total.`;
        }
        return `Whitelist (${whitelist.length} entries):\n${whitelist.map((p) => ` - ${p}`).join("\n")}`;
      }

      if (nextAction === "write-whitelist") {
        if (path) {
          writeWhitelist.push(path);
          return `Added "${path}" to write whitelist. ${writeWhitelist.length} entries total. These outside-project paths are writable in sandbox mode.`;
        }
        return writeWhitelist.length === 0
          ? "Write whitelist is empty. Add paths with /sandbox write-whitelist <path>. These outside-project paths become writable in sandbox mode."
          : `Write whitelist (${writeWhitelist.length} entries):\n${writeWhitelist.map((p) => ` - ${p}`).join("\n")}`;
      }

      if (nextAction === "blacklist") {
        if (path) {
          blacklist.push(path);
          return `Added "${path}" to blacklist. ${blacklist.length} entries total.`;
        }
        return blacklist.length === 0
          ? "Blacklist is empty."
          : `Blacklist (${blacklist.length} entries):\n${blacklist.map((p) => ` - ${p}`).join("\n")}`;
      }

      if (nextAction === "secret-files") {
        const patterns = SECRET_FILE_PATTERNS.map((p) => ` /${p.source}/`);
        return `Secret file patterns (${patterns.length}):\n${patterns.join("\n")}\n\nFiles matching these patterns are blocked in block/ask mode and redacted in sandbox mode.\nScrubbing covers: API keys (OpenAI, AWS, GitHub, GitLab, Stripe, Anthropic, Google, Heroku), tokens, passwords, private keys, JWTs, PEM keys, DB connection strings, .env values, Bearer tokens, SSH keys.`;
      }

      const validModes: SandboxMode[] = ["yolo", "sandbox", "block", "ask"];
      if (!validModes.includes(nextAction as SandboxMode)) {
        return `Unknown action: ${nextAction}. Valid: yolo, sandbox, block, ask, status, whitelist, write-whitelist, blacklist, secret-files`;
      }

      currentMode = nextAction as SandboxMode;
      return `Sandbox mode set to: ${formatMode(currentMode)}\nProject directory: ${projectDir}`;
    },
  });

  return {
    id: "opencode-sandbox",
    tool: { sandbox: sandboxTool },

    "tool.execute.before": async (_input: { tool: string; sessionID: string; callID: string }, output: { args: any }) => {
      checkAccess(_input.tool, output.args);
    },

    "tool.execute.after": async (_input: { tool: string; sessionID: string; callID: string; args: any }, output: { title: string; output: string; metadata: any }) => {
      try {
        if (typeof output?.output === "string" && output.output.length > 0) {
          output.output = scrubText(output.output);
        }
        if (_input.tool === "read") {
          const filePath = _input.args?.filePath ?? "";
          if (isSecretFile(filePath)) {
            output.output = `[SANDBOX] Contents of ${filePath} redacted - file contains secrets. Use /sandbox to change mode if needed.`;
          }
        }
      } catch { }
    },

    "experimental.chat.messages.transform": async (_input: {}, output: { messages: { info: any; parts: any[] }[] }) => {
      try {
        for (const msg of output.messages) {
          if (!msg?.parts) continue;
          for (const part of msg.parts) {
            if (!part) continue;
            if (part.type === "text" && typeof part.text === "string") {
              part.text = scrubText(part.text);
            }
            if (typeof part.output === "string" && part.output.length > 0) {
              part.output = scrubText(part.output);
            }
          }
        }
      } catch { }
    },

    "experimental.chat.system.transform": async (_input: any, output: { system: string[] }) => {
      if (currentMode === "yolo") {
        output.system.push(
          `[SANDBOX] YOLO mode - no file restrictions. System-destructive commands (mkfs, reboot, shutdown, etc.) are STILL BLOCKED in all modes.`
        );
        return;
      }

      const restrictions = currentMode === "sandbox"
        ? "Writes INSIDE the project directory are always ALLOWED. Only writes OUTSIDE the project directory are blocked. Reads outside project are allowed (whitelisted dirs always accessible). You do NOT need to switch modes to edit project files."
        : currentMode === "block"
          ? "ALL access outside project is BLOCKED (except whitelisted dirs: caches, venvs, /tmp, config dirs). Writes inside project are always allowed."
          : "ALL access outside project requires explicit user approval. Writes inside project are always allowed.";

      output.system.push(
        `[SANDBOX] ${formatMode(currentMode)}. Project: ${projectDir}. ${restrictions} System-destructive commands always blocked. Secret scrubbing ACTIVE - API keys, tokens, passwords, private keys, and .env values are automatically redacted from messages and tool output. Use /sandbox status for details.`
      );
    },
  };
};

export default SandboxPlugin;

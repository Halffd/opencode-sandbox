# opencode-sandbox

Enforces file access restrictions and secret scrubbing for the AI agent, preventing it from reading or writing outside the project directory (with configurable modes) and automatically redacting API keys, tokens, passwords, and private keys from all messages and tool output.

## Features

- **Four access modes** — "yolo" (no restrictions), "sandbox" (read-only outside project), "block" (no access outside project), "ask" (require user approval)
- **Pre-tool execution hook** that blocks unauthorized file access before it happens
- **Post-tool execution hook** that scrubs secrets from tool output
- **Chat message transform** that scrubs secrets from all messages sent to the LLM
- **Dangerous command blocking** (always enforced in ALL modes) — `rm -rf /`, `shred`, `dd of=`, `mkfs`, `fdisk`, `reboot`, `shutdown`, `iptables`, fork bombs, `sudo rm`, etc.
- **Secret scrubbing** with ~25 regex patterns: OpenAI keys, AWS keys, GitHub/GitLab/Slack/Stripe/Anthropic/Google tokens, JWTs, PEM/SSH private keys, DB connection strings, .env values, Bearer tokens, and more
- **Secret file detection** — `.env`, `.htpasswd`, `.netrc`, `credentials.json`, service account JSONs, `.npmrc`, `.ssh/id_*`, `.aws/credentials`, etc.
- **Default whitelist** of ~50 paths for common dev directories (caches, package managers, language toolchains, `/tmp`, `~/.config`, etc.)
- **Dynamic whitelist/blacklist** management at runtime

## Installation

Add the plugin to your `opencode.json`:

**From GitHub:**

```json
{
  "plugin": [
    "github:Halffd/opencode-sandbox"
  ]
}
```

**From local path:**

```json
{
  "plugin": [
    "file:///absolute/path/to/opencode-sandbox"
  ]
}
```

## Tool

The `sandbox` tool is exposed with the following actions:

| Action | Description |
|--------|-------------|
| `yolo` | No file access restrictions |
| `sandbox` | Read-only outside project (default) |
| `block` | No access outside project |
| `ask` | Require user approval for outside access |
| `status` | Show current sandbox mode and settings |
| `whitelist` | Add a path to the whitelist |
| `blacklist` | Add a path to the blacklist |
| `secret-files` | List detected secret file patterns |

## Configuration

Options can be set in `opencode.json` under the plugin config key:

| Option | Default | Description |
|--------|---------|-------------|
| `defaultMode` | `"sandbox"` | Default sandbox mode (yolo/sandbox/block/ask) |
| `whitelist` | `[]` | Additional whitelisted paths (plus ~50 built-in) |
| `blacklist` | `[]` | Paths that are always blocked |
| `blockedCommands` | `[]` | Additional dangerous command patterns as regex strings (plus ~40 built-in) |

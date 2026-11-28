# rook-leak

A zero-dependency, single-file Node.js (`>=18`) CLI scanner for hardcoded secrets, unignored `.env` files, and risky MCP server configurations.

<!-- Placeholder for demo.png screenshot once captured from GitHub Actions Summary -->

## What It Detects

- **Provider & Infrastructure Keys (Prefix-Matched):**
  - OpenAI (`sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`, legacy `T3BlbkFJ` format)
  - Anthropic (`sk-ant-api03-...`)
  - Google / Gemini (`AIza...`)
  - Groq (`gsk_...`)
  - HuggingFace (`hf_...`)
  - GitHub Personal Access Tokens (`ghp_...`, `github_pat_...`)
  - Telegram Bot Tokens (`<digits>:AA...`)
  - AWS Access Key IDs (`AKIA...`)
  - PEM Private Key Headers (`-----BEGIN ... PRIVATE KEY-----`)
- **Context-Scoped Crypto Secrets:**
  - 64-char hex private keys and 12/15/18/21/24-word mnemonics, triggered only when assigned to `private_key`, `wallet_key`, `signer_key`, `mnemonic`, or `seed_phrase` (avoiding false positives on transaction or SHA-256 hashes).
- **Guarded Shannon Entropy (`> 4.2 bits/char`, length `>= 20`):**
  - Runs only on assignments containing `api_key`, `secret`, `token`, `auth`, `password`, or `bearer`, ignoring common placeholders (`your_`, `example`, `dummy`, `placeholder`, `xxxx`, `0000`, `test_`, `changeme`, `localhost`, UUIDs, and template variables).
- **`.env` & `.gitignore` Audit:**
  - Verifies `.env`, `.env.local`, and `.env.production` files found on disk are explicitly covered by `.gitignore`.
- **MCP Config Inspection:**
  - Safely parses `mcp.json`, `.cursor/mcp.json`, and `claude_desktop_config.json` (`try/catch JSON.parse`) to detect hardcoded secrets in server `env`, `args`, `headers`, and URL credentials.
- **Safe Output & Suppression:**
  - All detected values are masked (`sk-ant••••a9F2`) before output; raw source lines are never printed.
  - Inline suppression via `rook-ignore` on any line.

## Scoring

Scores start at `100` with a floor of `0`:

```text
score = max(0, 100 - (CRITICAL * 25 + HIGH * 10 + MEDIUM * 5))
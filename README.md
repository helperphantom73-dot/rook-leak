# ♜ rook-leak

**Single-file, zero-dependency CLI & GitHub Action to catch leaked AI keys, `.env` exposures, and risky MCP configs.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](https://github.com/helperphantom73-dot/rook-leak/blob/main/LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-2ea44f?style=flat-square)](https://github.com/helperphantom73-dot/rook-leak/blob/main/rook-leak.mjs)
[![Rook Stack](https://img.shields.io/badge/Rook%20Stack-1%2F10-00b4d8?style=flat-square)](#%EF%B8%8F-the-rook-open-stack-110)

*Part of the **Rook Open Stack (`1/10`)** — built & verified via GitHub Actions from a Galaxy A05s.*

---

![rook-leak automated GitHub Actions verification demo](./demo.png)

---

### 🛡️ Sponsors & Custom Integrations
Reach developers building AI agents, MCP servers, and Web3 tooling directly in their workflow:
- **Gold Sponsor Slot (`0/2 Taken`):** `$199` *(TON / USDT-TON)* — Featured logo at the top of `README.md` + launch & update mentions on X.
- **Mini Sponsor Slot (`0/3 Taken`):** `$49` *(TON / USDT-TON)* — Featured link in the sponsor table + release notes.
- **Custom Security Setup / AI & Telegram Bots:** Starting at `$50` — DM [@helperphan20355](https://x.com/helperphan20355) on X or open an [Issue](https://github.com/helperphantom73-dot/rook-leak/issues).

---

## ⚡ Why `rook-leak`?
AI coding tools and agents regularly read `.env` files, LLM API tokens, MCP configs, and wallet keys. One accidental push can expose credentials in seconds.

- **2-File Architecture:** Just `rook-leak.mjs` + `.github/workflows/rook-shield.yml`. No `npm install`, no `node_modules`, no supply-chain bloat.
- **Screenshot-Safe Masking:** Redacts detected secrets (`sk-pro••••jL4m`) so terminal logs and CI summaries can be shared safely.
- **Built-in CI Verification:** Every push runs an isolated synthetic self-test in `/tmp/rook-test` before auditing the live repository.

---

## 🔍 What It Checks

| Category | Coverage |
| :--- | :--- |
| **LLM & Dev Keys** | OpenAI (`sk-proj-...`), Anthropic (`sk-ant-api03-...`), Gemini (`AIza...`), Groq (`gsk_...`), HuggingFace (`hf_...`), GitHub PATs, AWS Access Keys, Telegram Bot Tokens, PEM Private Key blocks |
| **Wallet Secrets** | EVM/crypto private key assignments & seed/mnemonic assignments (paired with sensitive variable names to reduce false positives on normal hashes) |
| **MCP Config Audit** | Safely parses `mcp.json`, `.cursor/mcp.json`, and `claude_desktop_config.json` to flag hardcoded secrets in `env`/args and catches malformed JSON |
| **`.env` Exposure** | Verifies whether `.env`, `.env.local`, or `.env.production` are explicitly covered in `.gitignore` |
| **Guarded Entropy** | Optional Shannon entropy scan on sensitive assignment lines while ignoring common placeholders (`example`, `dummy`, `xxxx`, UUIDs) |

### Transparent Score Formula

    score = max(0, 100 - (25 * CRITICAL + 10 * HIGH + 5 * MEDIUM))

When a scan passes with `100/100`, `rook-leak --md` generates a ready-to-copy `Checked with rook-leak` badge.

---

## 🚀 Quick Usage

### 1. Run Locally (Node.js >= 18)

    git clone --depth 1 https://github.com/helperphantom73-dot/rook-leak.git
    node rook-leak/rook-leak.mjs .

### 2. Useful Flags

    node rook-leak.mjs . --strict      # Exit with code 1 if any findings exist (for CI)
    node rook-leak.mjs . --json        # Machine-readable JSON output
    node rook-leak.mjs . --md          # GitHub-flavored Markdown report
    node rook-leak.mjs . --no-entropy  # Skip Shannon entropy heuristic
    node rook-leak.mjs --help          # Show CLI options

### 3. Inline Suppression
Add `rook-ignore` on any intentional dummy/test line to skip it:

    const example = "sk-proj-placeholder"; // rook-ignore

### 4. Drop-in GitHub Action (`.github/workflows/rook-shield.yml`)
Copy `rook-leak.mjs` and `.github/workflows/rook-shield.yml` into your repository. On every push or pull request, GitHub Actions writes a Markdown report to `$GITHUB_STEP_SUMMARY` and blocks exposed keys via `--strict`.

---

## ⚠️ Honest Limitations
`rook-leak` is a **static** pattern, entropy, and config scanner:
- It scans current files in the directory—it does **not** scan past `git log` commit history.
- It does **not** verify whether a detected token is active against remote APIs, inspect runtime memory, or audit cloud IAM policies.
- Static heuristics can still miss novel custom token formats or occasionally flag unusual high-entropy strings in sensitive variable names.

---

## 🗺️ The Rook Open Stack (`1/10`)
A collection of lean, zero-bloat tools for AI & On-chain builders:
- [x] **1/10 [`rook-leak`](https://github.com/helperphantom73-dot/rook-leak)** — Zero-dependency secret & MCP config scanner *(You are here)*
- [ ] **2/10 `rook-bench`** — Daily automated AI API & RPC latency/free-tier radar via GitHub Actions *(Next)*
- [ ] **3/10 `rook-wall`** — Runtime spend circuit-breaker for AI agents
- [ ] **4/10 `rook-tg`** — Open-source AI + TON/Crypto Telegram bot kit

---

## ☕ Support / Tip Creator
If `rook-leak` saved a key or improved your CI workflow:
- **TON Network ONLY (`GRAM / TON / USDT-TON`):**

    UQBVZgdOL10GT3msrt1dYe984myBB5G990x0q6EjNdLEj2FA

- **X (Twitter):** [@helperphan20355](https://x.com/helperphan20355)

MIT License — [`helperphantom73-dot`](https://github.com/helperphantom73-dot)

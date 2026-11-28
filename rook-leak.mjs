#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

const VERSION = '1.0.1';
const MAX_FILE_BYTES = 1024 * 1024; // 1 MB
const BADGE_MARKDOWN =
  '![Checked with rook-leak](https://img.shields.io/badge/Checked%20with-rook--leak-2ea44f?style=flat-square)';

const SEVERITY_PENALTY = Object.freeze({
  CRITICAL: 25,
  HIGH: 10,
  MEDIUM: 5,
});

const IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'venv',
  '.venv',
  '__pycache__',
  'coverage',
  '.turbo',
]);

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
  'Cargo.lock',
  'poetry.lock',
  'Pipfile.lock',
  'uv.lock',
  'composer.lock',
  'Gemfile.lock',
  'go.sum',
  'flake.lock',
  'Podfile.lock',
  'mix.lock',
  'packages.lock.json',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.tif', '.avif',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.ogg', '.flac', '.webm', '.mov', '.avi', '.mkv',
  '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar', '.zst',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.dat', '.wasm', '.o', '.a', '.obj', '.lib',
  '.class', '.jar', '.war', '.pyc', '.pyo', '.pyd',
  '.sqlite', '.sqlite3', '.db', '.mdb', '.parquet', '.arrow',
  '.safetensors', '.gguf', '.pt', '.pth', '.onnx', '.pkl', '.h5', '.pb',
  '.lockb',
]);

const ENV_TARGET_FILES = new Set(['.env', '.env.local', '.env.production']);
const MCP_CONFIG_NAMES = new Set(['mcp.json', 'claude_desktop_config.json']);

const PLACEHOLDER_MARKERS = [
  'your_',
  'example',
  'dummy',
  'placeholder',
  'xxxx',
  '0000',
  'test_',
  'changeme',
  'localhost',
];

const NON_BIP39_PLACEHOLDER_WORDS = new Set([
  'your',
  'here',
  'enter',
  'example',
  'placeholder',
  'dummy',
  'changeme',
  'mnemonic',
  'phrase',
  'twelve',
  'twenty',
  'goes',
  'insert',
  'replace',
  'sample',
  'words',
]);

const VALID_MNEMONIC_LENGTHS = new Set([12, 15, 18, 21, 24]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TEMPLATE_VALUE_RE =
  /^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|<[A-Za-z0-9_.:-]+>|%[A-Za-z0-9_.-]+%|\$[A-Za-z_][A-Za-z0-9_]*)$/;

// FIX: auth and pat must not match inside words like AUTHOR or PATH
const SENSITIVE_KEY_NAME_RE =
  /(?:api[-_]?key|secret|token|auth(?![A-Za-z])|password|passwd|credential|private|bearer|pat(?![A-Za-z]))/i;

const HIGH_SIGNAL_RULES = [
  {
    id: 'OPENAI_API_KEY',
    title: 'OpenAI API Key',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded OpenAI API key detected',
  },
  {
    id: 'OPENAI_LEGACY_KEY',
    title: 'OpenAI Legacy API Key',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9])(sk-[A-Za-z0-9]{16,}T3BlbkFJ[A-Za-z0-9]{16,})(?![A-Za-z0-9])/g,
    message: 'Hardcoded OpenAI legacy API key detected',
  },
  {
    id: 'ANTHROPIC_API_KEY',
    title: 'Anthropic API Key',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9])(sk-ant-(?:api\d{2}|admin\d{2}|oat\d{2})-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded Anthropic API key detected',
  },
  {
    id: 'GOOGLE_API_KEY',
    title: 'Google / Gemini API Key',
    severity: 'HIGH',
    regex: /(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{32,45})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded Google / Gemini API key detected',
  },
  {
    id: 'GROQ_API_KEY',
    title: 'Groq API Key',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9_-])(gsk_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded Groq API key detected',
  },
  {
    id: 'HUGGINGFACE_TOKEN',
    title: 'HuggingFace Access Token',
    severity: 'HIGH',
    regex: /(?<![A-Za-z0-9_-])(hf_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded HuggingFace token detected',
  },
  {
    id: 'GITHUB_PAT',
    title: 'GitHub Personal Access Token',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9_-])(ghp_[A-Za-z0-9]{30,})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded GitHub classic PAT detected',
  },
  {
    id: 'GITHUB_FINE_GRAINED_PAT',
    title: 'GitHub Fine-Grained PAT',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9_-])(github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_-])/g,
    validate: (val) => {
      const body = val.slice('github_pat_'.length);
      return /[0-9]/.test(body) && /[A-Za-z]/.test(body) && !isPlaceholder(val);
    },
    message: 'Hardcoded GitHub fine-grained PAT detected',
  },
  {
    id: 'TELEGRAM_BOT_TOKEN',
    title: 'Telegram Bot Token',
    severity: 'CRITICAL',
    regex: /(?<![0-9A-Za-z_-])(\d{8,12}:AA[A-Za-z0-9_-]{30,})(?![A-Za-z0-9_-])/g,
    message: 'Hardcoded Telegram bot token detected',
  },
  {
    id: 'AWS_ACCESS_KEY_ID',
    title: 'AWS Access Key ID',
    severity: 'CRITICAL',
    regex: /(?<![A-Za-z0-9])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9])/g,
    message: 'Hardcoded AWS access key ID detected',
  },
  {
    id: 'PEM_PRIVATE_KEY',
    title: 'PEM Private Key Header',
    severity: 'CRITICAL',
    regex: /(-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----)/g,
    skipDummyCheck: true,
    message: 'PEM private key block header detected',
  },
];

const CRYPTO_HEX_KEY_RE =
  /(?:^|[^A-Za-z0-9])([A-Za-z0-9_.-]*(?:private[-_]?key|wallet[-_]?key|signer[-_]?key))["'`]?\s*(?<![=!<>])(?:=(?!=)|:(?!:)|=>)\s*["'`]?((?:0x)?[0-9a-fA-F]{64})(?![0-9a-fA-F])/gi;

const CRYPTO_MNEMONIC_RE =
  /(?:^|[^A-Za-z0-9])([A-Za-z0-9_.-]*(?:mnemonic|seed[-_]?phrase))["'`]?\s*(?<![=!<>])(?:=(?!=)|:(?!:)|=>)\s*(?:(["'`])([a-z]{2,8}(?:\s+[a-z]{2,8}){11,23})\2|([a-z]{2,8}(?:\s+[a-z]{2,8}){11,23})(?=\s*(?:#.*)?$))/gi;

const BEARER_ENTROPY_RE =
  /\bBearer\s+([A-Za-z0-9._+/=-]{20,})(?![A-Za-z0-9._+/=-])/gi;

// FIX: Escaped the hyphen in the character class to prevent SyntaxError (Range out of order)
const ASSIGNMENT_ENTROPY_RE =
  /([A-Za-z0-9_.-]*(?:api[-_]?key|secret|token|auth|password|bearer)[A-Za-z0-9_.-]*)["'`]?\s*(?<![=!<>])(?:=(?!=)|:(?!:)|=>)\s*(?:"([^"\\\r\n]{20,})"|'([^'\\\r\n]{20,})'|`([^`$\\\r\n]{20,})`|(?![/])([A-Za-z0-9_+/=.~:\-]{20,})(?![A-Za-z0-9_+/=.~:\-(]))/gi;

function printHelp() {
  const text = `rook-leak v${VERSION} — Zero-dependency secret & MCP config scanner

Usage:
  node rook-leak.mjs [target] [options]

Options:
  --strict       Exit with code 1 if any findings are detected
  --json         Output machine-readable JSON report
  --md           Output Markdown report (ideal for CI summaries)
  --no-entropy   Disable guarded Shannon entropy detector
  --help, -h     Show this help message

Scoring:
  Starts at 100, floor 0:
    -25 per CRITICAL finding
    -10 per HIGH finding
     -5 per MEDIUM finding

Inline Suppression:
  Add "rook-ignore" anywhere on a line to suppress line-level checks.
`;
  process.stdout.write(text);
}

function parseArgs(argv) {
  const opts = {
    target: '.',
    strict: false,
    format: 'text',
    noEntropy: false,
  };
  let targetSet = false;
  let formatSet = false;
  let afterDoubleDash = false;

  for (const arg of argv) {
    if (!afterDoubleDash && arg === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && (arg === '--help' || arg === '-h')) {
      printHelp();
      process.exit(0);
    }
    if (!afterDoubleDash && arg === '--strict') {
      opts.strict = true;
      continue;
    }
    if (!afterDoubleDash && arg === '--no-entropy') {
      opts.noEntropy = true;
      continue;
    }
    if (!afterDoubleDash && arg === '--json') {
      if (formatSet && opts.format !== 'json') {
        throw new Error('Cannot combine --json and --md flags.');
      }
      opts.format = 'json';
      formatSet = true;
      continue;
    }
    if (!afterDoubleDash && arg === '--md') {
      if (formatSet && opts.format !== 'md') {
        throw new Error('Cannot combine --json and --md flags.');
      }
      opts.format = 'md';
      formatSet = true;
      continue;
    }
    if (!afterDoubleDash && arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}. Run with --help for usage.`);
    }
    if (targetSet) {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
    opts.target = arg;
    targetSet = true;
  }

  return opts;
}

function toPosixRel(rootDir, fullPath, isSingleFileTarget) {
  if (isSingleFileTarget) return path.basename(fullPath);
  const rel = path.relative(rootDir, fullPath);
  return rel ? rel.split(path.sep).join('/') : path.basename(fullPath);
}

function maskSecret(value) {
  const s = String(value ?? '');
  if (s.length <= 6) return '••••';
  if (s.length <= 10) return `${s.slice(0, 2)}••••${s.slice(-2)}`;
  if (s.length <= 14) return `${s.slice(0, 4)}••••${s.slice(-3)}`;
  return `${s.slice(0, 6)}••••${s.slice(-4)}`;
}

function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/[\r\n]+/g, ' ');
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function hasDummyPattern(secret) {
  const lower = secret.toLowerCase();
  if (
    lower.includes('xxxx') ||
    lower.includes('0000') ||
    lower.includes('your_') ||
    lower.includes('placeholder')
  ) {
    return true;
  }
  if (/^(.)\1{5,}$/.test(secret)) return true;
  const body = secret.includes('-')
    ? secret.slice(secret.lastIndexOf('-') + 1)
    : secret.includes('_')
      ? secret.slice(secret.indexOf('_') + 1)
      : secret;
  if (body.length >= 12 && new Set(body.toLowerCase()).size < 5) {
    return true;
  }
  return false;
}

function isPlaceholder(value) {
  const v = String(value ?? '').trim();
  if (!v) return true;
  if (UUID_RE.test(v)) return true;
  if (TEMPLATE_VALUE_RE.test(v)) return true;
  if (/\$\{[^}]+\}|\{\{[^}]+\}\}/.test(v)) return true;
  const lower = v.toLowerCase();
  for (const marker of PLACEHOLDER_MARKERS) {
    if (lower.includes(marker)) return true;
  }
  if (/^(.)\1{5,}$/.test(v)) return true;
  return false;
}

function isNonSecretLiteral(value) {
  const v = value.trim();
  if (!v) return true;
  if (isPlaceholder(v)) return true;
  // Multi-word prose messages
  if (/(\S+\s+){2,}/.test(v)) return true;
  // Variable/property reference chains like process.env.API_KEY or os.environ
  if (/^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/.test(v)) return true;
  // Plain URLs without embedded credentials
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v) && !/^[a-z][a-z0-9+.-]*:\/\/[^/@\s]+:[^/@\s]+@/i.test(v)) {
    return true;
  }
  // FIX: File paths (including Windows drive-letter paths)
  if (/^(?:\.\.?[\\/]|\/[A-Za-z0-9_.-]+\/|[A-Za-z]:[\\/])/.test(v)) return true;
  // Pure ALL_CAPS constant names without digits
  if (/^[A-Z][A-Z0-9_]{19,}$/.test(v) && !/\d/.test(v)) return true;
  return false;
}

function compileGitignoreRule(rawLine, baseRelDir) {
  const line = rawLine.replace(/\r$/, '').trim();
  if (!line || line.startsWith('#')) return null;

  let negated = false;
  let pattern = line;
  if (pattern.startsWith('!')) {
    negated = true;
    pattern = pattern.slice(1);
  }
  if (!pattern || pattern.endsWith('/')) return null;

  const anchored = pattern.startsWith('/') || pattern.slice(0, -1).includes('/');
  if (pattern.startsWith('/')) {
    pattern = pattern.slice(1);
  }

  let regexStr = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 2;
        } else {
          regexStr += '.*';
          i += 1;
        }
      } else {
        regexStr += '[^/]*';
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }

  const prefix = baseRelDir ? `${escapeRegex(baseRelDir)}/` : '';
  const regex = anchored
    ? new RegExp(`^${prefix}${regexStr}$`)
    : new RegExp(`^${prefix}(?:.*/)?${regexStr}$`);

  return { negated, regex };
}

async function loadGitignoreRulesForDir(dirPath, rootDir, cache) {
  if (cache.has(dirPath)) return cache.get(dirPath);
  const gitignorePath = path.join(dirPath, '.gitignore');
  const baseRel = path.relative(rootDir, dirPath).split(path.sep).join('/');
  const rules = [];
  try {
    const content = await fs.readFile(gitignorePath, 'utf8');
    for (const line of content.split(/\r?\n/)) {
      const compiled = compileGitignoreRule(line, baseRel);
      if (compiled) rules.push(compiled);
    }
  } catch {
    // Missing or unreadable .gitignore is handled by returning empty rules
  }
  cache.set(dirPath, rules);
  return rules;
}

async function isFileCoveredByGitignore(filePath, rootDir, relPosixPath, cache) {
  const dirChain = [];
  let cursor = path.dirname(filePath);
  const resolvedRoot = path.resolve(rootDir);

  while (true) {
    dirChain.push(cursor);
    if (path.resolve(cursor) === resolvedRoot) break;
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  dirChain.reverse();

  let ignored = false;
  for (const dir of dirChain) {
    const rules = await loadGitignoreRulesForDir(dir, resolvedRoot, cache);
    for (const rule of rules) {
      if (rule.regex.test(relPosixPath)) {
        ignored = !rule.negated;
      }
    }
  }
  return ignored;
}

async function collectFiles(targetPath) {
  const stats = {
    filesScanned: 0,
    filesSkipped: 0,
  };
  let rootLstat;
  try {
    rootLstat = await fs.lstat(targetPath);
  } catch (err) {
    throw new Error(`Cannot access target "${targetPath}": ${err.message}`);
  }

  if (rootLstat.isSymbolicLink()) {
    stats.filesSkipped++;
    return { files: [], isSingleFile: false, rootDir: path.dirname(targetPath), stats };
  }

  if (rootLstat.isFile()) {
    return {
      files: [targetPath],
      isSingleFile: true,
      rootDir: path.dirname(targetPath),
      stats,
    };
  }

  if (!rootLstat.isDirectory()) {
    throw new Error(`Target "${targetPath}" is neither a file nor a directory.`);
  }

  const files = [];
  const stack = [targetPath];

  while (stack.length > 0) {
    const currentDir = stack.pop();
    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      stats.filesSkipped++;
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    const subDirs = [];

    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        stats.filesSkipped++;
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORE_DIRS.has(entry.name)) {
          subDirs.push(fullPath);
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (LOCKFILE_NAMES.has(entry.name) || BINARY_EXTENSIONS.has(ext)) {
          stats.filesSkipped++;
          continue;
        }
        files.push(fullPath);
      }
    }

    // Push in reverse so stack pop preserves alphabetical traversal order
    for (let i = subDirs.length - 1; i >= 0; i--) {
      stack.push(subDirs[i]);
    }
  }

  return { files, isSingleFile: false, rootDir: targetPath, stats };
}

function findLineNumberForSecret(lines, secret) {
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(secret)) {
      return i + 1;
    }
  }
  return 1;
}

function scanTextLines(lines, relPosixPath, options) {
  const findings = [];
  const highSignalSecretsInFile = new Set();

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (line.includes('rook-ignore')) continue;

    const lineNum = idx + 1;
    const lineSecrets = new Set();

    // 1. High-signal secret prefix & header detectors
    for (const rule of HIGH_SIGNAL_RULES) {
      for (const match of line.matchAll(rule.regex)) {
        const secret = match[1] || match[0];
        if (!rule.skipDummyCheck && hasDummyPattern(secret)) continue;
        if (rule.validate && !rule.validate(secret, line)) continue;
        if (lineSecrets.has(`${rule.id}:${secret}`)) continue;

        lineSecrets.add(`${rule.id}:${secret}`);
        lineSecrets.add(secret);
        highSignalSecretsInFile.add(secret);

        findings.push({
          rule: rule.id,
          title: rule.title,
          severity: rule.severity,
          penalty: SEVERITY_PENALTY[rule.severity],
          file: relPosixPath,
          line: lineNum,
          masked: maskSecret(secret),
          message: rule.message,
        });
      }
    }

    // 2. Context-scoped EVM / Crypto Hex Private Keys
    for (const match of line.matchAll(CRYPTO_HEX_KEY_RE)) {
      const hex = match[2];
      const stripped = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
      if (isPlaceholder(stripped)) continue;
      if (new Set(stripped.toLowerCase()).size < 6) continue;
      if (lineSecrets.has(hex)) continue;

      lineSecrets.add(hex);
      highSignalSecretsInFile.add(hex);
      findings.push({
        rule: 'CRYPTO_PRIVATE_KEY',
        title: 'Crypto / EVM Private Key',
        severity: 'CRITICAL',
        penalty: SEVERITY_PENALTY.CRITICAL,
        file: relPosixPath,
        line: lineNum,
        masked: maskSecret(hex),
        message: `Hardcoded private key assigned to "${match[1]}"`,
      });
    }

    // 3. Context-scoped BIP-39 Mnemonic / Seed Phrase
    for (const match of line.matchAll(CRYPTO_MNEMONIC_RE)) {
      const phrase = (match[3] || match[4] || '').trim();
      const words = phrase.split(/\s+/);
      if (!VALID_MNEMONIC_LENGTHS.has(words.length)) continue;
      if (new Set(words).size < 8) continue;
      if (words.some((w) => NON_BIP39_PLACEHOLDER_WORDS.has(w))) continue;
      if (isPlaceholder(phrase)) continue;
      if (lineSecrets.has(phrase)) continue;

      lineSecrets.add(phrase);
      highSignalSecretsInFile.add(phrase);
      findings.push({
        rule: 'CRYPTO_MNEMONIC',
        title: 'Crypto Seed Phrase / Mnemonic',
        severity: 'CRITICAL',
        penalty: SEVERITY_PENALTY.CRITICAL,
        file: relPosixPath,
        line: lineNum,
        masked: maskSecret(phrase),
        message: `Potential ${words.length}-word seed phrase assigned to "${match[1]}"`,
      });
    }

    // 4. Guarded Shannon Entropy Check
    if (!options.noEntropy) {
      const entropyCandidates = [];

      for (const match of line.matchAll(BEARER_ENTROPY_RE)) {
        entropyCandidates.push({ key: 'Bearer', value: match[1] });
      }

      for (const match of line.matchAll(ASSIGNMENT_ENTROPY_RE)) {
        let rawVal = match[2] || match[3] || match[4] || match[5] || '';
        rawVal = rawVal.replace(/^(?:Bearer|Basic)\s+/i, '').trim();
        if (rawVal) {
          entropyCandidates.push({ key: match[1], value: rawVal });
        }
      }

      for (const candidate of entropyCandidates) {
        const val = candidate.value;
        if (val.length < 20) continue;
        if (isNonSecretLiteral(val)) continue;
        if ([...lineSecrets].some((s) => s === val || val.includes(s) || s.includes(val))) {
          continue;
        }

        const entropy = shannonEntropy(val);
        if (entropy > 4.2) {
          lineSecrets.add(val);
          findings.push({
            rule: 'HIGH_ENTROPY_SECRET',
            title: 'High-Entropy Secret Candidate',
            severity: 'MEDIUM',
            penalty: SEVERITY_PENALTY.MEDIUM,
            file: relPosixPath,
            line: lineNum,
            masked: maskSecret(val),
            message: `High-entropy string (${entropy.toFixed(2)} bits/char) assigned near "${candidate.key}"`,
            _rawValue: val,
          });
        }
      }
    }
  }

  return { findings, highSignalSecretsInFile };
}

function isPlainObject(val) {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

function stripAuthScheme(val) {
  return val.replace(/^(?:Bearer|Basic|Token)\s+/i, '').trim();
}

function isIgnorableMcpValue(val) {
  const v = val.trim();
  if (!v) return true;
  if (/^(?:true|false|null|undefined|\d+)$/i.test(v)) return true;
  return isNonSecretLiteral(v);
}

function inspectMcpConfig(text, lines, relPosixPath, lineResult) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return [
      {
        rule: 'MCP_MALFORMED_JSON',
        title: 'Malformed MCP Config',
        severity: 'MEDIUM',
        penalty: SEVERITY_PENALTY.MEDIUM,
        file: relPosixPath,
        line: 1,
        masked: path.basename(relPosixPath),
        message: `Malformed JSON prevented MCP inspection (${err.message})`,
      },
    ];
  }

  if (!isPlainObject(parsed)) return [];

  const serverEntries = [];
  if (isPlainObject(parsed.mcpServers)) {
    for (const [name, cfg] of Object.entries(parsed.mcpServers)) {
      if (isPlainObject(cfg)) serverEntries.push([name, cfg]);
    }
  }
  if (isPlainObject(parsed.servers)) {
    for (const [name, cfg] of Object.entries(parsed.servers)) {
      if (isPlainObject(cfg)) serverEntries.push([name, cfg]);
    }
  }
  if (isPlainObject(parsed.env) || Array.isArray(parsed.args) || isPlainObject(parsed.headers)) {
    serverEntries.push(['(root)', parsed]);
  }

  const mcpFindings = [];
  const reportedValues = new Set();

  const recordMcpSecret = (rawVal, contextLabel) => {
    const val = rawVal.trim();
    if (!val || reportedValues.has(val)) return;
    if (
      [...lineResult.highSignalSecretsInFile].some(
        (s) => s === val || val.includes(s) || s.includes(val),
      )
    ) {
      return;
    }

    const lineNum = findLineNumberForSecret(lines, val);
    if (lines[lineNum - 1]?.includes('rook-ignore')) return;

    // Upgrade any generic MEDIUM entropy hit for the exact same value to HIGH MCP finding
    for (let i = lineResult.findings.length - 1; i >= 0; i--) {
      const f = lineResult.findings[i];
      if (f.rule === 'HIGH_ENTROPY_SECRET' && f._rawValue === val) {
        lineResult.findings.splice(i, 1);
      }
    }

    reportedValues.add(val);
    mcpFindings.push({
      rule: 'MCP_HARDCODED_SECRET',
      title: 'Hardcoded Secret in MCP Config',
      severity: 'HIGH',
      penalty: SEVERITY_PENALTY.HIGH,
      file: relPosixPath,
      line: lineNum,
      masked: maskSecret(val),
      message: `Hardcoded credential found in ${contextLabel}`,
    });
  };

  for (const [serverName, cfg] of serverEntries) {
    // 1. Inspect env object
    if (isPlainObject(cfg.env)) {
      for (const [envKey, envVal] of Object.entries(cfg.env)) {
        if (typeof envVal !== 'string') continue;
        const cleaned = stripAuthScheme(envVal);
        if (isIgnorableMcpValue(cleaned)) continue;

        if (SENSITIVE_KEY_NAME_RE.test(envKey) && cleaned.length >= 8) {
          recordMcpSecret(cleaned, `MCP server "${serverName}" env.${envKey}`);
        } else if (cleaned.length >= 20 && shannonEntropy(cleaned) > 4.2) {
          recordMcpSecret(cleaned, `MCP server "${serverName}" env.${envKey}`);
        }
      }
    }

    // 2. Inspect command args
    if (Array.isArray(cfg.args)) {
      for (let i = 0; i < cfg.args.length; i++) {
        const arg = cfg.args[i];
        if (typeof arg !== 'string') continue;

        const flagEq = arg.match(/^--?([A-Za-z0-9_.-]+)=(.+)$/);
        if (flagEq && SENSITIVE_KEY_NAME_RE.test(flagEq[1])) {
          const val = stripAuthScheme(flagEq[2]);
          if (!isIgnorableMcpValue(val) && val.length >= 8) {
            recordMcpSecret(val, `MCP server "${serverName}" args (--${flagEq[1]})`);
          }
          continue;
        }

        const flagOnly = arg.match(/^--?([A-Za-z0-9_.-]+)$/);
        if (flagOnly && SENSITIVE_KEY_NAME_RE.test(flagOnly[1]) && typeof cfg.args[i + 1] === 'string') {
          const nextArg = cfg.args[i + 1];
          if (!nextArg.startsWith('-')) {
            const val = stripAuthScheme(nextArg);
            if (!isIgnorableMcpValue(val) && val.length >= 8) {
              recordMcpSecret(val, `MCP server "${serverName}" args (--${flagOnly[1]})`);
            }
          }
        }

        const bearerMatch = arg.match(/\bBearer\s+([A-Za-z0-9._+/=-]{8,})/i);
        if (bearerMatch && !isIgnorableMcpValue(bearerMatch[1])) {
          recordMcpSecret(bearerMatch[1], `MCP server "${serverName}" args (Bearer header)`);
        }
      }
    }

    // 3. Inspect HTTP headers (for remote MCP servers)
    if (isPlainObject(cfg.headers)) {
      for (const [headerKey, headerVal] of Object.entries(cfg.headers)) {
        if (typeof headerVal !== 'string') continue;
        if (!SENSITIVE_KEY_NAME_RE.test(headerKey)) continue;
        const cleaned = stripAuthScheme(headerVal);
        if (!isIgnorableMcpValue(cleaned) && cleaned.length >= 8) {
          recordMcpSecret(cleaned, `MCP server "${serverName}" headers.${headerKey}`);
        }
      }
    }

    // 4. Inspect server URL for embedded user:pass@ credentials
    if (typeof cfg.url === 'string') {
      const credMatch = cfg.url.match(/^[a-z][a-z0-9+.-]*:\/\/([^/@\s]+:[^/@\s]+)@/i);
      if (credMatch && !isPlaceholder(credMatch[1])) {
        recordMcpSecret(credMatch[1], `MCP server "${serverName}" url credentials`);
      }
    }
  }

  return mcpFindings;
}

function sanitizeFinding(finding) {
  const { _rawValue, ...clean } = finding;
  return clean;
}

function computeScore(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, total: findings.length };
  for (const f of findings) {
    if (f.severity === 'CRITICAL') counts.CRITICAL++;
    else if (f.severity === 'HIGH') counts.HIGH++;
    else if (f.severity === 'MEDIUM') counts.MEDIUM++;
  }
  const rawPenalty =
    counts.CRITICAL * SEVERITY_PENALTY.CRITICAL +
    counts.HIGH * SEVERITY_PENALTY.HIGH +
    counts.MEDIUM * SEVERITY_PENALTY.MEDIUM;
  const score = Math.max(0, 100 - rawPenalty);
  const formula =
    `max(0, 100 - (${counts.CRITICAL}*25 CRITICAL + ${counts.HIGH}*10 HIGH + ${counts.MEDIUM}*5 MEDIUM)) = ${score}`;
  return { score, counts, formula };
}

function formatTextReport(result) {
  const lines = [];
  lines.push(`rook-leak v${result.version} — Secret & MCP Config Scanner`);
  lines.push(
    `Target: ${result.target} | Files scanned: ${result.stats.filesScanned} | Skipped: ${result.stats.filesSkipped} | Time: ${result.stats.durationMs}ms`,
  );
  lines.push('');

  if (result.findings.length === 0) {
    lines.push('No secrets, unignored .env files, or risky MCP config entries found.');
  } else {
    for (const f of result.findings) {
      lines.push(`[${f.severity}] ${f.title} — ${f.file}:${f.line} — ${f.masked} (${f.message})`);
    }
  }

  lines.push('');
  lines.push(`Score: ${result.score}/100`);
  lines.push(`Formula: ${result.formula}`);

  if (result.score === 100) {
    lines.push('');
    lines.push('Badge (copy-ready Markdown):');
    lines.push(result.badge);
  }

  return `${lines.join('\n')}\n`;
}

function formatMarkdownReport(result) {
  const lines = [];
  lines.push('## rook-leak Scan Report');
  lines.push('');
  lines.push(
    `- **Target:** \`${escapeMarkdownCell(result.target)}\``,
  );
  lines.push(
    `- **Scanned:** ${result.stats.filesScanned} files (${result.stats.filesSkipped} skipped) in ${result.stats.durationMs}ms`,
  );
  lines.push(`- **Score:** **${result.score}/100**`);
  lines.push(`- **Formula:** \`${result.formula}\``);
  lines.push('');

  if (result.findings.length === 0) {
    lines.push('No secrets, unignored `.env` files, or risky MCP config entries detected.');
    if (result.score === 100) {
      lines.push('');
      lines.push(result.badge);
      lines.push('');
      lines.push('```markdown');
      lines.push(result.badge);
      lines.push('```');
    }
  } else {
    lines.push('| Severity | Rule | Location | Masked | Detail |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of result.findings) {
      lines.push(
        `| ${f.severity} | ${escapeMarkdownCell(f.title)} | \`${escapeMarkdownCell(f.file)}:${f.line}\` | \`${escapeMarkdownCell(f.masked)}\` | ${escapeMarkdownCell(f.message)} |`,
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

async function run() {
  const startTime = process.hrtime.bigint();
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }

  const resolvedTarget = path.resolve(options.target);
  let collected;
  try {
    collected = await collectFiles(resolvedTarget);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }

  const { files, isSingleFile, rootDir, stats } = collected;
  const gitignoreCache = new Map();
  const findings = [];

  for (const filePath of files) {
    let fileStat;
    try {
      fileStat = await fs.stat(filePath);
    } catch {
      stats.filesSkipped++;
      continue;
    }

    if (fileStat.size > MAX_FILE_BYTES) {
      stats.filesSkipped++;
      continue;
    }

    let buf;
    try {
      buf = await fs.readFile(filePath);
    } catch {
      stats.filesSkipped++;
      continue;
    }

    // Skip files containing NUL bytes in prefix (binary heuristic)
    if (buf.subarray(0, 8192).includes(0)) {
      stats.filesSkipped++;
      continue;
    }

    stats.filesScanned++;
    const relPosixPath = toPosixRel(rootDir, filePath, isSingleFile);
    const baseName = path.basename(filePath);
    const text = buf.toString('utf8');
    const lines = text.split(/\r?\n/);

    // 1. Check .env / .env.local / .env.production .gitignore coverage
    if (ENV_TARGET_FILES.has(baseName)) {
      const covered = await isFileCoveredByGitignore(
        filePath,
        rootDir,
        relPosixPath,
        gitignoreCache,
      );
      if (!covered) {
        findings.push({
          rule: 'UNIGNORED_ENV_FILE',
          title: 'Unignored .env File',
          severity: 'HIGH',
          penalty: SEVERITY_PENALTY.HIGH,
          file: relPosixPath,
          line: 1,
          masked: baseName,
          message: `${baseName} is not explicitly covered by .gitignore`,
        });
      }
    }

    // 2. Line-by-line secret & crypto detection
    const lineResult = scanTextLines(lines, relPosixPath, options);

    // 3. MCP config inspection
    let mcpFindings = [];
    if (MCP_CONFIG_NAMES.has(baseName)) {
      mcpFindings = inspectMcpConfig(text, lines, relPosixPath, lineResult);
    }

    for (const f of lineResult.findings) {
      findings.push(sanitizeFinding(f));
    }
    for (const f of mcpFindings) {
      findings.push(sanitizeFinding(f));
    }
  }

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
  findings.sort((a, b) => {
    const sevDiff = severityOrder[a.severity] - severityOrder[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  const durationMs = Number((process.hrtime.bigint() - startTime) / 1_000_000n);
  const { score, counts, formula } = computeScore(findings);

  const report = {
    tool: 'rook-leak',
    version: VERSION,
    target: options.target,
    score,
    formula,
    counts,
    stats: {
      filesScanned: stats.filesScanned,
      filesSkipped: stats.filesSkipped,
      entropyEnabled: !options.noEntropy,
      durationMs,
    },
    badge: score === 100 ? BADGE_MARKDOWN : null,
    findings,
  };

  if (options.format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (options.format === 'md') {
    process.stdout.write(formatMarkdownReport(report));
  } else {
    process.stdout.write(formatTextReport(report));
  }

  if (options.strict && findings.length > 0) {
    process.exit(1);
  }
}

run().catch((err) => {
  process.stderr.write(`Fatal error: ${err?.message || String(err)}\n`);
  process.exit(2);
});

#!/usr/bin/env node

// src/constants.ts
import os from "node:os";
import path from "node:path";
var HELPER_VERSION = "0.1.0";
var DEFAULT_VAULT_PORT = 4112;
var REQUIRED_SUBDIRS = [
  "skills",
  "workflows",
  "services",
  "dashboard",
  ".vault"
];
var REQUIRED_GITIGNORE_RULES = [
  ".vault/",
  ".env",
  ".env.*"
];
function expandHomeDir(inputPath) {
  if (inputPath === "~") {
    return os.homedir();
  }
  if (inputPath.startsWith("~/")) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return path.resolve(inputPath);
}
function resolveOwnSetupDir(customDir) {
  if (customDir && customDir.trim().length > 0) {
    return expandHomeDir(customDir.trim());
  }
  const envHome = process.env.OWNSETUP_HOME;
  if (envHome && envHome.trim().length > 0) {
    return expandHomeDir(envHome.trim());
  }
  return path.join(os.homedir(), "ownsetup");
}
var KEY_HINTS = {
  DATAFORSEO_LOGIN: {
    label: "DataForSEO Login Email",
    description: "Account email used for DataForSEO API Basic Auth.",
    signupUrl: "https://app.dataforseo.com/register",
    isSecret: false
  },
  DATAFORSEO_PASSWORD: {
    label: "DataForSEO API Password",
    description: "API password from DataForSEO API Access dashboard.",
    signupUrl: "https://app.dataforseo.com/api-access",
    isSecret: true
  },
  FIRECRAWL_API_KEY: {
    label: "Firecrawl API Key",
    description: "Bearer token for managed Firecrawl scraping & crawling.",
    signupUrl: "https://www.firecrawl.dev/app/api-keys",
    isSecret: true
  },
  APIFY_API_TOKEN: {
    label: "Apify API Token",
    description: "Personal API token from Apify Console \u2192 Integrations.",
    signupUrl: "https://console.apify.com/account/integrations",
    isSecret: true
  },
  GSC_SITE_URL: {
    label: "Google Search Console Site URL",
    description: "Verified property (e.g., sc-domain:example.com).",
    signupUrl: "https://search.google.com/search-console",
    isSecret: false
  },
  GSC_CREDENTIALS_PATH: {
    label: "GSC Credentials JSON Path",
    description: "Path inside ~/ownsetup/.vault/ to your Google OAuth/Service Account JSON.",
    signupUrl: "https://console.cloud.google.com/apis/credentials",
    isSecret: false
  },
  SLACK_WEBHOOK_URL: {
    label: "Slack Incoming Webhook URL",
    description: "Webhook URL for alerts and shadow-mode approval cards.",
    signupUrl: "https://api.slack.com/apps",
    isSecret: true
  },
  TELEGRAM_BOT_TOKEN: {
    label: "Telegram Bot Token",
    description: "Bot token issued by @BotFather.",
    signupUrl: "https://t.me/BotFather",
    isSecret: true
  },
  TELEGRAM_CHAT_ID: {
    label: "Telegram Chat ID",
    description: "Numeric chat ID receiving your private digests & approval prompts.",
    isSecret: false
  },
  OPENAI_API_KEY: {
    label: "OpenAI API Key",
    description: "Optional BYOK OpenAI API key for standalone scheduled workflows.",
    signupUrl: "https://platform.openai.com/api-keys",
    isSecret: true
  },
  ANTHROPIC_API_KEY: {
    label: "Anthropic API Key",
    description: "Optional BYOK Anthropic API key for standalone scheduled workflows.",
    signupUrl: "https://console.anthropic.com/settings/keys",
    isSecret: true
  },
  GEMINI_API_KEY: {
    label: "Google Gemini API Key",
    description: "Optional BYOK Gemini API key for standalone scheduled workflows.",
    signupUrl: "https://aistudio.google.com/apikey",
    isSecret: true
  },
  OWNSETUP_VPS_HOST: {
    label: "VPS SSH Host",
    description: "SSH host or Tailscale IP (e.g., ubuntu@100.x.y.z).",
    isSecret: false
  }
};

// src/doctor.ts
import fs3 from "node:fs";
import path4 from "node:path";

// src/vault.ts
import crypto from "node:crypto";
import fs2 from "node:fs";
import http from "node:http";
import path3 from "node:path";

// src/init.ts
import fs from "node:fs";
import path2 from "node:path";

// src/templates.ts
var DASHBOARD_SERVER_TEMPLATE = `#!/usr/bin/env node
/**
 * OwnSetup Starter Local Dashboard (zero external dependencies)
 * Binds strictly to 127.0.0.1:\${OWNSETUP_DASHBOARD_PORT:-4111} \u2014 NEVER 0.0.0.0.
 * Reads ~/ownsetup/stack.json, ~/ownsetup/preferences.yaml, and ~/ownsetup/workflows/.
 * Never reads or renders secrets from ~/ownsetup/.vault/.env.
 */
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OWNSETUP_HOME = process.env.OWNSETUP_HOME
  ? path.resolve(process.env.OWNSETUP_HOME)
  : path.resolve(__dirname, '..');

function resolvePort() {
  const raw = process.env.OWNSETUP_DASHBOARD_PORT;
  if (raw === undefined || raw === '') return 4111;
  if (!/^\\d+$/.test(raw.trim())) return 4111;
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) return 4111;
  return parsed;
}

const HOST = '127.0.0.1';
const PORT = resolvePort();

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function readJsonSafe(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function readSimpleYaml(filePath) {
  const result = {};
  let raw = '';
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return result;
  }
  for (const line of raw.split(/\\r?\\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) continue;
    const key = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();
    result[key] = val;
  }
  return result;
}

function listWorkflowScripts(homeDir) {
  const wfDir = path.join(homeDir, 'workflows');
  if (!fs.existsSync(wfDir)) return [];
  const entries = [];
  for (const entry of fs.readdirSync(wfDir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === '_lib' || entry.name === 'checkpoints') {
      continue;
    }
    if (entry.isFile() && /\\.(mjs|js|ts|py|sh)$/i.test(entry.name)) {
      const fullPath = path.join(wfDir, entry.name);
      const stat = fs.statSync(fullPath);
      entries.push({
        name: entry.name,
        updatedAt: stat.mtime.toISOString(),
      });
    }
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  return entries;
}

function listRecentCheckpoints(homeDir) {
  const cpDir = path.join(homeDir, 'workflows', 'checkpoints');
  if (!fs.existsSync(cpDir)) return [];
  const rows = [];
  for (const entry of fs.readdirSync(cpDir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const fullPath = path.join(cpDir, entry.name);
    const stat = fs.statSync(fullPath);
    const parsed = readJsonSafe(fullPath);
    rows.push({
      name: entry.name.slice(0, -'.json'.length),
      status:
        parsed && typeof parsed === 'object' && typeof parsed.status === 'string'
          ? parsed.status
          : parsed
            ? 'ok'
            : 'unreadable',
      updatedAt:
        parsed && typeof parsed === 'object' && typeof parsed.updatedAt === 'string'
          ? parsed.updatedAt
          : stat.mtime.toISOString(),
      summary:
        parsed && typeof parsed === 'object' && typeof parsed.summary === 'string'
          ? parsed.summary
          : '',
    });
  }
  rows.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  return rows.slice(0, 20);
}

function collectStatus() {
  const stack = readJsonSafe(path.join(OWNSETUP_HOME, 'stack.json')) ?? {};
  const preferences = readSimpleYaml(path.join(OWNSETUP_HOME, 'preferences.yaml'));
  const workflows = listWorkflowScripts(OWNSETUP_HOME);
  const checkpoints = listRecentCheckpoints(OWNSETUP_HOME);

  return {
    ok: true,
    home: OWNSETUP_HOME,
    generatedAt: new Date().toISOString(),
    stack: {
      compute: typeof stack.compute === 'string' ? stack.compute : 'local-device',
      outcomes: Array.isArray(stack.outcomes) ? stack.outcomes : [],
      oss: Array.isArray(stack.components?.oss) ? stack.components.oss : [],
      apis: Array.isArray(stack.components?.apis) ? stack.components.apis : [],
      harnesses: Array.isArray(stack.harnesses) ? stack.harnesses : [],
      updatedAt: typeof stack.updatedAt === 'string' ? stack.updatedAt : null,
    },
    preferences,
    workflows,
    checkpoints,
    doctorHint: '"$HOME/ownsetup/bin/ownsetup-helper" doctor',
  };
}

function renderBadges(items, emptyText) {
  if (!items || items.length === 0) {
    return \`<span class="muted">\${escapeHtml(emptyText)}</span>\`;
  }
  return items
    .map((item) => \`<span class="badge">\${escapeHtml(item)}</span>\`)
    .join(' ');
}

function renderDashboardHtml(data) {
  const prefEntries = Object.entries(data.preferences);
  const prefRows =
    prefEntries.length === 0
      ? '<p class="muted">No preferences found in preferences.yaml</p>'
      : \`<table><tbody>\${prefEntries
          .map(
            ([k, v]) =>
              \`<tr><th>\${escapeHtml(k)}</th><td><code>\${escapeHtml(v)}</code></td></tr>\`
          )
          .join('')}</tbody></table>\`;

  const workflowRows =
    data.workflows.length === 0
      ? '<p class="muted">No workflow scripts in workflows/ yet.</p>'
      : \`<ul>\${data.workflows
          .map(
            (wf) =>
              \`<li><code>\${escapeHtml(wf.name)}</code> <span class="muted">(\${escapeHtml(wf.updatedAt)})</span></li>\`
          )
          .join('')}</ul>\`;

  const checkpointRows =
    data.checkpoints.length === 0
      ? '<p class="muted">No checkpoints recorded under workflows/checkpoints/ yet.</p>'
      : \`<table><thead><tr><th>Workflow</th><th>Status</th><th>Updated</th><th>Summary</th></tr></thead><tbody>\${data.checkpoints
          .map(
            (cp) =>
              \`<tr><td><code>\${escapeHtml(cp.name)}</code></td><td><span class="badge">\${escapeHtml(cp.status)}</span></td><td>\${escapeHtml(cp.updatedAt)}</td><td>\${escapeHtml(cp.summary)}</td></tr>\`
          )
          .join('')}</tbody></table>\`;

  return \`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OwnSetup Local Dashboard</title>
  <style>
    :root { color-scheme: dark light; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; }
    body { margin: 0; padding: 24px; background: #0b0f17; color: #e5e7eb; line-height: 1.5; }
    main { max-width: 960px; margin: 0 auto; display: grid; gap: 16px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px; border-bottom: 1px solid #1f2937; padding-bottom: 12px; }
    h1 { margin: 0; font-size: 1.35rem; }
    h2 { margin: 0 0 10px; font-size: 1rem; color: #93c5fd; }
    section { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #1e293b; border: 1px solid #334155; font-size: 0.82rem; margin: 2px 4px 2px 0; }
    .muted { color: #9ca3af; font-size: 0.9rem; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }
    pre { background: #030712; border: 1px solid #1f2937; border-radius: 8px; padding: 10px 12px; overflow-x: auto; margin: 8px 0 0; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #1f2937; }
    th { color: #9ca3af; font-weight: 500; }
    ul { margin: 0; padding-left: 18px; }
  </style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>OwnSetup Local Dashboard</h1>
        <div class="muted">Home: <code>\${escapeHtml(data.home)}</code></div>
      </div>
      <div class="badge">127.0.0.1 &middot; compute: \${escapeHtml(data.stack.compute)}</div>
    </header>

    <div class="grid">
      <section>
        <h2>Installed Stack &amp; Bundles</h2>
        <p><strong>Outcomes:</strong> \${renderBadges(data.stack.outcomes, 'None configured yet')}</p>
        <p><strong>OSS Primitives:</strong> \${renderBadges(data.stack.oss, 'None')}</p>
        <p><strong>BYOK APIs:</strong> \${renderBadges(data.stack.apis, 'None ($0 OSS-only)')}</p>
        <p><strong>Harnesses:</strong> \${renderBadges(data.stack.harnesses, 'None wired yet')}</p>
      </section>

      <section>
        <h2>Preferences</h2>
        \${prefRows}
      </section>
    </div>

    <section>
      <h2>Workflows</h2>
      \${workflowRows}
    </section>

    <section>
      <h2>Recent Workflow Checkpoints</h2>
      \${checkpointRows}
    </section>

    <section>
      <h2>Health &amp; Vault Diagnostics</h2>
      <p class="muted">Secrets remain isolated in <code>.vault/.env</code> (chmod 600) and are never displayed here. Verify workspace health anytime:</p>
      <pre>\${escapeHtml(data.doctorHint)}
"$HOME/ownsetup/bin/ownsetup-helper" vault --status-only</pre>
    </section>
  </main>
</body>
</html>
\`;
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
  });
  res.end(JSON.stringify(payload, null, 2));
}

export function createDashboardServer() {
  return http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', \`http://\${HOST}\`);

    if (req.method === 'GET' && (url.pathname === '/health' || url.pathname === '/api/health')) {
      return sendJson(res, 200, {
        ok: true,
        status: 'healthy',
        home: OWNSETUP_HOME,
        timestamp: new Date().toISOString(),
      });
    }

    if (req.method === 'GET' && url.pathname === '/api/status') {
      return sendJson(res, 200, collectStatus());
    }

    // --- Add outcome-specific routes below ---

    if (req.method === 'GET' && url.pathname === '/') {
      const html = renderDashboardHtml(collectStatus());
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/html; charset=utf-8',
      });
      res.end(html);
      return;
    }

    sendJson(res, 404, { ok: false, error: 'Not found' });
  });
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const server = createDashboardServer();
  server.listen(PORT, HOST, () => {
    const addr = server.address();
    const boundPort = typeof addr === 'object' && addr ? addr.port : PORT;
    process.stdout.write(
      \`OwnSetup Dashboard listening at http://\${HOST}:\${boundPort} (strictly loopback-only)\\n\`
    );
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
`;
var WORKFLOW_CHECKPOINT_TEMPLATE = `/**
 * OwnSetup Durable JSON Checkpoint Helper (zero external dependencies)
 * Atomically persists workflow state under ~/ownsetup/workflows/checkpoints/<name>.json
 * so scheduled jobs resume cleanly after crashes, restarts, or laptop sleep.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SAFE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function resolveCheckpointsDir(options = {}) {
  if (options.dir && typeof options.dir === 'string' && options.dir.trim().length > 0) {
    return path.resolve(options.dir.trim());
  }
  const homeDir =
    process.env.OWNSETUP_HOME && process.env.OWNSETUP_HOME.trim().length > 0
      ? path.resolve(process.env.OWNSETUP_HOME.trim())
      : path.join(os.homedir(), 'ownsetup');
  return path.join(homeDir, 'workflows', 'checkpoints');
}

function assertValidCheckpointName(name) {
  if (typeof name !== 'string' || !SAFE_NAME_RE.test(name) || name.includes('..')) {
    throw new Error(
      \`Invalid checkpoint name "\${String(name)}": use 1-128 alphanumeric, dot, dash, or underscore characters\`
    );
  }
}

export function getCheckpointPath(name, options = {}) {
  assertValidCheckpointName(name);
  return path.join(resolveCheckpointsDir(options), \`\${name}.json\`);
}

/**
 * Reads a checkpoint JSON file. Returns \`defaultValue\` (null by default) when missing.
 */
export function readCheckpoint(name, defaultValue = null, options = {}) {
  const filePath = getCheckpointPath(name, options);
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    if (err && typeof err === 'object' && err.code === 'ENOENT') {
      return defaultValue;
    }
    if (options.fallbackOnCorrupt) {
      return defaultValue;
    }
    throw new Error(
      \`Failed to read checkpoint "\${name}" at \${filePath}: \${err instanceof Error ? err.message : String(err)}\`
    );
  }
}

/**
 * Atomically writes JSON checkpoint state using a temp file + fsync + rename.
 * If \`data\` is a plain object without \`updatedAt\`, automatically stamps ISO \`updatedAt\`.
 */
export function writeCheckpoint(name, data, options = {}) {
  const filePath = getCheckpointPath(name, options);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });

  const payload =
    data !== null &&
    typeof data === 'object' &&
    !Array.isArray(data) &&
    options.stamp !== false
      ? {
          ...data,
          updatedAt:
            typeof data.updatedAt === 'string'
              ? data.updatedAt
              : new Date().toISOString(),
        }
      : data;

  const serialized = JSON.stringify(payload, null, 2) + '\\n';
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, \`.\${name}.\${process.pid}.\${nonce}.tmp\`);

  let fd = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o644);
    fs.writeFileSync(fd, serialized, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error during cleanup
      }
    }
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore unlink error during cleanup
    }
    throw err;
  }

  return payload;
}

/**
 * Lists all saved checkpoints in the checkpoints directory.
 */
export function listCheckpoints(options = {}) {
  const dir = resolveCheckpointsDir(options);
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const name = entry.name.slice(0, -'.json'.length);
    if (!SAFE_NAME_RE.test(name)) continue;
    try {
      const data = readCheckpoint(name, null, options);
      results.push({ name, path: path.join(dir, entry.name), data });
    } catch {
      // skip unreadable entries during listing
    }
  }
  return results;
}
`;

// src/init.ts
function defaultStackJson() {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  return JSON.stringify(
    {
      schemaVersion: 1,
      createdAt: now,
      updatedAt: now,
      compute: "local-device",
      outcomes: [],
      components: {
        oss: [],
        apis: []
      },
      harnesses: [],
      requiredEnvVars: [],
      healthChecks: []
    },
    null,
    2
  ) + "\n";
}
var DEFAULT_TARGETS_YAML = `# OwnSetup Compute Targets
# Never put private SSH keys or API secrets in this file \u2014 keep secrets in .vault/.env
default_target: local-device

targets:
  local-device:
    type: local
    bind_host: 127.0.0.1
    dashboard_port: 4111
  docker-sandbox:
    type: docker-compose
    compose_file: ./docker-compose.yml
    network: ownsetup_net
  user-vps:
    type: ssh
    host_env: OWNSETUP_VPS_HOST
    remote_dir: ~/ownsetup
    dashboard_access: ssh-tunnel-or-tailscale
`;
var DEFAULT_PREFERENCES_YAML = `# OwnSetup User Preferences
# Agents must read and respect these settings on every install or update.
approval_mode: shadow
dashboard_port: 4111
dashboard_host: 127.0.0.1
timezone: local
notification_channels: []
monthly_api_budget_usd: 25
`;
var DEFAULT_VAULT_ENV = `# OwnSetup Local Credential Vault (chmod 600)
# Managed via \`ownsetup-helper vault\`. Never commit or paste values into LLM chat.
`;
function ensureGitignore(dir, created, preserved) {
  const gitignorePath = path2.join(dir, ".gitignore");
  if (!fs.existsSync(gitignorePath)) {
    const content = [
      "# OwnSetup secrets & runtime state",
      ...REQUIRED_GITIGNORE_RULES,
      "*.db-journal",
      "*.db-wal",
      "*.log",
      "node_modules/",
      ""
    ].join("\n");
    fs.writeFileSync(gitignorePath, content, { mode: 420 });
    created.push(".gitignore");
    return;
  }
  const existing = fs.readFileSync(gitignorePath, "utf8");
  const existingLines = new Set(
    existing.split(/\r?\n/).map((line) => line.trim())
  );
  const missing = REQUIRED_GITIGNORE_RULES.filter(
    (rule) => !existingLines.has(rule)
  );
  if (missing.length > 0) {
    const prefix = existing.endsWith("\n") || existing.length === 0 ? "" : "\n";
    fs.appendFileSync(
      gitignorePath,
      `${prefix}# Added by ownsetup-helper init
${missing.join("\n")}
`,
      "utf8"
    );
  }
  preserved.push(".gitignore");
}
function writeIfMissing(rootDir, relPath, content, mode, created, preserved, enforceModeOnExisting = false) {
  const fullPath = path2.join(rootDir, relPath);
  if (fs.existsSync(fullPath)) {
    if (enforceModeOnExisting && process.platform !== "win32") {
      const stat = fs.lstatSync(fullPath);
      if (!stat.isSymbolicLink()) {
        fs.chmodSync(fullPath, mode);
      }
    }
    preserved.push(relPath);
    return;
  }
  fs.mkdirSync(path2.dirname(fullPath), { recursive: true, mode: 493 });
  fs.writeFileSync(fullPath, content, { mode });
  if (process.platform !== "win32") {
    fs.chmodSync(fullPath, mode);
  }
  created.push(relPath);
}
function runInit(options = {}) {
  const dir = resolveOwnSetupDir(options.dir);
  const created = [];
  const preserved = [];
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 493 });
    created.push(".");
  } else {
    preserved.push(".");
  }
  for (const subdir of REQUIRED_SUBDIRS) {
    const fullPath = path2.join(dir, subdir);
    const isVault = subdir === ".vault";
    if (!fs.existsSync(fullPath)) {
      fs.mkdirSync(fullPath, { recursive: true, mode: isVault ? 448 : 493 });
      if (isVault && process.platform !== "win32") {
        fs.chmodSync(fullPath, 448);
      }
      created.push(`${subdir}/`);
    } else {
      if (isVault && process.platform !== "win32") {
        const stat = fs.lstatSync(fullPath);
        if (!stat.isSymbolicLink()) {
          fs.chmodSync(fullPath, 448);
        }
      }
      preserved.push(`${subdir}/`);
    }
  }
  ensureGitignore(dir, created, preserved);
  writeIfMissing(dir, "stack.json", defaultStackJson(), 420, created, preserved);
  writeIfMissing(dir, "targets.yaml", DEFAULT_TARGETS_YAML, 420, created, preserved);
  writeIfMissing(
    dir,
    "preferences.yaml",
    DEFAULT_PREFERENCES_YAML,
    420,
    created,
    preserved
  );
  writeIfMissing(
    dir,
    path2.join(".vault", ".env"),
    DEFAULT_VAULT_ENV,
    384,
    created,
    preserved,
    true
  );
  writeIfMissing(
    dir,
    path2.join("dashboard", "server.mjs"),
    DASHBOARD_SERVER_TEMPLATE,
    493,
    created,
    preserved
  );
  writeIfMissing(
    dir,
    path2.join("workflows", "_lib", "checkpoint.mjs"),
    WORKFLOW_CHECKPOINT_TEMPLATE,
    420,
    created,
    preserved
  );
  return { dir, created, preserved };
}

// src/vault.ts
var VaultValidationError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "VaultValidationError";
  }
};
var ENV_KEY_PATTERN = /^[A-Z][A-Z0-9_]*$/;
var SAFE_UNQUOTED_VALUE = /^[A-Za-z0-9._:@/+,-]+$/;
var DISALLOWED_VALUE_CHARS = /[\0\r\n]/;
var VAULT_SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store"
};
function unescapeDoubleQuoted(inner) {
  let out = "";
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "\\" && i + 1 < inner.length) {
      const next = inner[i + 1];
      if (next === "\\" || next === '"' || next === "$" || next === "`") {
        out += next;
        i++;
        continue;
      }
    }
    out += ch;
  }
  return out;
}
function parseEnvFile(content) {
  const result = /* @__PURE__ */ Object.create(null);
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (/^export\s+/.test(line)) {
      line = line.replace(/^export\s+/, "");
    }
    const eqIndex = line.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    if (!ENV_KEY_PATTERN.test(key)) continue;
    let value = line.slice(eqIndex + 1).trim();
    if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
      value = unescapeDoubleQuoted(value.slice(1, -1));
    } else if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) {
      value = value.slice(1, -1);
    }
    result[key] = value;
  }
  return result;
}
function formatEnvValue(value) {
  if (DISALLOWED_VALUE_CHARS.test(value)) {
    throw new VaultValidationError(
      "Environment variable values must not contain NUL, CR, or LF characters"
    );
  }
  if (SAFE_UNQUOTED_VALUE.test(value)) {
    return value;
  }
  const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\$/g, "\\$").replace(/`/g, "\\`");
  return `"${escaped}"`;
}
function serializeEnvFile(entries) {
  const lines = [
    "# OwnSetup Local Credential Vault (chmod 600)",
    "# Managed via `ownsetup-helper vault`. Never commit or paste values into LLM chat."
  ];
  const keys = Object.keys(entries).sort();
  for (const key of keys) {
    if (!ENV_KEY_PATTERN.test(key)) {
      throw new VaultValidationError(`Invalid environment variable name: ${key}`);
    }
    const val = entries[key];
    if (val === void 0) continue;
    lines.push(`${key}=${formatEnvValue(val)}`);
  }
  return lines.join("\n") + "\n";
}
function getVaultEnvPath(dir) {
  const root = resolveOwnSetupDir(dir);
  return path3.join(root, ".vault", ".env");
}
function readVaultEntriesInternal(dir) {
  const envPath = getVaultEnvPath(dir);
  if (!fs2.existsSync(envPath)) {
    return /* @__PURE__ */ Object.create(null);
  }
  const content = fs2.readFileSync(envPath, "utf8");
  return parseEnvFile(content);
}
function getVaultStatus(dir, need) {
  const entries = readVaultEntriesInternal(dir);
  const status = {};
  const keys = need.length > 0 ? need : Object.keys(entries).sort();
  for (const rawKey of keys) {
    const key = rawKey.trim();
    if (!key) continue;
    const val = ENV_KEY_PATTERN.test(key) && Object.hasOwn(entries, key) ? entries[key] : void 0;
    Object.defineProperty(status, key, {
      value: typeof val === "string" && val.trim().length > 0 ? "configured" : "missing",
      enumerable: true,
      configurable: true,
      writable: true
    });
  }
  return status;
}
function writeFileAtomic(targetPath, content, mode) {
  const dir = path3.dirname(targetPath);
  const base = path3.basename(targetPath);
  const tmpName = `.${base}.tmp.${process.pid}.${crypto.randomBytes(8).toString("hex")}`;
  const tmpPath = path3.join(dir, tmpName);
  let fd;
  try {
    fd = fs2.openSync(
      tmpPath,
      fs2.constants.O_WRONLY | fs2.constants.O_CREAT | fs2.constants.O_EXCL,
      mode
    );
    fs2.writeFileSync(fd, content, "utf8");
    if (process.platform !== "win32") {
      fs2.fchmodSync(fd, mode);
    }
    fs2.fsyncSync(fd);
    fs2.closeSync(fd);
    fd = void 0;
    if (process.platform !== "win32") {
      fs2.chmodSync(tmpPath, mode);
    }
    fs2.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== void 0) {
      try {
        fs2.closeSync(fd);
      } catch {
      }
    }
    try {
      if (fs2.existsSync(tmpPath)) {
        fs2.unlinkSync(tmpPath);
      }
    } catch {
    }
    throw err;
  }
}
function writeVaultKeys(dir, updates) {
  const root = resolveOwnSetupDir(dir);
  const vaultDir = path3.join(root, ".vault");
  const envPath = path3.join(vaultDir, ".env");
  if (!fs2.existsSync(vaultDir)) {
    runInit({ dir: root });
  }
  if (process.platform !== "win32") {
    fs2.chmodSync(vaultDir, 448);
  }
  const existing = readVaultEntriesInternal(root);
  const updatedKeys = [];
  for (const [rawKey, rawVal] of Object.entries(updates)) {
    const key = rawKey.trim();
    if (!ENV_KEY_PATTERN.test(key)) {
      throw new VaultValidationError(`Invalid environment variable name: ${key}`);
    }
    if (typeof rawVal !== "string") {
      throw new VaultValidationError(`Invalid value for environment variable: ${key}`);
    }
    if (DISALLOWED_VALUE_CHARS.test(rawVal)) {
      throw new VaultValidationError(
        `Environment variable value for ${key} must not contain NUL, CR, or LF characters`
      );
    }
    const trimmedVal = rawVal.trim();
    if (!trimmedVal) continue;
    existing[key] = trimmedVal;
    updatedKeys.push(key);
  }
  const serialized = serializeEnvFile(existing);
  writeFileAtomic(envPath, serialized, 384);
  return { updatedKeys };
}
function escapeHtml(input) {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function renderVaultHtml(params) {
  const { dir, need, status, csrfToken, savedKeys, error } = params;
  const rowsHtml = need.map((key) => {
    const hint = KEY_HINTS[key];
    const state = status[key] ?? "missing";
    const isConfigured = state === "configured";
    const badgeClass = isConfigured ? "badge ok" : "badge miss";
    const badgeText = isConfigured ? "CONFIGURED" : "MISSING";
    const inputType = hint?.isSecret === false ? "text" : "password";
    const linkHtml = hint?.signupUrl ? `<a href="${escapeHtml(hint.signupUrl)}" target="_blank" rel="noreferrer">Get key \u2197</a>` : "";
    return `
        <div class="field">
          <div class="field-head">
            <label for="k_${escapeHtml(key)}"><code>${escapeHtml(key)}</code>${hint ? ` <span class="label-name">\u2014 ${escapeHtml(hint.label)}</span>` : ""}</label>
            <div class="meta">
              ${linkHtml}
              <span class="${badgeClass}">${badgeText}</span>
            </div>
          </div>
          ${hint ? `<p class="desc">${escapeHtml(hint.description)}</p>` : ""}
          <input
            id="k_${escapeHtml(key)}"
            name="${escapeHtml(key)}"
            type="${inputType}"
            autocomplete="off"
            spellcheck="false"
            placeholder="${isConfigured ? "Already configured \u2014 leave blank to keep existing value" : `Paste ${escapeHtml(key)} here`}"
          />
        </div>`;
  }).join("\n");
  const bannerHtml = savedKeys && savedKeys.length > 0 ? `<div class="banner ok">Saved <strong>${savedKeys.map(escapeHtml).join(", ")}</strong> to <code>.vault/.env</code> (chmod 600). Secret values are never printed to stdout or chat. You may return to your agent.</div>` : error ? `<div class="banner err">${escapeHtml(error)}</div>` : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>OwnSetup Local Vault (127.0.0.1)</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body {
      margin: 0; padding: 32px 16px;
      background: #F9F8F6; color: #141413;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }
    .wrap {
      max-width: 660px; margin: 0 auto;
      background: #FFFFFF; border: 1px solid #E4E2DD; border-radius: 10px;
      padding: 28px;
    }
    .eyebrow {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px; color: #065F46; letter-spacing: 0.04em; text-transform: uppercase;
      margin-bottom: 6px;
    }
    h1 { margin: 0 0 8px; font-size: 22px; letter-spacing: -0.02em; }
    .sub { margin: 0 0 20px; font-size: 14px; color: #57534E; }
    .path { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #F5F4F0; padding: 2px 6px; border-radius: 4px; }
    .banner { padding: 12px 14px; border-radius: 6px; font-size: 13px; margin-bottom: 18px; border: 1px solid; }
    .banner.ok { background: #ECFDF5; border-color: #A7F3D0; color: #065F46; }
    .banner.err { background: #FEF2F2; border-color: #FECACA; color: #991B1B; }
    .field { padding: 14px 0; border-top: 1px solid #ECEAE4; }
    .field-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    .field-head code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; font-weight: 600; }
    .label-name { color: #57534E; font-size: 13px; }
    .meta { display: flex; align-items: center; gap: 10px; font-size: 12px; }
    .meta a { color: #111111; text-decoration: underline; text-underline-offset: 2px; }
    .badge { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; padding: 2px 7px; border-radius: 999px; font-weight: 600; }
    .badge.ok { background: #ECFDF5; color: #065F46; border: 1px solid #A7F3D0; }
    .badge.miss { background: #FFFBEB; color: #92400E; border: 1px solid #FDE68A; }
    .desc { margin: 4px 0 8px; font-size: 13px; color: #57534E; }
    input[type="text"], input[type="password"] {
      width: 100%; padding: 9px 11px; font-size: 13px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      border: 1px solid #D6D3CD; border-radius: 6px; background: #FAFAF9;
    }
    input:focus { outline: none; border-color: #111111; background: #FFFFFF; }
    .actions { margin-top: 20px; display: flex; align-items: center; justify-content: space-between; gap: 12px; border-top: 1px solid #ECEAE4; padding-top: 18px; }
    button {
      background: #141413; color: #FFFFFF; border: 0; border-radius: 6px;
      padding: 10px 18px; font-size: 14px; font-weight: 500; cursor: pointer;
    }
    button:hover { background: #292524; }
    .foot { font-size: 12px; color: #78716C; }
  </style>
</head>
<body>
  <main class="wrap">
    <div class="eyebrow">127.0.0.1 LOCAL VAULT \xB7 ZERO-LEAK MODE</div>
    <h1>OwnSetup Credential Vault</h1>
    <p class="sub">
      Keys are written directly to <span class="path">${escapeHtml(path3.join(dir, ".vault", ".env"))}</span> with <code>0600</code> permissions.
      They never enter your AI agent chat or leave this machine.
    </p>
    ${bannerHtml}
    <form method="POST" action="/save">
      <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
      ${rowsHtml}
      <div class="actions">
        <span class="foot">Existing keys are never displayed back in the browser.</span>
        <button type="submit">Save Keys to Local Vault</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}
function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > 64 * 1024) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
function sendResponse(res, statusCode, contentType, body) {
  res.writeHead(statusCode, {
    ...VAULT_SECURITY_HEADERS,
    "Content-Type": contentType
  });
  res.end(body);
}
function isAllowedHost(hostHeader, port) {
  if (typeof hostHeader !== "string") return false;
  const normalized = hostHeader.trim().toLowerCase();
  return normalized === `127.0.0.1:${port}` || normalized === `localhost:${port}`;
}
function isAllowedOrigin(origin, port) {
  const normalized = origin.trim().toLowerCase();
  return normalized === `http://127.0.0.1:${port}` || normalized === `http://localhost:${port}`;
}
function validatePostOriginHeaders(req, port) {
  const secFetchSite = req.headers["sec-fetch-site"];
  if (secFetchSite !== void 0) {
    if (typeof secFetchSite !== "string" || secFetchSite.trim().toLowerCase() !== "same-origin") {
      return false;
    }
  }
  const originHeader = req.headers.origin;
  if (originHeader !== void 0) {
    if (typeof originHeader !== "string" || !isAllowedOrigin(originHeader, port)) {
      return false;
    }
    return true;
  }
  if (secFetchSite !== void 0) {
    return false;
  }
  const referer = req.headers.referer;
  if (referer !== void 0) {
    if (typeof referer !== "string") return false;
    try {
      const parsedReferer = new URL(referer);
      if (!isAllowedOrigin(parsedReferer.origin, port)) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}
function verifyCsrfToken(submitted, expected) {
  const submittedBuf = Buffer.from(submitted, "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");
  if (submittedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(submittedBuf, expectedBuf);
}
async function startVaultServer(options) {
  const dir = resolveOwnSetupDir(options.dir);
  runInit({ dir });
  const need = Array.from(
    new Set(
      options.need.map((k) => k.trim()).filter((k) => ENV_KEY_PATTERN.test(k))
    )
  );
  if (need.length === 0) {
    throw new VaultValidationError(
      "At least one valid environment variable name is required via --need"
    );
  }
  const requestedPort = options.port ?? DEFAULT_VAULT_PORT;
  if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
    throw new VaultValidationError("Port must be an integer between 0 and 65535");
  }
  const csrfToken = crypto.randomBytes(16).toString("hex");
  let writeQueue = Promise.resolve();
  function enqueueWrite(fn) {
    const next = writeQueue.then(fn, fn);
    writeQueue = next.then(
      () => void 0,
      () => void 0
    );
    return next;
  }
  const server = http.createServer(async (req, res) => {
    const addr2 = server.address();
    const actualPort2 = typeof addr2 === "object" && addr2 ? addr2.port : requestedPort;
    const contentType = req.headers["content-type"] ?? "";
    const wantsJson = contentType.toLowerCase().includes("application/json");
    if (!isAllowedHost(req.headers.host, actualPort2)) {
      if (wantsJson) {
        sendResponse(
          res,
          403,
          "application/json; charset=utf-8",
          JSON.stringify({ error: "Forbidden" })
        );
      } else {
        sendResponse(res, 403, "text/plain; charset=utf-8", "Forbidden");
      }
      return;
    }
    let reqUrl;
    try {
      reqUrl = new URL(req.url ?? "/", `http://127.0.0.1:${actualPort2}`);
    } catch {
      if (wantsJson) {
        sendResponse(
          res,
          400,
          "application/json; charset=utf-8",
          JSON.stringify({ error: "Invalid request payload" })
        );
      } else {
        sendResponse(res, 400, "text/plain; charset=utf-8", "Bad Request");
      }
      return;
    }
    if (req.method === "GET" && reqUrl.pathname === "/status") {
      const status = getVaultStatus(dir, need);
      sendResponse(
        res,
        200,
        "application/json; charset=utf-8",
        JSON.stringify({ status })
      );
      return;
    }
    if (req.method === "GET" && reqUrl.pathname === "/") {
      const status = getVaultStatus(dir, need);
      const html = renderVaultHtml({ dir, need, status, csrfToken });
      sendResponse(res, 200, "text/html; charset=utf-8", html);
      return;
    }
    if (req.method === "POST" && reqUrl.pathname === "/save") {
      if (!validatePostOriginHeaders(req, actualPort2)) {
        if (wantsJson) {
          sendResponse(
            res,
            403,
            "application/json; charset=utf-8",
            JSON.stringify({ error: "Forbidden" })
          );
        } else {
          sendResponse(res, 403, "text/plain; charset=utf-8", "Forbidden");
        }
        return;
      }
      try {
        const body = await readRequestBody(req);
        let submittedToken = "";
        const updates = {};
        if (wantsJson) {
          let parsed;
          try {
            parsed = JSON.parse(body);
          } catch {
            throw new VaultValidationError("Invalid request payload");
          }
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new VaultValidationError("Invalid request payload");
          }
          const record = parsed;
          submittedToken = Object.hasOwn(record, "_csrf") && typeof record._csrf === "string" ? record._csrf : "";
          for (const key of need) {
            if (!Object.hasOwn(record, key)) continue;
            const val = record[key];
            if (val === void 0 || val === null || val === "") continue;
            if (typeof val !== "string") {
              throw new VaultValidationError("Invalid request payload");
            }
            updates[key] = val;
          }
        } else {
          const form = new URLSearchParams(body);
          submittedToken = form.get("_csrf") ?? "";
          for (const key of need) {
            const val = form.get(key);
            if (val !== null && val.length > 0) {
              updates[key] = val;
            }
          }
        }
        if (!verifyCsrfToken(submittedToken, csrfToken)) {
          if (wantsJson) {
            sendResponse(
              res,
              403,
              "application/json; charset=utf-8",
              JSON.stringify({ error: "Invalid CSRF token" })
            );
          } else {
            sendResponse(
              res,
              403,
              "text/plain; charset=utf-8",
              "Invalid CSRF token"
            );
          }
          return;
        }
        const { updatedKeys, status } = await enqueueWrite(() => {
          const writeResult = writeVaultKeys(dir, updates);
          const nextStatus = getVaultStatus(dir, need);
          return { updatedKeys: writeResult.updatedKeys, status: nextStatus };
        });
        if (wantsJson) {
          sendResponse(
            res,
            200,
            "application/json; charset=utf-8",
            JSON.stringify({ updatedKeys, status })
          );
          return;
        }
        const html = renderVaultHtml({
          dir,
          need,
          status,
          csrfToken,
          savedKeys: updatedKeys
        });
        sendResponse(res, 200, "text/html; charset=utf-8", html);
      } catch {
        if (wantsJson) {
          sendResponse(
            res,
            400,
            "application/json; charset=utf-8",
            JSON.stringify({ error: "Invalid request payload" })
          );
          return;
        }
        const status = getVaultStatus(dir, need);
        const html = renderVaultHtml({
          dir,
          need,
          status,
          csrfToken,
          error: "Invalid request payload"
        });
        sendResponse(res, 400, "text/html; charset=utf-8", html);
      }
      return;
    }
    sendResponse(res, 404, "text/plain; charset=utf-8", "Not Found");
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : requestedPort;
  return {
    server,
    port: actualPort,
    url: `http://127.0.0.1:${actualPort}`,
    csrfToken,
    close: () => new Promise((resolve, reject) => {
      server.close((err) => err ? reject(err) : resolve());
    })
  };
}

// src/doctor.ts
function safeLstat(targetPath) {
  try {
    return fs3.lstatSync(targetPath);
  } catch {
    return null;
  }
}
function parseAndSanitizeProbeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      ok: false,
      displayUrl: "(invalid URL)",
      reason: "Invalid URL"
    };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      displayUrl: `${parsed.protocol}//...`,
      reason: `Unsupported protocol ${parsed.protocol} (only http: and https: are allowed)`
    };
  }
  const fetchTarget = new URL(parsed.toString());
  fetchTarget.username = "";
  fetchTarget.password = "";
  const display = new URL(fetchTarget.toString());
  display.search = "";
  display.hash = "";
  return {
    ok: true,
    fetchUrl: fetchTarget.toString(),
    displayUrl: display.toString()
  };
}
async function probeEndpoint(rawUrl) {
  const validated = parseAndSanitizeProbeUrl(rawUrl);
  if (!validated.ok) {
    return {
      ok: false,
      displayUrl: validated.displayUrl,
      detail: `${validated.displayUrl} \u2192 ${validated.reason}`
    };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    const res = await fetch(validated.fetchUrl, { signal: controller.signal });
    return {
      ok: res.ok,
      displayUrl: validated.displayUrl,
      detail: `${validated.displayUrl} \u2192 HTTP ${res.status}`
    };
  } catch (err) {
    const reason = err instanceof Error && err.name === "AbortError" ? "timeout" : "unreachable";
    return {
      ok: false,
      displayUrl: validated.displayUrl,
      detail: `${validated.displayUrl} \u2192 ${reason}`
    };
  } finally {
    clearTimeout(timer);
  }
}
async function runDoctor(options = {}) {
  const dir = resolveOwnSetupDir(options.dir);
  const checks = [];
  const rootStat = safeLstat(dir);
  const rootExists = rootStat !== null && rootStat.isDirectory();
  checks.push({
    id: "home-dir",
    label: "OwnSetup home directory",
    status: rootExists ? "PASS" : "FAIL",
    detail: rootExists ? dir : `Missing or invalid directory: ${dir} (run \`ownsetup-helper init\`)`
  });
  const missingSubdirs = REQUIRED_SUBDIRS.filter((sub) => {
    const stat = safeLstat(path4.join(dir, sub));
    return !stat || !stat.isDirectory();
  });
  checks.push({
    id: "subdirs",
    label: "Standard subdirectories",
    status: missingSubdirs.length === 0 ? "PASS" : "FAIL",
    detail: missingSubdirs.length === 0 ? REQUIRED_SUBDIRS.join(", ") : `Missing or invalid: ${missingSubdirs.join(", ")}`
  });
  const gitignorePath = path4.join(dir, ".gitignore");
  const gitignoreStat = safeLstat(gitignorePath);
  if (!gitignoreStat || !gitignoreStat.isFile()) {
    checks.push({
      id: "gitignore",
      label: ".gitignore secret protection",
      status: "FAIL",
      detail: "Missing or non-regular .gitignore (secrets could be committed accidentally)"
    });
  } else {
    const lines = new Set(
      fs3.readFileSync(gitignorePath, "utf8").split(/\r?\n/).map((l) => l.trim())
    );
    const missingRules = REQUIRED_GITIGNORE_RULES.filter(
      (rule) => !lines.has(rule)
    );
    checks.push({
      id: "gitignore",
      label: ".gitignore secret protection",
      status: missingRules.length === 0 ? "PASS" : "FAIL",
      detail: missingRules.length === 0 ? "Ignores .vault/, .env, and .env.*" : `Missing rules in .gitignore: ${missingRules.join(", ")}`
    });
  }
  const vaultDir = path4.join(dir, ".vault");
  const vaultDirStat = safeLstat(vaultDir);
  if (!vaultDirStat) {
    checks.push({
      id: "vault-dir-perms",
      label: ".vault/ directory permissions",
      status: "FAIL",
      detail: "Missing .vault/ directory"
    });
  } else if (vaultDirStat.isSymbolicLink() || !vaultDirStat.isDirectory()) {
    checks.push({
      id: "vault-dir-perms",
      label: ".vault/ directory permissions",
      status: "FAIL",
      detail: ".vault/ must be a real directory (symlinks are rejected)"
    });
  } else if (process.platform === "win32") {
    checks.push({
      id: "vault-dir-perms",
      label: ".vault/ directory permissions",
      status: "PASS",
      detail: "Present (Windows ACLs)"
    });
  } else {
    const mode = vaultDirStat.mode & 511;
    const ok = mode === 448;
    checks.push({
      id: "vault-dir-perms",
      label: ".vault/ directory permissions",
      status: ok ? "PASS" : "FAIL",
      detail: ok ? "0700 (owner-only)" : `Insecure mode 0${mode.toString(8)} \u2014 run \`chmod 700 ${vaultDir}\``
    });
  }
  const vaultEnv = path4.join(vaultDir, ".env");
  const vaultEnvStat = safeLstat(vaultEnv);
  if (!vaultEnvStat) {
    checks.push({
      id: "vault-env-perms",
      label: ".vault/.env file permissions",
      status: "FAIL",
      detail: "Missing .vault/.env (run `ownsetup-helper init`)"
    });
  } else if (vaultEnvStat.isSymbolicLink() || !vaultEnvStat.isFile()) {
    checks.push({
      id: "vault-env-perms",
      label: ".vault/.env file permissions",
      status: "FAIL",
      detail: ".vault/.env must be a regular file (symlinks are rejected)"
    });
  } else if (process.platform === "win32") {
    checks.push({
      id: "vault-env-perms",
      label: ".vault/.env file permissions",
      status: "PASS",
      detail: "Present (Windows ACLs)"
    });
  } else {
    const mode = vaultEnvStat.mode & 511;
    const ok = mode === 384;
    checks.push({
      id: "vault-env-perms",
      label: ".vault/.env file permissions",
      status: ok ? "PASS" : "FAIL",
      detail: ok ? "0600 (owner read/write only)" : `Insecure mode 0${mode.toString(8)} \u2014 run \`chmod 600 ${vaultEnv}\``
    });
  }
  let stackData;
  const stackPath = path4.join(dir, "stack.json");
  const stackStat = safeLstat(stackPath);
  if (!stackStat || !stackStat.isFile()) {
    checks.push({
      id: "stack-json",
      label: "stack.json validity",
      status: "FAIL",
      detail: "Missing or non-regular stack.json"
    });
  } else {
    try {
      const parsed = JSON.parse(fs3.readFileSync(stackPath, "utf8"));
      const validShape = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) && typeof parsed.schemaVersion === "number" && typeof parsed.components === "object" && parsed.components !== null && !Array.isArray(parsed.components);
      if (validShape) {
        stackData = parsed;
      }
      checks.push({
        id: "stack-json",
        label: "stack.json validity",
        status: validShape ? "PASS" : "FAIL",
        detail: validShape ? `Valid JSON (schemaVersion ${String(parsed.schemaVersion)})` : "JSON parsed but missing schemaVersion or components object"
      });
    } catch (err) {
      checks.push({
        id: "stack-json",
        label: "stack.json validity",
        status: "FAIL",
        detail: `Invalid JSON: ${err instanceof Error ? err.message : "parse error"}`
      });
    }
  }
  const missingConfigs = ["targets.yaml", "preferences.yaml"].filter((file) => {
    const p = path4.join(dir, file);
    const stat = safeLstat(p);
    return !stat || !stat.isFile() || fs3.readFileSync(p, "utf8").trim().length === 0;
  });
  checks.push({
    id: "config-yaml",
    label: "targets.yaml & preferences.yaml",
    status: missingConfigs.length === 0 ? "PASS" : "FAIL",
    detail: missingConfigs.length === 0 ? "Present and non-empty" : `Missing or empty: ${missingConfigs.join(", ")}`
  });
  const stackRequiredKeys = Array.isArray(stackData?.requiredEnvVars) ? stackData.requiredEnvVars.filter((k) => typeof k === "string") : [];
  const requestedKeys = Array.from(
    new Set([...options.need ?? [], ...stackRequiredKeys].map((k) => k.trim()).filter(Boolean))
  );
  if (requestedKeys.length > 0) {
    const statusMap = getVaultStatus(dir, requestedKeys);
    const missingKeys = requestedKeys.filter(
      (k) => !Object.hasOwn(statusMap, k) || statusMap[k] !== "configured"
    );
    checks.push({
      id: "required-keys",
      label: "Required vault credentials",
      status: missingKeys.length === 0 ? "PASS" : "FAIL",
      detail: missingKeys.length === 0 ? `All ${requestedKeys.length} required key(s) configured` : `Missing: ${missingKeys.join(", ")} (run \`ownsetup-helper vault --need ${missingKeys.join(",")}\`)`
    });
  } else {
    checks.push({
      id: "required-keys",
      label: "Required vault credentials",
      status: "PASS",
      detail: "No paid API keys required yet (Tier-0 ready)"
    });
  }
  const stackEndpoints = Array.isArray(stackData?.healthChecks) ? stackData.healthChecks.filter((u) => typeof u === "string") : [];
  const endpoints = Array.from(
    /* @__PURE__ */ new Set([...options.checkEndpoints ?? [], ...stackEndpoints])
  );
  for (const endpoint of endpoints) {
    const probe = await probeEndpoint(endpoint);
    checks.push({
      id: `endpoint:${probe.displayUrl}`,
      label: "Service healthcheck",
      status: probe.ok ? "PASS" : "FAIL",
      detail: probe.detail
    });
  }
  const healthy = checks.every((c) => c.status === "PASS");
  return { dir, healthy, checks };
}
function formatDoctorTable(result) {
  const lines = [
    `OwnSetup Doctor \u2014 ${result.dir}`,
    "\u2500".repeat(72)
  ];
  const labelWidth = Math.max(...result.checks.map((c) => c.label.length), 24);
  for (const check of result.checks) {
    const tag = check.status === "PASS" ? "[PASS]" : "[FAIL]";
    lines.push(`${tag}  ${check.label.padEnd(labelWidth)}  ${check.detail}`);
  }
  lines.push("\u2500".repeat(72));
  lines.push(
    result.healthy ? "RESULT: PASS \u2014 OwnSetup workspace is healthy." : "RESULT: FAIL \u2014 Fix the failing checks above and re-run `ownsetup-helper doctor`."
  );
  return lines.join("\n");
}

// src/cli.ts
function printHelp() {
  process.stdout.write(`ownsetup-helper v${HELPER_VERSION}
Tiny, auditable local setup, zero-leak vault, and doctor CLI for OwnSetup.

Usage:
  ownsetup-helper init [--dir <path>] [--json]
  ownsetup-helper vault [--dir <path>] --need KEY1,KEY2 [--port ${DEFAULT_VAULT_PORT}] [--status-only]
  ownsetup-helper doctor [--dir <path>] [--need KEY1,KEY2] [--check-url <url>] [--json]

Options:
  --dir <path>         Override default ~/ownsetup (or $OWNSETUP_HOME) directory
  --need KEY1,KEY2     Comma-separated env var names to inspect or collect
  --port <port>        Localhost port for vault UI (default: ${DEFAULT_VAULT_PORT}, binds 127.0.0.1 only)
  --status-only        Print JSON key presence ONLY (never secret values) and exit
  --check-url <url>    Optional HTTP endpoint to probe during doctor (repeatable)
  --json               Emit machine-readable JSON output
  -h, --help           Show this help message
  -v, --version        Show version
`);
}
function parsePortValue(raw) {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(
      `Invalid --port value "${raw}": must be an integer between 0 and 65535`
    );
  }
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(
      `Invalid --port value "${raw}": must be an integer between 0 and 65535`
    );
  }
  return parsed;
}
function parseFlags(args) {
  let dir;
  const need = [];
  let port;
  let statusOnly = false;
  let json = false;
  const checkEndpoints = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--dir" && args[i + 1]) {
      dir = args[++i];
    } else if (arg.startsWith("--dir=")) {
      dir = arg.slice("--dir=".length);
    } else if (arg === "--need" && args[i + 1]) {
      need.push(...args[++i].split(",").map((s) => s.trim()).filter(Boolean));
    } else if (arg.startsWith("--need=")) {
      need.push(
        ...arg.slice("--need=".length).split(",").map((s) => s.trim()).filter(Boolean)
      );
    } else if (arg === "--port") {
      const next = args[++i];
      if (next === void 0) {
        throw new Error("Missing value for --port");
      }
      port = parsePortValue(next);
    } else if (arg.startsWith("--port=")) {
      port = parsePortValue(arg.slice("--port=".length));
    } else if (arg === "--status-only") {
      statusOnly = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--check-url" && args[i + 1]) {
      checkEndpoints.push(args[++i]);
    } else if (arg.startsWith("--check-url=")) {
      checkEndpoints.push(arg.slice("--check-url=".length));
    }
  }
  return { dir, need, port, statusOnly, json, checkEndpoints };
}
async function main() {
  const [, , command, ...rest] = process.argv;
  if (!command || command === "-h" || command === "--help" || command === "help") {
    printHelp();
    process.exit(0);
  }
  if (command === "-v" || command === "--version") {
    process.stdout.write(`${HELPER_VERSION}
`);
    process.exit(0);
  }
  const flags = parseFlags(rest);
  if (command === "init") {
    const result = runInit({ dir: flags.dir });
    if (flags.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    } else {
      process.stdout.write(`Initialized OwnSetup home: ${result.dir}
`);
      if (result.created.length > 0) {
        process.stdout.write(`  Created:   ${result.created.join(", ")}
`);
      }
      if (result.preserved.length > 0) {
        process.stdout.write(`  Preserved: ${result.preserved.join(", ")}
`);
      }
    }
    process.exit(0);
  }
  if (command === "vault") {
    if (flags.statusOnly) {
      const status = getVaultStatus(flags.dir, flags.need);
      process.stdout.write(JSON.stringify(status, null, 2) + "\n");
      process.exit(0);
    }
    if (flags.need.length === 0) {
      process.stderr.write(
        "Error: `ownsetup-helper vault` requires --need KEY1,KEY2\n"
      );
      process.exit(1);
    }
    const handle = await startVaultServer({
      dir: flags.dir,
      need: flags.need,
      port: flags.port ?? DEFAULT_VAULT_PORT
    });
    process.stdout.write(
      `OwnSetup Local Vault listening at ${handle.url} (bound strictly to 127.0.0.1)
`
    );
    process.stdout.write(
      `Open the URL in your browser to save keys into .vault/.env (chmod 600). Press Ctrl+C to stop.
`
    );
    const shutdown = () => {
      handle.close().finally(() => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }
  if (command === "doctor") {
    const result = await runDoctor({
      dir: flags.dir,
      need: flags.need,
      checkEndpoints: flags.checkEndpoints
    });
    if (flags.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    } else {
      process.stdout.write(formatDoctorTable(result) + "\n");
    }
    process.exit(result.healthy ? 0 : 1);
  }
  process.stderr.write(`Unknown command: ${command}
Run \`ownsetup-helper --help\` for usage.
`);
  process.exit(1);
}
main().catch((err) => {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}
`);
  process.exit(1);
});

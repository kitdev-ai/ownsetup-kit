#!/usr/bin/env node
/**
 * OwnSetup Starter Local Dashboard (zero external dependencies)
 * Binds strictly to 127.0.0.1:${OWNSETUP_DASHBOARD_PORT:-4111} — NEVER 0.0.0.0.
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
  if (!/^\d+$/.test(raw.trim())) return 4111;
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
  for (const line of raw.split(/\r?\n/)) {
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
    if (entry.isFile() && /\.(mjs|js|ts|py|sh)$/i.test(entry.name)) {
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
    return `<span class="muted">${escapeHtml(emptyText)}</span>`;
  }
  return items
    .map((item) => `<span class="badge">${escapeHtml(item)}</span>`)
    .join(' ');
}

function renderDashboardHtml(data) {
  const prefEntries = Object.entries(data.preferences);
  const prefRows =
    prefEntries.length === 0
      ? '<p class="muted">No preferences found in preferences.yaml</p>'
      : `<table><tbody>${prefEntries
          .map(
            ([k, v]) =>
              `<tr><th>${escapeHtml(k)}</th><td><code>${escapeHtml(v)}</code></td></tr>`
          )
          .join('')}</tbody></table>`;

  const workflowRows =
    data.workflows.length === 0
      ? '<p class="muted">No workflow scripts in workflows/ yet.</p>'
      : `<ul>${data.workflows
          .map(
            (wf) =>
              `<li><code>${escapeHtml(wf.name)}</code> <span class="muted">(${escapeHtml(wf.updatedAt)})</span></li>`
          )
          .join('')}</ul>`;

  const checkpointRows =
    data.checkpoints.length === 0
      ? '<p class="muted">No checkpoints recorded under workflows/checkpoints/ yet.</p>'
      : `<table><thead><tr><th>Workflow</th><th>Status</th><th>Updated</th><th>Summary</th></tr></thead><tbody>${data.checkpoints
          .map(
            (cp) =>
              `<tr><td><code>${escapeHtml(cp.name)}</code></td><td><span class="badge">${escapeHtml(cp.status)}</span></td><td>${escapeHtml(cp.updatedAt)}</td><td>${escapeHtml(cp.summary)}</td></tr>`
          )
          .join('')}</tbody></table>`;

  return `<!doctype html>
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
        <div class="muted">Home: <code>${escapeHtml(data.home)}</code></div>
      </div>
      <div class="badge">127.0.0.1 &middot; compute: ${escapeHtml(data.stack.compute)}</div>
    </header>

    <div class="grid">
      <section>
        <h2>Installed Stack &amp; Bundles</h2>
        <p><strong>Outcomes:</strong> ${renderBadges(data.stack.outcomes, 'None configured yet')}</p>
        <p><strong>OSS Primitives:</strong> ${renderBadges(data.stack.oss, 'None')}</p>
        <p><strong>BYOK APIs:</strong> ${renderBadges(data.stack.apis, 'None ($0 OSS-only)')}</p>
        <p><strong>Harnesses:</strong> ${renderBadges(data.stack.harnesses, 'None wired yet')}</p>
      </section>

      <section>
        <h2>Preferences</h2>
        ${prefRows}
      </section>
    </div>

    <section>
      <h2>Workflows</h2>
      ${workflowRows}
    </section>

    <section>
      <h2>Recent Workflow Checkpoints</h2>
      ${checkpointRows}
    </section>

    <section>
      <h2>Health &amp; Vault Diagnostics</h2>
      <p class="muted">Secrets remain isolated in <code>.vault/.env</code> (chmod 600) and are never displayed here. Verify workspace health anytime:</p>
      <pre>${escapeHtml(data.doctorHint)}
"$HOME/ownsetup/bin/ownsetup-helper" vault --status-only</pre>
    </section>
  </main>
</body>
</html>
`;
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
    const url = new URL(req.url ?? '/', `http://${HOST}`);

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
      `OwnSetup Dashboard listening at http://${HOST}:${boundPort} (strictly loopback-only)\n`
    );
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

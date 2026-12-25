/**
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
      `Invalid checkpoint name "${String(name)}": use 1-128 alphanumeric, dot, dash, or underscore characters`
    );
  }
}

export function getCheckpointPath(name, options = {}) {
  assertValidCheckpointName(name);
  return path.join(resolveCheckpointsDir(options), `${name}.json`);
}

/**
 * Reads a checkpoint JSON file. Returns `defaultValue` (null by default) when missing.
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
      `Failed to read checkpoint "${name}" at ${filePath}: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

/**
 * Atomically writes JSON checkpoint state using a temp file + fsync + rename.
 * If `data` is a plain object without `updatedAt`, automatically stamps ISO `updatedAt`.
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

  const serialized = JSON.stringify(payload, null, 2) + '\n';
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${name}.${process.pid}.${nonce}.tmp`);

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

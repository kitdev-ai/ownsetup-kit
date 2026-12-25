#!/usr/bin/env node

// src/backup.ts
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os2 from "node:os";
import path2 from "node:path";
import zlib from "node:zlib";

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

// src/backup.ts
var BackupValidationError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "BackupValidationError";
  }
};
var BACKUP_EXCLUDED_DIR_SEGMENTS = /* @__PURE__ */ new Set([
  ".vault",
  "node_modules",
  ".cache",
  "tmp",
  ".tmp",
  "__pycache__",
  ".pytest_cache"
]);
var MAX_UNCOMPRESSED_TAR_BYTES = 256 * 1024 * 1024;
var MAX_GNU_LONGNAME_BYTES = 4096;
var MAX_INLINE_TAR_ARGS_BYTES = 128 * 1024;
var ALLOWED_PAX_KEYS = /* @__PURE__ */ new Set([
  "path",
  "size",
  "mtime",
  "atime",
  "ctime",
  "uid",
  "gid",
  "uname",
  "gname",
  "hdrcharset"
]);
function normalizePosixRelative(rawPath) {
  let cleaned = rawPath.replace(/\\/g, "/");
  while (cleaned.startsWith("./")) {
    cleaned = cleaned.slice(2);
  }
  while (cleaned.endsWith("/")) {
    cleaned = cleaned.slice(0, -1);
  }
  return cleaned;
}
function isSecretPath(relPath) {
  const normalized = normalizePosixRelative(relPath);
  if (!normalized) return { isSecret: false };
  const segments = normalized.split("/").filter(Boolean);
  for (const seg of segments) {
    const lower = seg.toLowerCase();
    if (lower === ".vault") {
      return { isSecret: true, reason: "vault-secret-dir" };
    }
    if (lower === ".env" || lower.startsWith(".env.")) {
      return { isSecret: true, reason: "env-secret-file" };
    }
    if (lower.endsWith(".key") || lower.endsWith(".pem")) {
      return { isSecret: true, reason: "private-key-material" };
    }
  }
  return { isSecret: false };
}
function isExcludedBackupPath(relPath) {
  const secretCheck = isSecretPath(relPath);
  if (secretCheck.isSecret) {
    return { excluded: true, reason: secretCheck.reason };
  }
  const normalized = normalizePosixRelative(relPath);
  if (!normalized) return { excluded: false };
  const segments = normalized.split("/").filter(Boolean);
  for (const seg of segments) {
    if (BACKUP_EXCLUDED_DIR_SEGMENTS.has(seg)) {
      return { excluded: true, reason: "excluded-dir" };
    }
  }
  const base = segments[segments.length - 1] ?? "";
  const lower = base.toLowerCase();
  if (lower.endsWith(".log") || lower.endsWith(".tmp") || lower.endsWith(".temp") || lower.endsWith(".bak") || lower.endsWith(".swp") || lower.endsWith(".swo") || lower.endsWith(".db-journal") || lower.endsWith(".db-wal") || lower.endsWith(".db-shm") || /^\.ownsetup-.*\.tmp\./i.test(base)) {
    return { excluded: true, reason: "temp-or-log-cache" };
  }
  if (lower === ".ds_store" || lower === "thumbs.db") {
    return { excluded: true, reason: "os-metadata" };
  }
  return { excluded: false };
}
function formatTimestampUtc(date = /* @__PURE__ */ new Date()) {
  const pad = (n) => String(n).padStart(2, "0");
  return [
    date.getUTCFullYear(),
    pad(date.getUTCMonth() + 1),
    pad(date.getUTCDate()),
    "-",
    pad(date.getUTCHours()),
    pad(date.getUTCMinutes()),
    pad(date.getUTCSeconds())
  ].join("");
}
function computeFileSha256(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}
function writeFileAtomicBytes(targetPath, content, mode) {
  const dir = path2.dirname(targetPath);
  const base = path2.basename(targetPath);
  const tmpName = `.${base}.tmp.${process.pid}.${crypto.randomBytes(8).toString("hex")}`;
  const tmpPath = path2.join(dir, tmpName);
  const noFollowFlag = typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
  const openFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollowFlag;
  let fd;
  try {
    fd = fs.openSync(tmpPath, openFlags, mode);
    if (typeof content === "string") {
      fs.writeFileSync(fd, content, "utf8");
    } else {
      fs.writeFileSync(fd, content);
    }
    if (process.platform !== "win32") {
      fs.fchmodSync(fd, mode);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = void 0;
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== void 0) {
      try {
        fs.closeSync(fd);
      } catch {
      }
    }
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
    }
    throw err;
  }
}
function makePrivateTempDir(prefix) {
  const dir = fs.mkdtempSync(path2.join(os2.tmpdir(), prefix));
  if (process.platform !== "win32") {
    fs.chmodSync(dir, 448);
  }
  return dir;
}
function normalizeTreePermissions(rootDir) {
  if (process.platform === "win32") return;
  let rootStat;
  try {
    rootStat = fs.lstatSync(rootDir);
  } catch {
    return;
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) return;
  try {
    fs.chmodSync(rootDir, 448);
  } catch {
    return;
  }
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const fullPath = path2.join(rootDir, entry.name);
    let st;
    try {
      st = fs.lstatSync(fullPath);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) {
      continue;
    }
    if (st.isDirectory()) {
      normalizeTreePermissions(fullPath);
    } else if (st.isFile()) {
      const ownerExec = (st.mode & 73) !== 0 ? 64 : 0;
      try {
        fs.chmodSync(fullPath, 384 | ownerExec);
      } catch {
      }
    }
  }
}
function collectBackupEntries(rootDir, archivePath, checksumPath) {
  const included = [];
  const excluded = [];
  const resolvedArchive = path2.resolve(archivePath);
  const resolvedChecksum = path2.resolve(checksumPath);
  function walk(currentDir, relPrefix) {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const fullPath = path2.join(currentDir, entry.name);
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (/[\0\r\n\\]/.test(entry.name)) {
        excluded.push({ path: relPosix, reason: "unsafe-filename" });
        continue;
      }
      const resolvedFull = path2.resolve(fullPath);
      if (resolvedFull === resolvedArchive || resolvedFull === resolvedChecksum) {
        excluded.push({ path: relPosix, reason: "backup-output" });
        continue;
      }
      let st;
      try {
        st = fs.lstatSync(fullPath);
      } catch {
        excluded.push({ path: relPosix, reason: "unreadable" });
        continue;
      }
      if (st.isSymbolicLink()) {
        excluded.push({ path: relPosix, reason: "symlink" });
        continue;
      }
      const excl = isExcludedBackupPath(relPosix);
      if (excl.excluded) {
        excluded.push({
          path: st.isDirectory() ? `${relPosix}/` : relPosix,
          reason: excl.reason ?? "excluded"
        });
        continue;
      }
      if (st.isDirectory()) {
        walk(fullPath, relPosix);
      } else if (st.isFile()) {
        if (st.nlink > 1) {
          excluded.push({ path: relPosix, reason: "hardlink" });
          continue;
        }
        included.push(relPosix);
      } else {
        excluded.push({ path: relPosix, reason: "non-regular-entry" });
      }
    }
  }
  walk(rootDir, "");
  return { included, excluded };
}
function isAllZeroBlock(buf, offset) {
  for (let i = 0; i < 512; i++) {
    if (buf[offset + i] !== 0) return false;
  }
  return true;
}
function readNullTerminatedUtf8(buf, start, length) {
  const end = start + length;
  let nulIdx = start;
  while (nulIdx < end && buf[nulIdx] !== 0) {
    nulIdx++;
  }
  return buf.subarray(start, nulIdx).toString("utf8");
}
function parseTarOctal(buf, start, length, fieldName) {
  const slice = buf.subarray(start, start + length);
  if (fieldName === "size" && (slice[0] & 128) !== 0) {
    if (slice[0] === 255) {
      throw new BackupValidationError("Refusing tar header with negative size");
    }
    let val = BigInt(slice[0] & 127);
    for (let i = 1; i < slice.length; i++) {
      val = val << 8n | BigInt(slice[i]);
    }
    if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new BackupValidationError("Refusing tar header with overflowing size");
    }
    return Number(val);
  }
  let raw = "";
  for (let i = 0; i < slice.length; i++) {
    const byte = slice[i];
    if (byte === 0) break;
    raw += String.fromCharCode(byte);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) return 0;
  if (!/^[0-7]+$/.test(trimmed)) {
    throw new BackupValidationError(
      `Malformed octal ${fieldName} field in tar header: "${trimmed}"`
    );
  }
  const parsed = parseInt(trimmed, 8);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new BackupValidationError(`Invalid ${fieldName} value in tar header`);
  }
  return parsed;
}
function verifyTarHeaderChecksum(block) {
  const expected = parseTarOctal(block, 148, 8, "checksum");
  let unsignedSum = 0;
  for (let i = 0; i < 512; i++) {
    unsignedSum += i >= 148 && i < 156 ? 32 : block[i];
  }
  if (unsignedSum !== expected) {
    throw new BackupValidationError(
      `Corrupt tar header checksum (expected ${expected}, computed ${unsignedSum})`
    );
  }
}
function isAllowedPaxKey(key) {
  if (key === "linkpath" || /sparse/i.test(key)) {
    return false;
  }
  if (ALLOWED_PAX_KEYS.has(key)) {
    return true;
  }
  if (key.startsWith("LIBARCHIVE.xattr.") || key.startsWith("SCHILY.xattr.")) {
    return true;
  }
  return false;
}
function parsePaxRecords(data) {
  const records = /* @__PURE__ */ Object.create(null);
  let pos = 0;
  while (pos < data.length) {
    const spaceIdx = data.indexOf(32, pos);
    if (spaceIdx <= pos) {
      throw new BackupValidationError(
        "Malformed PAX extended header: missing record length delimiter"
      );
    }
    const lenStr = data.subarray(pos, spaceIdx).toString("ascii");
    if (!/^\d+$/.test(lenStr)) {
      throw new BackupValidationError(
        `Malformed PAX extended header record length: "${lenStr}"`
      );
    }
    const recLen = Number(lenStr);
    if (!Number.isSafeInteger(recLen) || recLen <= spaceIdx - pos + 1 || pos + recLen > data.length) {
      throw new BackupValidationError(
        `Invalid PAX extended header record length: ${recLen}`
      );
    }
    if (data[pos + recLen - 1] !== 10) {
      throw new BackupValidationError(
        "Malformed PAX extended header: missing trailing newline"
      );
    }
    const body = data.subarray(spaceIdx + 1, pos + recLen - 1).toString("utf8");
    const eqIdx = body.indexOf("=");
    if (eqIdx <= 0) {
      throw new BackupValidationError(
        'Malformed PAX extended header: missing "=" separator'
      );
    }
    const key = body.slice(0, eqIdx);
    const value = body.slice(eqIdx + 1);
    if (!isAllowedPaxKey(key)) {
      throw new BackupValidationError(
        `Refusing PAX extended header with disallowed attribute "${key}"`
      );
    }
    records[key] = value;
    pos += recLen;
  }
  return records;
}
function inspectAndValidateArchive(archivePath, targetDir, forbidAllExcluded = false) {
  let tarBuf;
  try {
    const compressed = fs.readFileSync(archivePath);
    tarBuf = zlib.gunzipSync(compressed, {
      maxOutputLength: MAX_UNCOMPRESSED_TAR_BYTES
    });
  } catch (err) {
    throw new BackupValidationError(
      `Failed to decompress gzip archive "${archivePath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (tarBuf.length < 512 || tarBuf.length % 512 !== 0) {
    throw new BackupValidationError(
      `Malformed tar archive "${archivePath}": uncompressed size (${tarBuf.length}) is not a valid 512-byte tar stream`
    );
  }
  const resolvedTarget = path2.resolve(targetDir);
  const entries = [];
  const fileEntries = [];
  const items = [];
  let offset = 0;
  let paxNextPath;
  let paxNextSize;
  let hasPendingPax = false;
  let pendingLongName;
  while (offset + 512 <= tarBuf.length) {
    if (isAllZeroBlock(tarBuf, offset)) {
      if (hasPendingPax || pendingLongName !== void 0) {
        throw new BackupValidationError(
          "Malformed archive: dangling PAX or GNU LongName header with no target entry"
        );
      }
      for (let tail = offset + 512; tail < tarBuf.length; tail += 512) {
        if (!isAllZeroBlock(tarBuf, tail)) {
          throw new BackupValidationError(
            "Malformed archive: unexpected non-zero data after tar EOF marker"
          );
        }
      }
      break;
    }
    const block = tarBuf.subarray(offset, offset + 512);
    verifyTarHeaderChecksum(block);
    const headerName = readNullTerminatedUtf8(block, 0, 100);
    const headerMode = parseTarOctal(block, 100, 8, "mode");
    const headerSize = parseTarOctal(block, 124, 12, "size");
    const typeByte = block[156];
    const typeflag = String.fromCharCode(typeByte);
    const linkname = readNullTerminatedUtf8(block, 157, 100);
    const magic = block.subarray(257, 263).toString("ascii");
    const prefix = magic === "ustar\0" ? readNullTerminatedUtf8(block, 345, 155) : "";
    const effectiveSize = typeflag !== "x" && typeflag !== "L" && paxNextSize !== void 0 ? paxNextSize : headerSize;
    const paddedDataBytes = Math.ceil(effectiveSize / 512) * 512;
    if (offset + 512 + paddedDataBytes > tarBuf.length) {
      throw new BackupValidationError(
        `Truncated tar archive "${archivePath}": entry payload exceeds archive bounds`
      );
    }
    const dataSlice = tarBuf.subarray(offset + 512, offset + 512 + effectiveSize);
    offset += 512 + paddedDataBytes;
    if (typeflag === "g") {
      throw new BackupValidationError(
        `Refusing PAX global header (typeflag "g") in "${archivePath}"`
      );
    }
    if (typeflag === "x") {
      if (hasPendingPax || pendingLongName !== void 0) {
        throw new BackupValidationError(
          "Malformed archive: chained or mixed PAX/GNU LongName extended headers are forbidden"
        );
      }
      const records = parsePaxRecords(dataSlice);
      if (Object.hasOwn(records, "path")) {
        paxNextPath = records.path;
      }
      if (Object.hasOwn(records, "size")) {
        const rawPaxSize = records.size;
        if (!/^\d+$/.test(rawPaxSize)) {
          throw new BackupValidationError(
            `Invalid PAX size attribute: "${rawPaxSize}"`
          );
        }
        const parsedPaxSize = Number(rawPaxSize);
        if (!Number.isSafeInteger(parsedPaxSize) || parsedPaxSize < 0) {
          throw new BackupValidationError("Overflowing PAX size attribute");
        }
        paxNextSize = parsedPaxSize;
      }
      hasPendingPax = true;
      continue;
    }
    if (typeflag === "L") {
      if (pendingLongName !== void 0 || hasPendingPax) {
        throw new BackupValidationError(
          "Malformed archive: chained or mixed GNU LongName/PAX extended headers are forbidden"
        );
      }
      if (effectiveSize === 0 || effectiveSize > MAX_GNU_LONGNAME_BYTES) {
        throw new BackupValidationError(
          `Refusing invalid GNU LongName length (${effectiveSize} bytes; max ${MAX_GNU_LONGNAME_BYTES})`
        );
      }
      let endIdx = dataSlice.length;
      while (endIdx > 0 && dataSlice[endIdx - 1] === 0) {
        endIdx--;
      }
      const longName = dataSlice.subarray(0, endIdx).toString("utf8");
      if (longName.length === 0) {
        throw new BackupValidationError("Refusing empty GNU LongName header");
      }
      pendingLongName = longName;
      continue;
    }
    const overridePath = paxNextPath ?? pendingLongName;
    paxNextPath = void 0;
    paxNextSize = void 0;
    hasPendingPax = false;
    pendingLongName = void 0;
    const isRegularFile2 = typeflag === "0" || typeByte === 0;
    const isDirectory = typeflag === "5";
    if (!isRegularFile2 && !isDirectory) {
      throw new BackupValidationError(
        `Refusing unsafe archive entry typeflag "${typeflag}" (code ${typeByte}) in "${archivePath}" (symlinks, hardlinks, devices, FIFOs, LongLinks, and non-standard entries are blocked)`
      );
    }
    if (linkname.length > 0) {
      throw new BackupValidationError(
        `Refusing archive entry with non-empty linkname "${linkname}"`
      );
    }
    const rawEntry = overridePath !== void 0 ? overridePath : prefix.length > 0 ? `${prefix}/${headerName}` : headerName;
    if (rawEntry.length === 0) {
      throw new BackupValidationError("Refusing archive entry with empty path");
    }
    if (rawEntry.includes("\0")) {
      throw new BackupValidationError("Refusing archive entry containing NUL byte");
    }
    if (rawEntry.includes("\\")) {
      throw new BackupValidationError(
        `Refusing unsafe archive path with backslash: "${rawEntry}"`
      );
    }
    if (rawEntry.startsWith("/") || /^[A-Za-z]:/.test(rawEntry)) {
      throw new BackupValidationError(
        `Refusing absolute archive path: "${rawEntry}"`
      );
    }
    const rawSegments = rawEntry.split("/");
    if (rawSegments.some((seg) => seg === "..")) {
      throw new BackupValidationError(
        `Refusing path traversal archive entry: "${rawEntry}"`
      );
    }
    const normalized = normalizePosixRelative(rawEntry);
    if (!normalized || normalized === ".") {
      continue;
    }
    const resolvedDest = path2.resolve(resolvedTarget, normalized);
    if (resolvedDest !== resolvedTarget && !resolvedDest.startsWith(resolvedTarget + path2.sep)) {
      throw new BackupValidationError(
        `Refusing archive entry escaping target directory: "${rawEntry}"`
      );
    }
    const secretCheck = isSecretPath(normalized);
    if (secretCheck.isSecret) {
      throw new BackupValidationError(
        `Refusing archive containing secret path "${normalized}" (${secretCheck.reason})`
      );
    }
    if (forbidAllExcluded) {
      const excl = isExcludedBackupPath(normalized);
      if (excl.excluded) {
        throw new BackupValidationError(
          `Archive integrity check failed: excluded path "${normalized}" was present (${excl.reason})`
        );
      }
    }
    entries.push(normalized);
    if (isRegularFile2) {
      fileEntries.push(normalized);
      items.push({
        kind: "file",
        path: normalized,
        mode: headerMode,
        data: dataSlice
      });
    } else {
      items.push({
        kind: "dir",
        path: normalized,
        mode: headerMode,
        data: Buffer.alloc(0)
      });
    }
  }
  if (hasPendingPax || pendingLongName !== void 0) {
    throw new BackupValidationError(
      "Malformed archive: truncated archive with dangling PAX or GNU LongName header"
    );
  }
  return { entries, fileEntries, items };
}
function verifyChecksumSidecar(originalArchivePath, privateArchiveCopyPath) {
  const checksumPath = `${originalArchivePath}.sha256`;
  if (!fs.existsSync(checksumPath)) {
    return { checksumVerified: false, checksumPath: null };
  }
  const stat = fs.lstatSync(checksumPath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new BackupValidationError(
      `Refusing non-regular SHA-256 sidecar file: ${checksumPath}`
    );
  }
  const raw = fs.readFileSync(checksumPath, "utf8").trim();
  const firstLine = raw.split(/\r?\n/).find((l) => l.trim().length > 0) ?? "";
  const match = firstLine.match(/^([0-9a-f]{64})(?:\s+\*?(.+))?$/i);
  if (!match) {
    throw new BackupValidationError(
      `Malformed SHA-256 checksum sidecar: ${checksumPath}`
    );
  }
  const sidecarFilename = match[2]?.trim();
  if (sidecarFilename) {
    const cleanedSidecarName = sidecarFilename.replace(/^\.\//, "");
    const expectedBasename = path2.basename(originalArchivePath);
    if (cleanedSidecarName.includes("/") || cleanedSidecarName.includes("\\") || cleanedSidecarName !== expectedBasename) {
      throw new BackupValidationError(
        `SHA-256 sidecar filename mismatch: expected "${expectedBasename}", got "${sidecarFilename}"`
      );
    }
  }
  const expectedHex = match[1].toLowerCase();
  const actualHex = computeFileSha256(privateArchiveCopyPath).toLowerCase();
  const expectedBuf = Buffer.from(expectedHex, "hex");
  const actualBuf = Buffer.from(actualHex, "hex");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    throw new BackupValidationError(
      `SHA-256 checksum mismatch for "${originalArchivePath}" (expected ${expectedHex}, got ${actualHex})`
    );
  }
  return { checksumVerified: true, checksumPath };
}
function assertNoSymlinkAncestors(rootDir, relFilePath) {
  const segments = relFilePath.split("/").filter(Boolean);
  let cursor = path2.resolve(rootDir);
  for (let i = 0; i < segments.length; i++) {
    cursor = path2.join(cursor, segments[i]);
    try {
      const st = fs.lstatSync(cursor);
      if (st.isSymbolicLink()) {
        throw new BackupValidationError(
          `Refusing to restore through symbolic link at "${cursor}"`
        );
      }
    } catch (err) {
      if (err instanceof BackupValidationError) throw err;
      const code = err.code;
      if (code === "ENOENT") {
        break;
      }
      throw err;
    }
  }
}
function runBackup(options = {}) {
  const dir = resolveOwnSetupDir(options.dir);
  const dryRun = options.dryRun === true;
  let dirStat;
  try {
    dirStat = fs.lstatSync(dir);
  } catch {
    throw new BackupValidationError(
      `OwnSetup directory does not exist: ${dir} (run \`ownsetup-helper init\` first)`
    );
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new BackupValidationError(
      `OwnSetup directory must be a real directory (not a symlink): ${dir}`
    );
  }
  const archivePath = options.out && options.out.trim().length > 0 ? expandHomeDir(options.out.trim()) : path2.resolve(process.cwd(), `ownsetup-backup-${formatTimestampUtc()}.tar.gz`);
  const checksumPath = `${archivePath}.sha256`;
  const { included, excluded } = collectBackupEntries(dir, archivePath, checksumPath);
  if (included.length === 0) {
    throw new BackupValidationError(
      `No portable files found to back up in ${dir} (all entries were excluded or directory is empty)`
    );
  }
  if (dryRun) {
    return {
      dir,
      archivePath,
      checksumPath,
      dryRun: true,
      included,
      excluded,
      sha256: null,
      sizeBytes: null
    };
  }
  fs.mkdirSync(path2.dirname(archivePath), { recursive: true, mode: 493 });
  const privateTmpDir = makePrivateTempDir("ownsetup-backup-");
  const tmpArchivePath = path2.join(
    path2.dirname(archivePath),
    `.${path2.basename(archivePath)}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`
  );
  try {
    const prefixedArgs = included.map((rel) => `./${rel}`);
    const totalArgBytes = prefixedArgs.reduce((acc, s) => acc + Buffer.byteLength(s) + 1, 0);
    if (totalArgBytes <= MAX_INLINE_TAR_ARGS_BYTES) {
      execFileSync("tar", ["-czf", tmpArchivePath, "-C", dir, "--", ...prefixedArgs], {
        stdio: ["ignore", "pipe", "pipe"]
      });
    } else {
      const stageDir = path2.join(privateTmpDir, "stage");
      fs.mkdirSync(stageDir, { recursive: true, mode: 448 });
      for (const rel of included) {
        const srcFull = path2.join(dir, rel);
        const dstFull = path2.join(stageDir, rel);
        fs.mkdirSync(path2.dirname(dstFull), { recursive: true, mode: 493 });
        fs.copyFileSync(srcFull, dstFull);
      }
      execFileSync("tar", ["-czf", tmpArchivePath, "-C", stageDir, "."], {
        stdio: ["ignore", "pipe", "pipe"]
      });
    }
    const inspected = inspectAndValidateArchive(tmpArchivePath, dir, true);
    const allowedSet = new Set(included);
    const actualFiles = [...inspected.fileEntries].sort();
    const expectedFiles = [...included].sort();
    for (const entry of inspected.entries) {
      if (isSecretPath(entry).isSecret) {
        throw new BackupValidationError(
          `Archive integrity check failed: secret entry "${entry}" found in archive`
        );
      }
    }
    if (actualFiles.length !== expectedFiles.length || actualFiles.some((f, idx) => f !== expectedFiles[idx] || !allowedSet.has(f))) {
      throw new BackupValidationError(
        `Archive integrity check failed: produced file set does not match allowlist`
      );
    }
    const sha256 = computeFileSha256(tmpArchivePath);
    const sizeBytes = fs.statSync(tmpArchivePath).size;
    fs.renameSync(tmpArchivePath, archivePath);
    writeFileAtomicBytes(
      checksumPath,
      `${sha256}  ${path2.basename(archivePath)}
`,
      420
    );
    return {
      dir,
      archivePath,
      checksumPath,
      dryRun: false,
      included,
      excluded,
      sha256,
      sizeBytes
    };
  } catch (err) {
    try {
      if (fs.existsSync(tmpArchivePath)) fs.unlinkSync(tmpArchivePath);
    } catch {
    }
    throw err;
  } finally {
    normalizeTreePermissions(privateTmpDir);
    fs.rmSync(privateTmpDir, { recursive: true, force: true });
  }
}
function runRestore(options) {
  if (!options.archive || options.archive.trim().length === 0) {
    throw new BackupValidationError("Archive path is required for restore");
  }
  const archivePath = expandHomeDir(options.archive.trim());
  if (!fs.existsSync(archivePath) || !fs.statSync(archivePath).isFile()) {
    throw new BackupValidationError(`Backup archive not found: ${archivePath}`);
  }
  const targetDir = resolveOwnSetupDir(options.target);
  const dryRun = options.dryRun === true;
  const privateTmpDir = makePrivateTempDir("ownsetup-restore-");
  const privateArchivePath = path2.join(privateTmpDir, "archive.tar.gz");
  try {
    fs.copyFileSync(archivePath, privateArchivePath);
    if (process.platform !== "win32") {
      fs.chmodSync(privateArchivePath, 384);
    }
    const { checksumVerified, checksumPath } = verifyChecksumSidecar(
      archivePath,
      privateArchivePath
    );
    const { entries, items } = inspectAndValidateArchive(
      privateArchivePath,
      targetDir,
      false
    );
    if (entries.length === 0) {
      throw new BackupValidationError(
        `Backup archive contains no restorable entries: ${archivePath}`
      );
    }
    if (dryRun) {
      return {
        archivePath,
        targetDir,
        dryRun: true,
        checksumVerified,
        checksumPath,
        entries,
        restoredFiles: []
      };
    }
    fs.mkdirSync(targetDir, { recursive: true, mode: 493 });
    const targetStat = fs.lstatSync(targetDir);
    if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
      throw new BackupValidationError(
        `Restore target must be a real directory (not a symlink): ${targetDir}`
      );
    }
    const tmpStageDir = path2.join(privateTmpDir, "staged");
    fs.mkdirSync(tmpStageDir, { recursive: true, mode: 448 });
    const resolvedStage = path2.resolve(tmpStageDir);
    for (const item of items) {
      const stagedFull = path2.resolve(resolvedStage, item.path);
      if (stagedFull !== resolvedStage && !stagedFull.startsWith(resolvedStage + path2.sep)) {
        throw new BackupValidationError(
          `Refusing path escaping staging directory: "${item.path}"`
        );
      }
      assertNoSymlinkAncestors(resolvedStage, item.path);
      if (item.kind === "dir") {
        fs.mkdirSync(stagedFull, { recursive: true, mode: 448 });
      } else {
        fs.mkdirSync(path2.dirname(stagedFull), { recursive: true, mode: 448 });
        const stagedMode = (item.mode & 73) !== 0 ? 448 : 384;
        writeFileAtomicBytes(stagedFull, item.data, stagedMode);
      }
    }
    const restoredFiles = [];
    const copyWalk = (srcCurrent, relPrefix) => {
      const dirEntries = fs.readdirSync(srcCurrent, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of dirEntries) {
        const srcFull = path2.join(srcCurrent, entry.name);
        const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
        const srcStat = fs.lstatSync(srcFull);
        if (srcStat.isSymbolicLink()) {
          throw new BackupValidationError(
            `Refusing symbolic link in staged restore tree: "${relPosix}"`
          );
        }
        const secretCheck = isSecretPath(relPosix);
        if (secretCheck.isSecret) {
          throw new BackupValidationError(
            `Refusing to restore secret path "${relPosix}" (${secretCheck.reason})`
          );
        }
        const destFull = path2.resolve(targetDir, relPosix);
        const resolvedTarget = path2.resolve(targetDir);
        if (destFull !== resolvedTarget && !destFull.startsWith(resolvedTarget + path2.sep)) {
          throw new BackupValidationError(
            `Refusing path escaping target directory: "${relPosix}"`
          );
        }
        assertNoSymlinkAncestors(targetDir, relPosix);
        if (srcStat.isDirectory()) {
          fs.mkdirSync(destFull, { recursive: true, mode: 493 });
          copyWalk(srcFull, relPosix);
        } else if (srcStat.isFile()) {
          fs.mkdirSync(path2.dirname(destFull), { recursive: true, mode: 493 });
          const safeMode = (srcStat.mode & 73) !== 0 ? 493 : 420;
          const bytes = fs.readFileSync(srcFull);
          writeFileAtomicBytes(destFull, bytes, safeMode);
          restoredFiles.push(relPosix);
        } else {
          throw new BackupValidationError(
            `Refusing non-regular file in staged restore tree: "${relPosix}"`
          );
        }
      }
    };
    copyWalk(tmpStageDir, "");
    return {
      archivePath,
      targetDir,
      dryRun: false,
      checksumVerified,
      checksumPath,
      entries,
      restoredFiles
    };
  } finally {
    normalizeTreePermissions(privateTmpDir);
    fs.rmSync(privateTmpDir, { recursive: true, force: true });
  }
}
function formatBackupSummary(result) {
  const lines = [
    result.dryRun ? `OwnSetup Backup (DRY RUN) \u2014 ${result.dir}` : `OwnSetup Backup \u2014 ${result.dir}`,
    "\u2500".repeat(72),
    `Archive:   ${result.archivePath}`,
    `Checksum:  ${result.checksumPath}${result.sha256 ? ` (sha256: ${result.sha256})` : " (not written in dry-run)"}`,
    `Included:  ${result.included.length} file(s)`,
    `Excluded:  ${result.excluded.length} item(s) (secrets, .vault/, .env*, keys, node_modules, caches)`
  ];
  if (result.sizeBytes !== null) {
    lines.push(`Size:      ${result.sizeBytes} bytes`);
  }
  if (result.dryRun) {
    lines.push("");
    lines.push("Files that would be archived:");
    for (const file of result.included) {
      lines.push(`  + ${file}`);
    }
    if (result.excluded.length > 0) {
      lines.push("Excluded items:");
      for (const item of result.excluded) {
        lines.push(`  - ${item.path} (${item.reason})`);
      }
    }
  }
  lines.push("\u2500".repeat(72));
  lines.push(
    result.dryRun ? "Dry-run complete. Re-run without --dry-run to write the archive." : "Backup complete. Secrets (.vault/, .env*, *.key, *.pem) were strictly excluded."
  );
  return lines.join("\n");
}
function formatRestoreSummary(result) {
  const lines = [
    result.dryRun ? `OwnSetup Restore (DRY RUN) \u2014 ${result.targetDir}` : `OwnSetup Restore \u2014 ${result.targetDir}`,
    "\u2500".repeat(72),
    `Archive:   ${result.archivePath}`,
    `Checksum:  ${result.checksumVerified ? `verified (${result.checksumPath})` : "no .sha256 sidecar found (archive structure verified)"}`,
    `Entries:   ${result.entries.length} validated entry/entries`
  ];
  if (result.dryRun) {
    lines.push("");
    lines.push("Entries that would be restored:");
    for (const entry of result.entries) {
      lines.push(`  + ${entry}`);
    }
  } else {
    lines.push(`Restored:  ${result.restoredFiles.length} file(s)`);
  }
  lines.push("\u2500".repeat(72));
  lines.push(
    result.dryRun ? "Dry-run complete. Re-run without --dry-run to restore files." : "Restore complete. Populate secrets locally with `ownsetup-helper vault` and run `ownsetup-helper doctor`."
  );
  return lines.join("\n");
}

// src/doctor.ts
import fs4 from "node:fs";
import path5 from "node:path";

// src/vault.ts
import crypto2 from "node:crypto";
import fs3 from "node:fs";
import http from "node:http";
import path4 from "node:path";

// src/init.ts
import fs2 from "node:fs";
import path3 from "node:path";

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
  const gitignorePath = path3.join(dir, ".gitignore");
  if (!fs2.existsSync(gitignorePath)) {
    const content = [
      "# OwnSetup secrets & runtime state",
      ...REQUIRED_GITIGNORE_RULES,
      "*.db-journal",
      "*.db-wal",
      "*.log",
      "node_modules/",
      ""
    ].join("\n");
    fs2.writeFileSync(gitignorePath, content, { mode: 420 });
    created.push(".gitignore");
    return;
  }
  const existing = fs2.readFileSync(gitignorePath, "utf8");
  const existingLines = new Set(
    existing.split(/\r?\n/).map((line) => line.trim())
  );
  const missing = REQUIRED_GITIGNORE_RULES.filter(
    (rule) => !existingLines.has(rule)
  );
  if (missing.length > 0) {
    const prefix = existing.endsWith("\n") || existing.length === 0 ? "" : "\n";
    fs2.appendFileSync(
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
  const fullPath = path3.join(rootDir, relPath);
  if (fs2.existsSync(fullPath)) {
    if (enforceModeOnExisting && process.platform !== "win32") {
      const stat = fs2.lstatSync(fullPath);
      if (!stat.isSymbolicLink()) {
        fs2.chmodSync(fullPath, mode);
      }
    }
    preserved.push(relPath);
    return;
  }
  fs2.mkdirSync(path3.dirname(fullPath), { recursive: true, mode: 493 });
  fs2.writeFileSync(fullPath, content, { mode });
  if (process.platform !== "win32") {
    fs2.chmodSync(fullPath, mode);
  }
  created.push(relPath);
}
function runInit(options = {}) {
  const dir = resolveOwnSetupDir(options.dir);
  const created = [];
  const preserved = [];
  if (!fs2.existsSync(dir)) {
    fs2.mkdirSync(dir, { recursive: true, mode: 493 });
    created.push(".");
  } else {
    preserved.push(".");
  }
  for (const subdir of REQUIRED_SUBDIRS) {
    const fullPath = path3.join(dir, subdir);
    const isVault = subdir === ".vault";
    if (!fs2.existsSync(fullPath)) {
      fs2.mkdirSync(fullPath, { recursive: true, mode: isVault ? 448 : 493 });
      if (isVault && process.platform !== "win32") {
        fs2.chmodSync(fullPath, 448);
      }
      created.push(`${subdir}/`);
    } else {
      if (isVault && process.platform !== "win32") {
        const stat = fs2.lstatSync(fullPath);
        if (!stat.isSymbolicLink()) {
          fs2.chmodSync(fullPath, 448);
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
    path3.join(".vault", ".env"),
    DEFAULT_VAULT_ENV,
    384,
    created,
    preserved,
    true
  );
  writeIfMissing(
    dir,
    path3.join("dashboard", "server.mjs"),
    DASHBOARD_SERVER_TEMPLATE,
    493,
    created,
    preserved
  );
  writeIfMissing(
    dir,
    path3.join("workflows", "_lib", "checkpoint.mjs"),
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
  return path4.join(root, ".vault", ".env");
}
function readVaultEntriesInternal(dir) {
  const envPath = getVaultEnvPath(dir);
  if (!fs3.existsSync(envPath)) {
    return /* @__PURE__ */ Object.create(null);
  }
  const content = fs3.readFileSync(envPath, "utf8");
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
  const dir = path4.dirname(targetPath);
  const base = path4.basename(targetPath);
  const tmpName = `.${base}.tmp.${process.pid}.${crypto2.randomBytes(8).toString("hex")}`;
  const tmpPath = path4.join(dir, tmpName);
  let fd;
  try {
    fd = fs3.openSync(
      tmpPath,
      fs3.constants.O_WRONLY | fs3.constants.O_CREAT | fs3.constants.O_EXCL,
      mode
    );
    fs3.writeFileSync(fd, content, "utf8");
    if (process.platform !== "win32") {
      fs3.fchmodSync(fd, mode);
    }
    fs3.fsyncSync(fd);
    fs3.closeSync(fd);
    fd = void 0;
    if (process.platform !== "win32") {
      fs3.chmodSync(tmpPath, mode);
    }
    fs3.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== void 0) {
      try {
        fs3.closeSync(fd);
      } catch {
      }
    }
    try {
      if (fs3.existsSync(tmpPath)) {
        fs3.unlinkSync(tmpPath);
      }
    } catch {
    }
    throw err;
  }
}
function writeVaultKeys(dir, updates) {
  const root = resolveOwnSetupDir(dir);
  const vaultDir = path4.join(root, ".vault");
  const envPath = path4.join(vaultDir, ".env");
  if (!fs3.existsSync(vaultDir)) {
    runInit({ dir: root });
  }
  if (process.platform !== "win32") {
    fs3.chmodSync(vaultDir, 448);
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
      Keys are written directly to <span class="path">${escapeHtml(path4.join(dir, ".vault", ".env"))}</span> with <code>0600</code> permissions.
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
  return crypto2.timingSafeEqual(submittedBuf, expectedBuf);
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
  const csrfToken = crypto2.randomBytes(16).toString("hex");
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
    return fs4.lstatSync(targetPath);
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
    const stat = safeLstat(path5.join(dir, sub));
    return !stat || !stat.isDirectory();
  });
  checks.push({
    id: "subdirs",
    label: "Standard subdirectories",
    status: missingSubdirs.length === 0 ? "PASS" : "FAIL",
    detail: missingSubdirs.length === 0 ? REQUIRED_SUBDIRS.join(", ") : `Missing or invalid: ${missingSubdirs.join(", ")}`
  });
  const gitignorePath = path5.join(dir, ".gitignore");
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
      fs4.readFileSync(gitignorePath, "utf8").split(/\r?\n/).map((l) => l.trim())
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
  const vaultDir = path5.join(dir, ".vault");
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
  const vaultEnv = path5.join(vaultDir, ".env");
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
  const stackPath = path5.join(dir, "stack.json");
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
      const parsed = JSON.parse(fs4.readFileSync(stackPath, "utf8"));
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
    const p = path5.join(dir, file);
    const stat = safeLstat(p);
    return !stat || !stat.isFile() || fs4.readFileSync(p, "utf8").trim().length === 0;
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

// src/push.ts
import { execFileSync as execFileSync2 } from "node:child_process";
import fs5 from "node:fs";
import path6 from "node:path";
var PushValidationError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "PushValidationError";
  }
};
var DEFAULT_REMOTE_DIR = "~/ownsetup";
var PUSH_RSYNC_EXCLUDES = [
  ".[vV][aA][uU][lL][tT]",
  ".[vV][aA][uU][lL][tT]/",
  ".[vV][aA][uU][lL][tT]/**",
  ".[eE][nN][vV]",
  ".[eE][nN][vV]/",
  ".[eE][nN][vV].*",
  ".[eE][nN][vV].*/",
  "*.[kK][eE][yY]",
  "*.[pP][eE][mM]",
  "node_modules",
  "node_modules/",
  ".cache",
  ".cache/",
  "tmp",
  "tmp/",
  ".tmp",
  ".tmp/",
  "__pycache__",
  "__pycache__/",
  ".pytest_cache",
  ".pytest_cache/",
  "*.[lL][oO][gG]",
  "*.[tT][mM][pP]",
  "*.[tT][eE][mM][pP]",
  "*.[bB][aA][kK]",
  "*.[sS][wW][pP]",
  "*.[sS][wW][oO]",
  "*.db-journal",
  "*.db-wal",
  "*.db-shm",
  ".ownsetup-*.tmp.*",
  ".DS_Store",
  "Thumbs.db"
];
var USER_PATTERN = /^[a-z_][a-z0-9._-]{0,31}$/i;
var HOSTNAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
var IPV4_CANDIDATE_PATTERN = /^[0-9.]+$/;
var REMOTE_DIR_PATTERN = /^(?:~\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+|\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+)$/;
function isValidIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const num = Number(part);
    if (num < 0 || num > 255) return false;
  }
  return true;
}
function validatePushTarget(rawTarget) {
  if (typeof rawTarget !== "string") {
    throw new PushValidationError("Push --target must be a <user@host> string");
  }
  const target = rawTarget.trim();
  if (target.length === 0 || target.length > 255) {
    throw new PushValidationError(
      "Invalid --target: must be a non-empty <user@host> (max 255 chars)"
    );
  }
  if (target.startsWith("-")) {
    throw new PushValidationError(
      `Invalid --target "${target}": leading "-" is forbidden (option injection blocked)`
    );
  }
  if (/[\s"'`$;|&<>()\\/:*?[\]~!\0\r\n]/.test(target)) {
    throw new PushValidationError(
      `Invalid --target "${target}": contains forbidden characters`
    );
  }
  const parts = target.split("@");
  if (parts.length !== 2) {
    throw new PushValidationError(
      `Invalid --target "${target}": expected exact format <user@host>`
    );
  }
  const [user, host] = parts;
  if (!USER_PATTERN.test(user)) {
    throw new PushValidationError(
      `Invalid username in --target "${target}": must match POSIX username rules`
    );
  }
  if (host.startsWith("-") || host.length === 0 || host.length > 253) {
    throw new PushValidationError(
      `Invalid hostname in --target "${target}"`
    );
  }
  const validHost = IPV4_CANDIDATE_PATTERN.test(host) ? isValidIpv4(host) : HOSTNAME_PATTERN.test(host);
  if (!validHost) {
    throw new PushValidationError(
      `Invalid hostname or IPv4 address in --target "${target}"`
    );
  }
  return { target: `${user}@${host}`, user, host };
}
function validateRemoteDir(rawRemoteDir) {
  if (typeof rawRemoteDir !== "string") {
    throw new PushValidationError("Invalid --remote-dir: must be a string path");
  }
  const trimmed = rawRemoteDir.trim().replace(/\/+$/, "");
  if (!trimmed || trimmed.length > 255) {
    throw new PushValidationError(
      "Invalid --remote-dir: must be a non-empty path (e.g. ~/ownsetup)"
    );
  }
  if (trimmed.startsWith("-")) {
    throw new PushValidationError(
      `Invalid --remote-dir "${trimmed}": leading "-" is forbidden`
    );
  }
  if (!REMOTE_DIR_PATTERN.test(trimmed)) {
    throw new PushValidationError(
      `Invalid --remote-dir "${trimmed}": must start with ~/ or / and use only safe path characters [A-Za-z0-9._/-]`
    );
  }
  const segments = trimmed.split("/").filter(Boolean);
  if (segments.some((seg) => seg === ".." || seg === ".")) {
    throw new PushValidationError(
      `Invalid --remote-dir "${trimmed}": path traversal segments are forbidden`
    );
  }
  return trimmed;
}
function formatShellArg(arg) {
  if (/^[A-Za-z0-9._/@:~+-]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}
function formatCommand(bin, args) {
  return [bin, ...args.map(formatShellArg)].join(" ");
}
function buildRemoteDoctorCommand(remoteDir) {
  const remoteExpr = remoteDir.startsWith("~/") ? `"$HOME/${remoteDir.slice(2)}"` : `"${remoteDir}"`;
  const inner = `if [ -x ${remoteExpr}/bin/ownsetup-helper ]; then ${remoteExpr}/bin/ownsetup-helper doctor --dir ${remoteExpr}; else ownsetup-helper doctor --dir ${remoteExpr}; fi`;
  return `sh -c '${inner}'`;
}
function preflightScanLocalSecrets(localDir) {
  let rootStat;
  try {
    rootStat = fs5.lstatSync(localDir);
  } catch {
    return [];
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return [];
  }
  const detectedSecrets = [];
  const walk = (currentDir, relPrefix) => {
    let entries;
    try {
      entries = fs5.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path6.join(currentDir, entry.name);
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      let st;
      try {
        st = fs5.lstatSync(fullPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        continue;
      }
      if (isSecretPath(relPosix).isSecret) {
        detectedSecrets.push(st.isDirectory() ? `${relPosix}/` : relPosix);
        continue;
      }
      if (st.isDirectory()) {
        if (entry.name === "node_modules") continue;
        walk(fullPath, relPosix);
      }
    }
  };
  walk(localDir, "");
  return detectedSecrets;
}
function buildPushPlan(options) {
  if (options.dryRun === true && options.execute === true) {
    throw new PushValidationError(
      "Cannot specify both --dry-run and --execute for `ownsetup-helper push`"
    );
  }
  const { target } = validatePushTarget(options.target);
  const remoteDir = validateRemoteDir(options.remoteDir ?? DEFAULT_REMOTE_DIR);
  const localDir = resolveOwnSetupDir(options.dir);
  const detectedSecretPaths = preflightScanLocalSecrets(localDir);
  const excludes = [...PUSH_RSYNC_EXCLUDES];
  for (const secretRel of detectedSecretPaths) {
    const cleanRel = secretRel.replace(/\/$/, "");
    const anchored = `/${cleanRel}`;
    if (!excludes.includes(anchored) && /[*?[\]]/.test(cleanRel)) {
      excludes.push(anchored);
    }
  }
  const rsyncArgs = [
    "-rptz",
    "--no-links",
    "--no-devices",
    "--no-specials",
    ...excludes.flatMap((pattern) => ["--exclude", pattern]),
    "--",
    `${localDir}/`,
    `${target}:${remoteDir}/`
  ];
  const remoteDoctorScript = buildRemoteDoctorCommand(remoteDir);
  const sshArgs = ["--", target, remoteDoctorScript];
  const dryRun = options.execute !== true;
  return {
    localDir,
    target,
    remoteDir,
    dryRun,
    executed: false,
    excludes,
    detectedSecretPaths,
    commands: {
      rsync: {
        bin: "rsync",
        args: rsyncArgs,
        display: formatCommand("rsync", rsyncArgs)
      },
      remoteDoctor: {
        bin: "ssh",
        args: sshArgs,
        display: formatCommand("ssh", sshArgs)
      }
    }
  };
}
function runPush(options) {
  const plan = buildPushPlan(options);
  if (plan.dryRun) {
    return plan;
  }
  let localStat;
  try {
    localStat = fs5.lstatSync(plan.localDir);
  } catch {
    throw new PushValidationError(
      `Local OwnSetup directory does not exist: ${plan.localDir} (run \`ownsetup-helper init\` first)`
    );
  }
  if (localStat.isSymbolicLink() || !localStat.isDirectory()) {
    throw new PushValidationError(
      `Local OwnSetup directory must be a real directory: ${plan.localDir}`
    );
  }
  const rsyncOut = execFileSync2(plan.commands.rsync.bin, plan.commands.rsync.args, {
    encoding: "utf8",
    stdio: ["inherit", "pipe", "pipe"]
  });
  const doctorOut = execFileSync2(
    plan.commands.remoteDoctor.bin,
    plan.commands.remoteDoctor.args,
    {
      encoding: "utf8",
      stdio: ["inherit", "pipe", "pipe"]
    }
  );
  return {
    ...plan,
    executed: true,
    output: {
      rsync: rsyncOut,
      remoteDoctor: doctorOut
    }
  };
}
function formatPushSummary(result) {
  const lines = [
    result.dryRun ? `OwnSetup VPS Push (DRY RUN) \u2014 ${result.localDir} \u2192 ${result.target}:${result.remoteDir}` : `OwnSetup VPS Push \u2014 ${result.localDir} \u2192 ${result.target}:${result.remoteDir}`,
    "\u2500".repeat(72),
    `Secret safety: .vault/, .env, .env.*, *.key, *.pem (case-insensitive) & symlinks/devices are STRICTLY EXCLUDED (${result.detectedSecretPaths.length} local secret path(s) shielded).`,
    "",
    "1. Sync portable files (rsync):",
    `   ${result.commands.rsync.display}`,
    "",
    "2. Verify remote workspace health (ssh):",
    `   ${result.commands.remoteDoctor.display}`,
    "\u2500".repeat(72)
  ];
  if (result.dryRun) {
    lines.push(
      "Dry-run only (no files were transferred). Pass `--execute` to run the sync."
    );
    lines.push(
      "After syncing, populate secrets directly on the VPS using `ownsetup-helper vault`."
    );
  } else {
    lines.push("Push complete.");
    if (result.output?.remoteDoctor.trim()) {
      lines.push("");
      lines.push(result.output.remoteDoctor.trim());
    }
  }
  return lines.join("\n");
}

// src/status.ts
import fs6 from "node:fs";
import path7 from "node:path";
function safeLstat2(targetPath) {
  try {
    return fs6.lstatSync(targetPath);
  } catch {
    return null;
  }
}
function isRegularFile(targetPath) {
  const stat = safeLstat2(targetPath);
  return stat !== null && !stat.isSymbolicLink() && stat.isFile();
}
function isRealDir(targetPath) {
  const stat = safeLstat2(targetPath);
  return stat !== null && !stat.isSymbolicLink() && stat.isDirectory();
}
function toStringArray(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === "string" && item.trim().length > 0).map((item) => item.trim());
}
function formatOctalMode(mode) {
  return `0${(mode & 511).toString(8).padStart(3, "0")}`;
}
function inspectVaultPermissions(dir) {
  const vaultDir = path7.join(dir, ".vault");
  const vaultEnv = path7.join(vaultDir, ".env");
  const dirStat = safeLstat2(vaultDir);
  const envStat = safeLstat2(vaultEnv);
  const issues = [];
  let dirExists = false;
  let dirMode = null;
  let dirOk = false;
  if (!dirStat) {
    issues.push("Missing .vault/ directory");
  } else if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    issues.push(".vault/ must be a real directory (symlinks are rejected)");
  } else {
    dirExists = true;
    if (process.platform === "win32") {
      dirMode = "windows-acl";
      dirOk = true;
    } else {
      const mode = dirStat.mode & 511;
      dirMode = formatOctalMode(mode);
      if (mode === 448) {
        dirOk = true;
      } else {
        issues.push(`.vault/ has insecure mode ${dirMode} (expected 0700)`);
      }
    }
  }
  let envExists = false;
  let envMode = null;
  let envOk = false;
  if (!envStat) {
    issues.push("Missing .vault/.env file");
  } else if (envStat.isSymbolicLink() || !envStat.isFile()) {
    issues.push(".vault/.env must be a regular file (symlinks are rejected)");
  } else {
    envExists = true;
    if (process.platform === "win32") {
      envMode = "windows-acl";
      envOk = true;
    } else {
      const mode = envStat.mode & 511;
      envMode = formatOctalMode(mode);
      if (mode === 384) {
        envOk = true;
      } else {
        issues.push(`.vault/.env has insecure mode ${envMode} (expected 0600)`);
      }
    }
  }
  return {
    ok: dirOk && envOk,
    dirExists,
    envExists,
    dirMode,
    envMode,
    issues
  };
}
function listWorkflowScripts(dir) {
  const wfDir = path7.join(dir, "workflows");
  if (!isRealDir(wfDir)) return [];
  const scripts = [];
  for (const entry of fs6.readdirSync(wfDir, { withFileTypes: true })) {
    if (entry.name.startsWith(".") || entry.name === "_lib" || entry.name === "checkpoints") {
      continue;
    }
    if (!entry.isSymbolicLink() && entry.isFile() && /\.(mjs|js|ts|py|sh)$/i.test(entry.name)) {
      scripts.push(entry.name);
    }
  }
  scripts.sort((a, b) => a.localeCompare(b));
  return scripts;
}
function countCheckpoints(dir) {
  const cpDir = path7.join(dir, "workflows", "checkpoints");
  if (!isRealDir(cpDir)) return 0;
  let count = 0;
  for (const entry of fs6.readdirSync(cpDir, { withFileTypes: true })) {
    if (!entry.isSymbolicLink() && entry.isFile() && entry.name.endsWith(".json")) {
      count++;
    }
  }
  return count;
}
function runStatus(options = {}) {
  const dir = resolveOwnSetupDir(options.dir);
  const initialized = isRealDir(dir);
  const stackPath = path7.join(dir, "stack.json");
  const stackExists = initialized && isRegularFile(stackPath);
  let stackValid = false;
  let schemaVersion = null;
  let compute = null;
  let outcomes = [];
  let oss = [];
  let apis = [];
  let harnesses = [];
  let requiredEnvVars = [];
  let updatedAt = null;
  if (stackExists) {
    try {
      const parsed = JSON.parse(fs6.readFileSync(stackPath, "utf8"));
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        const components = parsed.components !== null && typeof parsed.components === "object" && !Array.isArray(parsed.components) ? parsed.components : null;
        stackValid = typeof parsed.schemaVersion === "number" && components !== null;
        schemaVersion = typeof parsed.schemaVersion === "number" ? parsed.schemaVersion : null;
        compute = typeof parsed.compute === "string" ? parsed.compute : null;
        outcomes = toStringArray(parsed.outcomes);
        oss = components ? toStringArray(components.oss) : [];
        apis = components ? toStringArray(components.apis) : [];
        harnesses = toStringArray(parsed.harnesses);
        requiredEnvVars = toStringArray(parsed.requiredEnvVars);
        updatedAt = typeof parsed.updatedAt === "string" ? parsed.updatedAt : null;
      }
    } catch {
      stackValid = false;
    }
  }
  const rootStat = safeLstat2(dir);
  const permissions = initialized ? inspectVaultPermissions(dir) : {
    ok: false,
    dirExists: false,
    envExists: false,
    dirMode: null,
    envMode: null,
    issues: [
      rootStat?.isSymbolicLink() ? "OwnSetup root directory must be a real directory (symlinks are rejected)" : "OwnSetup directory is not initialized"
    ]
  };
  let keyNames = [];
  let missingRequiredKeys = [];
  if (initialized && permissions.dirExists && permissions.envExists) {
    const allStatus = getVaultStatus(dir, []);
    keyNames = Object.keys(allStatus).filter((k) => Object.hasOwn(allStatus, k) && allStatus[k] === "configured").sort();
    if (requiredEnvVars.length > 0) {
      const reqStatus = getVaultStatus(dir, requiredEnvVars);
      missingRequiredKeys = requiredEnvVars.filter(
        (k) => !Object.hasOwn(reqStatus, k) || reqStatus[k] !== "configured"
      );
    }
  } else {
    missingRequiredKeys = [...requiredEnvVars];
  }
  const dashboardExists = initialized && isRegularFile(path7.join(dir, "dashboard", "server.mjs"));
  const checkpointHelperExists = initialized && isRegularFile(path7.join(dir, "workflows", "_lib", "checkpoint.mjs"));
  const workflowsDirExists = initialized && isRealDir(path7.join(dir, "workflows"));
  const workflowScripts = initialized ? listWorkflowScripts(dir) : [];
  const checkpointCount = initialized ? countCheckpoints(dir) : 0;
  return {
    dir,
    initialized,
    stack: {
      exists: stackExists,
      valid: stackValid,
      schemaVersion,
      compute,
      outcomes,
      tools: {
        oss,
        apis,
        harnesses
      },
      requiredEnvVars,
      updatedAt
    },
    vault: {
      keyCount: keyNames.length,
      keyNames,
      missingRequiredKeys,
      permissions
    },
    starter: {
      dashboardExists,
      checkpointHelperExists,
      workflowsDirExists,
      workflowScripts,
      checkpointCount
    },
    configs: {
      gitignore: initialized && isRegularFile(path7.join(dir, ".gitignore")),
      targetsYaml: initialized && isRegularFile(path7.join(dir, "targets.yaml")),
      preferencesYaml: initialized && isRegularFile(path7.join(dir, "preferences.yaml"))
    }
  };
}
function formatStatusSummary(result) {
  const lines = [
    `OwnSetup Status \u2014 ${result.dir}`,
    "\u2500".repeat(72)
  ];
  if (!result.initialized) {
    lines.push("Initialized:   no (run `ownsetup-helper init` to scaffold this directory)");
    lines.push("\u2500".repeat(72));
    return lines.join("\n");
  }
  const computeLabel = result.stack.compute ?? "unknown";
  lines.push(
    `Initialized:   yes (compute: ${computeLabel}${result.stack.valid ? "" : ", stack.json invalid/missing"})`
  );
  lines.push(
    `Outcomes:      ${result.stack.outcomes.length > 0 ? result.stack.outcomes.join(", ") : "none"}`
  );
  lines.push(
    `Tools (OSS):   ${result.stack.tools.oss.length > 0 ? result.stack.tools.oss.join(", ") : "none"}`
  );
  lines.push(
    `Tools (APIs):  ${result.stack.tools.apis.length > 0 ? result.stack.tools.apis.join(", ") : "none"}`
  );
  lines.push(
    `Harnesses:     ${result.stack.tools.harnesses.length > 0 ? result.stack.tools.harnesses.join(", ") : "none"}`
  );
  const keyList = result.vault.keyNames.length > 0 ? ` [${result.vault.keyNames.join(", ")}]` : "";
  lines.push(`Vault keys:    ${result.vault.keyCount} configured${keyList}`);
  if (result.vault.missingRequiredKeys.length > 0) {
    lines.push(`Missing keys:  ${result.vault.missingRequiredKeys.join(", ")}`);
  }
  const perms = result.vault.permissions;
  const permsText = perms.ok ? `OK (.vault ${perms.dirMode ?? "ok"}, .vault/.env ${perms.envMode ?? "ok"})` : `WARN (${perms.issues.join("; ")})`;
  lines.push(`Vault perms:   ${permsText}`);
  lines.push(
    `Dashboard:     ${result.starter.dashboardExists ? "present (dashboard/server.mjs)" : "missing"}`
  );
  const wfParts = [
    result.starter.checkpointHelperExists ? "checkpoint helper present" : "checkpoint helper missing",
    `${result.starter.workflowScripts.length} workflow(s)${result.starter.workflowScripts.length > 0 ? ` [${result.starter.workflowScripts.join(", ")}]` : ""}`,
    `${result.starter.checkpointCount} checkpoint(s)`
  ];
  lines.push(`Workflows:     ${wfParts.join("; ")}`);
  lines.push("\u2500".repeat(72));
  return lines.join("\n");
}

// src/cli.ts
function printHelp() {
  process.stdout.write(`ownsetup-helper v${HELPER_VERSION}
Tiny, auditable local setup, zero-leak vault, status, backup/restore, VPS push, and doctor CLI for OwnSetup.

Usage:
  ownsetup-helper init [--dir <path>] [--json]
  ownsetup-helper status [--dir <path>] [--json]
  ownsetup-helper vault [--dir <path>] --need KEY1,KEY2 [--port ${DEFAULT_VAULT_PORT}] [--status-only]
  ownsetup-helper doctor [--dir <path>] [--need KEY1,KEY2] [--check-url <url>] [--json]
  ownsetup-helper backup [--dir <path>] [--out <path>] [--dry-run] [--json]
  ownsetup-helper restore <archive> [--target <dir>] [--dry-run] [--json]
  ownsetup-helper push --target <user@host> [--dir <path>] [--remote-dir ${DEFAULT_REMOTE_DIR}] [--dry-run] [--execute] [--json]

Options:
  --dir <path>         Override default ~/ownsetup (or $OWNSETUP_HOME) directory
  --need KEY1,KEY2     Comma-separated env var names to inspect or collect
  --port <port>        Localhost port for vault UI (default: ${DEFAULT_VAULT_PORT}, binds 127.0.0.1 only)
  --status-only        Print JSON key presence ONLY (never secret values) and exit
  --check-url <url>    Optional HTTP endpoint to probe during doctor (repeatable)
  --out <path>         Output .tar.gz path for backup (writes <out>.sha256 sidecar)
  --target <val>       Target directory for restore, or <user@host> for push
  --remote-dir <path>  Remote directory on VPS for push (default: ${DEFAULT_REMOTE_DIR})
  --dry-run            Preview planned backup, restore, or push without making changes
  --execute            Execute rsync + remote doctor for push (defaults to dry-run)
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
function requireValue(args, index, flagName) {
  const next = args[index];
  if (next === void 0) {
    throw new Error(`Missing value for ${flagName}`);
  }
  return next;
}
function parseFlags(args) {
  let dir;
  const need = [];
  let port;
  let statusOnly = false;
  let json = false;
  const checkEndpoints = [];
  let out;
  let target;
  let remoteDir;
  let dryRun = false;
  let execute = false;
  let help = false;
  const positionals = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--") {
      positionals.push(...args.slice(i + 1));
      break;
    } else if (arg === "-h" || arg === "--help") {
      help = true;
    } else if (arg === "--dir") {
      dir = requireValue(args, ++i, "--dir");
    } else if (arg.startsWith("--dir=")) {
      dir = arg.slice("--dir=".length);
    } else if (arg === "--need") {
      const val = requireValue(args, ++i, "--need");
      need.push(...val.split(",").map((s) => s.trim()).filter(Boolean));
    } else if (arg.startsWith("--need=")) {
      need.push(
        ...arg.slice("--need=".length).split(",").map((s) => s.trim()).filter(Boolean)
      );
    } else if (arg === "--port") {
      const next = requireValue(args, ++i, "--port");
      port = parsePortValue(next);
    } else if (arg.startsWith("--port=")) {
      port = parsePortValue(arg.slice("--port=".length));
    } else if (arg === "--status-only") {
      statusOnly = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--check-url") {
      checkEndpoints.push(requireValue(args, ++i, "--check-url"));
    } else if (arg.startsWith("--check-url=")) {
      checkEndpoints.push(arg.slice("--check-url=".length));
    } else if (arg === "--out") {
      out = requireValue(args, ++i, "--out");
    } else if (arg.startsWith("--out=")) {
      out = arg.slice("--out=".length);
    } else if (arg === "--target") {
      target = requireValue(args, ++i, "--target");
    } else if (arg.startsWith("--target=")) {
      target = arg.slice("--target=".length);
    } else if (arg === "--remote-dir") {
      remoteDir = requireValue(args, ++i, "--remote-dir");
    } else if (arg.startsWith("--remote-dir=")) {
      remoteDir = arg.slice("--remote-dir=".length);
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--execute") {
      execute = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  return {
    dir,
    need,
    port,
    statusOnly,
    json,
    checkEndpoints,
    out,
    target,
    remoteDir,
    dryRun,
    execute,
    help,
    positionals
  };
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
  if (flags.help) {
    printHelp();
    process.exit(0);
  }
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
  if (command === "status") {
    const result = runStatus({ dir: flags.dir });
    if (flags.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    } else {
      process.stdout.write(formatStatusSummary(result) + "\n");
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
  if (command === "backup") {
    const result = runBackup({
      dir: flags.dir,
      out: flags.out,
      dryRun: flags.dryRun
    });
    if (flags.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    } else {
      process.stdout.write(formatBackupSummary(result) + "\n");
    }
    process.exit(0);
  }
  if (command === "restore") {
    const archive = flags.positionals[0];
    if (!archive) {
      process.stderr.write(
        "Error: `ownsetup-helper restore` requires <archive> path\n"
      );
      process.exit(1);
    }
    const result = runRestore({
      archive,
      target: flags.target ?? flags.dir,
      dryRun: flags.dryRun
    });
    if (flags.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    } else {
      process.stdout.write(formatRestoreSummary(result) + "\n");
    }
    process.exit(0);
  }
  if (command === "push") {
    if (!flags.target) {
      process.stderr.write(
        "Error: `ownsetup-helper push` requires --target <user@host>\n"
      );
      process.exit(1);
    }
    const result = runPush({
      dir: flags.dir,
      target: flags.target,
      remoteDir: flags.remoteDir,
      dryRun: flags.dryRun,
      execute: flags.execute
    });
    if (flags.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    } else {
      process.stdout.write(formatPushSummary(result) + "\n");
    }
    process.exit(0);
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

import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

/*
 * Credentials at rest. NextFix has to send tracker tokens, client secrets, the SMTP password and
 * webhook addresses back out, so they cannot be hashed; they are encrypted instead.
 *
 * Every value is sealed on its own with AES-256-GCM, bound to the field it belongs to, under one
 * random 256-bit key. That key never sits in the database. It comes from, in order:
 *   1. NEXTFIX_SECRET_KEY, or the file NEXTFIX_SECRET_KEY_FILE names (Docker and systemd secrets);
 *   2. secrets.key beside the database. On Windows its content is wrapped with DPAPI for the
 *      current user, so a copy is useless under another account or on another machine. Elsewhere
 *      it is a file only its owner can read.
 */

export const KEY_FILE = 'secrets.key';
const PREFIX = 'enc:v1:';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const DPAPI_TIMEOUT_MS = 30_000;
/** The helper's exit code when DPAPI ran and refused the blob, as opposed to not running at all. */
const DPAPI_REFUSED = 3;

/** The key exists but belongs to another user, machine or installation. */
export class ForeignKeyError extends Error {}

type Log = (msg: string) => void;
const toStderr: Log = (msg) => console.error(`· ${msg}`);

// ---------------- DPAPI ----------------

function dpapi(op: 'Protect' | 'Unprotect', data: Buffer): Buffer {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    'Add-Type -AssemblyName System.Security',
    '$in = [Convert]::FromBase64String([Console]::In.ReadLine())',
    `try { $out = [Security.Cryptography.ProtectedData]::${op}($in, $null, 'CurrentUser') } catch [Security.Cryptography.CryptographicException] { exit ${DPAPI_REFUSED} }`,
    '[Console]::Out.Write([Convert]::ToBase64String($out))',
  ].join('; ');
  // The absolute path, so nothing named powershell.exe earlier on the PATH ever sees the key.
  const exe = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const r = spawnSync(exe, ['-NoProfile', '-NonInteractive', '-Command', script], { input: `${data.toString('base64')}\n`, windowsHide: true, timeout: DPAPI_TIMEOUT_MS, encoding: 'utf8' });
  if (r.status === DPAPI_REFUSED) throw new ForeignKeyError('Windows will not unlock the key for this user on this machine');
  const out = Buffer.from((r.stdout ?? '').trim(), 'base64');
  if (r.error || r.status !== 0 || !out.length) throw new Error(`Windows data protection is unavailable: ${r.error?.message ?? `exit code ${r.status}`}`);
  return out;
}

// ---------------- the key ----------------

/** 32 bytes as 64 hex characters or base64; anything else is refused rather than stretched. */
export function parseKey(text: string): Buffer {
  const t = text.trim();
  if (/^[0-9a-f]{64}$/i.test(t)) return Buffer.from(t, 'hex');
  if (/^[A-Za-z0-9+/_-]{43}=?$/.test(t)) return Buffer.from(t, 'base64');
  throw new Error('NEXTFIX_SECRET_KEY must be 32 random bytes as 64 hex characters or base64 (openssl rand -hex 32)');
}

/** The key given from outside, if any; throws when it is malformed, so the server can refuse to start. */
export function keyFromEnvironment(): Buffer | undefined {
  const direct = process.env.NEXTFIX_SECRET_KEY?.trim();
  if (direct) return parseKey(direct);
  const file = process.env.NEXTFIX_SECRET_KEY_FILE?.trim();
  return file ? parseKey(readFileSync(file, 'utf8')) : undefined;
}

interface KeyFile {
  version: 1;
  protection: 'dpapi' | 'file';
  key: string;
}

function readKeyFile(path: string): Buffer {
  let parsed: Partial<KeyFile>;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<KeyFile>;
  } catch (err) {
    if (err instanceof SyntaxError) throw new ForeignKeyError(`${path} is damaged`);
    throw err;
  }
  const raw = Buffer.from(typeof parsed.key === 'string' ? parsed.key : '', 'base64');
  if (parsed.protection === 'dpapi' && process.platform !== 'win32') throw new ForeignKeyError('the key was created on Windows');
  const key = parsed.protection === 'dpapi' ? dpapi('Unprotect', raw) : raw;
  if (key.length !== KEY_BYTES) throw new ForeignKeyError(`${path} does not hold a usable key`);
  return key;
}

function createKeyFile(path: string, log: Log): Buffer {
  const key = randomBytes(KEY_BYTES);
  let content: KeyFile = { version: 1, protection: 'file', key: key.toString('base64') };
  if (process.platform === 'win32') {
    try {
      content = { version: 1, protection: 'dpapi', key: dpapi('Protect', key).toString('base64') };
    } catch (err) {
      log(`credentials: ${err instanceof Error ? err.message : String(err)}; ${path} relies on the folder's permissions alone`);
    }
  }
  mkdirSync(dirname(path), { recursive: true });
  try {
    writeFileSync(path, `${JSON.stringify(content)}\n`, { flag: 'wx', mode: 0o600 });
  } catch (err) {
    // Another server on this database created it first; that key is the one in use.
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return readKeyFile(path);
    throw err;
  }
  return key;
}

// ---------------- sealing ----------------

export function isSealed(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith(PREFIX);
}

export class Vault {
  readonly keyPath: string;
  private key: Buffer | undefined;
  /** Remembered, so a key that will never open is not tried again for every read. */
  private foreign: ForeignKeyError | undefined;
  private readonly log: Log;
  private warned = false;

  constructor(keyPath: string, log: Log = toStderr) {
    this.keyPath = keyPath;
    this.log = log;
  }

  /** The key for opening; undefined when none was ever made here. */
  private existingKey(): Buffer | undefined {
    if (this.foreign) throw this.foreign;
    try {
      this.key ??= keyFromEnvironment() ?? (existsSync(this.keyPath) ? readKeyFile(this.keyPath) : undefined);
    } catch (err) {
      if (err instanceof ForeignKeyError) this.foreign = err;
      throw err;
    }
    return this.key;
  }

  /** The key for sealing: made on first use, and replaced when the one on disk belongs to another user or machine. */
  private sealingKey(): Buffer {
    try {
      const key = this.existingKey();
      if (key) return key;
    } catch (err) {
      if (!(err instanceof ForeignKeyError)) throw err;
      const aside = `${this.keyPath}.unreadable-${Date.now()}`;
      renameSync(this.keyPath, aside);
      this.log(`credentials: ${err.message}; starting a new key and keeping the old one as ${aside}`);
    }
    this.key = createKeyFile(this.keyPath, this.log);
    this.foreign = undefined;
    return this.key;
  }

  seal(plain: string, field: string): string {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.sealingKey(), iv);
    cipher.setAAD(Buffer.from(field, 'utf8'));
    const body = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    return PREFIX + Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
  }

  /** The plain value, or undefined when this installation cannot open it (the credential then has to be entered again). */
  open(sealed: string, field: string): string | undefined {
    try {
      const key = this.existingKey();
      if (!key) throw new ForeignKeyError(`${this.keyPath} is missing`);
      const raw = Buffer.from(sealed.slice(PREFIX.length), 'base64url');
      const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, IV_BYTES), { authTagLength: 16 });
      decipher.setAAD(Buffer.from(field, 'utf8'));
      decipher.setAuthTag(raw.subarray(IV_BYTES, IV_BYTES + 16));
      return Buffer.concat([decipher.update(raw.subarray(IV_BYTES + 16)), decipher.final()]).toString('utf8');
    } catch (err) {
      if (!this.warned) this.log(`credentials: a stored credential cannot be opened (${err instanceof Error ? err.message : String(err)}); enter it again in Settings`);
      this.warned = true;
      return undefined;
    }
  }
}

const vaults = new Map<string, Vault>();

/** The vault for a database file; every handle on the same folder shares one. In-memory databases have none. */
export function vaultFor(dbPath: string | null | undefined): Vault | undefined {
  if (!dbPath || dbPath === ':memory:') return undefined;
  const keyPath = join(dirname(dbPath), KEY_FILE);
  let vault = vaults.get(keyPath);
  if (!vault) vaults.set(keyPath, (vault = new Vault(keyPath)));
  return vault;
}

// ---------------- which stored fields are credentials ----------------

/** Row name → paths inside its JSON value. `*` is every item of a list; an empty path is the value itself. */
const CREDENTIALS: Record<string, string[][]> = {
  'integration:github': [['token']],
  'integration:jira': [['apiToken']],
  'setting:oidc': [['providers', '*', 'clientSecret']],
  'setting:digest': [['email', 'smtpPassword'], ['slack', 'webhook'], ['teams', 'webhook']],
  'setting:auth_secret': [[]],
};

function mapPath(value: unknown, path: string[], fn: (v: unknown) => unknown): unknown {
  if (!path.length) return fn(value);
  const [head, ...rest] = path as [string, ...string[]];
  if (head === '*') return Array.isArray(value) ? value.map((v) => mapPath(v, rest, fn)) : value;
  if (!value || typeof value !== 'object' || !(head in value)) return value;
  return { ...value, [head]: mapPath((value as Record<string, unknown>)[head], rest, fn) };
}

function mapCredentials(row: string, value: unknown, fn: (v: unknown, field: string) => unknown): unknown {
  let out = value;
  for (const path of CREDENTIALS[row] ?? []) out = mapPath(out, path, (v) => fn(v, [row, ...path].join('.')));
  return out;
}

/** A copy of a row's value with its credentials encrypted, ready to store. */
export function sealRow(vault: Vault | undefined, row: string, value: unknown): unknown {
  if (!vault) return value;
  return mapCredentials(row, value, (v, field) => (typeof v === 'string' && v ? vault.seal(v, field) : v));
}

/** The inverse of sealRow. Values stored before 1.1.1 are plain and pass through; ones that cannot be opened come back undefined. */
export function openRow(vault: Vault | undefined, row: string, value: unknown): unknown {
  return mapCredentials(row, value, (v, field) => (isSealed(v) ? vault?.open(v, field) : v));
}

/**
 * Encrypt whatever an earlier version stored in the clear, then rebuild the file so the old text
 * does not linger in its free pages or in the write-ahead log. Returns how many rows changed.
 */
export function sealStoredCredentials(db: DatabaseSync, vault: Vault | undefined, log: Log = toStderr): number {
  if (!vault) return 0;
  const rows = [
    ...(db.prepare('SELECT kind AS name, config AS json FROM integrations').all() as { name: string; json: string }[]).map((r) => ({ ...r, row: `integration:${r.name}`, sql: 'UPDATE integrations SET config = ? WHERE kind = ? AND config = ?' })),
    ...(db.prepare('SELECT key AS name, value AS json FROM settings').all() as { name: string; json: string }[]).map((r) => ({ ...r, row: `setting:${r.name}`, sql: 'UPDATE settings SET value = ? WHERE key = ? AND value = ?' })),
  ];
  let changed = 0;
  for (const r of rows) {
    if (!(r.row in CREDENTIALS)) continue;
    let value: unknown;
    try {
      value = JSON.parse(r.json);
    } catch {
      continue;
    }
    const sealed = JSON.stringify(mapCredentials(r.row, value, (v, field) => (typeof v === 'string' && v && !isSealed(v) ? vault.seal(v, field) : v)));
    // Compare-and-set: a row another server changed meanwhile is left for the next start.
    if (sealed !== JSON.stringify(value)) changed += Number(db.prepare(r.sql).run(sealed, r.name, r.json).changes);
  }
  if (changed) {
    try {
      db.exec('VACUUM');
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } catch (err) {
      log(`credentials: encrypted, but the database is busy and could not be compacted (${err instanceof Error ? err.message : String(err)})`);
    }
    log(`credentials: encrypted ${changed} stored ${changed === 1 ? 'entry' : 'entries'} that an earlier version kept as plain text`);
  }
  return changed;
}

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Store } from './store.ts';
import { settingsFor } from './features/core.ts';
import { getDigestSettings, publicDigestSettings } from './features/digest.ts';
import { requireCredential } from './integrations.ts';
import { KEY_FILE, Vault, isSealed, parseKey } from './vault.ts';

const SECRETS = { github: 'ghp_PLAINTEXTtracker', jira: 'jira-PLAINTEXT-token', oidc: 'oidc-PLAINTEXT-secret', smtp: 'smtp-PLAINTEXT-pass', slack: 'https://hooks.slack.com/services/T0/B0/PLAINTEXTslack', teams: 'https://example.webhook.office.com/PLAINTEXTteams' };

const OIDC = { providers: [{ id: 'okta', issuer: 'https://id.example.com', clientId: 'abc', clientSecret: SECRETS.oidc }, { id: 'public', issuer: 'https://p.example.com', clientId: 'def' }] };
const DIGEST = { channel: 'slack', weekday: 1, hour: 8, email: { to: ['a@example.com'], from: 'n@example.com', smtpHost: 'mail', smtpPort: 587, smtpUser: 'u', smtpPassword: SECRETS.smtp, secure: true }, slack: { webhook: SECRETS.slack }, teams: { webhook: SECRETS.teams } };

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), 'nextfix-vault-'));
}

/** Every byte SQLite keeps for this database, free pages and write-ahead log included. */
function bytesOnDisk(dir: string): string {
  return readdirSync(dir).filter((f) => f.includes('.sqlite')).map((f) => readFileSync(join(dir, f)).toString('latin1')).join('\n');
}

function assertNoPlaintext(dir: string) {
  const bytes = bytesOnDisk(dir);
  for (const [name, secret] of Object.entries(SECRETS)) assert.ok(!bytes.includes(secret), `${name} credential is readable in the database files`);
  assert.ok(!bytes.includes('PLAINTEXT'), 'a fragment of a credential is readable in the database files');
}

function saveAll(store: Store) {
  store.setIntegration('github', { repo: 'acme/shop', token: SECRETS.github, labels: ['x'] });
  store.setIntegration('jira', { baseUrl: 'https://acme.atlassian.net', email: 'a@example.com', apiToken: SECRETS.jira, projectKey: 'SEC' });
  store.setJsonSetting('oidc', OIDC);
  const db = new DatabaseSync(store.path);
  settingsFor(db).set('digest', DIGEST);
  db.close();
}

function assertAllReadable(store: Store) {
  assert.deepEqual(store.getIntegration('github'), { repo: 'acme/shop', token: SECRETS.github, labels: ['x'] });
  assert.equal(store.getIntegration<{ apiToken: string }>('jira')!.apiToken, SECRETS.jira);
  assert.deepEqual(store.getJsonSetting('oidc'), OIDC);
  const db = new DatabaseSync(store.path);
  assert.deepEqual(settingsFor(db).get('digest'), DIGEST);
  db.close();
}

test('every stored credential is encrypted on disk and reads back unchanged, also after a restart', () => {
  const dir = tempDir();
  const path = join(dir, 'a.sqlite');
  let store = new Store(path);
  try {
    saveAll(store);
    assertAllReadable(store);
    assertNoPlaintext(dir);
    const raw = new DatabaseSync(path, { readOnly: true });
    const row = JSON.parse((raw.prepare("SELECT config FROM integrations WHERE kind = 'github'").get() as { config: string }).config);
    raw.close();
    assert.equal(row.repo, 'acme/shop', 'only the credential is encrypted');
    assert.ok(isSealed(row.token));
    store.close();
    store = new Store(path);
    assertAllReadable(store);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the key file is wrapped by Windows or readable by its owner only, and never holds the raw key on Windows', () => {
  const dir = tempDir();
  try {
    const path = join(dir, KEY_FILE);
    new Vault(path, () => {}).seal('x', 'f');
    const file = JSON.parse(readFileSync(path, 'utf8')) as { protection: string; key: string };
    if (process.platform === 'win32') {
      assert.equal(file.protection, 'dpapi');
      assert.ok(Buffer.from(file.key, 'base64').length > 100, 'a DPAPI blob, not 32 bytes');
    } else {
      assert.equal(file.protection, 'file');
      assert.equal(statSync(path).mode & 0o777, 0o600);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('upgrading encrypts what 1.1.0 stored in the clear and leaves no trace of it in the file', () => {
  const dir = tempDir();
  const path = join(dir, 'old.sqlite');
  new Store(path).close();
  // As 1.1.0 wrote it: plain JSON, one value replaced and one row deleted, so old text sits in free space too.
  const old = new DatabaseSync(path);
  old.exec('PRAGMA secure_delete = OFF');
  const integration = old.prepare('INSERT OR REPLACE INTO integrations (kind, config, updated_at) VALUES (?, ?, ?)');
  const setting = old.prepare('INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)');
  integration.run('github', JSON.stringify({ repo: 'acme/shop', token: `${SECRETS.github}-previous-and-longer` }), 'x');
  integration.run('github', JSON.stringify({ repo: 'acme/shop', token: SECRETS.github, labels: ['x'] }), 'x');
  integration.run('jira', JSON.stringify({ baseUrl: 'https://acme.atlassian.net', email: 'a@example.com', apiToken: SECRETS.jira, projectKey: 'SEC' }), 'x');
  setting.run('oidc', JSON.stringify(OIDC), 'x');
  setting.run('digest', JSON.stringify(DIGEST), 'x');
  setting.run('auth_secret', JSON.stringify('ab'.repeat(32)), 'x');
  setting.run('publicUrl', JSON.stringify('https://nextfix.example.com'), 'x');
  setting.run('slaActDays', '7', 'x');
  old.close();
  assert.ok(bytesOnDisk(dir).includes(SECRETS.github), 'the starting point is plain text');

  let store = new Store(path);
  try {
    assertAllReadable(store);
    assert.equal(store.authSecret().toString('hex'), 'ab'.repeat(32), 'the cookie secret survives');
    assert.equal(store.getJsonSetting('publicUrl'), 'https://nextfix.example.com');
    assert.equal(store.getSettings().slaActDays, 7);
    assertNoPlaintext(dir);
    assert.ok(!bytesOnDisk(dir).includes('ab'.repeat(32)));
    const before = store.getIntegration('github');
    store.close();
    store = new Store(path);
    assert.deepEqual(store.getIntegration('github'), before, 'a second start changes nothing');
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('without its key a credential reads as missing, the rest of the settings stay, and it can be entered again', () => {
  const dir = tempDir();
  const other = tempDir();
  const path = join(dir, 'a.sqlite');
  const first = new Store(path);
  saveAll(first);
  first.close();
  // The database alone, as someone who copied only that file has it.
  const copy = join(other, 'copied.sqlite');
  writeFileSync(copy, readFileSync(path));
  const store = new Store(copy);
  const db = new DatabaseSync(copy);
  try {
    const gh = store.getIntegration<{ repo: string; token?: string }>('github')!;
    assert.equal(gh.repo, 'acme/shop');
    assert.equal(gh.token, undefined);
    assert.throws(() => requireCredential('github', gh), /enter it again/);
    const digest = publicDigestSettings(getDigestSettings(settingsFor(db)));
    assert.equal(digest.email?.hasPassword, false);
    assert.equal(digest.slack?.hasWebhook, false);
    assert.equal(digest.email?.smtpHost, 'mail');
    store.setIntegration('github', { ...gh, token: 'new-token' });
    assert.equal(store.getIntegration<{ token: string }>('github')!.token, 'new-token');
  } finally {
    db.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(other, { recursive: true, force: true });
  }
});

test('a key file from another machine is set aside, not overwritten', () => {
  const dir = tempDir();
  try {
    const path = join(dir, KEY_FILE);
    const foreign = JSON.stringify({ version: 1, protection: 'dpapi', key: Buffer.alloc(200, 7).toString('base64') });
    writeFileSync(path, foreign);
    const logs: string[] = [];
    const vault = new Vault(path, (m) => logs.push(m));
    assert.equal(vault.open('enc:v1:AAAA', 'f'), undefined);
    const sealed = vault.seal('fresh', 'f');
    assert.equal(vault.open(sealed, 'f'), 'fresh');
    const aside = readdirSync(dir).find((f) => f.includes('unreadable'));
    assert.ok(aside);
    assert.equal(readFileSync(join(dir, aside), 'utf8'), foreign);
    assert.ok(logs.some((l) => /starting a new key/.test(l)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a sealed value is bound to its field, detects tampering, and never repeats', () => {
  const dir = tempDir();
  try {
    const vault = new Vault(join(dir, KEY_FILE), () => {});
    const a = vault.seal('same', 'integration:github.token');
    assert.notEqual(a, vault.seal('same', 'integration:github.token'));
    assert.equal(vault.open(a, 'integration:jira.apiToken'), undefined, 'moved to another field');
    const flipped = a.slice(0, -2) + (a.endsWith('AA') ? 'BB' : 'AA');
    assert.equal(vault.open(flipped, 'integration:github.token'), undefined, 'altered');
    assert.equal(vault.open('enc:v1:', 'integration:github.token'), undefined, 'truncated');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a key from the environment or a mounted file is used as given and nothing is written to disk', () => {
  const dir = tempDir();
  const saved = { k: process.env.NEXTFIX_SECRET_KEY, f: process.env.NEXTFIX_SECRET_KEY_FILE };
  const hex = '0f'.repeat(32);
  try {
    process.env.NEXTFIX_SECRET_KEY = hex;
    const sealed = new Vault(join(dir, KEY_FILE)).seal('v', 'f');
    assert.equal(existsSync(join(dir, KEY_FILE)), false);
    delete process.env.NEXTFIX_SECRET_KEY;
    mkdirSync(join(dir, 'run'));
    writeFileSync(join(dir, 'run', 'key'), `${Buffer.from(hex, 'hex').toString('base64')}\n`);
    process.env.NEXTFIX_SECRET_KEY_FILE = join(dir, 'run', 'key');
    assert.equal(new Vault(join(dir, KEY_FILE)).open(sealed, 'f'), 'v', 'hex and base64 name the same key');
    assert.throws(() => parseKey('correct horse battery staple'), /32 random bytes/);
  } finally {
    for (const [name, v] of [['NEXTFIX_SECRET_KEY', saved.k], ['NEXTFIX_SECRET_KEY_FILE', saved.f]] as const) {
      if (v === undefined) delete process.env[name];
      else process.env[name] = v;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

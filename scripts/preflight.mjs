#!/usr/bin/env node
/** Native host preflight; never imports application startup or contacts cloud providers. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createPrivateKey, createHash, createHmac, timingSafeEqual, randomUUID } from 'node:crypto';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export function isMain(url) { return Boolean(process.argv[1]) && pathToFileURL(path.resolve(process.argv[1])).href === url; }
export function fail(message) { const error = new Error(message); error.safe = true; throw error; }
export function within(root, candidate) { const r = path.relative(root, candidate); return r === '' || (!path.isAbsolute(r) && r !== '..' && !r.startsWith('..' + path.sep)); }
export function numberOption(value, fallback, maximum = Number.MAX_SAFE_INTEGER) {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(String(value)) || !Number.isSafeInteger(Number(value)) || Number(value) < 1 || Number(value) > maximum) fail('Invalid positive integer limit');
  return Number(value);
}
export function parseArgs(args, booleans, values) {
  const out = {};
  for (let i = 0; i < args.length; i++) {
    const name = args[i];
    if (Object.hasOwn(out, name)) fail('Duplicate option: ' + name);
    if (booleans.includes(name)) out[name] = true;
    else if (values.includes(name) && args[i + 1] && !args[i + 1].startsWith('--')) out[name] = args[++i];
    else fail('Unknown or incomplete option (see --help)');
  }
  return out;
}
// Reject symbolic links/junctions at every existing component, including root parents.
export async function noSymlinks(input, { allowMissing = false } = {}) {
  const absolute = path.resolve(input), parsed = path.parse(absolute);
  let cursor = parsed.root;
  for (const part of absolute.slice(parsed.root.length).split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part);
    let info;
    try { info = await fs.lstat(cursor); } catch (error) { if (allowMissing && error.code === 'ENOENT') return absolute; throw error; }
    if (info.isSymbolicLink()) fail('Symbolic links/junctions are not allowed');
  }
  return absolute;
}
export async function readSmall(file, maximum = 1024 * 1024) {
  await noSymlinks(file);
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.nlink !== 1 || info.size > maximum) fail('Expected a bounded non-hardlinked regular file');
    const chunks = []; let size = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(64 * 1024, maximum + 1 - size));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (!bytesRead) break;
      size += bytesRead; if (size > maximum) fail('File exceeded size limit while reading');
      chunks.push(buffer.subarray(0, bytesRead));
    }
    const after = await handle.stat();
    await noSymlinks(file); const current = await fs.lstat(file);
    if (info.size !== size || after.size !== info.size || after.mtimeMs !== info.mtimeMs || after.ctimeMs !== info.ctimeMs || current.ino !== info.ino || current.dev !== info.dev || current.size !== info.size || current.mtimeMs !== info.mtimeMs) fail('File changed during bounded read');
    return Buffer.concat(chunks, size);
  } finally { await handle.close(); }
}
// Recovery controls are outside the five replaceable data roots. They are never a
// network-opening command. The storage key authenticates local approval payloads;
// a digest alone is not authentication and an arbitrary text flag is not approval.
export const RESTORE_REQUIRED = '.restore-required.json';
export const RESTORE_RECOVERY = '.restore-recovery.json';
export const contentHash = bytes => createHash('sha256').update(bytes).digest('hex');
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
}
export function databaseFingerprint(url) {
  const u = validateDatabaseUrl(url);
  return contentHash(JSON.stringify({ host: u.hostname.toLowerCase(), port: u.port || '5432', database: decodeURIComponent(u.pathname.slice(1)) }));
}
function recoveryError() { fail('RESTORATION_NOT_READY: durable restoration evidence is absent, changed, unverified or needs reconciliation; keep maintenance and network blocks.'); }
function digest(value) { return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value); }
async function recoveryKey(config) {
  if (Buffer.isBuffer(config.storageKey) && config.storageKey.length === 32) return config.storageKey;
  const file = config.storageKeyFile || process.env.STORAGE_MASTER_KEY_FILE;
  if (!file || !path.isAbsolute(file)) recoveryError();
  const text = (await readSmall(file, 256)).toString('utf8').trim();
  if (!/^[a-fA-F0-9]{64}$/.test(text)) recoveryError();
  return Buffer.from(text, 'hex');
}
async function signedPayload(config, payload) {
  const bytes = canonicalJson(payload), key = await recoveryKey(config);
  return { payload, content_sha256: contentHash(bytes), authentication: createHmac('sha256', key).update('ekg-restoration/v1\n' + bytes).digest('hex') };
}
async function readRecoveryEnvelope(config, name) {
  const file = path.join(config.dataDir, name);
  const info = await fs.lstat(file); if (!info.isFile() || info.nlink !== 1) recoveryError();
  const envelope = JSON.parse(await readSmall(file, 64 * 1024));
  if (!envelope?.payload || !digest(envelope.content_sha256) || !digest(envelope.authentication)) recoveryError();
  const signed = await signedPayload(config, envelope.payload);
  if (signed.content_sha256 !== envelope.content_sha256 || !timingSafeEqual(Buffer.from(signed.authentication, 'hex'), Buffer.from(envelope.authentication, 'hex'))) recoveryError();
  return envelope.payload;
}
async function syncDirectory(directory) {
  // Windows cannot open directories for fsync through Node. File fsync below is
  // required on all platforms; POSIX also persists directory-entry changes.
  if (process.platform === 'win32') return;
  const handle = await fs.open(directory, 'r'); try { await handle.sync(); } finally { await handle.close(); }
}
export async function writeRecoveryEnvelope(config, name, payload, { exclusive = false } = {}) {
  if (![RESTORE_REQUIRED, RESTORE_RECOVERY].includes(name)) recoveryError();
  await noSymlinks(config.dataDir); const target = path.join(config.dataDir, name);
  await noSymlinks(target, { allowMissing: true });
  const envelope = await signedPayload(config, payload), bytes = canonicalJson(envelope) + '\n';
  const temporary = exclusive ? target : target + '.pending-' + randomUUID();
  const handle = await fs.open(temporary, 'wx', 0o600);
  try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
  if (!exclusive) { await noSymlinks(target, { allowMissing: true }); await fs.rename(temporary, target); }
  await syncDirectory(config.dataDir);
}
function sameRestore(a, b) {
  return ['recovery_id', 'backup_manifest_sha256', 'database_dump_sha256', 'plan_sha256', 'database_target_sha256', 'data_dir_sha256'].every(key => a[key] === b[key]);
}
function checkRecoveryIdentity(config, required) {
  if (required?.schema !== 'ekg-restoration/v1' || required.phase !== 'restoring' || typeof required.recovery_id !== 'string' || !/^[0-9a-f-]{36}$/.test(required.recovery_id) || !['backup_manifest_sha256','database_dump_sha256','plan_sha256','database_target_sha256','data_dir_sha256'].every(key => digest(required[key]))) recoveryError();
  if (required.database_target_sha256 !== databaseFingerprint(config.databaseUrl) || required.data_dir_sha256 !== contentHash(path.resolve(config.dataDir))) recoveryError();
}
export async function readRestorationState(config) {
  try {
    await noSymlinks(config.dataDir, { allowMissing: true });
    let requiredExists = true, stateExists = true;
    try { await fs.lstat(path.join(config.dataDir, RESTORE_REQUIRED)); } catch (error) { if (error.code === 'ENOENT') requiredExists = false; else throw error; }
    try { await fs.lstat(path.join(config.dataDir, RESTORE_RECOVERY)); } catch (error) { if (error.code === 'ENOENT') stateExists = false; else throw error; }
    if (!requiredExists && !stateExists) return { phase: 'not_required' };
    if (!requiredExists || !stateExists) recoveryError();
    const required = await readRecoveryEnvelope(config, RESTORE_REQUIRED); checkRecoveryIdentity(config, required);
    const state = await readRecoveryEnvelope(config, RESTORE_RECOVERY);
    if (state.schema !== required.schema || !sameRestore(required, state) || !['restoring','needs_reconciliation','accepted'].includes(state.phase)) recoveryError();
    return { ...state, required };
  } catch { recoveryError(); }
}
export async function assertRestorationReady(config) {
  const state = await readRestorationState(config);
  if (state.phase === 'not_required') return state;
  if (state.phase !== 'accepted' || !digest(state.ledger_sha256) || !state.actor || typeof state.purpose !== 'string' || !state.purpose.trim() || !Number.isFinite(Date.parse(state.accepted_at)) || !Number.isFinite(Date.parse(state.database_verified_at)) || !Number.isInteger(state.decision_count) || state.decision_count < 0 || state.decision_count > 100) recoveryError();
  return { phase: state.phase, recovery_id: state.recovery_id, backup_manifest_sha256: state.backup_manifest_sha256, ledger_sha256: state.ledger_sha256 };
}
export async function beginRestoration(config) {
  for (const key of ['backup_manifest_sha256','database_dump_sha256','plan_sha256']) if (!digest(config[key])) recoveryError();
  await noSymlinks(config.dataDir, { allowMissing: true }); await fs.mkdir(config.dataDir, { recursive: true, mode: 0o700 });
  const prior = await readRestorationState(config);
  if (prior.phase !== 'not_required') recoveryError(); // Never overwrite a pending recovery or erase its history.
  const required = { schema: 'ekg-restoration/v1', phase: 'restoring', recovery_id: randomUUID(), started_at: new Date().toISOString(), backup_manifest_sha256: config.backup_manifest_sha256, database_dump_sha256: config.database_dump_sha256, plan_sha256: config.plan_sha256, database_target_sha256: databaseFingerprint(config.databaseUrl), data_dir_sha256: contentHash(path.resolve(config.dataDir)) };
  // Persist required FIRST: a crash before the second marker fails startup closed.
  await writeRecoveryEnvelope(config, RESTORE_REQUIRED, required, { exclusive: true });
  await writeRecoveryEnvelope(config, RESTORE_RECOVERY, required, { exclusive: true }); return required;
}
export async function markRestorationNeedsReconciliation(config, required) {
  const state = await readRestorationState(config); if (!sameRestore(state, required) || state.phase !== 'restoring') recoveryError();
  await writeRecoveryEnvelope(config, RESTORE_RECOVERY, { ...required, phase: 'needs_reconciliation', restored_at: new Date().toISOString() });
}
export async function acceptRestoration(config, required, approval) {
  const state = await readRestorationState(config);
  if (!sameRestore(state, required) || state.phase !== 'needs_reconciliation' || !digest(approval.ledger_sha256) || typeof approval.actor !== 'string' || approval.actor.length > 100 || !approval.actor.trim() || typeof approval.purpose !== 'string' || !approval.purpose.trim() || approval.purpose.length > 500 || !Number.isFinite(Date.parse(approval.database_verified_at)) || !Number.isInteger(approval.decision_count) || approval.decision_count < 0 || approval.decision_count > 100) recoveryError();
  const payload = { ...required, phase: 'accepted', ledger_sha256: approval.ledger_sha256, actor: approval.actor, purpose: approval.purpose, decision_count: approval.decision_count, database_verified_at: approval.database_verified_at, accepted_at: new Date().toISOString(), service_started: false, network_opened: false };
  await writeRecoveryEnvelope(config, RESTORE_RECOVERY, payload); return assertRestorationReady(config);
}
export async function loadEnvironment(file) {
  if (!file) return;
  const text = (await readSmall(path.resolve(file))).toString('utf8');
  const { parseEnv } = await import('node:util');
  const parsed = parseEnv(text);
  for (const [key, value] of Object.entries(parsed)) if (process.env[key] === undefined) process.env[key] = value;
}
export function validateDatabaseUrl(value, label = 'DATABASE_URL') {
  try {
    if (!value || /[\r\n\0]/.test(value)) throw 0;
    const u = new URL(value);
    if (!['postgres:', 'postgresql:'].includes(u.protocol) || !u.hostname || !u.username || u.hash || !u.pathname || u.pathname === '/') throw 0;
    if (u.port && (!/^\d+$/.test(u.port) || Number(u.port) < 1 || Number(u.port) > 65535)) throw 0;
    for (const s of [u.username, u.password, u.pathname.slice(1)]) if (/[\r\n\0]/.test(decodeURIComponent(s))) throw 0;
    return u;
  } catch { fail(label + ' must be a valid PostgreSQL URL with host, role and database (value withheld)'); }
}
export function applicationPg() {
  // Deliberately resolve from the server: no global or dev-only pg fallback.
  const require = createRequire(path.join(ROOT, 'apps/server/package.json'));
  try { return require('pg'); } catch { fail('Install the application dependencies first: apps/server must resolve pg'); }
}
function publicOrigin(value, label) {
  try {
    if (!value || /[\s<>]/.test(value)) throw 0;
    const u = new URL(value);
    if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.search || u.hash || u.pathname !== '/') throw 0;
    return u;
  } catch { fail(label + ' must be an explicit HTTP(S) origin without path, credentials, query or fragment'); }
}
function proxyAddress(value) {
  const parts = value.split('/');
  const family = net.isIP(parts[0]);
  return family && parts.length <= 2 && (parts.length === 1 || (/^\d+$/.test(parts[1]) && Number(parts[1]) > 0 && Number(parts[1]) <= (family === 4 ? 32 : 128)));
}
export async function inspectKeyFiles(dataDir, { required = true, validate = true } = {}) {
  const definitions = [
    ['SESSION_KEY_FILE', path.join(dataDir, 'session.key')],
    ['OIDC_KEY_FILE', path.join(dataDir, 'keys', 'oidc-jwks.json')],
    ['STORAGE_MASTER_KEY_FILE', null],
  ];
  const result = [];
  for (const [name, fallback] of definitions) {
    const setting = process.env[name];
    if (required && (!setting || !path.isAbsolute(setting) || /[<>]/.test(setting))) fail(name + ' must be an explicit absolute path');
    const file = setting ? path.resolve(setting) : fallback;
    if (!file) { result.push({ name, available: false }); continue; }
    let info;
    try { await noSymlinks(file); info = await fs.stat(file); } catch (error) {
      if (!required && error.code === 'ENOENT') { result.push({ name, path: file, available: false }); continue; }
      fail(name + ' must be a readable regular file');
    }
    if (!info.isFile() || info.size > 1024 * 1024) fail(name + ' is not a bounded regular file');
    if (process.platform !== 'win32' && (info.mode & 0o077)) fail(name + ' must not be readable or writable by group/others');
    const key = (await readSmall(file)).toString('utf8').trim();
    if (validate) {
      if (name === 'SESSION_KEY_FILE' && (Buffer.byteLength(key) < 32 || /change.?me|placeholder|replace.?me/i.test(key))) fail('SESSION_KEY_FILE must contain at least 32 secret bytes, not a placeholder');
      if (name === 'STORAGE_MASTER_KEY_FILE' && !/^[a-fA-F0-9]{64}$/.test(key)) fail('STORAGE_MASTER_KEY_FILE must contain exactly 32 bytes encoded as 64 hex characters');
      if (name === 'OIDC_KEY_FILE') {
        try {
          const jwks = JSON.parse(key);
          if (!Array.isArray(jwks.keys) || !jwks.keys.length) throw 0;
          for (const k of jwks.keys) {
            if (k.kty !== 'EC' || k.crv !== 'P-256' || !k.d || !k.kid) throw 0;
            createPrivateKey({ key: k, format: 'jwk' });
          }
        } catch { fail('OIDC_KEY_FILE must be a valid private ES256 JWK set with kid'); }
      }
    }
    // References only: no content, fingerprints or private JWK values in output.
    result.push({ name, path: file, available: true, custody: 'Separate encrypted/offline key escrow required; not included in backup' });
  }
  return result;
}
export async function checkPort(host, port) {
  await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.once('error', () => reject(new Error('Application host/port cannot be bound (in use or unavailable)')));
    server.listen({ host, port, exclusive: true }, () => server.close(error => error ? reject(error) : resolve()));
  });
}
async function preflight(options) {
  const checks = [], warnings = [];
  async function check(name, fn) {
    try { const detail = await fn(); checks.push({ name, status: 'pass', ...(detail ? { detail } : {}) }); }
    catch (error) { checks.push({ name, status: 'fail', detail: error.safe ? error.message : 'Check failed; review this setting locally (values withheld)' }); }
  }
  const production = process.env.NODE_ENV === 'production';
  await check('node', () => { if (Number(process.versions.node.split('.')[0]) !== 24) fail('Node >=24.0.0 <25 is required'); return process.version; });
  await check('process-account', () => { if (process.getuid?.() === 0) fail('Do not run the application or preflight as root'); if (process.platform === 'win32') warnings.push('Windows administrative-token detection is unavailable; run as a dedicated non-administrator service account.'); });
  await check('database-url', () => { validateDatabaseUrl(process.env.DATABASE_URL); });
  await check('public-url', () => {
    const u = publicOrigin(process.env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL');
    if (production && (u.protocol !== 'https:' || /\.invalid$|\.example$|^example\./i.test(u.hostname))) fail('Production PUBLIC_BASE_URL must be the real external HTTPS origin provided by your CF/reverse proxy');
  });
  await check('trusted-proxy', () => {
    if (process.env.TRUSTED_PROXY === undefined) fail('Set TRUSTED_PROXY explicitly; use an empty value only when there is no trusted proxy');
    const proxies = process.env.TRUSTED_PROXY.split(',').filter(Boolean);
    if (proxies.some(p => p.trim() !== p || !proxyAddress(p))) fail('TRUSTED_PROXY must contain only exact IP addresses or bounded CIDRs (no true, wildcard or /0)');
    if (!proxies.length) warnings.push('TRUSTED_PROXY is explicitly empty: forwarded headers are not trusted.');
  });
  let host, port, validListen = false;
  await check('listen-address', () => {
    host = process.env.HOST; port = Number(process.env.PORT);
    if (!(host === 'localhost' || net.isIP(host || ''))) fail('HOST must be an explicit IP address or localhost');
    if (!/^\d+$/.test(process.env.PORT || '') || !Number.isInteger(port) || port < 1024 || port > 65535) fail('PORT must be an explicit unprivileged port (1024..65535)');
    if (!['localhost', '127.0.0.1', '::1'].includes(host)) {
      if (process.env.ALLOW_NON_LOOPBACK !== 'true') fail('Non-loopback HOST requires ALLOW_NON_LOOPBACK=true after firewall/proxy-source restrictions are configured');
      warnings.push('Non-loopback bind explicitly acknowledged; this script does not configure or verify your firewall.');
    }
    validListen = true;
    return { host, port };
  });
  if (!options['--skip-port'] && validListen) await check('port-available', () => checkPort(host, port));
  else if (options['--skip-port']) warnings.push('Port availability check skipped (appropriate for a running application only).');
  await check('allowed-origins', () => { for (const value of (process.env.ALLOWED_ORIGINS || '').split(',').filter(Boolean)) { if (!value.startsWith('chrome-extension://')) publicOrigin(value, 'ALLOWED_ORIGINS'); else if (!/^chrome-extension:\/\/[a-p]{32}$/.test(value)) fail('Extension origins must use an exact Chrome extension ID'); } });
  const dataDir = path.resolve(process.env.DATA_DIR || '.data');
  await check('data-directory', async () => {
    if (production && (!process.env.DATA_DIR || !path.isAbsolute(process.env.DATA_DIR) || /[<>]/.test(process.env.DATA_DIR))) fail('Production DATA_DIR must be an explicit absolute path');
    if (dataDir === path.parse(dataDir).root || dataDir === ROOT || within(path.join(ROOT, 'apps'), dataDir) || within(path.join(ROOT, 'packages'), dataDir) || within(path.join(ROOT, 'artifacts'), dataDir)) fail('DATA_DIR must be dedicated and outside application/static/source/artifact directories');
    await noSymlinks(dataDir);
    if (!(await fs.stat(dataDir)).isDirectory()) fail('Create DATA_DIR for the service account before preflight');
    await fs.access(dataDir, constants.R_OK | constants.W_OK);
    const probe = path.join(dataDir, '.preflight-' + randomUUID());
    try { await fs.writeFile(probe, 'rw-check', { flag: 'wx', mode: 0o600 }); if ((await fs.readFile(probe, 'utf8')) !== 'rw-check') fail('DATA_DIR read/write probe failed'); } finally { await fs.unlink(probe).catch(() => {}); }
    const disk = await fs.statfs(dataDir, { bigint: true }), free = disk.bavail * disk.bsize;
    const minimum = BigInt(numberOption(process.env.PREFLIGHT_MIN_FREE_BYTES, 1024 ** 3));
    if (free < minimum) fail('DATA_DIR has less free space than PREFLIGHT_MIN_FREE_BYTES');
    return { free_bytes: free.toString(), required_free_bytes: minimum.toString() };
  });
  await check('secret-key-files', async () => { await inspectKeyFiles(dataDir, { required: production }); });
  await check('restoration-readiness', () => assertRestorationReady({ dataDir, databaseUrl: process.env.DATABASE_URL }));
  if (!options['--skip-db']) await check('postgres-runtime-role', async () => {
    validateDatabaseUrl(process.env.DATABASE_URL);
    const pg = applicationPg(), client = new pg.Client({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 5000, query_timeout: 5000, statement_timeout: 5000, application_name: 'ekg-preflight' });
    try {
      await client.connect();
      const { rows: [role] } = await client.query("SELECT rolsuper,rolbypassrls,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user");
      const { rows: [owned] } = await client.query("SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p') AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) AS owns_tables");
      if (!role || role.rolsuper || role.rolbypassrls || role.rolcreatedb || role.rolcreaterole || owned.owns_tables) fail('Runtime database role must not be superuser, BYPASSRLS, role/database creator or table owner');
      return 'Connection established using installed app pg; runtime role restrictions verified';
    } catch { fail('PostgreSQL connection/role check failed (connection details and server messages withheld)'); }
    finally { await client.end().catch(() => {}); }
  });
  else warnings.push('Database connectivity/role check skipped; configuration-only evidence is NOT deployment readiness.');
  if (options['--skip-db'] || options['--skip-port']) warnings.push('One or more live checks were explicitly skipped.');
  return { schema: 'ekg-preflight/v1', mode: options['--skip-db'] ? 'configuration-only' : 'native-runtime', production, ok: checks.every(c => c.status === 'pass'), checks, warnings, limitations: ['No cloud/bucket requests, schema migrations, app startup, firewall changes or ingress/TLS setup.', 'MAINTENANCE_MODE is an operator assertion used by backup/restore scripts; it does not stop application writes.'] };
}
export async function main(args = process.argv.slice(2)) {
  const options = parseArgs(args, ['--help', '--json', '--skip-db', '--skip-port'], ['--env-file']);
  if (options['--help']) {
    console.log('Usage: node scripts/preflight.mjs [--env-file FILE] [--json] [--skip-db] [--skip-port]\nRequires Node 24, explicit DATABASE_URL/PUBLIC_BASE_URL/HOST/PORT/TRUSTED_PROXY and dedicated writable DATA_DIR.\nProduction requires existing private SESSION_KEY_FILE, OIDC_KEY_FILE and 64-hex STORAGE_MASTER_KEY_FILE.\nNo key generation. Default checks app-installed pg connectivity and restricted role, free disk (1 GiB default), and temporarily binds app port.\n--skip-db is configuration-only, never deployment readiness. --skip-port is useful if app is already running.\nEnvironment variables override --env-file. No connection string, password or private key is printed.'); return;
  }
  await loadEnvironment(options['--env-file']);
  const report = await preflight(options);
  console.log(JSON.stringify(report, null, 2));
  if (!report.ok) process.exitCode = 1;
}
if (isMain(import.meta.url)) main().catch(error => { console.error(error.safe ? error.message : 'Preflight failed; check arguments and private local configuration (values withheld). See --help.'); process.exitCode = 1; });

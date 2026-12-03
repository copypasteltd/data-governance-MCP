#!/usr/bin/env node
/** Offline/maintenance backup. This script does not stop an application or a job runner. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { ROOT, databaseFingerprint, fail, inspectKeyFiles, isMain, loadEnvironment, noSymlinks, numberOption, parseArgs, readSmall, validateDatabaseUrl, within } from './preflight.mjs';
import { safeArchivePath } from './package-source.mjs';

export const DATA_ROOTS = ['blobs', 'staging', 'derived', 'exports', 'storage'];
export const DEFAULT_LIMITS = { maxFileBytes: 16 * 1024 ** 3, maxTotalBytes: 256 * 1024 ** 3, maxFiles: 1000000 };
export function maintenanceRequired() {
  if (process.env.MAINTENANCE_MODE !== 'true') fail('Set MAINTENANCE_MODE=true only after stopping ALL application instances, jobs, uploads and other database/file writers. This flag does not stop them.');
}
export function targetFingerprint(url) {
  return databaseFingerprint(url);
}
export function pgEnvironment(url) {
  const u = validateDatabaseUrl(url), env = {};
  // A minimal native child environment: no cloud tokens, runtime keys or raw URL inherited.
  for (const [key, value] of Object.entries(process.env)) if (/^(PATH|PATHEXT|SYSTEMROOT|WINDIR|TEMP|TMP|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|LD_LIBRARY_PATH|DYLD_LIBRARY_PATH|LANG|LC_ALL)$/i.test(key)) env[key] = value;
  Object.assign(env, { PGHOST: u.hostname.replace(/^\[|\]$/g, ''), PGPORT: u.port || '5432', PGDATABASE: decodeURIComponent(u.pathname.slice(1)), PGUSER: decodeURIComponent(u.username), PGPASSWORD: decodeURIComponent(u.password), PGCONNECT_TIMEOUT: '10', PGAPPNAME: 'ekg-maintenance', PGTARGETSESSIONATTRS: 'read-write' });
  // Explicit supported libpq options only. Never forward arbitrary URL query parameters.
  const mapping = { sslmode: 'PGSSLMODE', sslrootcert: 'PGSSLROOTCERT', sslcert: 'PGSSLCERT', sslkey: 'PGSSLKEY', channel_binding: 'PGCHANNELBINDING' };
  for (const [key, value] of u.searchParams) { if (!mapping[key] || /[\r\n\0]/.test(value)) fail('Unsupported PostgreSQL URL option for native backup/restore (value withheld)'); env[mapping[key]] = value; }
  return env;
}
export async function nativeTool(envName, name) {
  const explicit = process.env[envName], candidates = [];
  if (explicit) { if (!path.isAbsolute(explicit) || /[\r\n\0]/.test(explicit)) fail(envName + ' must be an absolute executable path, not command text'); candidates.push(explicit); }
  else {
    for (const entry of (process.env.PATH || '').split(path.delimiter).filter(Boolean)) {
      if (!path.isAbsolute(entry)) continue; // Never execute from an implicit/current-directory PATH entry.
      candidates.push(path.join(entry, process.platform === 'win32' ? name + '.exe' : name));
    }
  }
  for (const candidate of candidates) {
    try {
      // Native OS package-manager binaries may themselves be symlinks; pin their resolved target.
      const absolute = await fs.realpath(candidate), info = await fs.stat(absolute);
      if (!info.isFile() || /\.(cmd|bat|ps1|sh)$/i.test(absolute)) continue;
      await fs.access(absolute, process.platform === 'win32' ? constants.F_OK : constants.X_OK);
      return absolute;
    } catch { /* PATH candidates are optional; do not disclose local path failures. */ }
  }
  fail('Native ' + name + ' was not found; install PostgreSQL client tools or set absolute ' + envName + '. No download/virtualization fallback.');
}
export async function runNative(executable, args, env, { version = false } = {}) {
  const timeout = numberOption(process.env.PG_TOOL_TIMEOUT_MS, 30 * 60 * 1000, 24 * 60 * 60 * 1000);
  return new Promise((resolve, reject) => {
    let output = '', size = 0, timedOut = false, spawnError = false;
    const child = spawn(executable, args, { env, shell: false, windowsHide: true, stdio: ['ignore', version ? 'pipe' : 'ignore', 'pipe'] });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeout); timer.unref();
    child.stdout?.on('data', chunk => { if (size < 4096) output += chunk.toString('utf8'); size += chunk.length; });
    // Drain, but NEVER log raw stderr: libpq and database messages may contain secrets.
    child.stderr.on('data', () => {});
    child.on('error', () => { spawnError = true; });
    child.on('close', code => {
      clearTimeout(timer);
      if (spawnError || timedOut || code !== 0) return reject(Object.assign(new Error('Native PostgreSQL tool failed or timed out; details withheld. Keep maintenance mode and inspect privately; operation may have partial effects.'), { safe: true }));
      if (version) {
        const match = output.match(/\(PostgreSQL\)\s+(\d+(?:\.\d+){0,2})/);
        if (!match || size > 4096) return reject(Object.assign(new Error('Cannot verify native PostgreSQL client version'), { safe: true }));
        resolve(match[1]);
      } else resolve();
    });
  });
}
export async function hashFile(file, maxBytes = DEFAULT_LIMITS.maxFileBytes) {
  await noSymlinks(file);
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.nlink !== 1 || before.size > maxBytes) fail('Backup input must be a bounded non-hardlinked regular file');
    const hash = createHash('sha256'), buffer = Buffer.alloc(256 * 1024);
    let total = 0;
    for (;;) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (!bytesRead) break;
      total += bytesRead;
      if (total > maxBytes) fail('Backup input grew beyond byte limit');
      hash.update(buffer.subarray(0, bytesRead));
    }
    const after = await handle.stat();
    await noSymlinks(file); const current = await fs.lstat(file);
    if (total !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs || current.ino !== before.ino || current.dev !== before.dev || current.size !== before.size || current.mtimeMs !== before.mtimeMs) fail('File changed or pathname rebound while being hashed; stop all writers before retrying');
    return { size_bytes: total, sha256: hash.digest('hex') };
  } finally { await handle.close(); }
}
function sensitiveName(relative) {
  return relative.split('/').some(p => /^(?:\.env(?:\..*)?|\.git|node_modules|keys?|secrets?|private|credentials?)$/i.test(p)) || /\.(key|pem|p12|pfx|kdbx)$/i.test(relative);
}
export async function inventoryData(dataDir, keys = [], limits = DEFAULT_LIMITS) {
  await noSymlinks(dataDir);
  if (!(await fs.stat(dataDir)).isDirectory()) fail('DATA_DIR must be an existing dedicated directory');
  const secretPaths = new Set(keys.filter(k => k.path).map(k => path.resolve(k.path).toLowerCase()));
  const files = [], directories = [], excluded = [], portable = new Set();
  let totalBytes = 0, entries = 0;
  async function walk(relative) {
    safeArchivePath(relative);
    const absolute = path.join(dataDir, ...relative.split('/'));
    await noSymlinks(absolute);
    const info = await fs.lstat(absolute);
    if (++entries > limits.maxFiles * 2) fail('Data entry count exceeds backup limit');
    const folded = relative.toLowerCase();
    if (portable.has(folded)) fail('Data paths collide on a case-insensitive restore target'); portable.add(folded);
    if (secretPaths.has(absolute.toLowerCase()) || sensitiveName(relative)) { excluded.push(relative); return; }
    if (info.isDirectory()) {
      directories.push(relative);
      for (const name of (await fs.readdir(absolute)).sort()) await walk(relative + '/' + name);
    } else if (info.isFile()) {
      if (info.nlink !== 1 || info.size > limits.maxFileBytes || totalBytes + info.size > limits.maxTotalBytes || files.length >= limits.maxFiles) fail('Data backup hardlink/size/count safety limit exceeded');
      const digest = await hashFile(absolute, limits.maxFileBytes);
      files.push({ path: relative, ...digest }); totalBytes += digest.size_bytes;
    } else fail('Data backup refuses links, sockets, devices and other special files');
  }
  for (const root of DATA_ROOTS) {
    let rootInfo;
    try { rootInfo = await fs.lstat(path.join(dataDir, root)); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) fail('Managed data roots must be real directories');
    await walk(root);
  }
  const unknown = (await fs.readdir(dataDir)).filter(name => !DATA_ROOTS.includes(name)).sort();
  return { files: files.sort((a, b) => a.path.localeCompare(b.path, 'en')), directories: directories.sort(), total_bytes: totalBytes, excluded, unbacked_root_entries: unknown };
}
export async function copyVerified(source, destination, expected, maxBytes = DEFAULT_LIMITS.maxFileBytes) {
  await noSymlinks(source); await noSymlinks(destination, { allowMissing: true });
  const input = await fs.open(source, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  let output;
  try {
    const info = await input.stat();
    if (!info.isFile() || info.nlink !== 1 || info.size !== expected.size_bytes || info.size > maxBytes) fail('Copy source no longer matches previewed regular file');
    output = await fs.open(destination, 'wx', 0o600);
    const hash = createHash('sha256'), buffer = Buffer.alloc(256 * 1024); let size = 0;
    for (;;) {
      const { bytesRead } = await input.read(buffer, 0, buffer.length, null); if (!bytesRead) break;
      size += bytesRead; if (size > maxBytes || size > expected.size_bytes) fail('Copy source exceeded previewed size');
      const bytes = buffer.subarray(0, bytesRead); hash.update(bytes);
      let offset = 0; while (offset < bytesRead) { const part = await output.write(bytes, offset, bytesRead - offset); if (!part.bytesWritten) fail('Short backup write'); offset += part.bytesWritten; }
    }
    await noSymlinks(source); const after = await input.stat(), current = await fs.lstat(source);
    if (after.ino !== info.ino || after.dev !== info.dev || after.size !== info.size || after.mtimeMs !== info.mtimeMs || after.ctimeMs !== info.ctimeMs || current.ino !== info.ino || current.dev !== info.dev || current.size !== info.size || current.mtimeMs !== info.mtimeMs) fail('Copy source changed or pathname rebound; keep maintenance mode');
    if (size !== expected.size_bytes || hash.digest('hex') !== expected.sha256) fail('Copy integrity mismatch; keep maintenance mode');
    await output.sync();
  } finally { await output?.close(); await input.close(); }
}
export async function dataDirectory() {
  const setting = process.env.DATA_DIR;
  if (!setting || !path.isAbsolute(setting) || /[<>\r\n\0]/.test(setting)) fail('Set an explicit absolute DATA_DIR; templates and relative paths are refused');
  const dataDir = path.resolve(setting);
  if (dataDir === path.parse(dataDir).root || dataDir === ROOT || within(path.join(ROOT, 'apps'), dataDir) || within(path.join(ROOT, 'packages'), dataDir) || within(path.join(ROOT, 'scripts'), dataDir) || within(path.join(ROOT, 'artifacts'), dataDir)) fail('Unsafe DATA_DIR: use a dedicated non-source, non-static, non-artifact directory');
  await noSymlinks(dataDir, { allowMissing: true });
  return dataDir;
}
export function backupLimits(options) {
  return { maxFileBytes: numberOption(options['--max-file-bytes'], DEFAULT_LIMITS.maxFileBytes, 128 * 1024 ** 3), maxTotalBytes: numberOption(options['--max-total-bytes'], DEFAULT_LIMITS.maxTotalBytes, 4 * 1024 ** 4), maxFiles: DEFAULT_LIMITS.maxFiles };
}
export async function main(args = process.argv.slice(2)) {
  const options = parseArgs(args, ['--help', '--execute', '--dry-run'], ['--env-file', '--output', '--max-file-bytes', '--max-total-bytes']);
  if (options['--help']) {
    console.log('Usage: node scripts/backup.mjs [--env-file FILE] --output ABSENT_DIRECTORY [--execute | --dry-run] [--max-file-bytes N] [--max-total-bytes N]\nDefault is READ-ONLY dry-run; --execute is required to create a backup. No overwrite.\nBEFORE execution: stop ALL app instances/jobs/uploads/other writers and block ingress/egress; then set MAINTENANCE_MODE=true. This flag is only your assertion, not an app maintenance feature.\nSet absolute DATA_DIR and readable SESSION_KEY_FILE/OIDC_KEY_FILE/STORAGE_MASTER_KEY_FILE. Secret key bytes are excluded; keep their historical versions in separate encrypted/offline escrow.\nUse BACKUP_DATABASE_URL (privileged read/owner role able to dump all tenant RLS rows), else DATABASE_URL. Connection URL/password are NOT command arguments or logs.\nRequires installed native pg_dump (PG_DUMP absolute executable or PATH); custom format, no owner/ACL restore metadata. No Docker/WSL/download fallback.\nPG snapshot plus blobs/staging/storage/derived/exports and SHA256 manifest are captured in ONE operator-maintained no-writes window; before/after file hashes catch some races but do not prove database quiescence. NOT an online-consistent backup.\nBackup contains sensitive database/file data: directory 0700/files 0600 on POSIX; set equivalent Windows ACLs and encrypt/store securely outside this script.\nExternal bucket bytes and provider lifecycle/versions are NOT backed up. DB stores their locators only; arrange provider retention separately.\nRestoring requires the SAME absolute DATA_DIR (DB stores absolute local paths), separate original keys, a target DB with required roles/permissions, and review of current revocations before any manual restart. No automatic app stop/start, migration or cloud requests.'); return;
  }
  if (options['--execute'] && options['--dry-run']) fail('Choose execute or dry-run, not both');
  await loadEnvironment(options['--env-file']);
  const dataDir = await dataDirectory(), limits = backupLimits(options);
  const url = process.env.BACKUP_DATABASE_URL || process.env.DATABASE_URL;
  validateDatabaseUrl(url, 'BACKUP_DATABASE_URL/DATABASE_URL');
  const env = pgEnvironment(url), executable = await nativeTool('PG_DUMP', 'pg_dump');
  const keys = await inspectKeyFiles(dataDir, { required: true });
  const output = options['--output'] ? path.resolve(options['--output']) : null;
  if (!output || !path.isAbsolute(options['--output']) || /[<>]/.test(output)) fail('--output must be an explicit absolute absent directory');
  if (within(dataDir, output) || within(output, dataDir) || within(path.join(ROOT, 'apps'), output)) fail('Backup output must not overlap DATA_DIR or application/static trees');
  await noSymlinks(output, { allowMissing: true });
  try { await fs.lstat(output); fail('Backup output already exists; never overwrite a backup'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  await noSymlinks(path.dirname(output));
  if (!(await fs.stat(path.dirname(output))).isDirectory()) fail('Create the backup parent directory first');
  const started = new Date().toISOString();
  if (options['--execute']) maintenanceRequired();
  const inventory = await inventoryData(dataDir, keys, limits);
  if (!options['--execute']) {
    console.log(JSON.stringify({ mode: 'dry-run', write_operations: false, data_dir: dataDir, output, file_count: inventory.files.length, total_bytes: inventory.total_bytes, data_roots: DATA_ROOTS, excluded_secret_paths: inventory.excluded, unbacked_root_entries: inventory.unbacked_root_entries, key_references: keys, database_connection: 'validated, value withheld; not connected', native_dump: 'resolved, not executed', consistency: 'Requires operator-maintained stop-writes window; not online-consistent' }, null, 2)); return;
  }
  const disk = await fs.statfs(path.dirname(output), { bigint: true });
  // Only the file portion is known; database dump size cannot be predicted here.
  if (disk.bavail * disk.bsize < BigInt(inventory.total_bytes) + 256n * 1024n ** 2n) fail('Insufficient free disk for files plus minimal dump headroom; size database capacity separately');
  const version = await runNative(executable, ['--version'], env, { version: true });
  const temporary = output + '.incomplete-' + randomUUID();
  await fs.mkdir(temporary, { mode: 0o700 });
  try {
    maintenanceRequired();
    const dump = path.join(temporary, 'database.dump');
    await runNative(executable, ['--format=custom', '--no-password', '--no-owner', '--no-acl', '--file', dump], env);
    await fs.chmod(dump, 0o600);
    const dumpDigest = await hashFile(dump, limits.maxTotalBytes);
    const header = await fs.open(dump, 'r'); try { const magic = Buffer.alloc(5); await header.read(magic, 0, 5, 0); if (magic.toString() !== 'PGDMP') fail('pg_dump did not produce PostgreSQL custom format'); } finally { await header.close(); }
    await fs.mkdir(path.join(temporary, 'data'), { mode: 0o700 });
    for (const directory of inventory.directories) await fs.mkdir(path.join(temporary, 'data', ...directory.split('/')), { recursive: true, mode: 0o700 });
    for (const file of inventory.files) { maintenanceRequired(); await copyVerified(path.join(dataDir, ...file.path.split('/')), path.join(temporary, 'data', ...file.path.split('/')), file, limits.maxFileBytes); }
    const after = await inventoryData(dataDir, keys, limits);
    if (JSON.stringify(inventory) !== JSON.stringify(after)) fail('Data changed during backup; backup is incomplete. Stop all writers before retrying.');
    maintenanceRequired();
    const manifest = { schema: 'ekg-maintenance-backup/v1', state: 'complete', started_at: started, completed_at: new Date().toISOString(), consistency: 'Operator asserted all writers stopped throughout pg_dump and data copy; NOT online-consistent and not automatically verified', source_data_dir: dataDir, database_target_sha256: targetFingerprint(url), database: { path: 'database.dump', format: 'PostgreSQL custom', pg_dump_version: version, ...dumpDigest }, data_roots: DATA_ROOTS, directories: inventory.directories, files: inventory.files, total_data_bytes: inventory.total_bytes, limits, excluded_secret_paths: inventory.excluded, unbacked_root_entries: inventory.unbacked_root_entries, key_references_file: 'key-references.json', limitations: ['No private application key bytes; separately escrow ORIGINAL session, OIDC and storage master key versions. Losing storage keys makes encrypted bucket credentials unreadable.', 'Database dump and data files are sensitive, not encrypted by this script. POSIX modes do not substitute for Windows ACLs or encrypted backup storage.', 'External bucket bytes are not captured; retained provider versions/objects must be protected independently.', 'Absolute database local_path/locator values require same DATA_DIR; no automatic path rewriting.', 'No automatic ingress/egress reopening or service startup. Reconcile revocations, releases, memberships, jobs, orphan files and remote locators before manually resuming.'] };
    await fs.writeFile(path.join(temporary, 'key-references.json'), JSON.stringify({ schema: 'ekg-key-custody/v1', keys, warning: 'References only, no key material. Preserve matching historical keys separately and verify their custody before restore.' }, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    await fs.writeFile(path.join(temporary, 'backup-manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    await fs.rename(temporary, output);
    console.log(JSON.stringify({ mode: 'executed', backup: output, file_count: manifest.files.length, data_bytes: manifest.total_data_bytes, dump_bytes: dumpDigest.size_bytes, consistency: manifest.consistency, key_material_included: false, external_bucket_bytes_included: false }, null, 2));
  } catch (error) {
    // Preserve incomplete evidence; NEVER present it as a restorable completed backup.
    console.error('Backup did not complete. Incomplete directory retained for private inspection; do not restore it.');
    throw error;
  }
}
if (isMain(import.meta.url)) main().catch(error => { console.error(error.safe ? error.message : 'Backup failed (connection/password/file contents withheld); see --help.'); process.exitCode = 1; });

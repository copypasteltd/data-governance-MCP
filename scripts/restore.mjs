#!/usr/bin/env node
/** Two-phase, fail-closed restore. Nothing starts the app or reopens its network paths. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { ROOT, RESTORE_REQUIRED, RESTORE_RECOVERY, beginRestoration, markRestorationNeedsReconciliation, fail, inspectKeyFiles, isMain, loadEnvironment, noSymlinks, parseArgs, readSmall, validateDatabaseUrl, within } from './preflight.mjs';
import { DATA_ROOTS, DEFAULT_LIMITS, copyVerified, dataDirectory, hashFile, inventoryData, maintenanceRequired, nativeTool, pgEnvironment, runNative, targetFingerprint } from './backup.mjs';
import { safeArchivePath } from './package-source.mjs';

const JSON_LIMIT = 128 * 1024 ** 2;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const canonical = value => JSON.stringify(value);
async function absent(file) { await noSymlinks(file, { allowMissing: true }); try { await fs.lstat(file); fail('An expected-new restore/plan destination already exists'); } catch (error) { if (error.code !== 'ENOENT') throw error; } }
function validDataPath(value) { safeArchivePath(value); if (!DATA_ROOTS.includes(value.split('/')[0])) fail('Backup path is outside the fixed data allowlist'); return value; }
function checkList(manifest) {
  if (manifest.schema !== 'ekg-maintenance-backup/v1' || manifest.state !== 'complete' || manifest.database?.path !== 'database.dump' || manifest.database.format !== 'PostgreSQL custom' || manifest.key_references_file !== 'key-references.json') fail('Not a complete supported maintenance backup');
  if (canonical(manifest.data_roots) !== canonical(DATA_ROOTS) || !Array.isArray(manifest.files) || !Array.isArray(manifest.directories) || manifest.files.length > DEFAULT_LIMITS.maxFiles || manifest.directories.length > DEFAULT_LIMITS.maxFiles) fail('Invalid backup allowlist or file count');
  const limits = manifest.limits;
  if (!limits || !Number.isSafeInteger(limits.maxFileBytes) || limits.maxFileBytes < 1 || limits.maxFileBytes > 128 * 1024 ** 3 || !Number.isSafeInteger(limits.maxTotalBytes) || limits.maxTotalBytes < 1 || limits.maxTotalBytes > 4 * 1024 ** 4 || limits.maxFiles !== DEFAULT_LIMITS.maxFiles) fail('Unsupported backup safety limits');
  const names = new Set(), dirs = new Set(); let total = 0;
  for (const directory of manifest.directories) {
    validDataPath(directory);
    const folded = directory.toLowerCase(); if (names.has(folded)) fail('Duplicate/colliding backup path'); names.add(folded); dirs.add(directory);
  }
  for (const file of manifest.files) {
    if (!file || typeof file.path !== 'string') fail('Invalid backup file entry');
    validDataPath(file.path);
    const folded = file.path.toLowerCase(); if (names.has(folded)) fail('Duplicate/colliding backup path'); names.add(folded);
    if (!Number.isSafeInteger(file.size_bytes) || file.size_bytes < 0 || file.size_bytes > limits.maxFileBytes || !/^[0-9a-f]{64}$/.test(file.sha256)) fail('Invalid backup size/hash');
    if (!dirs.has(path.posix.dirname(file.path))) fail('Backup file parent is not explicitly inventoried');
    total += file.size_bytes; if (!Number.isSafeInteger(total) || total > limits.maxTotalBytes) fail('Backup total exceeds safety limit');
  }
  for (const directory of dirs) if (directory.includes('/') && !dirs.has(path.posix.dirname(directory))) fail('Backup directory parent is not inventoried');
  if (total !== manifest.total_data_bytes || !Number.isSafeInteger(manifest.database.size_bytes) || manifest.database.size_bytes < 5 || manifest.database.size_bytes > limits.maxTotalBytes || !/^[0-9a-f]{64}$/.test(manifest.database.sha256)) fail('Invalid backup aggregate/dump metadata');
  return limits;
}
export async function validateBackup(backup, dataDir) {
  await noSymlinks(backup);
  const bytes = await readSmall(path.join(backup, 'backup-manifest.json'), JSON_LIMIT);
  let manifest;
  try { manifest = JSON.parse(bytes); } catch { fail('Malformed backup manifest'); }
  const limits = checkList(manifest);
  if (!manifest.source_data_dir || !path.isAbsolute(manifest.source_data_dir) || path.resolve(manifest.source_data_dir) !== dataDir) fail('Restore requires EXACT original absolute DATA_DIR: database rows contain absolute paths; automatic path relocation is unsupported');
  if (manifest.excluded_secret_paths?.length) fail('Backup excluded keys/secret files from managed data trees; review and relocate/restore these separately before using this automated restore');
  const top = (await fs.readdir(backup)).sort();
  if (canonical(top) !== canonical(['backup-manifest.json', 'data', 'database.dump', 'key-references.json'])) fail('Unexpected backup root entries; use only a trusted completed backup directory');
  const keyBytes = await readSmall(path.join(backup, 'key-references.json'), 1024 * 1024);
  let references;
  try { references = JSON.parse(keyBytes); } catch { fail('Invalid separate key reference manifest'); }
  if (references.schema !== 'ekg-key-custody/v1' || !Array.isArray(references.keys) || references.keys.length !== 3 || references.keys.some(k => !['SESSION_KEY_FILE', 'OIDC_KEY_FILE', 'STORAGE_MASTER_KEY_FILE'].includes(k.name) || !k.available)) fail('Incomplete key-custody references');
  const expectedNames = new Set(references.keys.map(k => k.name)); if (expectedNames.size !== 3) fail('Duplicate key references');
  const dump = await hashFile(path.join(backup, 'database.dump'), limits.maxTotalBytes);
  if (canonical(dump) !== canonical({ size_bytes: manifest.database.size_bytes, sha256: manifest.database.sha256 })) fail('Database dump hash/size mismatch');
  const magicHandle = await fs.open(path.join(backup, 'database.dump'), 'r');
  try { const magic = Buffer.alloc(5); await magicHandle.read(magic, 0, 5, 0); if (magic.toString() !== 'PGDMP') fail('Backup database is not PostgreSQL custom format'); } finally { await magicHandle.close(); }
  const actual = await inventoryData(path.join(backup, 'data'), [], limits);
  if (actual.excluded.length || actual.unbacked_root_entries.length || canonical(actual.files) !== canonical(manifest.files) || canonical(actual.directories) !== canonical(manifest.directories)) fail('Backup file inventory/hash mismatch or unmanifested data');
  return { manifest, limits, manifest_sha256: sha256(bytes), key_references_sha256: sha256(keyBytes), key_references: references.keys.map(k => ({ name: k.name, path: k.path })) };
}
async function currentTarget(dataDir, keys, limits) {
  try { await fs.lstat(dataDir); }
  catch (error) { if (error.code === 'ENOENT') { await noSymlinks(path.dirname(dataDir)); return { exists: false, files: [], directories: [], total_bytes: 0, excluded: [], unbacked_root_entries: [] }; } throw error; }
  await noSymlinks(dataDir);
  const result = await inventoryData(dataDir, keys, limits);
  if (result.excluded.length) fail('Target managed data trees contain excluded keys/secret paths; do not replace them with this script');
  return { exists: true, ...result };
}
function checkKeysOutsideManagedRoots(keys, dataDir) {
  for (const key of keys) for (const root of DATA_ROOTS) if (key.path && within(path.join(dataDir, root), key.path)) fail('Restore keys must be escrowed outside replaceable blobs/staging/storage/derived/exports roots');
}
async function stateFor(backup, dataDir, url, validated, keys) {
  const target = await currentTarget(dataDir, keys, validated.limits);
  return { backup, backup_manifest_sha256: validated.manifest_sha256, key_references_sha256: validated.key_references_sha256, database_target_sha256: targetFingerprint(url), data_dir: dataDir, replacement_roots: DATA_ROOTS, target_before: target, current_key_references: keys.map(k => ({ name: k.name, path: k.path })), incoming_files: validated.manifest.files, incoming_directories: validated.manifest.directories };
}
function help() {
  console.log('Usage (PREVIEW): node scripts/restore.mjs [--env-file FILE] --backup ABSOLUTE_DIRECTORY [--plan-out NEW_JSON_FILE]\nUsage (APPLY):   node scripts/restore.mjs [--env-file FILE] --backup ABSOLUTE_DIRECTORY --confirm --plan-file PREVIEW_JSON --plan-sha256 PRINTED_SHA256 --keys-confirmed\nDefault is read-only dry-run: verify every dump/file SHA256, destination inventory, fixed roots, original DATA_DIR, key references and native pg_restore availability. --plan-out saves a NEW preview file only. No database connection or pg_restore runs while previewing.\nReview the saved plan and copy its printed SHA256 into APPLY. No wildcard/template paths, symlinks, hardlinks, unmanifested source files or unpreviewed target overwrites.\nBefore APPLY stop ALL applications/jobs/uploads/other writers and block ingress/egress; set MAINTENANCE_MODE=true. It is an operator assertion, not an application lock.\nUse RESTORE_DATABASE_URL (precreated migration/owner role, existing dedicated database), else DATABASE_URL. Native PG_RESTORE absolute executable or PATH required. Credentials use child env, never URL/password arguments or logs.\nOnly trusted backups: pg_restore can execute SQL/functions from a custom dump. SHA256 is integrity, NOT authenticity or a sandbox.\nAPPLY uses pg_restore --clean --if-exists --single-transaction --exit-on-error --no-owner --no-acl, then verified file copy and replaces exactly the five previewed roots. It does NOT drop/create databases, roles or unrelated directories.\nExisting replaced roots move to the explicit rollback directory in the plan; kept, never auto-deleted. DB restore and filesystem changes are NOT one atomic transaction; any later failure means keep the app OFF, inspect and recover privately. No automatic DB rollback.\nKey bytes are absent from backups. Manually restore matching original SESSION/OIDC/STORAGE key versions from separate escrow and pass --keys-confirmed; this script validates shape/permissions, cannot prove key identity from references. Never replace storage keys with freshly generated ones.\nDB stores absolute local paths: DATA_DIR must match its original path, even on a recovery host. No automatic rewriting or opening network paths.\nAfter restore reconcile roles/grants, current disabled accounts, memberships, revocations, releases and jobs; verify remote version retention and hashes. NO app start/restart, migration or egress reopening.');
}
export async function main(args = process.argv.slice(2)) {
  const options = parseArgs(args, ['--help', '--confirm', '--keys-confirmed', '--dry-run'], ['--env-file', '--backup', '--plan-out', '--plan-file', '--plan-sha256']);
  if (options['--help']) { help(); return; }
  if (options['--confirm'] && (options['--dry-run'] || options['--plan-out'])) fail('Do not combine confirmation with dry-run or plan-out');
  if (!options['--confirm'] && (options['--plan-file'] || options['--plan-sha256'] || options['--keys-confirmed'])) fail('Apply options require --confirm; preview uses --plan-out');
  await loadEnvironment(options['--env-file']);
  const dataDir = await dataDirectory(), requestedBackup = options['--backup'];
  if (!requestedBackup || !path.isAbsolute(requestedBackup) || /[<>\r\n\0]/.test(requestedBackup)) fail('--backup must be an explicit absolute directory');
  const backup = path.resolve(requestedBackup);
  if (within(dataDir, backup) || within(backup, dataDir)) fail('Backup and target DATA_DIR must not overlap');
  const url = process.env.RESTORE_DATABASE_URL || process.env.DATABASE_URL;
  validateDatabaseUrl(url, 'RESTORE_DATABASE_URL/DATABASE_URL');
  const env = pgEnvironment(url), executable = await nativeTool('PG_RESTORE', 'pg_restore');
  const keys = await inspectKeyFiles(dataDir, { required: true }); checkKeysOutsideManagedRoots(keys, dataDir);
  const validated = await validateBackup(backup, dataDir);
  const state = await stateFor(backup, dataDir, url, validated, keys);
  if (!options['--confirm']) {
    const id = randomUUID(), stage = dataDir + '.restore-stage-' + id, rollback = dataDir + '.pre-restore-' + id;
    await absent(stage); await absent(rollback);
    const plan = { schema: 'ekg-restore-plan/v1', created_at: new Date().toISOString(), state, stage_directory: stage, rollback_directory: rollback, effects: { database: 'Restores and cleans objects present in trusted dump; no owner/ACL restoration; dedicated target DB required', filesystem: 'Replace ONLY listed five roots after database restore; existing roots are moved to rollback_directory', preserved: 'Other DATA_DIR root entries and separate key files are untouched', restart_or_network: 'NONE' }, limitations: ['Operator must enforce quiescence throughout; files before/after comparison does not prove no DB writers.', 'Database and filesystem are not one atomic transaction; no automatic database rollback.', 'Separate original key custody must be confirmed by the operator.', 'External bucket bytes and current revocation decisions require separate reconciliation before manual restart.'] };
    const planBytes = Buffer.from(JSON.stringify(plan, null, 2) + '\n'), digest = sha256(planBytes);
    if (options['--plan-out']) {
      const output = path.resolve(options['--plan-out']);
      if (within(dataDir, output) || within(backup, output) || within(path.join(ROOT, 'apps'), output)) fail('Plan output must be outside backup, data and application trees');
      await absent(output); await noSymlinks(path.dirname(output)); await fs.writeFile(output, planBytes, { flag: 'wx', mode: 0o600 });
      console.log(JSON.stringify({ mode: 'dry-run', database_or_data_writes: false, plan: output, plan_sha256: digest, target_database_sha256: state.database_target_sha256, incoming_files: state.incoming_files.length, replaced_existing_files: state.target_before.files.length, replacement_roots: DATA_ROOTS, stage_directory: stage, rollback_directory: rollback, original_data_dir: dataDir, warnings: plan.limitations }, null, 2));
    } else console.log(JSON.stringify({ mode: 'dry-run', database_or_data_writes: false, plan_sha256: digest, plan, next: 'Use --plan-out to save a preview for separate explicit confirmation.' }, null, 2));
    return;
  }
  maintenanceRequired();
  if (!options['--keys-confirmed']) fail('Separately escrowed matching original key versions must be confirmed with --keys-confirmed');
  if (!options['--plan-file'] || !/^[0-9a-f]{64}$/.test(options['--plan-sha256'] || '')) fail('Confirmation requires saved --plan-file and its preview --plan-sha256');
  const planBytes = await readSmall(path.resolve(options['--plan-file']), JSON_LIMIT);
  if (sha256(planBytes) !== options['--plan-sha256']) fail('Preview plan digest mismatch');
  let plan; try { plan = JSON.parse(planBytes); } catch { fail('Invalid preview plan'); }
  if (plan.schema !== 'ekg-restore-plan/v1' || canonical(plan.state) !== canonical(state)) fail('Backup, key paths, DB target or destination changed since preview; create/review a NEW plan. No writes performed.');
  const suffix = plan.stage_directory?.slice((dataDir + '.restore-stage-').length);
  if (!/^[0-9a-f-]{36}$/.test(suffix || '') || plan.stage_directory !== dataDir + '.restore-stage-' + suffix || plan.rollback_directory !== dataDir + '.pre-restore-' + suffix) fail('Plan staging/rollback paths are not allowed sibling destinations');
  await absent(plan.stage_directory); await absent(plan.rollback_directory); await noSymlinks(path.dirname(dataDir));
  const disk = await fs.statfs(path.dirname(dataDir), { bigint: true });
  if (disk.bavail * disk.bsize < BigInt(validated.manifest.total_data_bytes) + 256n * 1024n ** 2n) fail('Insufficient free disk for restored files plus headroom; separately size PostgreSQL restore capacity');
  await runNative(executable, ['--version'], env, { version: true });
  // Final readback immediately before first mutation. Unpreviewed target/source changes refuse execution.
  const finalBackup = await validateBackup(backup, dataDir), finalState = await stateFor(backup, dataDir, url, finalBackup, keys);
  if (canonical(finalState) !== canonical(plan.state)) fail('Restore evidence changed before execution; create a new preview');
  maintenanceRequired();
  const recoveryConfig = { dataDir, databaseUrl: url };
  const required = await beginRestoration({ ...recoveryConfig, backup_manifest_sha256: validated.manifest_sha256, database_dump_sha256: validated.manifest.database.sha256, plan_sha256: options['--plan-sha256'] });
  await fs.mkdir(plan.stage_directory, { mode: 0o700 });
  let databaseRestored = false;
  try {
    // Empty --dbname selects PGDATABASE/PGHOST/PGUSER/PGPASSWORD from child env; no secret CLI arguments.
    await runNative(executable, ['--dbname=', '--clean', '--if-exists', '--single-transaction', '--exit-on-error', '--no-owner', '--no-acl', '--no-password', path.join(backup, 'database.dump')], env);
    databaseRestored = true; maintenanceRequired();
    for (const directory of validated.manifest.directories) await fs.mkdir(path.join(plan.stage_directory, ...directory.split('/')), { recursive: true, mode: 0o700 });
    for (const file of validated.manifest.files) { maintenanceRequired(); await copyVerified(path.join(backup, 'data', ...file.path.split('/')), path.join(plan.stage_directory, ...file.path.split('/')), file, validated.limits.maxFileBytes); }
    const beforeSwap = await currentTarget(dataDir, keys, validated.limits);
    // Gate files are deliberate new root entries, never replaceable data.
    const comparable = { ...beforeSwap, exists: plan.state.target_before.exists, unbacked_root_entries: beforeSwap.unbacked_root_entries.filter(name => ![RESTORE_REQUIRED, RESTORE_RECOVERY].includes(name)) };
    if (canonical(comparable) !== canonical(plan.state.target_before)) fail('Destination changed after DB restore; filesystem swap refused. Keep application OFF.');
    // beginRestoration already created/persisted the dedicated DATA_DIR gate.
    await noSymlinks(dataDir);
    await fs.mkdir(plan.rollback_directory, { mode: 0o700 });
    for (const root of DATA_ROOTS) {
      maintenanceRequired();
      const target = path.join(dataDir, root), staged = path.join(plan.stage_directory, root), previous = path.join(plan.rollback_directory, root);
      await noSymlinks(target, { allowMissing: true }); await absent(previous);
      const wasPresent = beforeSwap.directories.includes(root);
      if (wasPresent) await fs.rename(target, previous);
      else await absent(target);
      if (validated.manifest.directories.includes(root)) { await noSymlinks(staged); await fs.rename(staged, target); }
    }
    const restored = await inventoryData(dataDir, keys, validated.limits);
    if (canonical(restored.files) !== canonical(validated.manifest.files) || canonical(restored.directories) !== canonical(validated.manifest.directories)) fail('Post-restore file verification failed; keep app OFF');
    await fs.rmdir(plan.stage_directory);
    await markRestorationNeedsReconciliation(recoveryConfig, required);
    console.log(JSON.stringify({ mode: 'executed', database_restored: true, files_verified: restored.files.length, data_dir: dataDir, rollback_directory: plan.rollback_directory, service_started: false, network_opened: false, restoration_phase: 'needs_reconciliation', next: 'Run offline reconcile-restore with an explicit current-decision ledger and confirmed backup/ledger digests. Gate remains closed until verified local approval. No service/network autostart.' }, null, 2));
  } catch (error) {
    console.error(databaseRestored ? 'Database restored but file phase may be incomplete. Do NOT restart. Staging/rollback artifacts retained; inspect privately and recover under maintenance.' : 'Restore failed or completion is uncertain. Do NOT restart. Inspect database state privately; no automatic rollback is claimed.');
    throw error;
  }
}
if (isMain(import.meta.url)) main().catch(error => { console.error(error.safe ? error.message : 'Restore refused/failed (connection/password/file contents withheld); see --help.'); process.exitCode = 1; });

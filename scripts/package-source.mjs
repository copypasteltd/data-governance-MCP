#!/usr/bin/env node
/** Dependency-free ZIP32 (stored/UTF-8); source allowlist, no runtime data or credentials. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { ROOT, fail, isMain, noSymlinks, numberOption, parseArgs, within } from './preflight.mjs';

const DIRECTORIES = ['apps', 'packages', 'migrations', 'scripts', 'deploy', 'skills'];
const ROOT_FILES = ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'tsconfig.base.json', 'tsconfig.json', '.env.example', '.gitignore', '.npmrc', 'LICENSE', 'LICENSE.md', 'LICENSE.txt'];
const DOCUMENTS = ['docs/需求文档.md', 'docs/产品开发文档.md'];
const BLOCKED = new Set(['node_modules', '.runtime', '.data', '.git', '.svn', '.hg', 'artifacts', '.test-results', 'test-results', 'playwright-report', 'coverage', '.cache', '.vite', 'logs', 'log', 'secrets', 'secret', 'private', 'credentials', 'keys', 'backups', 'history', 'archive']);
const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.json', '.yaml', '.yml', '.sql', '.md', '.txt', '.css', '.scss', '.html', '.svg', '.png', '.jpg', '.jpeg', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.otf', '.sh', '.ps1', '.cmd', '.bat', '.cs', '.c', '.py', '.service', '.npmrc', '.gitignore']);
const TABLE = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0); return c >>> 0; });
function crc32(bytes) { let c = 0xffffffff; for (const b of bytes) c = TABLE[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
export function safeArchivePath(value) {
  if (!value || value !== value.normalize('NFC') || value.startsWith('/') || /[\\:*?"<>|\x00-\x1f\x7f]/.test(value) || value.split('/').some(p => !p || p === '.' || p === '..' || /[. ]$/.test(p) || /^(CON|PRN|AUX|NUL|COM\d|LPT\d)(\.|$)/i.test(p))) fail('Unsafe or non-portable archive path');
  return value;
}
function excluded(relative, includeDist) {
  const parts = relative.toLowerCase().split('/'), name = parts.at(-1);
  // This reviewed module handles encryption but contains no credentials; preserve rebuildability.
  const credentialModule = /^apps\/server\/(?:dist\/apps\/server\/)?src\/storage\/credentials\.(?:ts|js)$/.test(relative);
  if (parts.some((p, i) => BLOCKED.has(p) || p.startsWith('.env') || ((i < parts.length - 1 || !credentialModule) && /(^|[-_.])(secrets?|private|credentials?)([-_.]|$)/.test(p)))) return true;
  if (/\.(?:log|key|pem|p12|pfx|kdbx|sqlite|db|dump|bak|zip|tar|tgz|gz|7z|mp4|webm|trace|tsbuildinfo)$/i.test(name)) return true;
  if (name.startsWith('.') && !['.gitignore', '.npmrc'].includes(name)) return true;
  if (parts.includes('dist')) {
    if (!includeDist || !/^(apps\/(web|extension|server)|packages\/[^/]+)\/dist(?:\/|$)/.test(relative)) return true;
    if (parts.some(p => p === 'test' || p === 'tests' || p === '__tests__') || /\.(?:test|spec)\.[^.]+$/.test(name)) return true;
  }
  return false;
}
export function assertNoObviousSecret(bytes, relative) {
  if (bytes.includes(0)) return; // Native/binary assets are never used to infer credential absence.
  const text = bytes.toString('utf8');
  if (/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(text) || /["']kty["']\s*:\s*["'](?:EC|RSA|oct)["'][\s\S]{0,3000}["'](?:d|k)["']\s*:\s*["'][A-Za-z0-9_-]{20,}/.test(text) || /(?:_authToken|_password)\s*[:=]\s*(?!\$\{)[A-Za-z0-9+/=_-]{16,}/.test(text) || /(?:AKIA|ASIA)[A-Z0-9]{16}/.test(text) || /postgres(?:ql)?:\/\/[^\s'"/:]+:[^\s'"@]{4,}@/.test(text)) fail('Potential embedded credential detected; packaging stopped (contents withheld): ' + relative);
}
export async function collectSource(root = ROOT, { includeDist = true, maxFileBytes = 128 * 1024 ** 2, maxTotalBytes = 1024 ** 3 } = {}) {
  root = path.resolve(root);
  await noSymlinks(root);
  const files = [], omitted = [], names = new Set();
  let totalBytes = 0;
  async function add(relative, optional = false, direct = false) {
    safeArchivePath(relative);
    const absolute = path.join(root, ...relative.split('/'));
    let info;
    try { info = await fs.lstat(absolute); } catch (error) { if (optional && error.code === 'ENOENT') return; throw error; }
    if (info.isSymbolicLink()) { omitted.push({ path: relative, reason: 'symlink/junction' }); return; }
    if (!direct && excluded(relative, includeDist)) { omitted.push({ path: relative, reason: 'excluded path' }); return; }
    if (info.isDirectory()) {
      if (direct) fail('Explicit root/docs allowlist entries must be regular files');
      const entries = await fs.readdir(absolute);
      for (const name of entries.sort()) await add(relative + '/' + name);
      return;
    }
    if (!info.isFile()) { omitted.push({ path: relative, reason: 'not a regular file' }); return; }
    if (!direct && !SOURCE_EXTENSIONS.has(path.extname(relative).toLowerCase()) && !/\/(?:LICENSE(?:\.[a-z]+)?|Dockerfile)$/i.test(relative)) { omitted.push({ path: relative, reason: 'unapproved file type' }); return; }
    const portable = relative.normalize('NFC').toLowerCase();
    if (names.has(portable)) fail('Case-folded archive path collision');
    names.add(portable);
    if (info.nlink > 1) fail('Hardlinked source file rejected: ' + relative);
    if (info.size > maxFileBytes || totalBytes + info.size > maxTotalBytes || files.length >= 60000) fail('Source size/count limit exceeded; review and raise bounded limits explicitly');
    totalBytes += info.size;
    files.push({ path: relative, absolute, size_bytes: info.size, mtime_ms: info.mtimeMs, mode: info.mode & 0o111 ? 0o755 : 0o644 });
  }
  for (const name of DIRECTORIES) await add(name, true);
  for (const name of ROOT_FILES) await add(name, true, true);
  for (const name of DOCUMENTS) await add(name, false, true);
  for (const required of ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', '.env.example']) if (!files.some(f => f.path === required)) fail('Missing source delivery file: ' + required);
  files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return { files, omitted, totalBytes };
}
async function fileBytes(entry, max) {
  await noSymlinks(entry.absolute);
  const handle = await fs.open(entry.absolute, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.nlink > 1 || before.size !== entry.size_bytes || before.size > max || before.mtimeMs !== entry.mtime_ms) fail('Source changed after inventory: ' + entry.path);
    const chunks = []; let size = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(256 * 1024, before.size + 1 - size));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (!bytesRead) break;
      size += bytesRead; if (size > before.size || size > max) fail('Source grew beyond inventory/byte limit: ' + entry.path);
      chunks.push(buffer.subarray(0, bytesRead));
    }
    const bytes = Buffer.concat(chunks, size), after = await handle.stat();
    if (bytes.length !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs) fail('Source changed during packaging: ' + entry.path);
    assertNoObviousSecret(bytes, entry.path);
    return bytes;
  } finally { await handle.close(); }
}
async function writeAll(handle, bytes) { let offset = 0; while (offset < bytes.length) { const { bytesWritten } = await handle.write(bytes, offset, bytes.length - offset); if (!bytesWritten) fail('Short archive write'); offset += bytesWritten; } }
export async function createStoredZip(destination, files, manifest, maxFileBytes = 128 * 1024 ** 2) {
  const handle = await fs.open(destination, 'wx', 0o600), central = [], records = [];
  let position = 0;
  async function entry(name, bytes, mode) {
    safeArchivePath(name);
    const encoded = Buffer.from(name), crc = crc32(bytes), start = position;
    if (encoded.length > 65535 || bytes.length >= 0xffffffff || position + bytes.length + 65535 >= 0xffffffff) fail('ZIP32 size limit exceeded');
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(0x21, 12); // fixed DOS date 1980-01-01; deterministic content ordering
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(bytes.length, 18); local.writeUInt32LE(bytes.length, 22); local.writeUInt16LE(encoded.length, 26);
    for (const part of [local, encoded, bytes]) { await writeAll(handle, part); position += part.length; }
    const directory = Buffer.alloc(46);
    directory.writeUInt32LE(0x02014b50); directory.writeUInt16LE(0x0314, 4); directory.writeUInt16LE(20, 6); directory.writeUInt16LE(0x800, 8);
    directory.writeUInt16LE(0x21, 14); directory.writeUInt32LE(crc, 16); directory.writeUInt32LE(bytes.length, 20); directory.writeUInt32LE(bytes.length, 24); directory.writeUInt16LE(encoded.length, 28);
    directory.writeUInt32LE(((0o100000 | mode) << 16) >>> 0, 38); directory.writeUInt32LE(start, 42);
    central.push(directory, encoded);
    records.push(name);
  }
  try {
    for (const item of files) {
      const bytes = await fileBytes(item, maxFileBytes);
      const sha256 = createHash('sha256').update(bytes).digest('hex');
      manifest.files.push({ path: item.path, size_bytes: bytes.length, sha256, mode: item.mode.toString(8) });
      await entry(item.path, bytes, item.mode);
    }
    const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
    await entry('source-manifest.json', manifestBytes, 0o644);
    const centralStart = position;
    for (const bytes of central) { await writeAll(handle, bytes); position += bytes.length; }
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50); end.writeUInt16LE(records.length, 8); end.writeUInt16LE(records.length, 10); end.writeUInt32LE(position - centralStart, 12); end.writeUInt32LE(centralStart, 16);
    await writeAll(handle, end); await handle.sync();
    return manifestBytes;
  } finally { await handle.close(); }
}
export async function main(args = process.argv.slice(2)) {
  const options = parseArgs(args, ['--help', '--dry-run', '--source-only', '--force'], ['--max-file-bytes', '--max-total-bytes']);
  if (options['--help']) {
    console.log('Usage: node scripts/package-source.mjs [--dry-run] [--source-only] [--force] [--max-file-bytes N] [--max-total-bytes N]\nWrites artifacts/enterprise-knowledge-source.zip and source-manifest.json using Node-only standard ZIP stored (no Python/tar/zip dependency).\nAllowlist: apps/packages/migrations/scripts/deploy/skills; docs only 需求文档.md and 产品开发文档.md; root package/lock/workspace/tsconfig/.env.example/.gitignore/.npmrc and LICENSE when present.\nDefault includes web/extension/server/package dist but not dist tests. --source-only omits every dist. Tests in source remain for rebuilding/verifying.\nExcludes runtime/data/git/dependencies/logs/secrets/history/unknown file types; skips links; rejects hardlinks, traversal and portable-name collisions.\nDefault limits: 128 MiB/file, 1 GiB total, 60000 entries; ZIP32 only. Embedded-secret scan is heuristic, not a substitute for human secret review.\nManifest hashes every delivered source file; embedded manifest does not self-hash. No dependencies/runtime binaries are vendored. --force replaces only the two named generated artifacts.'); return;
  }
  const limits = { includeDist: !options['--source-only'], maxFileBytes: numberOption(options['--max-file-bytes'], 128 * 1024 ** 2, 512 * 1024 ** 2), maxTotalBytes: numberOption(options['--max-total-bytes'], 1024 ** 3, 3 * 1024 ** 3) };
  const inventory = await collectSource(ROOT, limits);
  if (options['--dry-run']) { console.log(JSON.stringify({ mode: 'dry-run', files: inventory.files.map(f => f.path), total_bytes: inventory.totalBytes, omitted: inventory.omitted, note: 'No files written; secret scan and SHA256 occur during actual ZIP creation.' }, null, 2)); return; }
  const artifacts = path.join(ROOT, 'artifacts');
  await noSymlinks(artifacts, { allowMissing: true }); await fs.mkdir(artifacts, { recursive: true, mode: 0o700 });
  const zip = path.join(artifacts, 'enterprise-knowledge-source.zip'), sidecar = path.join(artifacts, 'source-manifest.json');
  for (const target of [zip, sidecar]) {
    await noSymlinks(target, { allowMissing: true });
    try { const s = await fs.lstat(target); if (!options['--force'] || !s.isFile()) fail('Artifact already exists; use --force only after reviewing output'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  }
  const token = randomUUID(), tempZip = zip + '.' + token + '.tmp', tempManifest = sidecar + '.' + token + '.tmp';
  const manifest = { schema: 'ekg-source-manifest/v1', generated_at: new Date().toISOString(), archive_format: 'ZIP32 stored UTF-8', include_dist: limits.includeDist, limits: { max_file_bytes: limits.maxFileBytes, max_total_bytes: limits.maxTotalBytes }, total_bytes: inventory.totalBytes, files: [], omissions: inventory.omitted, notes: ['Full rebuildable source; install frozen lockfile dependencies separately.', 'No runtime data, credentials, external object bytes, native PostgreSQL or Node distribution.', 'SHA256 provides integrity, not authenticity/signing; review secrets before sharing.', 'This manifest does not hash itself.'] };
  try {
    const bytes = await createStoredZip(tempZip, inventory.files, manifest, limits.maxFileBytes);
    await fs.writeFile(tempManifest, bytes, { flag: 'wx', mode: 0o600 });
    if (options['--force']) for (const target of [zip, sidecar]) { await noSymlinks(target, { allowMissing: true }); await fs.unlink(target).catch(e => { if (e.code !== 'ENOENT') throw e; }); }
    await fs.rename(tempZip, zip); await fs.rename(tempManifest, sidecar);
    console.log(JSON.stringify({ archive: zip, manifest: sidecar, file_count: manifest.files.length, total_bytes: manifest.total_bytes, archive_bytes: (await fs.stat(zip)).size, excluded_count: inventory.omitted.length }, null, 2));
  } finally { for (const temporary of [tempZip, tempManifest]) await fs.unlink(temporary).catch(() => {}); }
}
if (isMain(import.meta.url)) main().catch(error => { console.error(error.safe ? error.message : 'Source packaging failed (file contents withheld); see --help.'); process.exitCode = 1; });

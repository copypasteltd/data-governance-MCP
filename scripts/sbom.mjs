#!/usr/bin/env node
/** Bounded pnpm v9 lock inventory, not a general YAML parser or license/vulnerability verdict. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { ROOT, fail, isMain, noSymlinks, parseArgs, readSmall } from './preflight.mjs';

function scalar(text) {
  if (text.startsWith("'") && text.endsWith("'")) return text.slice(1, -1).replaceAll("''", "'");
  if (text.startsWith('"') && text.endsWith('"')) { try { return JSON.parse(text); } catch { fail('Unsupported quoted lock scalar'); } }
  if (/[\[\]{}&*!|>#\r\n]/.test(text)) fail('Unsupported lock scalar syntax; no partial SBOM produced');
  return text;
}
export function inventoryLock(text) {
  if (Buffer.byteLength(text) > 32 * 1024 ** 2 || text.includes('\t') || text.includes('\0')) fail('Lockfile exceeds size limit or uses unsupported control syntax');
  if (!/^lockfileVersion:\s*['"]?9(?:\.0)?['"]?\s*$/m.test(text)) fail('Only pnpm lockfileVersion 9 is supported; update the parser for other formats');
  const lines = text.split(/\r?\n/), result = [], names = new Set();
  let section = false, sawPackages = false, current;
  function finish() {
    if (!current) return;
    if (!current.integrity) fail('A package lacks supported registry integrity; refusing an incomplete inventory');
    result.push(current); current = undefined;
  }
  for (const line of lines) {
    if (/^packages:\s*$/.test(line)) { if (sawPackages) fail('Duplicate packages section'); section = sawPackages = true; continue; }
    if (!section) continue;
    if (/^\S/.test(line)) { finish(); section = false; continue; }
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const key = line.match(/^  (\S.+):\s*$/);
    if (key) {
      finish();
      const identity = scalar(key[1]), match = identity.match(/^((?:@[a-zA-Z0-9._~-]+\/)?[a-zA-Z0-9._~-]+)@([0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?(?:\+[a-zA-Z0-9.-]+)?)$/);
      if (!match) fail('Unsupported package key (git/file/tarball/peer identity); refusing a misleading report');
      if (names.has(identity)) fail('Duplicate package identity'); names.add(identity);
      if (names.size > 60000) fail('Lock package count exceeds limit');
      current = { name: match[1], version: match[2], integrity: null, source: 'pnpm-lock.yaml packages registry record' };
      continue;
    }
    if (!current) fail('Unexpected content in packages section');
    if (/^    resolution:/.test(line)) {
      if (/tarball:|repo:|commit:|directory:|path:/i.test(line)) fail('Non-registry resolution requires a reviewed parser extension (URL withheld)');
      const integrity = line.match(/\bintegrity:\s*['"]?((?:sha512|sha384|sha256|sha1)-[A-Za-z0-9+/]+={0,2})['"]?(?:\s*[,}]|\s*$)/);
      if (integrity) current.integrity = integrity[1];
      else if (!/^    resolution:\s*$/.test(line)) fail('Unsupported resolution format');
    } else if (/^      integrity:/.test(line)) {
      const value = scalar(line.replace(/^      integrity:\s*/, ''));
      if (!/^(sha512|sha384|sha256|sha1)-[A-Za-z0-9+/]+={0,2}$/.test(value)) fail('Unsupported integrity value');
      current.integrity = value;
    }
  }
  finish();
  if (!sawPackages || !result.length) fail('No supported packages section found');
  return result.sort((a, b) => a.name.localeCompare(b.name, 'en') || a.version.localeCompare(b.version, 'en'));
}
export async function main(args = process.argv.slice(2)) {
  const options = parseArgs(args, ['--help', '--dry-run', '--force'], []);
  if (options['--help']) { console.log('Usage: node scripts/sbom.mjs [--dry-run] [--force]\nReads the root pnpm v9 lockfile only; no package installation, CLI subprocess, network or extra YAML dependency.\nWrites artifacts/sbom.json: exact package name/version/registry integrity plus source lock SHA256. Includes dev/optional/platform packages.\nThis is a lock inventory, not proof of installed artifacts, licenses, vulnerability status or a complete build dependency graph.\nUnsupported package keys/resolution formats fail closed; registry URLs, tokens and other lock fields are never copied.\n--dry-run prints counts/digest without writing; --force replaces only the named generated report.'); return; }
  const bytes = await readSmall(path.join(ROOT, 'pnpm-lock.yaml'), 32 * 1024 ** 2);
  const packages = inventoryLock(bytes.toString('utf8'));
  const report = { schema: 'ekg-lock-sbom/v1', generated_at: new Date().toISOString(), source: { path: 'pnpm-lock.yaml', sha256: createHash('sha256').update(bytes).digest('hex'), lockfile_version: '9.0' }, package_count: packages.length, packages, limitations: ['Complete inventory of supported packages records, including development/optional and all platform variants; not an installed-runtime inventory.', 'Package integrities come from the lockfile; no registry bytes or signatures were independently verified.', 'Workspace/source modules, license attribution, dependency edges and vulnerabilities are not inferred.', 'No supply-chain service, subprocess or cloud request. Private resolution URLs and credentials are not emitted.'] };
  if (options['--dry-run']) { console.log(JSON.stringify({ mode: 'dry-run', source: report.source, package_count: report.package_count, complete_supported_records: true }, null, 2)); return; }
  const directory = path.join(ROOT, 'artifacts'), destination = path.join(directory, 'sbom.json');
  await noSymlinks(directory, { allowMissing: true }); await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  await noSymlinks(destination, { allowMissing: true });
  try { const s = await fs.lstat(destination); if (!options['--force'] || !s.isFile()) fail('SBOM exists; review it before using --force'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const temporary = destination + '.' + randomUUID() + '.tmp';
  try {
    await fs.writeFile(temporary, JSON.stringify(report, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    if (options['--force']) { await noSymlinks(destination, { allowMissing: true }); await fs.unlink(destination).catch(error => { if (error.code !== 'ENOENT') throw error; }); }
    await fs.rename(temporary, destination);
    console.log(JSON.stringify({ report: destination, package_count: packages.length, lock_sha256: report.source.sha256 }, null, 2));
  } finally { await fs.unlink(temporary).catch(() => {}); }
}
if (isMain(import.meta.url)) main().catch(error => { console.error(error.safe ? error.message : 'SBOM failed (lock content withheld); see --help.'); process.exitCode = 1; });

import fs from 'node:fs/promises';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { spawn } from 'node:child_process';
import type { Extraction } from './parser.js';
import { stageNativeParser, runNativeIsolated, type NativeIsolationSelection } from './native-isolation.js';

export type ParserOptions = { expectedSha256?: string; timeoutMs?: number; heapMb?: number; isolation?: NativeIsolationSelection };
const OUTPUT_LIMIT = 4 * 1024 * 1024;
function failure(code: string) { return Object.assign(new Error(code), { code }); }

/** No service credentials, proxies, loader hooks, HOME or arbitrary process environment. */
export function parserChildEnvironment(temporary: string, source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { TMP: temporary, TEMP: temporary, TMPDIR: temporary, TZ: 'UTC', LANG: 'C.UTF-8', NODE_TLS_REJECT_UNAUTHORIZED: '1' };
  // Required by native Windows process/module loading, never copied as a general prefix.
  for (const key of ['SystemRoot', 'WINDIR']) if (source[key]) env[key] = source[key];
  return env;
}
async function inputIdentity(file: string) {
  const canonical = await fs.realpath(file), stat = await fs.lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 1 || stat.size > 200 * 1024 * 1024) throw failure('PARSE_INPUT_INVALID');
  const hash = createHash('sha256'); for await (const chunk of createReadStream(canonical)) hash.update(chunk);
  return { file: canonical, sha256: hash.digest('hex'), size: stat.size };
}

/** Node 24 permission mode is a capability boundary, not an OS/network sandbox.
 * Only immutable input and installed code/dependencies are readable; only child temp
 * is writable. No child-process, worker, addon, WASI or inspector permission is granted.
 * Native Node 24 has no network-deny flag: inert parser logic and no remote URLs remain
 * mandatory. V8 old-space is bounded; RSS is NOT a hard OS-enforced memory limit. */
export async function parserChildSpec(file: string, name: string, temporary: string, heapMb = 256) {
  const parser = fileURLToPath(new URL('./parser' + (import.meta.url.endsWith('.ts') ? '.ts' : '.js'), import.meta.url));
  const readable = new Set([await fs.realpath(file), parser]);
  // Resolve installed-code directories at real ancestors in both source and
  // compiled layouts (dist/apps/server/src). Never grant an ancestor itself.
  // pnpm junction targets need the sibling .pnpm code store explicitly.
  for (let directory = path.dirname(parser); ; directory = path.dirname(directory)) {
    const manifest = path.join(directory, 'package.json');
    try { if ((await fs.stat(manifest)).isFile()) readable.add(manifest); } catch { /* no manifest */ }
    for (const relative of ['node_modules', 'node_modules/.pnpm']) {
      try { const code = path.join(directory, relative); if ((await fs.stat(code)).isDirectory()) readable.add(await fs.realpath(code)); } catch { /* no installed modules at this ancestor */ }
    }
    try { if (JSON.parse(await fs.readFile(manifest,'utf8')).name === 'enterprise-knowledge-platform') break; } catch { /* keep locating the shipped code root */ }
    if (path.dirname(directory) === directory) throw failure('PARSE_CODE_ROOT_INVALID');
  }
  const args = ['--permission', '--disable-warning=ExperimentalWarning', '--max-old-space-size=' + heapMb,
    ...[...readable].map(value => '--allow-fs-read=' + value), '--allow-fs-write=' + temporary,
    parser, '--extract', await fs.realpath(file), path.basename(name)];
  return { args, env: parserChildEnvironment(temporary), cwd: temporary };
}
function validateOutput(value: unknown): Extraction {
  const result = value as Extraction;
  if (!result || !['complete', 'partial', 'unsupported', 'failed'].includes(result.processing_state) ||
    !['passed', 'quarantined', 'failed'].includes(result.security_state) || result.scan_state !== 'not_scanned' ||
    typeof result.mime !== 'string' || typeof result.text !== 'string' || result.text.length > 200000 ||
    !Array.isArray(result.warnings) || !result.warnings.every(code => typeof code === 'string' && /^[A-Z0-9_]{1,80}$/.test(code)) ||
    !Array.isArray(result.chunks) || result.chunks.length > 6000) throw failure('PARSE_OUTPUT_INVALID');
  for (const chunk of result.chunks) {
    if (!chunk || typeof chunk.text !== 'string' || typeof chunk.id !== 'string' || !Number.isInteger(chunk.start) || !Number.isInteger(chunk.end) ||
      chunk.start < 0 || chunk.end < chunk.start || chunk.end > result.text.length || result.text.slice(chunk.start, chunk.end) !== chunk.text ||
      !chunk.locator || !['line', 'paragraph', 'page', 'cell', 'section'].includes(chunk.locator.type)) throw failure('PARSE_OUTPUT_INVALID');
  }
  if (result.error_code !== undefined && (typeof result.error_code !== 'string' || !/^[A-Z0-9_]{1,80}$/.test(result.error_code))) throw failure('PARSE_OUTPUT_INVALID');
  return result;
}


/** Internal fixed-child transport shared by production and adversarial subprocess tests. */
export async function runParserChild(spec: Awaited<ReturnType<typeof parserChildSpec>>, timeoutMs: number): Promise<Extraction> {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) throw failure('PARSE_ARGUMENT_INVALID');
  return new Promise<Extraction>((resolve, reject) => {
    const child = spawn(process.execPath, spec.args, { shell: false, windowsHide: true, cwd: spec.cwd, env: spec.env, stdio: ['ignore', 'pipe', 'pipe'] });
    const output: Buffer[] = []; let bytes = 0, stderrBytes = 0, error: Error | undefined;
    const stop = (code: string) => { error ??= failure(code); child.kill(); };
    const timer = setTimeout(() => stop('PARSE_TIMEOUT'), timeoutMs);
    child.stdout.on('data', (chunk: Buffer) => { bytes += chunk.length; if (bytes > OUTPUT_LIMIT) stop('PARSE_OUTPUT_LIMIT'); else output.push(chunk); });
    // Drain/count but NEVER retain or disclose document/library diagnostics.
    child.stderr.on('data', (chunk: Buffer) => { stderrBytes += chunk.length; if (stderrBytes > OUTPUT_LIMIT) stop('PARSE_OUTPUT_LIMIT'); });
    child.once('error', () => { error ??= failure('PARSE_PROCESS_FAILED'); });
    child.once('close', code => {
      clearTimeout(timer); if (error) return reject(error);
      if (code !== 0) return reject(failure('PARSE_PROCESS_FAILED'));
      try { resolve(validateOutput(JSON.parse(Buffer.concat(output).toString('utf8')))); }
      catch { reject(failure('PARSE_OUTPUT_INVALID')); }
    });
  });
}

/** Fixed Node executable + argument array. Input is identity-checked before/after
 * the child. Caller still owns immutable staging, lease fencing and final cleanup. */
export async function parseInChild(file: string, name: string, options: ParserOptions = {}): Promise<Extraction> {
  const timeoutMs = options.timeoutMs ?? 60_000, heapMb = options.heapMb ?? 256;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000 || !Number.isInteger(heapMb) || heapMb < 64 || heapMb > 512 ||
    typeof name !== 'string' || !name || name.length > 1024 || name.includes(String.fromCharCode(0)) ||
    options.expectedSha256 !== undefined && !/^[a-f0-9]{64}$/.test(options.expectedSha256)) throw failure('PARSE_ARGUMENT_INVALID');
  if (options.isolation && !['native-strict','node-permission'].includes(options.isolation.mode)) throw failure('PARSE_ARGUMENT_INVALID');
  if (options.isolation?.mode === 'native-strict' && !options.isolation.dataDir) throw failure('NEEDS_NATIVE_ISOLATOR');
  const before = await inputIdentity(path.resolve(file));
  if (options.expectedSha256 && before.sha256 !== options.expectedSha256) throw failure('PARSE_INPUT_CHANGED');
  const temporary = await fs.mkdtemp(path.join(tmpdir(), 'ekg-parser-child-'));
  try {
    let result: Extraction;
    if(options.isolation?.mode === 'native-strict') {
      const spec = await stageNativeParser(before.file, name, temporary, heapMb);
      const execution=process.platform==='linux'?await (await import('./native-linux-isolation.js')).runLinuxNativeIsolated(spec,{...options.isolation,onMetrics:options.isolation.onLinuxMetrics},timeoutMs):await runNativeIsolated(spec,options.isolation,timeoutMs);
      try { result = validateOutput(JSON.parse(execution.stdout)); } catch { throw failure('PARSE_OUTPUT_INVALID'); }
    } else {
      const spec = await parserChildSpec(before.file, name, temporary, heapMb);
      result = await runParserChild(spec, timeoutMs);
    }
    const after = await inputIdentity(before.file);
    if (after.sha256 !== before.sha256 || after.size !== before.size) throw failure('PARSE_INPUT_CHANGED');
    return result;
  } finally { await fs.rm(temporary, { recursive: true, force: true }); }
}

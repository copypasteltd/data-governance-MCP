import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const fail = (code = 'NEEDS_NATIVE_ISOLATOR') => Object.assign(new Error(code), { code });
const hashFile = async (file: string) => createHash('sha256').update(await fs.readFile(file)).digest('hex');
const MiB = 1024 ** 2;

export type LinuxNativeOptions = {
  /** Existing delegated cgroup-v2 subtree. Never mount/enable controllers automatically. */
  cgroupRoot: string;
  /** Canonical root-owned library directories, not arbitrary caller/HTTP paths. */
  libraryRoots: string[];
  /** Existing root-owned native compiler. Never install one automatically. */
  compilerPath?: string;
};
export type LinuxNativeSpec = { code: string; inputDir: string; temp: string; node: string; args: string[]; controlDir: string };
export type LinuxNativeMetrics = {
  schema: 'ekg-linux-native-metrics/v1'; provider: 'linux-landlock-seccomp-cgroup/v1';
  reason: string; landlock_abi: number; peak_rss_bytes: number;
  peak_cgroup_memory_bytes: number; peak_task_count: number; cpu_usage_ms: number; wall_ms: number;
  memory_enforcement: 'cgroup-v2-memory.max-swap.max=0'; rss_enforcement: 'observed-not-hard';
  network: 'seccomp-deny-socket-io'; subtree: 'cgroup-v2-kill';
  process_creation: 'thread-only-clone-node-permission-no-worker-no-spawn';
  exec_policy: 'landlock-node-and-exact-loader-readable-elf-not-exec-isolation';
};
export type LinuxNativeSelection = {
  mode: 'native-strict'; dataDir?: string; rssMb?: number; commitMb?: number; cpuMs?: number; maxHandles?: number;
  linux?: LinuxNativeOptions; onMetrics?: (metrics: LinuxNativeMetrics) => void;
};
export const linuxNativeIsolationCapabilities = {
  provider: 'linux-landlock-seccomp-cgroup/v1', operatingSystem: 'linux', minimumLandlockAbi: 3,
  architectures: ['x64', 'arm64'], fallback: false,
  memory: 'hard cgroup memory charge, not RSS and not Windows commit',
  rss: 'observed termination only', tasks: 'bounded including necessary V8/libuv threads',
  processCreation: 'fork/vfork denied; clone thread-only; clone3 ENOSYS for libc fallback',
  exec: 'selected Node plus exact ELF interpreter; readable ELF via loader is not kernel exec isolation; trusted Node permission remains mandatory',
  worker: 'Node permission denied; no addons/WASI/child_process grant',
  requires: ['Landlock ABI >= 3', 'seccomp BPF', 'no_new_privs', 'existing C compiler',
    'explicit cgroup-v2 memory/pids/cpu delegation and cgroup.kill', 'trusted immutable Node/staging; unprivileged UID'],
  runtimeEvidence: 'not_checked until native Linux tests run',
} as const;
function integer(value: number | undefined, fallback: number, min: number, max: number) {
  const n = value ?? fallback;
  if (!Number.isSafeInteger(n) || n < min || n > max) throw fail('PARSE_ARGUMENT_INVALID');
  return n;
}
function absolute(value: string) {
  if (typeof value !== 'string' || !path.posix.isAbsolute(value) || value.includes('\0') || /[\r\n]/.test(value) || path.posix.normalize(value) !== value || value === '/') throw fail('PARSE_ARGUMENT_INVALID');
  return value;
}
function beneath(file: string, directory: string) { return file.startsWith(directory + '/'); }
function libraryRoot(value: string) {
  absolute(value);
  if (!['/usr/lib', '/lib', '/lib64', '/usr/lib64'].some(root => value === root || beneath(value, root))) throw fail('PARSE_ARGUMENT_INVALID');
  return value;
}
/** Pure Windows-testable validation, NOT kernel/runtime proof. Fixed parser flags only. */
export function buildLinuxNativePolicy(spec: LinuxNativeSpec, selection: LinuxNativeSelection, timeoutMs: number) {
  if (selection.mode !== 'native-strict' || !selection.dataDir || !selection.linux) throw fail();
  const options = selection.linux;
  absolute(selection.dataDir); absolute(options.cgroupRoot);
  if (!beneath(options.cgroupRoot, '/sys/fs/cgroup')) throw fail('PARSE_ARGUMENT_INVALID');
  if (options.compilerPath !== undefined) absolute(options.compilerPath);
  if (!Array.isArray(options.libraryRoots) || options.libraryRoots.length < 1 || options.libraryRoots.length > 24) throw fail('PARSE_ARGUMENT_INVALID');
  const libraryRoots = [...new Set(options.libraryRoots.map(libraryRoot))];
  for (const value of [spec.code, spec.inputDir, spec.temp, spec.controlDir, spec.node]) absolute(value);
  const dirs = [spec.code, spec.inputDir, spec.temp, spec.controlDir];
  if (dirs.some((a, i) => dirs.some((b, j) => i !== j && (a === b || beneath(a, b))))) throw fail('PARSE_ARGUMENT_INVALID');
  if (!beneath(spec.node, spec.code) || path.posix.dirname(spec.node) !== spec.code) throw fail('PARSE_ARGUMENT_INVALID');
  if (!Array.isArray(spec.args) || spec.args.length !== 11 || spec.args.some(v => typeof v !== 'string' || v.includes('\0') || /[\r\n]/.test(v))) throw fail('PARSE_ARGUMENT_INVALID');
  const [preserve, permission, warning, heap, readCode, readInput, writeTemp, entry, extract, input, name] = spec.args;
  if (preserve !== '--preserve-symlinks-main' || permission !== '--permission' || warning !== '--disable-warning=ExperimentalWarning' ||
    !/^--max-old-space-size=(?:6[4-9]|[7-9][0-9]|[1-4][0-9]{2}|50[0-9]|51[0-2])$/.test(heap!) ||
    readCode !== '--allow-fs-read=' + spec.code || readInput !== '--allow-fs-read=' + spec.inputDir || writeTemp !== '--allow-fs-write=' + spec.temp ||
    !['parser.ts', 'parser.js', 'parser.mjs'].some(n => entry === spec.code + '/' + n) || extract !== '--extract' || input !== spec.inputDir + '/document.blob' ||
    !name || name.length > 1024 || name.includes('/') || name.includes('\\') || name.startsWith('-')) throw fail('PARSE_ARGUMENT_INVALID');
  return {
    libraryRoots, rssBytes: integer(selection.rssMb, 384, 32, 2048) * MiB,
    // Compatibility input name only: cgroup memory charge, NOT Windows commit or hard RSS.
    memoryBytes: integer(selection.commitMb, 768, 64, 4096) * MiB,
    cpuMs: integer(selection.cpuMs, 30_000, 10, 120_000), nofile: integer(selection.maxHandles, 512, 32, 4096),
    wallMs: integer(timeoutMs, 60_000, 1, 120_000), pidsMax: 32, cpuQuota: '100000 100000', fileBytes: 32 * MiB,
  };
}
async function canonical(file: string) {
  absolute(file);
  if (await fs.realpath(file) !== file) throw fail();
  const stat = await fs.lstat(file);
  if (stat.isSymbolicLink()) throw fail();
  return stat;
}
async function privateDir(directory: string) {
  const stat = await canonical(directory);
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077)) throw fail();
}
async function systemPaths(roots: string[]) {
  const files = [...roots];
  for (const extra of ['/etc/ld.so.cache', '/dev/null', '/dev/urandom']) {
    try { await fs.lstat(extra); files.push(extra); } catch (e: any) { if (e.code !== 'ENOENT') throw fail(); }
  }
  for (const file of files) {
    const stat = await canonical(file);
    if (stat.uid !== 0 || (!stat.isCharacterDevice() && (stat.mode & 0o022))) throw fail();
    if (stat.isCharacterDevice() && !((file === '/dev/null' && stat.rdev === 259) || (file === '/dev/urandom' && stat.rdev === 265))) throw fail();
    if (['/dev/null', '/dev/urandom'].includes(file) && !stat.isCharacterDevice()) throw fail();
  }
  return files;
}
async function repositoryRoot() {
  let root = path.dirname(fileURLToPath(import.meta.url));
  for (;;) {
    try { if (JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8')).name === 'enterprise-knowledge-platform') return root; } catch { /* trusted module ancestry */ }
    if (path.dirname(root) === root) throw fail();
    root = path.dirname(root);
  }
}
export async function prepareLinuxNativeLauncher(dataDir: string, options: LinuxNativeOptions) {
  if (process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch) || process.getuid?.() === 0) throw fail();
  await privateDir(dataDir);
  const root = await repositoryRoot(), source = path.join(root, 'scripts/native-isolation/LinuxIsolator.c');
  const sourceSha256 = await hashFile(source), cacheParent = path.join(dataDir, 'native-isolation-codecache');
  await fs.mkdir(cacheParent, { mode: 0o700 }).catch((e: any) => { if (e.code !== 'EEXIST') throw e; });
  await privateDir(cacheParent);
  const cache = await fs.mkdtemp(path.join(cacheParent, sourceSha256 + '-')), launcher = path.join(cache, 'LinuxIsolator');
  try {
    const compiler = await fs.realpath(options.compilerPath ?? '/usr/bin/cc'), stat = await canonical(compiler);
    if (!stat.isFile() || stat.uid !== 0 || (stat.mode & 0o022)) throw fail();
    const flags = ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-D_FORTIFY_SOURCE=2', '-fstack-protector-strong', source, '-o', launcher];
    await exec(compiler, flags, { timeout: 15_000, maxBuffer: 32_768, env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' } });
    await fs.chmod(launcher, 0o500);
    const launcherSha256 = await hashFile(launcher);
    await fs.writeFile(path.join(cache, 'manifest.json'), JSON.stringify({ schema: 'ekg-linux-native-launcher/v1', sourceSha256, launcherSha256, flags }), { flag: 'wx', mode: 0o600 });
    return { launcher, launcherSha256, sourceSha256, cache };
  } catch { await fs.rm(cache, { recursive: true, force: true }); throw fail(); }
}
async function createCgroup(options: LinuxNativeOptions, policy: ReturnType<typeof buildLinuxNativePolicy>) {
  await canonical(options.cgroupRoot);
  if (Number((await fs.statfs(options.cgroupRoot)).type) !== 0x63677270) throw fail();
  const directory = path.join(options.cgroupRoot, 'ekg-parser-' + randomUUID());
  await fs.mkdir(directory, { mode: 0o700 });
  try {
    for (const [name, value] of Object.entries({ 'memory.max': String(policy.memoryBytes), 'memory.swap.max': '0', 'memory.oom.group': '1', 'pids.max': String(policy.pidsMax), 'cpu.max': policy.cpuQuota })) {
      await fs.writeFile(path.join(directory, name), value);
      if ((await fs.readFile(path.join(directory, name), 'utf8')).trim() !== value) throw fail();
    }
    await fs.access(path.join(directory, 'cgroup.kill'), fs.constants.W_OK);
    return directory;
  } catch { await fs.rmdir(directory).catch(() => {}); throw fail(); }
}
async function killCgroup(directory: string) { await fs.writeFile(path.join(directory, 'cgroup.kill'), '1'); }
async function cleanupCgroup(directory: string) {
  await killCgroup(directory);
  for (let i = 0; i < 200; i++) {
    const events = await fs.readFile(path.join(directory, 'cgroup.events'), 'utf8');
    if (/^populated 0$/m.test(events)) { await fs.rmdir(directory); return; }
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw fail(); // retain directory on unconfirmed teardown; never report successful cleanup
}
export async function probeLinuxNativeIsolation(dataDir: string, options?: LinuxNativeOptions) {
  if (process.platform !== 'linux' || !options) return { available: false, code: 'NEEDS_NATIVE_ISOLATOR', platform: process.platform, fallback: false, runtime: 'not_checked' };
  let prepared: Awaited<ReturnType<typeof prepareLinuxNativeLauncher>> | undefined;
  try {
    prepared = await prepareLinuxNativeLauncher(dataDir, options);
    return { available: false, code: 'NEEDS_NATIVE_ISOLATOR', platform: process.platform, launcher_compiled: true, runtime: 'not_checked', native_negative_tests: 'required', fallback: false };
  } catch { return { available: false, code: 'NEEDS_NATIVE_ISOLATOR', platform: process.platform, fallback: false, runtime: 'not_checked' }; }
  finally { if (prepared) await fs.rm(prepared.cache, { recursive: true, force: true }); }
}
export async function runLinuxNativeIsolated(spec: LinuxNativeSpec, selection: LinuxNativeSelection, timeoutMs: number): Promise<{ stdout: string; metrics: LinuxNativeMetrics }> {
  try { return await runLinuxNativeIsolatedInternal(spec, selection, timeoutMs); }
  catch (e: any) {
    if (typeof e?.code === 'string' && /^(?:PARSE_[A-Z_]+|NEEDS_NATIVE_ISOLATOR)$/.test(e.code)) throw e;
    throw fail();
  }
}
async function runLinuxNativeIsolatedInternal(spec: LinuxNativeSpec, selection: LinuxNativeSelection, timeoutMs: number): Promise<{ stdout: string; metrics: LinuxNativeMetrics }> {
  if (process.platform !== 'linux') throw fail();
  const policy = buildLinuxNativePolicy(spec, selection, timeoutMs);
  for (const folder of [spec.code, spec.inputDir, spec.temp, spec.controlDir]) await privateDir(folder);
  const nodeStat = await canonical(spec.node);
  if (!nodeStat.isFile() || nodeStat.uid !== process.getuid?.() || (nodeStat.mode & 0o022)) throw fail();
  const readableSystemPaths = await systemPaths(policy.libraryRoots);
  const prepared = await prepareLinuxNativeLauncher(selection.dataDir!, selection.linux!);
  let group: string | undefined;
  try {
    group = await createCgroup(selection.linux!, policy);
    if (await hashFile(prepared.launcher) !== prepared.launcherSha256) throw fail();
    const metricsFile = path.join(spec.controlDir, 'linux-native-metrics.json');
    const argv = [group, metricsFile, spec.node, spec.code, spec.inputDir, spec.temp,
      String(policy.memoryBytes), String(policy.rssBytes), String(policy.cpuMs), String(policy.wallMs), String(policy.nofile), String(policy.fileBytes),
      String(readableSystemPaths.length), ...readableSystemPaths, '--', ...spec.args];
    let transportError: string | undefined;
    const result = await new Promise<{ stdout: string; code: number | null }>((resolve, reject) => {
      const child = spawn(prepared.launcher, argv, { shell: false, detached: true, cwd: spec.temp, env: { LANG: 'C', TZ: 'UTC' }, stdio: ['ignore', 'pipe', 'pipe'] });
      const output: Buffer[] = []; let count = 0, settled = false;
      let escalation: ReturnType<typeof setTimeout> | undefined, finalBound: ReturnType<typeof setTimeout> | undefined;
      const clear = () => { clearTimeout(timer); if(escalation)clearTimeout(escalation);if(finalBound)clearTimeout(finalBound); };
      const stop = (code: string) => {
        transportError ??= code;
        void killCgroup(group!).catch(() => { transportError = 'NEEDS_NATIVE_ISOLATOR'; });
        child.kill('SIGTERM'); // ask trusted supervisor to reap and emit metrics
        if(!escalation)escalation=setTimeout(()=>{
          transportError='NEEDS_NATIVE_ISOLATOR';
          void killCgroup(group!).catch(()=>{});child.kill('SIGKILL');
          finalBound=setTimeout(()=>{if(!settled){settled=true;clear();reject(fail());}},1000);
        },2500);
      };
      const timer = setTimeout(() => stop('PARSE_TIMEOUT'), timeoutMs + 3_000);
      child.stdout.on('data', (chunk: Buffer) => { count += chunk.length; if (count > 4 * MiB) stop('PARSE_OUTPUT_LIMIT'); else output.push(Buffer.from(chunk)); });
      child.stderr.on('data', (chunk: Buffer) => { count += chunk.length; if (count > 4 * MiB) stop('PARSE_OUTPUT_LIMIT'); });
      child.once('error', () => { if(!settled){settled=true;clear();reject(fail());} });
      child.once('close', code => { if(!settled){settled=true;clear();resolve({ stdout: Buffer.concat(output).toString('utf8'), code });} });
    });
    const stat = await fs.stat(metricsFile); if (stat.size > 16_384) throw fail();
    const metrics: LinuxNativeMetrics = JSON.parse(await fs.readFile(metricsFile, 'utf8'));
    validateLinuxNativeMetrics(metrics); selection.onMetrics?.(metrics);
    if (transportError) throw fail(transportError);
    if (result.code !== 0 || metrics.reason !== 'complete') throw fail(/^(PARSE_TIMEOUT|PARSE_CPU_LIMIT|PARSE_RSS_LIMIT|PARSE_MEMORY_LIMIT|PARSE_PROCESS_FAILED)$/.test(metrics.reason) ? metrics.reason : 'NEEDS_NATIVE_ISOLATOR');
    return { stdout: result.stdout, metrics };
  } catch (e: any) {
    if (typeof e?.code === 'string' && /^(?:PARSE_[A-Z_]+|NEEDS_NATIVE_ISOLATOR)$/.test(e.code)) throw e;
    throw fail();
  } finally {
    try { if (group) await cleanupCgroup(group); }
    finally { await fs.rm(prepared.cache, { recursive: true, force: true }); }
  }
}
export function validateLinuxNativeMetrics(metrics: LinuxNativeMetrics) {
  if (!metrics || metrics.schema !== 'ekg-linux-native-metrics/v1' || metrics.provider !== linuxNativeIsolationCapabilities.provider ||
    ![metrics.peak_rss_bytes, metrics.peak_cgroup_memory_bytes, metrics.peak_task_count, metrics.cpu_usage_ms, metrics.wall_ms, metrics.landlock_abi].every(n => Number.isSafeInteger(n) && n >= 0) ||
    metrics.landlock_abi < 3 || metrics.memory_enforcement !== 'cgroup-v2-memory.max-swap.max=0' || metrics.rss_enforcement !== 'observed-not-hard' ||
    metrics.network !== 'seccomp-deny-socket-io' || metrics.subtree !== 'cgroup-v2-kill' ||
    metrics.process_creation !== 'thread-only-clone-node-permission-no-worker-no-spawn' ||
    metrics.exec_policy !== 'landlock-node-and-exact-loader-readable-elf-not-exec-isolation') throw fail();
}

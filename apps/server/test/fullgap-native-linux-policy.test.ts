import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { buildLinuxNativePolicy, linuxNativeIsolationCapabilities, probeLinuxNativeIsolation, runLinuxNativeIsolated, validateLinuxNativeMetrics, type LinuxNativeSpec, type LinuxNativeSelection } from '../src/native-linux-isolation.js';
const spec: LinuxNativeSpec = {
  code: '/stage/code', inputDir: '/stage/input', temp: '/stage/tmp', controlDir: '/stage/control', node: '/stage/code/node',
  args: ['--preserve-symlinks-main', '--permission', '--disable-warning=ExperimentalWarning', '--max-old-space-size=256', '--allow-fs-read=/stage/code', '--allow-fs-read=/stage/input', '--allow-fs-write=/stage/tmp', '/stage/code/parser.mjs', '--extract', '/stage/input/document.blob', 'document.txt'],
};
const selection: LinuxNativeSelection = { mode: 'native-strict', dataDir: '/private/data', linux: { cgroupRoot: '/sys/fs/cgroup/ekg-delegated', libraryRoots: ['/usr/lib', '/usr/lib64'] } };
test('Linux fixed policy distinguishes cgroup hard memory charge, observed RSS, necessary threads and residual reexec', () => {
  const p = buildLinuxNativePolicy(spec, selection, 1000);
  assert.equal(p.memoryBytes, 768 * 1024 ** 2); assert.equal(p.rssBytes, 384 * 1024 ** 2); assert.equal(p.pidsMax, 32);
  assert.match(linuxNativeIsolationCapabilities.exec, /exact ELF interpreter/); assert.match(linuxNativeIsolationCapabilities.exec, /not kernel exec isolation/); assert.equal(linuxNativeIsolationCapabilities.fallback, false);
});
test('Linux rejects missing delegation/config rather than fallback', () => {
  assert.throws(() => buildLinuxNativePolicy(spec, { mode: 'native-strict' }, 1000), { code: 'NEEDS_NATIVE_ISOLATOR' });
});
for (const root of ['/', '/etc', '/home', '/proc', '/sys', '/usr', '/opt/node', '/usr/lib/../../home', '/usr/lib\0bad']) test('Linux denies broad/noncanonical library read root ' + JSON.stringify(root), () => {
  assert.throws(() => buildLinuxNativePolicy(spec, { ...selection, linux: { ...selection.linux!, libraryRoots: [root] } }, 1000), { code: 'PARSE_ARGUMENT_INVALID' });
});
for (const flag of ['--allow-child-process', '--allow-worker', '--allow-addons', '--allow-wasi', '--inspect', '--require=evil', '--import=evil', '--allow-fs-read=/', '-e']) test('Linux fixed args reject ' + flag, () => {
  const args = [...spec.args]; args[1] = flag;
  assert.throws(() => buildLinuxNativePolicy({ ...spec, args }, selection, 1000), { code: 'PARSE_ARGUMENT_INVALID' });
});
for (const timeout of [0, -1, 120001, NaN, Infinity, 1.5]) test('Linux rejects invalid timeout ' + timeout, () => {
  assert.throws(() => buildLinuxNativePolicy(spec, selection, timeout), { code: 'PARSE_ARGUMENT_INVALID' });
});
test('Linux disjoint immutable/read and writable stage roots are mandatory', () => {
  assert.throws(() => buildLinuxNativePolicy({ ...spec, temp: '/stage/code/tmp' }, selection, 1000), { code: 'PARSE_ARGUMENT_INVALID' });
  assert.throws(() => buildLinuxNativePolicy({ ...spec, node: '/usr/bin/node' }, selection, 1000), { code: 'PARSE_ARGUMENT_INVALID' });
});
test('Linux metrics cannot pretend Windows commit/job metric is cgroup memory evidence', () => {
  assert.throws(() => validateLinuxNativeMetrics({ schema: 'ekg-native-metrics/v1', peak_job_commit_bytes: 1 } as any), { code: 'NEEDS_NATIVE_ISOLATOR' });
});
test('NonLinux native calls fail closed and probe does not claim availability', { skip: process.platform === 'linux' }, async () => {
  await assert.rejects(runLinuxNativeIsolated(spec, selection, 1000), { code: 'NEEDS_NATIVE_ISOLATOR' });
  const probe = await probeLinuxNativeIsolation('/private/data', selection.linux);
  assert.equal(probe.available, false); assert.equal(probe.runtime, 'not_checked');
});
// Deliberately not auto-enabled by platform: explicit operator-provided existing delegation only.
const enabled = process.platform === 'linux' && !!process.env.EKG_LINUX_TEST_CGROUP_ROOT && !!process.env.EKG_LINUX_TEST_LIBRARY_ROOTS;
test('Linux local native boundary: secret FS, socket, spawn, worker, clean environment and cgroup metrics', { skip: enabled ? false : 'not_checked: requires native Linux and explicit existing cgroup delegation/library roots', timeout: 30000 }, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-linux-native-'));
  try {
    const dirs = Object.fromEntries(await Promise.all(['code', 'input', 'tmp', 'control'].map(async n => { const p = path.join(root, n); await fs.mkdir(p, { mode: 0o700 }); return [n, p]; })));
    const node = path.join(dirs.code!, 'node'); await fs.copyFile(process.execPath, node); await fs.chmod(node, 0o500);
    const secret = path.join(root, 'private.secret'); await fs.writeFile(secret, 'SYNTHETIC_SECRET', { mode: 0o600 });
    const entry = path.join(dirs.code!, 'parser.mjs');
    await fs.writeFile(entry, "import fs from 'node:fs';import net from 'node:net';import{spawnSync}from'node:child_process';import{Worker}from'node:worker_threads';const r={};for(const[k,f]of Object.entries({secret:()=>fs.readFileSync(" + JSON.stringify(secret) + "),spawn:()=>spawnSync(process.execPath,['-e','0']),worker:()=>new Worker('0',{eval:true})})){try{f();r[k]='ALLOWED'}catch(e){r[k]=e.code}}r.secretEnv=['DATABASE_URL','HOME','HTTP_PROXY','NODE_OPTIONS'].filter(k=>k in process.env);const s=net.connect({host:'127.0.0.1',port:9});s.on('error',e=>{r.socket=e.code;console.log(JSON.stringify(r))});");
    await fs.writeFile(path.join(dirs.input!, 'document.blob'), 'trusted fixture');
    const args = ['--preserve-symlinks-main', '--permission', '--disable-warning=ExperimentalWarning', '--max-old-space-size=256', '--allow-fs-read=' + dirs.code, '--allow-fs-read=' + dirs.input, '--allow-fs-write=' + dirs.tmp, entry, '--extract', path.join(dirs.input!, 'document.blob'), 'fixture.txt'];
    const result = await runLinuxNativeIsolated({ code: dirs.code!, inputDir: dirs.input!, temp: dirs.tmp!, controlDir: dirs.control!, node, args }, { mode: 'native-strict', dataDir: root, linux: { cgroupRoot: process.env.EKG_LINUX_TEST_CGROUP_ROOT!, libraryRoots: process.env.EKG_LINUX_TEST_LIBRARY_ROOTS!.split(':') } }, 5000);
    const output = JSON.parse(result.stdout);
    assert.equal(output.spawn, 'ERR_ACCESS_DENIED'); assert.equal(output.worker, 'ERR_ACCESS_DENIED'); assert.notEqual(output.secret, 'ALLOWED'); assert.equal(output.socket, 'EPERM'); assert.deepEqual(output.secretEnv, []);
    assert.ok(result.metrics.peak_rss_bytes > 0); assert.ok(result.metrics.peak_cgroup_memory_bytes > 0); assert.ok(result.metrics.landlock_abi >= 3);
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});

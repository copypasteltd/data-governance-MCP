import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseInChild } from '../src/parser-runner.js';

test('G13 real Windows AppContainer text parse records native RSS distinct from commit', {skip:process.platform!=='win32'}, async () => {
  const root=await mkdtemp(join(tmpdir(),'ekg-native-positive-'));
  try {const input=join(root,'input.txt');await writeFile(input,'Real native boundary positive.');let metrics:any;
    const result=await parseInChild(input,'input.txt',{isolation:{mode:'native-strict',dataDir:root,onMetrics:m=>{metrics=m;}}});
    assert.equal(result.text,'Real native boundary positive.');assert.ok(metrics.peak_rss_bytes>0);assert.ok(metrics.peak_job_commit_bytes>0);assert.equal(metrics.network,'appcontainer-no-capabilities');
  }finally{await rm(root,{recursive:true,force:true});}
});

test('G13 strict native configuration cannot silently use Node permissions', async () => {
  const root = await mkdtemp(join(tmpdir(), 'ekg-fullgap-strict-'));
  try {
    const input = join(root, 'input.txt'); await writeFile(input, 'Synthetic parser boundary.');
    await assert.rejects(parseInChild(input, 'input.txt', { isolation: { mode: 'native-strict' } } as any), { code: 'NEEDS_NATIVE_ISOLATOR' });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('G13 unknown isolation selection is rejected rather than downgraded', async () => {
  const root = await mkdtemp(join(tmpdir(), 'ekg-fullgap-selection-'));
  try {
    const input = join(root, 'input.txt'); await writeFile(input, 'Synthetic.');
    await assert.rejects(parseInChild(input, 'input.txt', { isolation: { mode: 'unknown' } } as any), { code: 'PARSE_ARGUMENT_INVALID' });
  } finally { await rm(root, { recursive: true, force: true }); }
});

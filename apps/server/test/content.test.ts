import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { extractDocument, inspectOfficeArchive, supportedName } from '../src/parser.js';
import { boundedPath, hashFile, parseInChild, parseRange, registerContent, versionDTO } from '../src/content.js';
import Fastify from 'fastify';

async function fixture(fn: (directory: string) => Promise<void>) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-content-'));
  try { await fn(directory); } finally { await fs.rm(directory, { recursive: true, force: true }); }
}
function zip(members: Array<{ name: string; body?: string; expanded?: number }>) {
  const locals: Buffer[] = [], central: Buffer[] = []; let offset = 0;
  for (const member of members) {
    const name = Buffer.from(member.name), body = Buffer.from(member.body || ''), local = Buffer.alloc(30), record = Buffer.alloc(46);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(member.expanded ?? body.length, 22); local.writeUInt16LE(name.length, 26);
    record.writeUInt32LE(0x02014b50, 0); record.writeUInt16LE(20, 4); record.writeUInt16LE(20, 6); record.writeUInt32LE(body.length, 20); record.writeUInt32LE(member.expanded ?? body.length, 24); record.writeUInt16LE(name.length, 28); record.writeUInt32LE(offset, 42);
    locals.push(local, name, body); central.push(record, name); offset += local.length + name.length + body.length;
  }
  const table = Buffer.concat(central), end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(members.length, 8); end.writeUInt16LE(members.length, 10); end.writeUInt32LE(table.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, table, end]);
}

test('UTF-8 text extraction is inert, sanitized, precisely located, and never claims antivirus', () => fixture(async dir => {
  const file = path.join(dir, 'bytes.blob'); await fs.writeFile(file, '中文\r\n<script>globalThis.pwned=true</script>\nplain\u0001text');
  const result = await extractDocument(file, 'manual.md');
  assert.equal(result.processing_state, 'complete'); assert.equal(result.security_state, 'passed'); assert.equal(result.scan_state, 'not_scanned');
  assert.equal(result.chunks[0]?.text, '中文'); assert.deepEqual(result.chunks[0]?.locator, { type: 'line', start: 1, end: 1 });
  assert.match(result.text, /<script>/); assert.equal((globalThis as any).pwned, undefined); assert.ok(!result.text.includes('\u0001'));
  for (const chunk of result.chunks) assert.equal(result.text.slice(chunk.start, chunk.end), chunk.text);
}));
test('filename is metadata; executable, PDF or ZIP disguised as text is quarantined', () => fixture(async dir => {
  for (const bytes of [Buffer.from('MZbinary'), Buffer.from('%PDF-1.7'), Buffer.from([0x50, 0x4b, 3, 4, 0, 0])]) {
    const file = path.join(dir, 'candidate'); await fs.writeFile(file, bytes);
    const result = await extractDocument(file, 'safe.txt'); assert.equal(result.security_state, 'quarantined'); assert.equal(result.error_code, 'TYPE_MISMATCH'); assert.equal(result.text, '');
  }
}));
test('invalid encoding is not silently reinterpreted or indexed', () => fixture(async dir => {
  const file = path.join(dir, 'blob'); await fs.writeFile(file, Buffer.from([0xc3, 0x28])); const result = await extractDocument(file, 'file.txt'); assert.equal(result.error_code, 'ENCODING_UNSUPPORTED');
}));
test('known image can remain unsupported without false OCR success', () => fixture(async dir => {
  const file = path.join(dir, 'image'); await fs.writeFile(file, Buffer.from([137, 80, 78, 71, 13, 10, 26, 10, 1, 2])); const result = await extractDocument(file, 'image.png');
  assert.equal(result.processing_state, 'unsupported'); assert.equal(result.security_state, 'passed'); assert.equal(result.text, ''); assert.deepEqual(result.chunks, []);
}));
test('formats not in allowlist and unknown generic archives are rejected', () => fixture(async dir => {
  assert.equal(supportedName('file.exe'), false); assert.equal(supportedName('FILE.DOCX'), true); assert.equal(supportedName('file.zip'), false);
  const file = path.join(dir, 'blob'); await fs.writeFile(file, 'unknown'); assert.equal((await extractDocument(file, 'sample.zip')).error_code, 'TYPE_NOT_ALLOWED'); assert.equal((await extractDocument(file, 'sample.pdf')).error_code, 'TYPE_MISMATCH');
}));
test('CSV extraction preserves record locations without evaluating formula text', () => fixture(async dir => {
  const file = path.join(dir, 'blob'); await fs.writeFile(file, 'name,value\r\na,=1+1\r\nb,"two,three"\r\n');
  const result = await extractDocument(file, 'file.csv'); assert.equal(result.processing_state, 'complete'); assert.match(result.text, /=1\+1/); assert.match(result.text, /two,three/); assert.deepEqual(result.chunks[1]?.locator, { type: 'line', start: 2, end: 2 });
}));
test('text extraction is bounded and marks a partial result honestly', () => fixture(async dir => {
  const file = path.join(dir, 'blob'); await fs.writeFile(file, 'x'.repeat(300000)); const result = await extractDocument(file, 'huge.txt');
  assert.equal(result.processing_state, 'partial'); assert.ok(result.text.length <= 200000); assert.equal(result.text.length, result.chunks.at(-1)?.end);
}));
test('archive traversal, macros, expansion bombs, encrypted and ambiguous containers are refused', () => fixture(async dir => {
  const file = path.join(dir, 'blob');
  const required = [{ name: '[Content_Types].xml', body: '<Types/>' }, { name: 'word/document.xml', body: '<document/>' }];
  for (const bad of [{ name: '../escape', body: 'bad' }, { name: 'word/vbaProject.bin', body: 'bad' }, { name: 'word/huge.xml', body: 'x', expanded: 40 * 1024 * 1024 }]) {
    await fs.writeFile(file, zip([...required, bad])); assert.equal((await extractDocument(file, 'file.docx')).security_state, 'quarantined');
  }
  await fs.writeFile(file, zip(required)); await assert.doesNotReject(inspectOfficeArchive(file, '.docx'));
  const encrypted = zip(required); encrypted.writeUInt16LE(1, 6); await fs.writeFile(file, encrypted); await assert.rejects(inspectOfficeArchive(file, '.docx'));
  await fs.writeFile(file, zip([...required, required[0]!])); await assert.rejects(inspectOfficeArchive(file, '.docx'));
}));
test('Office external relationships and DTDs never reach a parser or network', () => fixture(async dir => {
  const file = path.join(dir, 'blob'); const required = [{ name: '[Content_Types].xml', body: '<Types/>' }, { name: 'word/document.xml', body: '<document/>' }];
  for (const body of ['<Relationship TargetMode="External" Target="http://127.0.0.1/secret"/>', '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///secret">]>']) {
    await fs.writeFile(file, zip([...required, { name: '_rels/.rels', body }])); assert.equal((await extractDocument(file, 'file.docx')).error_code, 'EXTERNAL_RELATIONSHIP_REJECTED');
  }
}));
test('Office worksheet hidden metadata can be excluded before cell extraction', () => fixture(async dir => {
  const file = path.join(dir, 'blob'); await fs.writeFile(file, zip([{ name: '[Content_Types].xml', body: '<Types/>' }, { name: 'xl/workbook.xml', body: '<workbook><sheets><sheet name="Visible" sheetId="1"/><sheet name="Hidden" sheetId="2" state="hidden"/></sheets></workbook>' }]));
  const info = await inspectOfficeArchive(file, '.xlsx'); assert.deepEqual([...info.hiddenSheets], ['2']);
}));
test('parser child CLI returns bounded text with exact identity and does not need a shell', () => fixture(async dir => {
  const file = path.join(dir, 'blob'); await fs.writeFile(file, 'child CLI\nsecond line');
  const result = await parseInChild(file, 'a name ; echo hacked.txt'); assert.equal(result.security_state, 'passed'); assert.match(result.text, /child CLI/); assert.equal(result.scan_state, 'not_scanned');
}));
test('bound paths reject traversal and symlinks while filename never participates', () => fixture(async dir => {
  await assert.rejects(boundedPath(dir, '..', 'escape')); await assert.rejects(boundedPath(dir, '/absolute')); await assert.rejects(boundedPath(dir, 'folder/name'));
  const inside = await boundedPath(dir, 'blobs', '00000000-0000-4000-8000-000000000000.blob'); assert.ok(inside.startsWith(dir + path.sep));
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-outside-')); try { await fs.symlink(outside, path.join(dir, 'link'), process.platform === 'win32' ? 'junction' : 'dir'); await assert.rejects(boundedPath(dir, 'link', 'secret')); } finally { await fs.rm(outside, { recursive: true, force: true }); }
}));
test('file hashing streams bytes and matches SHA-256', () => fixture(async dir => {
  const file = path.join(dir, 'blob'), bytes = Buffer.alloc(3 * 1024 * 1024 + 11, 29); await fs.writeFile(file, bytes); assert.deepEqual(await hashFile(file), { size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') });
}));
test('single Range validation fails closed for multi-range, empty and out-of-bounds', () => {
  assert.deepEqual(parseRange(undefined, 100), { start: 0, end: 99, partial: false }); assert.deepEqual(parseRange('bytes=2-9', 100), { start: 2, end: 9, partial: true }); assert.deepEqual(parseRange('bytes=-10', 100), { start: 90, end: 99, partial: true }); assert.deepEqual(parseRange('bytes=95-', 100), { start: 95, end: 99, partial: true });
  for (const value of ['bytes=0-1,4-5', 'bytes=-', 'bytes=100-', 'bytes=9-1', 'bytes=-0', 'bytes=90071992547409999999-']) assert.throws(() => parseRange(value, 100));
});
test('browser version DTO cannot expose local path, cloud locator or arbitrary source fields', () => {
  const result = versionDTO({ id: 'v', source: { scan_state: 'not_scanned', password: 'secret', url: 'secret' }, locator: { secret: 'bad' }, local_path: 'private', text_content: 'body', size_bytes: '7' });
  const json = JSON.stringify(result); assert.ok(!json.includes('private')); assert.ok(!json.includes('secret')); assert.ok(!json.includes('body')); assert.equal(result.size_bytes, 7);
});
test('stale or expired content job cannot update candidate or run parser', async () => {
  const app = Fastify(); let queries: string[] = [];
  const db: any = { query: async (sql: string) => { queries.push(sql); return { rows: [], rowCount: 0 }; } };
  const ctx: any = { app, pool: {}, config: {}, authenticate: async () => { throw new Error('unused'); }, tx: async (_: any, fn: any) => fn(db), audit: async () => {} };
  try { await registerContent(ctx); await assert.rejects(ctx.content.runJob({ id: '00000000-0000-4000-8000-000000000000', tenant_id: '00000000-0000-4000-8000-000000000001', created_by: '00000000-0000-4000-8000-000000000002', kind: 'content.parse', payload: { version_id: '00000000-0000-4000-8000-000000000003' }, lease_token: '9007199254740993' }), (e: any) => e.code === 'JOB_LEASE_LOST'); assert.equal(queries.length, 1); assert.match(queries[0]!, /lease_token=\$3/); assert.match(queries[0]!, /leased_until>now\(\)/); assert.ok(!queries.some(sql => /^UPDATE file_versions/.test(sql))); } finally { await app.close(); }
});

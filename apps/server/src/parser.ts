import fs from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import{Readable}from'node:stream';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

/** Inert text only. The short-lived parser is not an OS security sandbox. */
export type Locator = { type: 'line'; start: number; end: number } |
  { type: 'paragraph'; start: number; end: number } | { type: 'page'; page: number } |
  { type: 'cell'; sheet: string; cell: string } | { type: 'section'; section: string };
export type ExtractedChunk = { id: string; text: string; locator: Locator; start: number; end: number };
export type Extraction = {
  mime: string; processing_state: 'complete' | 'partial' | 'unsupported' | 'failed';
  security_state: 'passed' | 'quarantined' | 'failed'; scan_state: 'not_scanned';
  text: string; chunks: ExtractedChunk[]; warnings: string[]; error_code?: string;
};
const MAX_FILE = 200 * 1024 * 1024, MAX_TEXT = 200_000, MAX_CHUNKS = 6000;
const TYPES: Record<string, string> = {
  '.txt': 'text/plain', '.md': 'text/markdown', '.csv': 'text/csv', '.pdf': 'application/pdf',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp',
};
export function supportedName(name: string) { return Object.hasOwn(TYPES, path.extname(name).toLowerCase()); }
export class ExtractionError extends Error { code: string; constructor(code: string) { super(code); this.code = code; } }
function reject(code: string): never { throw new ExtractionError(code); }
function starts(bytes: Buffer, expected: number[]) { return expected.every((b, i) => bytes[i] === b); }
function clean(value: string) { return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ''); }

/** Validate central/local headers and decompression budgets before Office libraries
 * open a package. No member is written to disk. ZIP64/encryption/macros rejected. */
export async function inspectOfficeArchive(file: string, kind: '.docx' | '.xlsx') {
  const fd = await fs.open(file, 'r'); const hiddenSheets = new Set<string>();let workbookXml:Buffer|undefined;let sharedStringsXml:Buffer|undefined;
  try {
    const size = (await fd.stat()).size, tail = Buffer.alloc(Math.min(size, 65_557));
    await fd.read(tail, 0, tail.length, size - tail.length);
    let at = -1;
    for (let i = tail.length - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50 && i + 22 + tail.readUInt16LE(i + 20) === tail.length) { at = i; break; }
    if (at < 0 || tail.readUInt16LE(at + 4) || tail.readUInt16LE(at + 6)) reject('ARCHIVE_INVALID');
    const count = tail.readUInt16LE(at + 10), bytes = tail.readUInt32LE(at + 12), offset = tail.readUInt32LE(at + 16);
    if (!count || count > 4096 || count === 0xffff || bytes > 4 * 1024 * 1024 || offset + bytes !== size - tail.length + at) reject('ARCHIVE_LIMIT');
    const central = Buffer.alloc(bytes);
    if ((await fd.read(central, 0, bytes, offset)).bytesRead !== bytes) reject('ARCHIVE_INVALID');
    const names = new Set<string>(); let p = 0, total = 0;
    for (let n = 0; n < count; n++) {
      if (p + 46 > central.length || central.readUInt32LE(p) !== 0x02014b50) reject('ARCHIVE_INVALID');
      const flags = central.readUInt16LE(p + 8), compression = central.readUInt16LE(p + 10);
      const compressed = central.readUInt32LE(p + 20), expanded = central.readUInt32LE(p + 24);
      const nameLen = central.readUInt16LE(p + 28), extraLen = central.readUInt16LE(p + 30), commentLen = central.readUInt16LE(p + 32);
      if (p + 46 + nameLen + extraLen + commentLen > central.length || flags & 1 || ![0, 8].includes(compression)) reject('ARCHIVE_UNSUPPORTED');
      const name = central.subarray(p + 46, p + 46 + nameLen).toString('utf8');
      if (!name || names.has(name) || name.includes('\\') || name.includes('\u0000') || /(^\/|^[a-z]:|(^|\/)\.\.(\/|$))/i.test(name)) reject('ARCHIVE_INVALID');
      if (/vbaProject|externalLinks\/|connections\.xml|(^|\/)[^/]+\.(exe|dll|js|vbs|ps1|bat|cmd|bin)$/i.test(name)) reject('ACTIVE_CONTENT_REJECTED');
      if (((central.readUInt32LE(p + 38) >>> 16) & 0xf000) === 0xa000) reject('ARCHIVE_LINK_REJECTED');
      total += expanded;
      if (expanded > 32 * 1024 * 1024 || total > 128 * 1024 * 1024 || expanded > Math.max(1024 * 1024, compressed * 100)) reject('ARCHIVE_LIMIT');
      const localAt = central.readUInt32LE(p + 42), local = Buffer.alloc(30);
      if (localAt + 30 > offset || (await fd.read(local, 0, 30, localAt)).bytesRead !== 30 || local.readUInt32LE(0) !== 0x04034b50 || local.readUInt16LE(8) !== compression || local.readUInt16LE(6) !== flags) reject('ARCHIVE_INVALID');
      const localName = Buffer.alloc(local.readUInt16LE(26));
      await fd.read(localName, 0, localName.length, localAt + 30);
      const dataAt = localAt + 30 + localName.length + local.readUInt16LE(28);
      if (dataAt + compressed > offset || localName.toString('utf8') !== name) reject('ARCHIVE_INVALID');
      // Relationship documents are read as bounded inert XML. Deny external
      // relationships instead of allowing libraries to follow remote links.
      if (name.endsWith('.rels') || name === 'xl/workbook.xml') {
        if (expanded > 1024 * 1024 || compressed > 1024 * 1024) reject('ARCHIVE_LIMIT');
        const stored = Buffer.alloc(compressed); await fd.read(stored, 0, compressed, dataAt);
        const xml = (compression === 0 ? stored : inflateRawSync(stored, { maxOutputLength: 1024 * 1024 })).toString('utf8');
        if (/<!DOCTYPE|<!ENTITY|TargetMode\s*=\s*["']External["']/i.test(xml)) reject('EXTERNAL_RELATIONSHIP_REJECTED');
        if(name==='xl/workbook.xml')workbookXml=Buffer.from(xml,'utf8');
        if (name === 'xl/workbook.xml') for (const match of xml.matchAll(/<sheet\b[^>]*>/g)) {
          if (/\bstate\s*=\s*["'](?:hidden|veryHidden)["']/i.test(match[0])) {
            const id = match[0].match(/\bsheetId\s*=\s*["']([0-9]+)["']/)?.[1]; if (id) hiddenSheets.add(id);
          }
        }
      }
      if(name==='xl/sharedStrings.xml'){
        const maximum=8*1024*1024;if(expanded>maximum||compressed>maximum)reject('ARCHIVE_LIMIT');
        const stored=Buffer.alloc(compressed);if((await fd.read(stored,0,compressed,dataAt)).bytesRead!==compressed)reject('ARCHIVE_INVALID');
        const value=compression===0?stored:inflateRawSync(stored,{maxOutputLength:maximum});const xml=value.toString('utf8');
        if(/<!DOCTYPE|<!ENTITY/i.test(xml))reject('EXTERNAL_RELATIONSHIP_REJECTED');
        if((xml.match(/<si[\s>]/g)||[]).length>100000)reject('ARCHIVE_LIMIT');sharedStringsXml=value;
      }
      names.add(name); p += 46 + nameLen + extraLen + commentLen;
    }
    if (p !== central.length || !names.has('[Content_Types].xml') || !names.has(kind === '.docx' ? 'word/document.xml' : 'xl/workbook.xml')) reject('TYPE_MISMATCH');
    return { hiddenSheets,workbookXml,sharedStringsXml };
  } finally { await fd.close(); }
}

export async function extractDocument(file: string, mimeOrName?: string, fileName?: string): Promise<Extraction> {
  const name = fileName || (mimeOrName && !mimeOrName.includes('/') ? mimeOrName : path.basename(file));
  const extension = path.extname(name).toLowerCase();
  const output: Extraction = { mime: TYPES[extension] || 'application/octet-stream', processing_state: 'complete', security_state: 'passed', scan_state: 'not_scanned', text: '', chunks: [], warnings: [] };
  let used = 0;
  const add = (text: string, locator: Locator) => {
    text = clean(text); if (!text.trim()) return true;
    const remaining = MAX_TEXT - used - (output.chunks.length ? 1 : 0);
    if (remaining <= 0 || output.chunks.length >= MAX_CHUNKS) { output.processing_state = 'partial'; return false; }
    if (text.length > remaining) { text = text.slice(0, remaining); output.processing_state = 'partial'; }
    const start = used + (output.chunks.length ? 1 : 0);
    output.chunks.push({ id: 'chunk-' + output.chunks.length, text, locator, start, end: start + text.length });
    used = start + text.length; return output.processing_state !== 'partial';
  };
  try {
    const st = await fs.lstat(file);
    if (!st.isFile() || st.isSymbolicLink() || st.size < 1 || st.size > MAX_FILE) reject('FILE_SIZE_OR_TYPE_INVALID');
    if (!supportedName(name)) reject('TYPE_NOT_ALLOWED');
    const fd = await fs.open(file, 'r'), prefix = Buffer.alloc(Math.min(st.size, 8192));
    try { await fd.read(prefix, 0, prefix.length, 0); } finally { await fd.close(); }
    const zip = starts(prefix, [0x50, 0x4b, 0x03, 0x04]); let hiddenSheets = new Set<string>();let workbookXml:Buffer|undefined;let sharedStringsXml:Buffer|undefined;
    if (extension === '.pdf') { if (!prefix.subarray(0, 5).equals(Buffer.from('%PDF-'))) reject('TYPE_MISMATCH'); }
    else if (extension === '.docx' || extension === '.xlsx') { if (!zip) reject('TYPE_MISMATCH'); const inspected=await inspectOfficeArchive(file,extension);hiddenSheets=inspected.hiddenSheets;workbookXml=inspected.workbookXml;sharedStringsXml=inspected.sharedStringsXml; }
    else if (extension === '.png') { if (!starts(prefix, [137, 80, 78, 71, 13, 10, 26, 10])) reject('TYPE_MISMATCH'); }
    else if (extension === '.jpg' || extension === '.jpeg') { if (!starts(prefix, [255, 216, 255])) reject('TYPE_MISMATCH'); }
    else if (extension === '.gif') { if (!/^GIF8[79]a/.test(prefix.toString('ascii', 0, 6))) reject('TYPE_MISMATCH'); }
    else if (extension === '.webp') { if (prefix.toString('ascii', 0, 4) !== 'RIFF' || prefix.toString('ascii', 8, 12) !== 'WEBP') reject('TYPE_MISMATCH'); }
    else {
      if (zip || starts(prefix, [0x4d, 0x5a]) || starts(prefix, [0x7f, 0x45, 0x4c, 0x46]) || prefix.subarray(0, 5).equals(Buffer.from('%PDF-')) || prefix.includes(0)) reject('TYPE_MISMATCH');
      try { new TextDecoder('utf-8', { fatal: true }).decode(prefix, { stream: true }); } catch { reject('ENCODING_UNSUPPORTED'); }
    }
    if (extension === '.txt' || extension === '.md') {
      if (st.size > 16 * 1024 * 1024) { output.processing_state = 'unsupported'; output.warnings.push('TEXT_INPUT_LIMIT'); }
      else {
        let text: string; try { text = new TextDecoder('utf-8', { fatal: true }).decode(await fs.readFile(file)); } catch { reject('ENCODING_UNSUPPORTED'); }
        const lines = text.replace(/\r\n?/g, '\n').split('\n');
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i] || '';
          for (let pos = 0; pos < line.length; pos += 2000) if (!add(line.slice(pos, pos + 2000), { type: 'line', start: i + 1, end: i + 1 })) break;
          if (used >= MAX_TEXT) break;
        }
      }
    } else if (extension === '.csv') {
      const { parse } = await import('csv-parse');
      const input = createReadStream(file), parser = input.pipe(parse({ bom: true, max_record_size: 1024 * 1024, skip_empty_lines: true }));
      let row = 0, cells = 0;
      try { for await (const record of parser) {
        row++; cells += record.length;
        if (row > 10_000 || cells > 50_000) { output.processing_state = 'partial'; break; }
        if (!add((record as unknown[]).map(v => String(v)).join(' | '), { type: 'line', start: row, end: row })) break;
      } } finally { parser.destroy(); input.destroy(); }
    } else if (extension === '.pdf') {
      const pdf = await import('pdfjs-dist/legacy/build/pdf.mjs');
      const loading = pdf.getDocument({ data: new Uint8Array(await fs.readFile(file)), isEvalSupported: false, useSystemFonts: false, useWorkerFetch: false, disableFontFace: true, stopAtErrors: true } as any);
      try {
        const doc = await loading.promise, count = Math.min(doc.numPages, 200); if (doc.numPages > count) output.processing_state = 'partial';
        for (let pageNo = 1; pageNo <= count; pageNo++) {
          const page = await doc.getPage(pageNo), text = await page.getTextContent();
          const value = text.items.map((item: any) => 'str' in item ? item.str + (item.hasEOL ? '\n' : ' ') : '').join('');
          for (let i = 0; i < value.length; i += 2000) if (!add(value.slice(i, i + 2000), { type: 'page', page: pageNo })) break;
          page.cleanup(); if (used >= MAX_TEXT) break;
        }
      } finally { await loading.destroy(); }
      if (!output.chunks.length) { output.processing_state = 'unsupported'; output.warnings.push('OCR_NOT_ENABLED'); }
    } else if (extension === '.docx') {
      const module = await import('mammoth'), mammoth = module.default || module;
      const extracted = await mammoth.extractRawText({ path: file }); let paragraph = 0;
      for (const value of extracted.value.split(/\n\s*\n/)) {
        paragraph++; for (let i = 0; i < value.length; i += 2000) if (!add(value.slice(i, i + 2000), { type: 'paragraph', start: paragraph, end: paragraph })) break;
        if (used >= MAX_TEXT) break;
      }
      if (extracted.messages.length) output.warnings.push('DOCX_EXTRACTION_WARNINGS');
    } else if (extension === '.xlsx') {
      const module = await import('exceljs'), ExcelJS = module.default || module;
      const workbook = new ExcelJS.stream.xlsx.WorkbookReader(file, { worksheets: 'emit', sharedStrings: 'cache', hyperlinks: 'ignore', styles: 'ignore', entries: 'ignore' });
      // ExcelJS 4.4 streams ZIP entry order; preload its bounded, validated workbook model
      // before worksheets so a sheet stored before workbook.xml cannot dereference undefined.
      if(!workbookXml)reject('ARCHIVE_INVALID');
      await (workbook as any)._parseWorkbook(Readable.from([workbookXml]));
      if(sharedStringsXml){for await(const _ of (workbook as any)._parseSharedStrings(Readable.from([sharedStringsXml]))){}(workbook as any).options.sharedStrings='ignore';}
      // Keep the complete preloaded string table stable while worksheets stream.
      // Otherwise ExcelJS can expose an empty/reset cache when a ZIP producer reorders entries.
      let sheets = 0, cells = 0, stopped = false;
      for await (const sheet of workbook) {
        if (++sheets > 30) { output.processing_state = 'partial'; break; }
        if (hiddenSheets.has(String((sheet as any).id))) continue;
        for await (const row of sheet) {
          for (let col = 1; col <= row.cellCount; col++) {
            if (++cells > 50_000) { stopped = true; output.processing_state = 'partial'; break; }
            const cell = row.getCell(col), value = cell.value; if (value == null) continue;
            let text: string;
            if (typeof value === 'object' && ('formula' in value || 'sharedFormula' in value)) { output.warnings.push('FORMULAS_NOT_EVALUATED'); continue; }
            if (typeof value === 'object' && 'hyperlink' in value) text = String(value.text || '');
            else if (typeof value === 'object' && 'richText' in value) text = value.richText.map((v: any) => v.text).join('');
            else if (value instanceof Date) text = value.toISOString();
            else if (typeof value === 'object') continue;
            else text = String(value);
            if (!add(text, { type: 'cell', sheet: String((sheet as any).name || (sheet as any).id).slice(0, 120), cell: cell.address })) { stopped = true; break; }
          }
          if (stopped) break;
        }
        if (stopped) break;
      }
    } else { output.processing_state = 'unsupported'; output.warnings.push('PREVIEW_NOT_SUPPORTED'); }
    output.text = output.chunks.map(chunk => chunk.text).join('\n'); output.warnings = [...new Set(output.warnings)]; return output;
  } catch (error) { if(process.env.PARSER_DIAGNOSTICS==='true')process.stderr.write('Warning: PARSER_EXTRACTION_FAILED\n');return { ...output, processing_state: 'failed', security_state: 'quarantined', text: '', chunks: [], error_code: error instanceof ExtractionError ? error.code : 'EXTRACTION_FAILED', warnings: [] }; }
}

const invoked = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (invoked && process.argv[2] === '--extract') {
  // Library diagnostics can contain file text, paths or URLs. Never forward them.
  for(const method of ['log','info','warn','error','debug']as const)console[method]=()=>{process.stderr.write('Warning: PARSER_LIBRARY_DIAGNOSTIC\n');};
  const file = process.argv[3], name = process.argv[4];
  if (!file || !name) { process.stderr.write('INVALID_ARGUMENTS'); process.exitCode = 2; }
  else process.stdout.write(JSON.stringify(await extractDocument(file, undefined, name)));
}

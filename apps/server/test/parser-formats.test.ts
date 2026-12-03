import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp,writeFile,rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import archiver from 'archiver';
import ExcelJS from 'exceljs';
import { extractDocument,type Extraction } from '../src/parser.js';
import { parseInChild } from '../src/content.js';

async function fixture(fn:(directory:string)=>Promise<void>) {
  const directory=await mkdtemp(join(tmpdir(),'ekg-parser-formats-'));
  try{await fn(directory);}finally{await rm(directory,{recursive:true,force:true});}
}
async function zip(members:Record<string,string|Buffer>) {
  const archive=archiver('zip',{zlib:{level:6}}),chunks:Buffer[]=[];
  const done=new Promise<Buffer>((resolve,reject)=>{archive.on('data',(chunk:Buffer)=>chunks.push(Buffer.from(chunk)));archive.once('end',()=>resolve(Buffer.concat(chunks)));archive.once('error',reject);archive.once('warning',reject);});
  for(const [name,content] of Object.entries(members))archive.append(content,{name});
  await archive.finalize();return done;
}
const contentTypes='<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>';
const documentXml='<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>First paragraph: exact words.</w:t></w:r></w:p><w:p><w:r><w:t>Second paragraph: 42 and inert text.</w:t></w:r></w:p><w:sectPr/></w:body></w:document>';
const rootRels='<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>';
function docxMembers(){return {'[Content_Types].xml':contentTypes,'_rels/.rels':rootRels,'word/document.xml':documentXml};}
function pdf(text='PDF exact page text 42.') {
  const escaped=text.replace(/([\\()])/g,'\\$1'),stream='BT\n/F1 12 Tf\n50 750 Td\n('+escaped+') Tj\nET\n';
  const objects=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>','<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>','<< /Length '+Buffer.byteLength(stream,'ascii')+' >>\nstream\n'+stream+'endstream'];
  let body='%PDF-1.4\n',offsets=[0];for(let n=0;n<objects.length;n++){offsets.push(Buffer.byteLength(body,'ascii'));body+=(n+1)+' 0 obj\n'+objects[n]+'\nendobj\n';}
  const xref=Buffer.byteLength(body,'ascii');body+='xref\n0 '+(objects.length+1)+'\n0000000000 65535 f \n'+offsets.slice(1).map(offset=>String(offset).padStart(10,'0')+' 00000 n \n').join('')+'trailer\n<< /Size '+(objects.length+1)+' /Root 1 0 R >>\nstartxref\n'+xref+'\n%%EOF\n';return Buffer.from(body,'ascii');
}
async function xlsx() {
  const book=new ExcelJS.Workbook(),visible=book.addWorksheet('Visible Data');visible.getCell('A1').value='Visible literal';visible.getCell('B2').value=42;visible.getCell('C3').value=false;visible.getCell('D4').value={formula:'1+1',result:987654321};
  const hidden=book.addWorksheet('Hidden Confidential',{state:'hidden'});hidden.getCell('A1').value='HIDDEN_SENTINEL_DO_NOT_DISCLOSE';const veryHidden=book.addWorksheet('Very Hidden Confidential',{state:'veryHidden'});veryHidden.getCell('B2').value='VERY_HIDDEN_SENTINEL_DO_NOT_DISCLOSE';
  return Buffer.from(await book.xlsx.writeBuffer());
}
function success(result:Extraction,mime:string) {assert.equal(result.processing_state,'complete',JSON.stringify(result));assert.equal(result.security_state,'passed');assert.equal(result.mime,mime);assert.equal(result.scan_state,'not_scanned');assert.ok(result.chunks.length>0);for(const chunk of result.chunks)assert.equal(result.text.slice(chunk.start,chunk.end),chunk.text);}

test('real PDF.js reads synthetic standard-xref Helvetica PDF with exact page locator',()=>fixture(async directory=>{
  const file=join(directory,'candidate.blob');await writeFile(file,pdf());const result=await extractDocument(file,undefined,'document.pdf');success(result,'application/pdf');assert.equal(result.text.trim(),'PDF exact page text 42.');assert.equal(result.chunks.length,1);assert.deepEqual(result.chunks[0]!.locator,{type:'page',page:1});
}));
test('real Mammoth reads synthetic DOCX paragraphs and preserves exact paragraph locators',()=>fixture(async directory=>{
  const file=join(directory,'candidate.blob');await writeFile(file,await zip(docxMembers()));const result=await extractDocument(file,undefined,'document.docx');success(result,'application/vnd.openxmlformats-officedocument.wordprocessingml.document');assert.equal(result.text,'First paragraph: exact words.\nSecond paragraph: 42 and inert text.');assert.deepEqual(result.chunks.map(chunk=>chunk.locator),[{type:'paragraph',start:1,end:1},{type:'paragraph',start:2,end:2}]);
}));
test('real ExcelJS reads XLSX sheet/cell/value while excluding hidden sheets and never evaluating formulas',()=>fixture(async directory=>{
  const file=join(directory,'candidate.blob');await writeFile(file,await xlsx());const result=await extractDocument(file,undefined,'document.xlsx');success(result,'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');assert.deepEqual(result.chunks.map(chunk=>({text:chunk.text,locator:chunk.locator})),[{text:'Visible literal',locator:{type:'cell',sheet:'Visible Data',cell:'A1'}},{text:'42',locator:{type:'cell',sheet:'Visible Data',cell:'B2'}},{text:'false',locator:{type:'cell',sheet:'Visible Data',cell:'C3'}}]);assert.ok(result.warnings.includes('FORMULAS_NOT_EVALUATED'));assert.ok(!result.text.includes('987654321'));assert.ok(!result.text.includes('HIDDEN_SENTINEL'));assert.ok(!result.text.includes('1+1'));
}));
test('valid Office ZIPs with external relationships are quarantined before extraction',()=>fixture(async directory=>{
  const rel='<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdExternal" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="http://127.0.0.1:1/private" TargetMode="External"/></Relationships>';
  for(const extension of ['docx','xlsx']){const members:Record<string,string>={...docxMembers(),'word/_rels/document.xml.rels':rel};if(extension==='xlsx'){delete members['word/document.xml'];delete members['word/_rels/document.xml.rels'];members['xl/workbook.xml']='<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>';members['xl/_rels/workbook.xml.rels']=rel;}
    const file=join(directory,'external-'+extension+'.blob');await writeFile(file,await zip(members));const result=await extractDocument(file,undefined,'document.'+extension);assert.equal(result.security_state,'quarantined');assert.equal(result.processing_state,'failed');assert.equal(result.error_code,'EXTERNAL_RELATIONSHIP_REJECTED');assert.equal(result.text,'');assert.deepEqual(result.chunks,[]);
  }
}));
test('parser child accepts path-like display filename as extension metadata, not filesystem input',()=>fixture(async directory=>{
  const file=join(directory,'immutable.blob');await writeFile(file,'Path display is metadata.');const result=await parseInChild(file,'../display/path.txt');success(result,'text/plain');assert.equal(result.text,'Path display is metadata.');assert.deepEqual(result.chunks[0]!.locator,{type:'line',start:1,end:1});
}));
test('PDF child stdout stays a single valid JSON result even when PDF.js emits diagnostics',()=>fixture(async directory=>{
  const file=join(directory,'immutable.blob');await writeFile(file,pdf('Child PDF exact output.'));const parser=fileURLToPath(new URL('../src/parser.ts',import.meta.url));
  const result=await new Promise<{stdout:string;stderr:string}>((resolve,reject)=>{const child=spawn(process.execPath,['--max-old-space-size=256','--import','tsx',parser,'--extract',file,'../display/path.pdf'],{shell:false,windowsHide:true,env:{...process.env,NODE_OPTIONS:'',NODE_TLS_REJECT_UNAUTHORIZED:'1'},stdio:['ignore','pipe','pipe']});let stdout='',stderr='';const timer=setTimeout(()=>{child.kill();reject(new Error('Parser child timed out'));},30000);child.stdout.on('data',chunk=>{stdout+=chunk;if(stdout.length>1024*1024)child.kill();});child.stderr.on('data',chunk=>{stderr+=chunk;if(stderr.length>1024*1024)child.kill();});child.once('error',error=>{clearTimeout(timer);reject(error);});child.once('close',code=>{clearTimeout(timer);if(code!==0)reject(new Error('Parser child exit '+code));else resolve({stdout,stderr});});});
  const parsed=JSON.parse(result.stdout) as Extraction;success(parsed,'application/pdf');assert.equal(parsed.text.trim(),'Child PDF exact output.');assert.equal(result.stdout,JSON.stringify(parsed));assert.ok(!result.stdout.includes('Warning:'));assert.ok(!result.stdout.includes('Cannot polyfill'));assert.match(result.stderr,/standardFontDataUrl|Warning:/,'PDF diagnostics must use stderr, not the JSON channel');const viaPublicChild=await parseInChild(file,'../display/path.pdf');assert.equal(viaPublicChild.text.trim(),'Child PDF exact output.');
}));
test('real Office parsing also succeeds through isolated production child entry',()=>fixture(async directory=>{
  const word=join(directory,'word.blob'),sheet=join(directory,'sheet.blob');await writeFile(word,await zip(docxMembers()));await writeFile(sheet,await xlsx());const doc=await parseInChild(word,'../display/report.docx');success(doc,'application/vnd.openxmlformats-officedocument.wordprocessingml.document');assert.equal(doc.chunks[0]!.text,'First paragraph: exact words.');const book=await parseInChild(sheet,'../display/report.xlsx');success(book,'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');assert.deepEqual(book.chunks.map(c=>c.text),['Visible literal','42','false']);assert.ok(!book.text.includes('HIDDEN_SENTINEL'));assert.ok(book.warnings.includes('FORMULAS_NOT_EVALUATED'));
}));

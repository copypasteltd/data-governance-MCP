import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp,writeFile,rm,mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import archiver from 'archiver';
import ExcelJS from 'exceljs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const {parseInChild}=await import(pathToFileURL(path.resolve('apps/server/dist/apps/server/src/parser-runner.js')).href);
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

test('G13 compiled production native strict PDF DOCX XLSX extraction preserves exact locators and native metrics',{skip:process.platform!=='win32',timeout:180000},async()=>{
 const directory=await mkdtemp(join(tmpdir(),'ekg-native-formats-'));const evidence:any={schema:'ekg-native-formats/v1',cases:[]};
 try{
  const cases=[{name:'fixture.pdf',bytes:pdf(),expected:'PDF exact page text 42.',locator:{type:'page',page:1}},{name:'fixture.docx',bytes:await zip(docxMembers()),expected:'First paragraph: exact words.\nSecond paragraph: 42 and inert text.',locator:{type:'paragraph',start:1,end:1}},{name:'fixture.xlsx',bytes:await xlsx(),expected:'Visible literal\n42\nfalse',locator:{type:'cell',sheet:'Visible Data',cell:'A1'}}];
  for(const value of cases){console.log('NATIVE_FORMAT_STAGE '+value.name);const input=join(directory,value.name);await writeFile(input,value.bytes);let metrics:any;const started=performance.now();const result=await parseInChild(input,value.name,{timeoutMs:30000,isolation:{mode:'native-strict',dataDir:directory,onMetrics:(m:import('../src/native-isolation.js').NativeMetrics)=>metrics=m}});assert.equal(result.processing_state,'complete',JSON.stringify({state:result.processing_state,error_code:result.error_code}));assert.equal(result.text.trim(),value.expected);assert.deepEqual(result.chunks[0]!.locator,value.locator);assert.ok(metrics.peak_rss_bytes>0);assert.ok(metrics.peak_job_commit_bytes>0);evidence.cases.push({format:value.name.split('.').pop(),processing_state:result.processing_state,chunks:result.chunks.length,exact_text:true,exact_locator:true,wall_ms:performance.now()-started,metrics});}
  evidence.status='passed';
 }catch(error:any){evidence.status='failed';evidence.error_code=error.code||'ASSERTION_FAILED';throw error;}finally{await rm(directory,{recursive:true,force:true});await mkdir('artifacts/full-gap-20261202/native',{recursive:true});await writeFile('artifacts/full-gap-20261202/native/production-formats-evidence.json',JSON.stringify(evidence,null,2));}
});

test('G13 compiled production native UTF8 pipe retains actual multibyte text and offsets',{skip:process.platform!=='win32',timeout:30000},async()=>{const root=await mkdtemp(join(tmpdir(),'ekg-production-utf8-'));try{const file=join(root,'large.txt'),text='独立审核运营资料。'.repeat(12000);await writeFile(file,text);const output=await parseInChild(file,'large.txt',{isolation:{mode:'native-strict',dataDir:root}});assert.equal(output.processing_state,'complete');assert.equal(output.text.replaceAll('\n',''),text);assert.ok(!output.text.includes('\uFFFD'));for(const chunk of output.chunks)assert.equal(output.text.slice(chunk.start,chunk.end),chunk.text);}finally{await rm(root,{recursive:true,force:true});}});

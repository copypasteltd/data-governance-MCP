#!/usr/bin/env node
import fs from'node:fs/promises';import path from'node:path';import{pathToFileURL}from'node:url';
if(process.env.ALLOW_PRIVATE_DELIVERY!=='yes')throw new Error('Set ALLOW_PRIVATE_DELIVERY=yes only in a trusted local operator session');
const[id,output]=process.argv.slice(2);if(!/^[a-f0-9-]{36}$/i.test(id||'')||!output||!path.isAbsolute(output))throw new Error('Usage: account-delivery.mjs <delivery-id> <new-absolute-private-output-file>');
const{loadConfig}=await import(pathToFileURL(path.resolve('apps/server/dist/apps/server/src/config.js')).href);
const{readLifecycleDelivery}=await import(pathToFileURL(path.resolve('apps/server/dist/apps/server/src/mail-delivery.js')).href);
const{createPool}=await import(pathToFileURL(path.resolve('apps/server/dist/apps/server/src/db.js')).href);
const config=await loadConfig(),destination=path.resolve(output);const privateRoot=path.resolve(config.dataDir,'private','deliveries');await fs.mkdir(privateRoot,{recursive:true,mode:0o700});if(!destination.startsWith(privateRoot+path.sep))throw new Error('Private output must be inside DATA_DIR/private/deliveries');const roots=[path.resolve('apps/web'),path.resolve('apps/extension'),path.resolve('artifacts'),path.resolve('docs')];
if(roots.some(root=>destination===root||destination.startsWith(root+path.sep)))throw new Error('Private delivery must not be written into source, public files, documents, artifacts or export directories');
const parent=await fs.realpath(path.dirname(destination));if(parent!==path.dirname(destination))throw new Error('Private destination must have a real nonsymlink parent');
const pool=createPool(config.databaseUrl);let delivery;try{delivery=await readLifecycleDelivery({config,pool},id);}finally{await pool.end();}const handle=await fs.open(destination,'wx',0o600);try{await handle.writeFile(JSON.stringify(delivery,null,2)+String.fromCharCode(10));await handle.sync();}finally{await handle.close();}
console.log(JSON.stringify({delivery_id:id,written:true,secret_printed:false,expires_at:delivery.expires_at,next:'Deliver using a trusted private channel, then securely remove the local plaintext delivery. No email was sent.'}));

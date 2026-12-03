import type { Context } from '../types.js';
import type { StorageOptions } from './model.js';
import { StorageEngine } from './service.js';
import { registerStorageRoutes } from './routes.js';
import {registerStorageAdvanced} from './advanced-routes.js';
export type { StorageService, StorageAdapter, StorageJob, StorageOptions, AdapterFactory } from './model.js';
export async function registerStorage(ctx:Context,options:StorageOptions={}) {
  const storage=new StorageEngine(ctx,options);ctx.storage=storage;registerStorageRoutes(ctx,storage);registerStorageAdvanced(ctx,storage);
  ctx.app.addHook('onClose',async()=>{storage.close();});return storage;
}

import type { Readable } from 'node:stream';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../types.js';

export type Provider = 's3' | 'r2' | 'oss';
export type StorageMode = 'source_readonly' | 'managed_readwrite';
export interface Credentials { access_key_id: string; secret_access_key: string; session_token?: string; expires_at?: string }
export interface Target { provider: Provider; bucket: string; region?: string; account_id?: string; jurisdiction?: 'default'|'eu'|'fedramp'; prefix: string; mode: StorageMode; endpoint?: string; endpoint_profile_id?: string; namespace_id?: string }
export interface Capabilities { list: boolean; head: boolean; get_exact_version: boolean; conditional_get: boolean; create_only: boolean; multipart: boolean; delete_owned: boolean }
export interface ObjectInfo { key: string; version_id?: string; etag?: string; size_bytes: number; last_modified?: string; storage_class?: string; kind?: 'object'|'directory'|'symlink'; metadata?: Record<string,string> }
export interface ListPage { objects: ObjectInfo[]; next_cursor?: string }
export interface ExactObject { key: string; version_id?: string; etag?: string; size_bytes?: number }
export interface ReadResult extends ObjectInfo { stream: Readable }
export interface OwnedObject extends ExactObject { binding_id: string; binding_prefix?: string; sha256: string }
export interface MultipartPart {number:number;etag:string;size_bytes:number;sha256?:string}
export interface RestoreStatus {state:'pending'|'restored'|'expired';expires_at?:string}
export interface StorageAdapter {
  readonly multipartCreateOnly?: boolean;
  beginMultipart?(object:OwnedObject):Promise<string>;
  uploadMultipartPart?(object:OwnedObject,uploadId:string,number:number,body:Buffer):Promise<MultipartPart>;
  completeMultipart?(object:OwnedObject,uploadId:string,parts:MultipartPart[],size:number):Promise<ObjectInfo>;
  abortMultipart?(object:OwnedObject,uploadId:string):Promise<void>;
  listMultipartParts?(object:OwnedObject,uploadId:string):Promise<MultipartPart[]>;
  requestRestore?(object:ExactObject,days:number,tier:'Standard'|'Bulk',storageClass:string):Promise<void>;
  restoreStatus?(object:ExactObject):Promise<RestoreStatus>;
  readonly target: Target;
  listPage(prefix: string, cursor?: string, limit?: number): Promise<ListPage>;
  head(object: ExactObject): Promise<ObjectInfo>;
  openReadExact(object: ExactObject): Promise<ReadResult>;
  putNew(object: OwnedObject, body: Readable | Buffer, size: number): Promise<ObjectInfo>;
  deleteOwned(object: OwnedObject): Promise<void>;
  close(): void;
}
export type AdapterFactory = (connection: Row, credentials: Credentials) => Promise<StorageAdapter>;
export type Row = Record<string, any>;
export interface StorageJob extends Row { id: string; tenant_id: string; kind: string; payload: Row; lease_token: string|number|bigint; created_by: string }
export interface StorageService {
  persistCandidate(actor: Actor, row: Row): Promise<{locator: Row; state: string}>;
  readVersion(actor: Actor, row: Row): Promise<{path?: string; stream?: Readable}>;
  runJob(job: StorageJob): Promise<void>;
  scheduleReconcile(actor:Actor,spaceId:string,periodic?:boolean):Promise<Row|null>;
  schedulePeriodic():Promise<void>;
  isAvailable(actor: Actor, locator: Row): Promise<boolean>;
}
export interface StorageOptions { adapterFactory?: AdapterFactory }
export type StorageContext = Context;
export const EMPTY_CAPABILITIES: Capabilities = {list:false,head:false,get_exact_version:false,conditional_get:false,create_only:false,multipart:false,delete_owned:false};
export const MAX_FILE_BYTES = 200 * 1024 * 1024;
export const LIVE_STATES = ['ready_readonly','ready_readwrite'] as const;

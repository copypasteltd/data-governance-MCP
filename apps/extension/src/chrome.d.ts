interface ChromeSender { id?:string; url?:string; origin?:string; documentId?:string; frameId?:number; tab?:{id?:number;url?:string;windowId?:number}; }
interface ChromePort {name:string;sender?:ChromeSender;postMessage(message:unknown):void;disconnect():void;onMessage:{addListener(callback:(message:unknown)=>void):void;removeListener(callback:(message:unknown)=>void):void};onDisconnect:{addListener(callback:()=>void):void;removeListener(callback:()=>void):void};}
interface ChromeStorage {get(keys?: string | string[] | null):Promise<Record<string,unknown>>; set(values:Record<string,unknown>):Promise<void>; remove(keys:string|string[]):Promise<void>; clear():Promise<void>;setAccessLevel(options:{accessLevel:'TRUSTED_CONTEXTS'}):Promise<void>;}
declare const chrome: {
 runtime: {connect(options:{name:string}):ChromePort;onConnect:{addListener(callback:(port:ChromePort)=>void):void};id:string;getURL(path:string):string;openOptionsPage():Promise<void>;sendMessage<T=unknown>(message:unknown):Promise<T>;onMessage:{addListener(callback:(message:unknown,sender:ChromeSender,respond:(response:unknown)=>void)=>boolean|void):void;removeListener(callback:(message:unknown,sender:ChromeSender,respond:(response:unknown)=>void)=>boolean|void):void};onInstalled:{addListener(callback:()=>void):void};onStartup:{addListener(callback:()=>void):void};};
 storage:{session:ChromeStorage;local:ChromeStorage;onChanged:{addListener(callback:(changes:Record<string,{newValue?:unknown;oldValue?:unknown}>,area:string)=>void):void;removeListener(callback:(changes:Record<string,{newValue?:unknown;oldValue?:unknown}>,area:string)=>void):void}};
 identity:{getRedirectURL(path?:string):string;launchWebAuthFlow(options:{url:string;interactive:boolean}):Promise<string|undefined>};
 action:{onClicked:{addListener(callback:(tab:{id?:number;windowId:number;url?:string})=>void):void}};
 sidePanel:{open(options:{windowId:number}):Promise<void>};
 tabs:{query(options:{active:boolean;lastFocusedWindow:boolean}):Promise<{id?:number;windowId:number;url?:string}[]>;create(options:{url:string}):Promise<unknown>};
 scripting:{executeScript<A extends unknown[],R>(options:{target:{tabId:number;frameIds:number[]};world:'ISOLATED';func:(...args:A)=>R;args:A}):Promise<{documentId?:string;frameId:number;result?:Awaited<R>}[]>};
};
declare const __EKG_PROFILES__: readonly import('./types').Profile[];
declare const __BUILD_KIND__: 'development'|'production';

export type MfaChallenge={challenge_id:string;csrf_token:string;expires_in:number;expires_at:number;platform:boolean};
export function parseMfaChallenge(value:unknown,now=Date.now()):MfaChallenge|null{
 if(!value||typeof value!=='object')return null;const v=value as Record<string,unknown>;
 if(v.mfa_required!==true||typeof v.challenge_id!=='string'||!/^[a-f0-9-]{36}$/i.test(v.challenge_id)||typeof v.csrf_token!=='string'||v.csrf_token.length<32||v.csrf_token.length>200||!Number.isInteger(v.expires_in)||Number(v.expires_in)<1||Number(v.expires_in)>300)return null;
 return{challenge_id:v.challenge_id,csrf_token:v.csrf_token,expires_in:Number(v.expires_in),expires_at:now+Number(v.expires_in)*1000,platform:v.platform===true};
}
export function mfaProof(otp:string,recovery:string){const a=otp.trim(),b=recovery.trim();if(Boolean(a)===Boolean(b))throw new Error('请选择验证码或一次性恢复码');if(a&&!/^[0-9]{6}$/.test(a)||b&&(b.length<20||b.length>100))throw new Error('验证码或恢复码格式不正确');return a?{otp:a}:{recovery_code:b};}

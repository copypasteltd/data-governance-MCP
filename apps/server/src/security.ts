import { randomBytes, scrypt as scryptCb, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(scryptCb) as (password: string, salt: string, length: number, options: {
    N: number;
    r: number;
    p: number;
    maxmem: number;
}) => Promise<Buffer>;
let inFlight = 0;
const waiting: Array<() => void> = [];
async function limited<T>(fn: () => Promise<T>) { if (inFlight >= 2)
    await new Promise<void>(r => waiting.push(r)); inFlight++; try {
    return await fn();
}
finally {
    inFlight--;
    waiting.shift()?.();
} }
export async function passwordHash(password: string) { const salt = randomBytes(24).toString('hex'); const hash = await limited(() => scrypt(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 67108864 } as any) as Promise<Buffer>); return 'scrypt$32768$8$1$' + salt + '$' + hash.toString('hex'); }
export async function verifyPassword(password: string, stored: string) { const parts = stored.split('$'); if (parts.length !== 6 || parts[0] !== 'scrypt')
    return false; const n = Number(parts[1]), r = Number(parts[2]), p = Number(parts[3]); if (n !== 32768 || r !== 8 || p !== 1)
    return false; const expected = Buffer.from(parts[5] || '', 'hex'); const actual = await limited(() => scrypt(password, parts[4] || '', 64, { N: n, r, p, maxmem: 67108864 } as any) as Promise<Buffer>); return expected.length === actual.length && timingSafeEqual(expected, actual); }
export function sha256(value: string | Buffer) { return createHash('sha256').update(value).digest('hex'); }
export function secretToken() { return randomBytes(32).toString('base64url'); }
export function validatePassword(p: string) { return p.length >= 12 && p.length <= 256 && !/^([a-zA-Z0-9])\1+$/.test(p); }

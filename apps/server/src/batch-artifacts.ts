import fs from 'node:fs/promises';
import path from 'node:path';
import { uuid, type Actor } from '@ekg/contracts';
import type { Context } from './types.js';
import { requireTenant } from './types.js';

// A PG connection can disappear while its already-started filesystem promise is
// still alive. Keep local ownership until both that callback and tx settle.
// Module-scoped (not Context-scoped): contexts can share a data directory.
const localOwners = new Set<string>();

/** Ordinary cross-process coordination remains PG-backed. This additional
 * same-process guard is not a distributed filesystem fence or a crash lease. */
export async function withBatchArtifacts<T>(ctx: Context, actor: Actor, id: string, mode: 'produce' | 'cleanup', fn: (check: () => Promise<void>) => Promise<T>) {
  const tenant = uuid.parse(requireTenant(actor)), batch = uuid.parse(id);
  const configured = path.resolve(ctx.config.dataDir);
  await fs.mkdir(configured, { recursive: true });
  const resolved = await fs.realpath(configured);
  const root = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  const localKey = JSON.stringify([root, tenant.toLowerCase(), batch.toLowerCase()]);
  if (localOwners.has(localKey)) return { acquired: false as const };
  localOwners.add(localKey);
  try {
    return await ctx.tx(actor, async db => {
      const key = 'batch-artifacts:' + tenant + ':' + batch;
      if (mode === 'cleanup') {
        const r = await db.query('SELECT pg_try_advisory_xact_lock(hashtextextended($1,0)) AS held', [key]);
        if (r.rows[0]?.held !== true) return { acquired: false as const };
      } else await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [key]);
      const check = async () => { await db.query('SELECT 1'); };
      await check();
      return { acquired: true as const, value: await fn(check) };
    });
  } finally {
    localOwners.delete(localKey);
  }
}

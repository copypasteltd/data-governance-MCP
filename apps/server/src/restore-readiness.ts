import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { Config } from './types.js';

/** Startup-only local gate. It neither connects to PG nor opens ingress/egress.
 * Shared with the native preflight/reconciliation CLI to avoid divergent rules.
 * The application already requires project-root cwd for web assets/migrations.
 */
export async function assertRestorationReady(config: Pick<Config, 'dataDir' | 'databaseUrl' | 'storageKey'>): Promise<void> {
  const controls = await import(pathToFileURL(path.resolve('scripts/preflight.mjs')).href);
  await controls.assertRestorationReady(config);
}

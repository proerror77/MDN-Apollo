import { randomUUID } from 'node:crypto';
import { Client } from 'pg';
import { PgFleetRegistry } from '../pg-fleet.mjs';

// A test can share these options across restarts, child processes and multiple Hubs.
export function testDatabase(t) {
  const databaseUrl = process.env.APOLLO_TEST_DATABASE_URL;
  if (!databaseUrl) throw new Error('Set APOLLO_TEST_DATABASE_URL to a disposable PostgreSQL 17 database');
  const pgSchema = 'test_' + randomUUID().replaceAll('-', '');
  t.after(async () => {
    const client = new Client({ connectionString: databaseUrl });
    await client.connect();
    try {
      await client.query(`DROP SCHEMA IF EXISTS "${pgSchema}" CASCADE`);
    } finally {
      await client.end();
    }
  });
  return { databaseUrl, pgSchema };
}

export async function testRegistry(t, options = {}, db = testDatabase(t)) {
  const registry = new PgFleetRegistry(db.databaseUrl, { ...options, schema: db.pgSchema });
  t.after(() => registry.close());
  await registry.initialize();
  return registry;
}

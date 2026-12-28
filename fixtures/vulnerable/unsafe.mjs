import { createClient } from 'redis';

export async function startUnsafe() {
  const client = createClient({ url: 'redis://cache.prod.internal:6379' });
  await client.connect();
  const sub = client.duplicate();
  await sub.connect();
  await client.set('session:1', 'abc');
  const all = await client.keys('session:*');
  await client.flushAll();
  return all;
}

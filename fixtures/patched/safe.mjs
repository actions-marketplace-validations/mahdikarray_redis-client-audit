import { createClient } from 'redis';

export async function startSafe() {
  const client = createClient({
    url: 'rediss://cache.prod.internal:6380',
    socket: {
      connectTimeout: 5000,
      reconnectStrategy: (retries) => Math.min(retries * 100, 3000),
    },
  });
  client.on('error', (err) => console.error('Redis error:', err));
  await client.connect();

  const sub = client.duplicate();
  sub.on('error', (err) => console.error('Redis sub error:', err));
  await sub.connect();

  await client.set('session:1', 'abc', { EX: 3600 });
  const keys = [];
  for await (const key of client.scanIterator({ MATCH: 'session:*', COUNT: 100 })) {
    keys.push(key);
  }
  await sub.quit();
  await client.quit();
  return keys;
}

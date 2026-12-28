---
name: redis-client-audit
description: Audit Node.js Redis client usage (node-redis, Cluster, Sentinel, Pub/Sub) for missing error listeners, blocking KEYS commands, production FLUSHALL/FLUSHDB, missing socket connectTimeout, duplicated Pub/Sub connection leaks, missing TTLs, and plaintext redis:// remote URLs.
---

# Node.js Redis Client Reliability & Failover Audit

Catch the production lifecycle, failover, and event-loop failures that turn brief Redis restarts into full Node.js outages.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `REDIS-001` | Critical | CWE-755 | `createClient`/`createCluster`/`createSentinel` missing `.on('error', ...)` listener |
| `REDIS-002` | Critical | CWE-400 | Blocking `.keys(...)` command (use `SCAN` / `scanIterator`) |
| `REDIS-003` | High | CWE-284 | `flushAll()` / `flushDb()` in non-test runtime code |
| `REDIS-004` | High | CWE-400 | Client missing `socket.connectTimeout` |
| `REDIS-005` | High | CWE-404 | `duplicate()` Pub/Sub client without `quit()` / `close()` / `destroy()` |
| `REDIS-006` | Medium | CWE-400 | `set(key, val)` missing explicit TTL/expiration option |
| `REDIS-007` | Medium | CWE-319 | Plaintext `redis://` URL to a remote host (use `rediss://`) |

## Operational Checklist (Beyond Static Checks)

1. Handle socket drops during draining `close()` / `quit()` gracefully — never leave awaited shutdown promises hanging forever.
2. On **Redis Cluster** and **Sentinel** Pub/Sub clients, verify duplicated subscribers are torn down even if still connecting when `destroy()` runs, and re-select healthy nodes during topology refresh.
3. Bound reconnect backoff with jitter (`reconnectStrategy`) and log state transitions.
4. Run: `npx github:mahdikarray/redis-client-audit scan ./src --fail-on high`
5. Suppress reviewed exceptions inline with `// redis-ignore: REDIS-006`.

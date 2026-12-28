<p align="center">
  <img src="./assets/banner.svg" alt="redis-client-audit banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mahdikarray/redis-client-audit/actions/workflows/ci.yml"><img src="https://github.com/mahdikarray/redis-client-audit/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/marketplace/actions/redis-client-audit"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-2088FF?logo=githubactions&logoColor=white" alt="GitHub Marketplace" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D20-339933?logo=node.js&logoColor=white" alt="Node >= 20" />
  <img src="https://img.shields.io/badge/Dependencies-0-10b981" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0ea5e9" alt="SARIF 2.1.0" />
</p>

**Zero-dependency Node.js Redis client reliability & failover auditor, `SKILL.md` Agent Skill, stdio MCP server, and GitHub Action** — distilled from real production failure modes across `node-redis` Cluster/Sentinel Pub/Sub failover, socket draining, and client lifecycle management.

## Quick Start

```bash
# Audit any Node.js/TypeScript codebase
npx github:mahdikarray/redis-client-audit scan ./src --fail-on high

# Install the Agent Skill
npx github:mahdikarray/redis-client-audit install --target all
```

## GitHub Actions

```yaml
- uses: mahdikarray/redis-client-audit@v1
  with:
    path: ./src
    format: sarif
    output-file: redis-audit.sarif
    fail-on: high
```

## Rules

| Rule | Severity | CWE | Check |
| :--- | :---: | :--- | :--- |
| `REDIS-001` | Critical | `CWE-755` | `createClient`/`createCluster`/`createSentinel` without `.on('error', ...)` |
| `REDIS-002` | Critical | `CWE-400` | Blocking `.keys(...)` call (use `SCAN` / `scanIterator`) |
| `REDIS-003` | High | `CWE-284` | `flushAll()` / `flushDb()` in non-test application code |
| `REDIS-004` | High | `CWE-400` | Missing `socket.connectTimeout` in client options |
| `REDIS-005` | High | `CWE-404` | `duplicate()` client without `quit()` / `close()` / `destroy()` cleanup |
| `REDIS-006` | Medium | `CWE-400` | `set(key, value)` missing TTL/expiration option |
| `REDIS-007` | Medium | `CWE-319` | Plaintext `redis://` URL to a remote host (prefer `rediss://`) |

Suppress reviewed exceptions inline with `// redis-ignore: REDIS-006`.

## MCP Server

```json
{
  "mcpServers": {
    "redis-client-audit": {
      "command": "npx",
      "args": ["-y", "github:mahdikarray/redis-client-audit", "mcp"]
    }
  }
}
```

## License

[Apache-2.0](./LICENSE) © [Mahdi Karray](https://github.com/mahdikarray)

export const SEVERITY_RANK = Object.freeze({
  medium: 1,
  high: 2,
  critical: 3,
});

export const RULE_META = [
  { id: 'REDIS-001', severity: 'critical', cwe: 'CWE-755', title: 'Redis client created without an error event listener' },
  { id: 'REDIS-002', severity: 'critical', cwe: 'CWE-400', title: 'Blocking keys() command risks stalling Redis event loop' },
  { id: 'REDIS-003', severity: 'high', cwe: 'CWE-284', title: 'Destructive flushAll() / flushDb() call in application code' },
  { id: 'REDIS-004', severity: 'high', cwe: 'CWE-400', title: 'Redis client options missing connectTimeout' },
  { id: 'REDIS-005', severity: 'high', cwe: 'CWE-404', title: 'duplicate() Redis client created without quit()/close()/destroy()' },
  { id: 'REDIS-006', severity: 'medium', cwe: 'CWE-400', title: 'set(key, value) called without TTL/expiration option' },
  { id: 'REDIS-007', severity: 'medium', cwe: 'CWE-319', title: 'Plaintext redis:// URL targeting a remote host (prefer rediss://)' },
];

function offsetToLineCol(text, idx) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < idx; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: idx - lastNl };
}

function lineSnippet(text, lineNumber) {
  return (text.split(/\r?\n/)[lineNumber - 1] || '').trim().slice(0, 160);
}

function blank(s) {
  return s.replace(/[^\r\n]/g, ' ');
}

function stripComments(content) {
  let out = '';
  let i = 0;
  while (i < content.length) {
    const ch = content[i];
    const next = content[i + 1];
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      out += ch;
      i++;
      while (i < content.length) {
        const c = content[i];
        out += c;
        if (c === '\\' && i + 1 < content.length) {
          out += content[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === q) break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      const end = content.indexOf('\n', i);
      if (end === -1) { out += blank(content.slice(i)); break; }
      out += blank(content.slice(i, end));
      i = end;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = content.indexOf('*/', i + 2);
      if (end === -1) { out += blank(content.slice(i)); break; }
      out += blank(content.slice(i, end + 2));
      i = end + 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function isSuppressed(lines, lineNum, ruleId) {
  const cur = lines[lineNum - 1] || '';
  const prev = lines[lineNum - 2] || '';
  const hit = (txt, marker) => {
    const pos = txt.indexOf(marker);
    if (pos === -1) return false;
    const toks = txt.slice(pos + marker.length).trim().split(/[\s,;]+/).map((s) => s.toUpperCase());
    return toks.includes(ruleId.toUpperCase()) || toks.includes('ALL');
  };
  return hit(cur, 'redis-ignore:') || hit(prev, 'redis-ignore-next-line:');
}

export function scanRedisContent(content, filePath) {
  const stripped = stripComments(content);
  const lines = content.split(/\r?\n/);
  const findings = [];
  const isTestFile = /(?:^|\/)(?:tests?|__tests__|spec)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(filePath);

  const push = (ruleId, index, remediation) => {
    const { line, column } = offsetToLineCol(content, index);
    if (isSuppressed(lines, line, ruleId)) return;
    const meta = RULE_META.find((r) => r.id === ruleId);
    findings.push({
      ruleId,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      remediation,
      file: filePath,
      line,
      column,
      snippet: lineSnippet(content, line),
    });
  };

  // REDIS-001: createClient / createCluster / createSentinel without .on('error', ...)
  const factoryRe = /\b(?:createClient|createCluster|createSentinel)\s*\(/g;
  const hasErrorHandler = /\.on\s*\(\s*['"]error['"]\s*,/.test(stripped);
  let fm;
  while ((fm = factoryRe.exec(stripped)) !== null) {
    if (!hasErrorHandler) {
      push(
        'REDIS-001',
        fm.index,
        'Register client.on("error", (err) => logger.error(err)) immediately after creating the client so transient socket drops do not crash Node.js.'
      );
    }
    // REDIS-004: missing connectTimeout inside factory options call
    let depth = 0;
    let end = fm.index + fm[0].length - 1;
    for (let i = end; i < stripped.length; i++) {
      if (stripped[i] === '(') depth++;
      else if (stripped[i] === ')') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    const callSlice = stripped.slice(fm.index, end + 1);
    if (!/\bconnectTimeout\s*:/.test(callSlice)) {
      push(
        'REDIS-004',
        fm.index,
        'Configure socket.connectTimeout (e.g., socket: { connectTimeout: 5000, reconnectStrategy: ... }) so failover blackholes cannot hang callers.'
      );
    }
  }

  // REDIS-002: blocking .keys(...) on Redis-named receivers or declared Redis client variables
  const clientVars = new Set();
  const varRe = /\b(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*(?:await\s+)?(?:createClient|createCluster|createSentinel|new\s+Redis)\s*\(/g;
  let vm;
  while ((vm = varRe.exec(stripped)) !== null) {
    clientVars.add(vm[1]);
  }
  const keysRe = /\b([a-zA-Z0-9_$]+)\s*\.\s*keys\s*\(/g;
  let km;
  while ((km = keysRe.exec(stripped)) !== null) {
    const recv = km[1];
    if (recv === 'Object' || recv === 'Reflect' || recv === 'Array') continue;
    if (/redis/i.test(recv) || recv === 'client' || recv === 'cache' || clientVars.has(recv)) {
      push(
        'REDIS-002',
        km.index,
        'Replace KEYS with incremental SCAN / client.scanIterator({ MATCH, COUNT }) to avoid blocking Redis on large keyspaces.'
      );
    }
  }

  // REDIS-003: flushAll / flushDb outside tests
  if (!isTestFile) {
    const flushRe = /\.\s*(?:flushAll|flushDb|FLUSHALL|FLUSHDB)\s*\(/g;
    let flm;
    while ((flm = flushRe.exec(stripped)) !== null) {
      push(
        'REDIS-003',
        flm.index,
        'Remove flushAll()/flushDb() from production runtime paths or guard behind explicit non-production administrative tooling.'
      );
    }
  }

  // REDIS-005: duplicate() without quit()/close()/destroy() lifecycle cleanup in file
  const dupRe = /\.\s*duplicate\s*\(/g;
  const hasCleanup = /\.\s*(?:quit|close|destroy|disconnect)\s*\(/.test(stripped);
  let dm;
  while ((dm = dupRe.exec(stripped)) !== null) {
    if (!hasCleanup) {
      push(
        'REDIS-005',
        dm.index,
        'Always close/destroy duplicated Pub/Sub clients during shutdown or error teardown (await sub.quit() or sub.destroy()) to prevent connection leaks during Sentinel/Cluster failover.'
      );
    }
  }

  // REDIS-006: redis.set(key, val) without expiration option (3rd arg)
  const setRe = /\b(?:redis|client|cache)\s*\.\s*set\s*\(/gi;
  let sm;
  while ((sm = setRe.exec(stripped)) !== null) {
    let depth = 0;
    let end = sm.index + sm[0].length - 1;
    let commas = 0;
    for (let i = end; i < stripped.length; i++) {
      const ch = stripped[i];
      if (ch === '(' || ch === '{' || ch === '[') depth++;
      else if (ch === ')' || ch === '}' || ch === ']') {
        depth--;
        if (depth === 0) { end = i; break; }
      } else if (ch === ',' && depth === 1) {
        commas++;
      }
    }
    const callText = stripped.slice(sm.index, end + 1);
    if (commas < 2 || !/\b(?:EX|PX|EXAT|PXAT|KEEPTTL|expiration)\b/.test(callText)) {
      push(
        'REDIS-006',
        sm.index,
        'Pass an explicit TTL (e.g., { EX: 3600 } or expiration: { type: "EX", value: 3600 }) so cached keys cannot grow memory unboundedly.'
      );
    }
  }

  // REDIS-007: plaintext redis:// URL for non-localhost remote host
  const urlRe = /['"`]redis:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\]|redis:|0\.0\.0\.0\b)[^'"`\s]+['"`]/gi;
  let um;
  while ((um = urlRe.exec(stripped)) !== null) {
    push(
      'REDIS-007',
      um.index,
      'Use TLS (rediss://) for remote Redis deployments to protect credentials and payloads in transit.'
    );
  }

  return findings;
}

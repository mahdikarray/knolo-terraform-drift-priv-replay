import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const knoloCoreRoot = process.env.KNOLO_CORE_ROOT || path.resolve(root, '..', 'knolo-core');
const { createKnowledgeImageV5, checkKnowledgePublishV5 } = await import(
  pathToFileURL(path.join(knoloCoreRoot, 'packages', 'core', 'dist', 'index.js')).href
);
const mcpBin = path.join(knoloCoreRoot, 'packages', 'mcp', 'bin', 'knolo-mcp.mjs');

const policy = {
  version: 1,
  default: 'deny',
  rules: [
    { effect: 'allow', action: 'query', principal: 'pack:auditor', kind: 'chunk' },
    { effect: 'allow', action: 'read', principal: 'pack:auditor', kind: 'chunk' },
  ],
};

mkdirSync(path.join(root, 'evidence'), { recursive: true });
writeFileSync(path.join(root, 'evidence', 'policy.json'), `${JSON.stringify(policy, null, 2)}\n`);

const pins = { version: 1, license: 'Apache-2.0', editions: {} };
const audits = {};

for (const edition of ['tf-v1', 'tf-v2']) {
  const jsonText = readFileSync(path.join(root, 'editions', edition, 'snapshot.json'), 'utf8');
  const runbookText = readFileSync(path.join(root, 'docs', `${edition}-runbook.md`), 'utf8');
  const image = createKnowledgeImageV5({
    actor: 'knolo-terraform-drift-priv-replay',
    policy,
    objects: [
      {
        kind: 'chunk',
        bytes: new TextEncoder().encode(`source: editions/${edition}/snapshot.json\nlocator: line 1\n\n${jsonText}`),
        meta: { scope: 'security', path: `editions/${edition}/snapshot.json`, locator: 'line 1' },
      },
      {
        kind: 'chunk',
        bytes: new TextEncoder().encode(`source: docs/${edition}-runbook.md\nlocator: line 1\n\n${runbookText}`),
        meta: { scope: 'security', path: `docs/${edition}-runbook.md`, locator: 'line 1' },
      },
    ],
  });
  writeFileSync(path.join(root, 'editions', edition, `${edition}.v5`), image.bytes);
  const report = checkKnowledgePublishV5(image.bytes, { license: 'Apache-2.0' });
  assert.equal(report.ok, true, `${edition} publish failed: ${JSON.stringify(report.findings)}`);
  assert.equal(report.findings.length, 0);
  const sha256 = createHash('sha256').update(image.bytes).digest('hex');
  pins.editions[edition] = {
    path: `editions/${edition}/${edition}.v5`,
    sha256,
    stateRoot: image.stateRoot,
    bytes: image.bytes.byteLength,
    chunks: report.chunks,
  };
  audits[edition] = {
    ok: report.ok,
    verified: report.verified,
    license: report.license,
    stateRoot: report.stateRoot,
    sha256: report.sha256,
    chunks: report.chunks,
    scopes: report.scopes,
    findingsCount: report.findings.length,
  };
}

writeFileSync(path.join(root, 'evidence', 'pins.json'), `${JSON.stringify(pins, null, 2)}\n`);
writeFileSync(path.join(root, 'evidence', 'publish-audit.json'), `${JSON.stringify(audits, null, 2)}\n`);

async function runMcpSession(configPath, calls) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [mcpBin, '--config', configPath], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdoutBuf = '';
    let stderrBuf = '';
    const responses = new Map();
    const pending = new Map();
    let nextId = 1;
    proc.stderr.on('data', (c) => { stderrBuf += c.toString('utf8'); });
    proc.stdout.on('data', (c) => {
      stdoutBuf += c.toString('utf8');
      let nl;
      while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, nl).trim();
        stdoutBuf = stdoutBuf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id !== undefined && pending.has(msg.id)) {
          pending.get(msg.id)(msg);
          pending.delete(msg.id);
        }
      }
    });
    proc.on('exit', () => {
      for (const [, cb] of pending) cb({ error: { message: stderrBuf.trim() || 'exited' } });
      pending.clear();
    });
    const rpc = (method, params) => new Promise((res) => {
      const id = nextId++;
      pending.set(id, res);
      proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
    (async () => {
      try {
        const init = await rpc('initialize', {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'knolo-terraform-drift-priv-replay', version: '1.0.0' },
        });
        if (init.error) { proc.kill(); resolve({ initError: init.error, stderr: stderrBuf }); return; }
        proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} })}\n`);
        for (const call of calls) responses.set(call.key, await rpc(call.method, call.params));
        proc.stdin.end();
        resolve({ responses, stderr: stderrBuf });
      } catch (err) { proc.kill(); reject(err); }
    })();
  });
}

const tmp = mkdtempSync(path.join(tmpdir(), 'knolo-terraform-drift-priv-replay-mcp-'));
try {
  const auditDir = path.join(tmp, 'audit');
  mkdirSync(auditDir, { recursive: true });
  const policyPath = path.join(root, 'evidence', 'policy.json');
  const config = {
    agentId: 'pack-auditor',
    auditDir,
    mounts: ['tf-v1', 'tf-v2'].map((edition) => ({
      id: edition,
      path: path.join(root, 'editions', edition, `${edition}.v5`),
      sha256: pins.editions[edition].sha256,
      stateRoot: pins.editions[edition].stateRoot,
      policyPath,
      principal: 'pack:auditor',
      agents: ['pack-auditor'],
    })),
  };
  const cfgPath = path.join(tmp, 'knolo-mcp.json');
  writeFileSync(cfgPath, JSON.stringify(config, null, 2));

  const okRun = await runMcpSession(cfgPath, [
    { key: 's1', method: 'tools/call', params: { name: 'knolo_search', arguments: { query: 'out-of-band PassRole', limit: 2, mount: 'tf-v1' } } },
    { key: 's2', method: 'tools/call', params: { name: 'knolo_search', arguments: { query: 'SCP reconciled', limit: 2, mount: 'tf-v2' } } },
    { key: 'v', method: 'tools/call', params: { name: 'knolo_verify', arguments: {} } },
  ]);
  const body = (m) => m.result?.structuredContent ?? JSON.parse(m.result.content[0].text);
  const s1 = body(okRun.responses.get('s1'));
  const s2 = body(okRun.responses.get('s2'));
  const vAll = body(okRun.responses.get('v'));
  assert.match(s1.receipts[0].receiptId, /^qr_[a-f0-9]{24}$/);
  assert.match(s2.receipts[0].receiptId, /^qr_[a-f0-9]{24}$/);
  assert.ok(vAll.results.length === 2 && vAll.results.every((r) => r.valid === true));

  const swapPath = path.join(tmp, 'knolo-mcp-swap.json');
  writeFileSync(swapPath, JSON.stringify({
    ...config,
    mounts: [{ ...config.mounts[0], sha256: pins.editions['tf-v2'].sha256 }],
  }));
  const swapRun = await runMcpSession(swapPath, [
    { key: 'sw', method: 'tools/call', params: { name: 'knolo_search', arguments: { query: 'out-of-band PassRole', limit: 1 } } },
  ]);
  const pinSwapFailedClosed = Boolean(swapRun.initError) || Boolean(swapRun.responses?.get('sw')?.result?.isError);
  assert.equal(pinSwapFailedClosed, true);

  writeFileSync(path.join(root, 'evidence', 'mcp-receipt-proof.json'), `${JSON.stringify({
    mcpPackage: '@knolo/mcp@0.2.6',
    v1ReceiptId: s1.receipts[0].receiptId,
    v2ReceiptId: s2.receipts[0].receiptId,
    verifiedMounts: vAll.results.map((r) => ({ imageId: r.imageId, byteSha256: r.byteSha256, stateRoot: r.stateRoot, valid: r.valid })),
    pinSwapFailedClosed,
  }, null, 2)}\n`);
  console.log(`${'knolo-terraform-drift-priv-replay'} built: v1=${s1.receipts[0].receiptId} v2=${s2.receipts[0].receiptId} pinSwapFailedClosed=${pinSwapFailedClosed}`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

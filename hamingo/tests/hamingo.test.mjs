import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalJson,
  decryptSecret,
  deriveMasterKey,
  encryptSecret,
  generateEd25519KeyPair,
  signPayload,
  verifySignature,
} from '../src/core/crypto.mjs';
import { appendAudit, verifyAuditChain } from '../src/core/audit.mjs';
import { openDatabase } from '../src/core/db.mjs';
import { createIdentity, ensureSystemBootstrap } from '../src/core/identity.mjs';
import { registerSecret, resolveSecretForConnector } from '../src/core/memory.mjs';
import { HamingoRuntime } from '../src/core/runtime.mjs';
import { createMcpDispatcher } from '../src/mcp/server.mjs';
import { createInProcessFetch } from '../src/gateway/inprocess-fetch.mjs';
import { createRequestHandler } from '../src/gateway/router.mjs';
import { runAutonomousMission } from '../src/demo/autonomous-agent.mjs';
import { runHackathonTestSuite } from '../src/testing/suite.mjs';

test('Canonical JSON and Ed25519 signing detect 1-byte tampering', () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const a = { z: 1, a: { c: 3, b: 2 } };
  const b = { a: { b: 2, c: 3 }, z: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));

  const sig = signPayload(a, privateKey);
  assert.equal(verifySignature(b, sig, publicKey), true);
  assert.equal(verifySignature({ z: 2, a: { c: 3, b: 2 } }, sig, publicKey), false);
});

test('AES-256-GCM secret sealing round-trip & connector allowlist enforcement', () => {
  const key = deriveMasterKey('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');
  const sealed = encryptSecret('super-secret-token', key);
  assert.equal(sealed.includes('super-secret-token'), false);
  assert.equal(decryptSecret(sealed, key), 'super-secret-token');

  const db = openDatabase(':memory:');
  ensureSystemBootstrap(db);
  const human = createIdentity(db, { kind: 'human', displayName: 'Owner' });
  const allowedAgent = createIdentity(db, { kind: 'agent', displayName: 'Allowed', ownerDid: human.did });
  const otherAgent = createIdentity(db, { kind: 'agent', displayName: 'Other', ownerDid: human.did });

  const sec = registerSecret(db, {
    principalDid: human.did,
    agentDid: allowedAgent.did,
    label: 'Prod Key',
    rawValue: 'sk_live_9999',
    allowedAgents: [allowedAgent.did],
    allowedCapabilities: ['order.create'],
  });

  const resolved = resolveSecretForConnector(db, {
    secretRef: sec.secretRef,
    agentDid: allowedAgent.did,
    capabilityId: 'order.create',
  });
  assert.equal(resolved.plaintext, 'sk_live_9999');

  assert.throws(
    () =>
      resolveSecretForConnector(db, {
        secretRef: sec.secretRef,
        agentDid: otherAgent.did,
        capabilityId: 'order.create',
      }),
    /not permitted/,
  );
  db.close();
});

test('Audit hash chain mathematically detects SQLite row tampering', () => {
  const db = openDatabase(':memory:');
  appendAudit(db, {
    actorDid: 'did:hamingo:agent:1',
    action: 'step.one',
    resource: 'res-1',
    outcome: 'SUCCESS',
    details: { ok: true },
  });
  appendAudit(db, {
    actorDid: 'did:hamingo:agent:1',
    action: 'step.two',
    resource: 'res-2',
    outcome: 'SUCCESS',
    details: { amount: 1800 },
  });

  const valid = verifyAuditChain(db);
  assert.equal(valid.valid, true);
  assert.equal(valid.totalEntries, 2);

  // Tamper directly with row 2 details in SQLite
  db.prepare('UPDATE audit_log SET details_json = ? WHERE seq = 2').run('{"amount":999999}');
  const tampered = verifyAuditChain(db);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.brokenAtSeq, 2);
  assert.equal(tampered.reason, 'entry_hash_mismatch');
  db.close();
});

test('Autonomous agent mission succeeds in both live and sandbox dry-run modes', async () => {
  const runtime = new HamingoRuntime({ dbPath: ':memory:' });
  try {
    const sandboxReport = await runAutonomousMission({ runtime, useSandbox: true });
    assert.equal(sandboxReport.ok, true);
    assert.equal(sandboxReport.trace.length, 7);
    assert.equal(sandboxReport.sandboxDiff.productionUntouched, true);
    assert.equal(sandboxReport.sandboxDiff.counts.newOrders, 1);

    const liveReport = await runAutonomousMission({ runtime, useSandbox: false });
    assert.equal(liveReport.ok, true);
    assert.equal(liveReport.auditChain.valid, true);
  } finally {
    runtime.close();
  }
});

test('MCP JSON-RPC 2.0 server exposes Hamingo tools and isolated sandboxes', async () => {
  const runtime = new HamingoRuntime({ dbPath: ':memory:' });
  const dispatch = createMcpDispatcher(runtime);
  try {
    const initRes = await dispatch({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(initRes.result.serverInfo.name, 'hamingo-mcp');

    const toolsRes = await dispatch({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.ok(toolsRes.result.tools.some((t) => t.name === 'hamingo_create_order'));

    const sbxRes = await dispatch({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'hamingo_sandbox_create', arguments: { name: 'mcp-dry-run' } },
    });
    const sandbox = JSON.parse(sbxRes.result.content[0].text);

    const ordRes = await dispatch({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'hamingo_create_order',
        arguments: { sku: 'SKU-HANDBOOK', quantity: 1, sandboxId: sandbox.sandboxId },
      },
    });
    const orderOut = JSON.parse(ordRes.result.content[0].text);
    assert.equal(orderOut.status, 200);
    assert.equal(orderOut.body.sandbox, true);

    const vmRes = await dispatch({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'hamingo_sandbox_exec',
        arguments: { code: 'return 6 * 7;' },
      },
    });
    const vmOut = JSON.parse(vmRes.result.content[0].text);
    assert.equal(vmOut.ok, true);
    assert.equal(vmOut.result, 42);
  } finally {
    runtime.close();
  }
});

test('Full 8-Scenario Hackathon Verification Suite passes 8/8', async () => {
  const report = await runHackathonTestSuite();
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.passed, 8);
  assert.equal(report.failed, 0);
});

test('Control Plane UI static assets and interactive endpoints work end-to-end', async () => {
  const runtime = new HamingoRuntime({ dbPath: ':memory:' });
  const localFetch = createInProcessFetch(createRequestHandler(runtime));
  try {
    for (const p of ['/', '/styles.css', '/app.js', '/human-web', '/.well-known/agent.json', '/api/overview']) {
      const res = await localFetch(p);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }

    const probe = await localFetch('/api/agent-probe', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        agentDid: 'did:hamingo:agent:procure-bot',
        capabilityId: 'order.create',
        input: { sku: 'SKU-GPU-PACK', quantity: 1, autoPay: true },
      }),
    });
    const probeJson = await probe.json();
    assert.equal(probeJson.probeStatus, 202);
    assert.equal(probeJson.probeBody.code, 'APPROVAL_REQUIRED');

    const memWrite = await localFetch('/api/memory-write-signed', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        namespace: 'ui-test',
        kind: 'preference',
        key: 'theme',
        summary: 'Dark theme preference',
        value: { mode: 'dark' },
      }),
    });
    assert.equal(memWrite.status, 200);
  } finally {
    runtime.close();
  }
});

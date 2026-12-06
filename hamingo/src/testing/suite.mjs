import assert from 'node:assert/strict';
import { createIdentity, getIdentity, issueMandate, listMandates, revokeMandate } from '../core/identity.mjs';
import { verifyAuditChain } from '../core/audit.mjs';
import { getWallet } from '../core/payments.mjs';
import { decideApproval } from '../core/policy.mjs';
import { DEMO_DIDS, HamingoRuntime } from '../core/runtime.mjs';
import { HamingoClient } from '../../sdk/js/hamingo-client.mjs';
import { createInProcessFetch } from '../gateway/inprocess-fetch.mjs';
import { createRequestHandler } from '../gateway/router.mjs';

export async function runHackathonTestSuite() {
  const suiteStart = performance.now();
  const runtime = new HamingoRuntime({ dbPath: ':memory:' });
  const baseUrl = 'http://127.0.0.1:4310';
  const localFetch = createInProcessFetch(createRequestHandler(runtime), baseUrl);

  const scenarios = [];

  async function runScenario(id, pillar, title, fn) {
    const start = performance.now();
    try {
      const detail = await fn();
      scenarios.push({
        id,
        pillar,
        title,
        passed: true,
        durationMs: Number((performance.now() - start).toFixed(2)),
        detail: detail || 'All assertions passed',
      });
    } catch (err) {
      scenarios.push({
        id,
        pillar,
        title,
        passed: false,
        durationMs: Number((performance.now() - start).toFixed(2)),
        detail: err?.message || String(err),
      });
    }
  }

  try {
    const human = getIdentity(runtime.db, DEMO_DIDS.human, { includePrivateKey: true });
    const agent = getIdentity(runtime.db, DEMO_DIDS.agent, { includePrivateKey: true });
    const analyst = getIdentity(runtime.db, DEMO_DIDS.researchAgent, { includePrivateKey: true });
    const agentMandate = listMandates(runtime.db, { subjectDid: agent.did })[0];
    const analystMandate = listMandates(runtime.db, { subjectDid: analyst.did })[0];

    const client = new HamingoClient({
      baseUrl,
      agentDid: agent.did,
      agentPrivateKey: agent.privateKey,
      delegationToken: agentMandate.token,
      fetchImpl: localFetch,
    });

    // 1. Ed25519 Identity, Replay & Spoof Defense
    await runScenario('S1', 'Identity', 'Ed25519 Signature Verification & Spoof/Replay Defense', async () => {
      const okRes = await client.invoke('catalog.search', { query: 'Handbook' });
      assert.equal(okRes.status, 200);

      // Tamper request signature
      const spoofRes = await localFetch(`${baseUrl}/v1/capabilities/catalog.search/invoke`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-did': agent.did,
          'x-agent-signature': 'invalid-tampered-signature',
          'x-agent-timestamp': String(Date.now()),
          'x-agent-nonce': 'nonce-spoof-1',
          'x-delegation-token': agentMandate.token,
        },
        body: JSON.stringify({ query: 'Handbook' }),
      });
      assert.equal(spoofRes.status, 401);

      // Replay identical signed request headers + nonce
      const ts = String(Date.now());
      const bodyStr = JSON.stringify({ query: 'Handbook' });
      const { buildRequestSigningInput, signPayload } = await import('../core/crypto.mjs');
      const sig = signPayload(
        buildRequestSigningInput({
          method: 'POST',
          path: '/v1/capabilities/catalog.search/invoke',
          timestamp: ts,
          nonce: 'fixed-replay-nonce',
          bodyText: bodyStr,
        }),
        agent.privateKey,
      );
      const headers = {
        'content-type': 'application/json',
        'x-agent-did': agent.did,
        'x-agent-signature': sig,
        'x-agent-timestamp': ts,
        'x-agent-nonce': 'fixed-replay-nonce',
        'x-delegation-token': agentMandate.token,
      };
      const first = await localFetch(`${baseUrl}/v1/capabilities/catalog.search/invoke`, {
        method: 'POST',
        headers,
        body: bodyStr,
      });
      assert.equal(first.status, 200);
      const replay = await localFetch(`${baseUrl}/v1/capabilities/catalog.search/invoke`, {
        method: 'POST',
        headers,
        body: bodyStr,
      });
      assert.equal(replay.status, 401);
      const replayBody = await replay.json();
      assert.equal(replayBody.code, 'NONCE_REPLAYED');
      return 'Valid Ed25519 passed (200); tampered signature rejected (401); nonce replay blocked (NONCE_REPLAYED)';
    });

    // 2. Delegation Scope & Instant Revocation
    await runScenario('S2', 'Permissions', 'Scope Enforcement, Merchant Allowlist & Instant Revocation', async () => {
      const analystClient = new HamingoClient({
        baseUrl,
        agentDid: analyst.did,
        agentPrivateKey: analyst.privateKey,
        delegationToken: analystMandate.token,
        fetchImpl: localFetch,
      });
      // Read-only agent cannot purchase or write memory
      const buyBlocked = await analystClient.invoke('order.create', {
        sku: 'SKU-HANDBOOK',
        autoPay: true,
      });
      assert.equal(buyBlocked.status, 403);
      assert.equal(buyBlocked.body.code, 'INSUFFICIENT_SCOPE');

      // Full agent cannot buy from unapproved merchant
      const rogueMerchant = await client.invoke('order.create', {
        sku: 'SKU-ROGUE-GADGET',
        autoPay: true,
      });
      assert.equal(rogueMerchant.status, 403);
      assert.equal(rogueMerchant.body.code, 'MERCHANT_NOT_ALLOWED');

      // Mint short-lived mandate, verify it works, revoke it, verify immediate 403
      const tempBot = createIdentity(runtime.db, {
        kind: 'agent',
        displayName: 'Ephemeral Revoke Bot',
        ownerDid: human.did,
      });
      const tempMandate = issueMandate(runtime.db, {
        issuerDid: human.did,
        subjectDid: tempBot.did,
        scopes: ['catalog:read'],
      });
      const tempClient = new HamingoClient({
        baseUrl,
        agentDid: tempBot.did,
        agentPrivateKey: tempBot.privateKey,
        delegationToken: tempMandate.token,
        fetchImpl: localFetch,
      });
      assert.equal((await tempClient.invoke('catalog.search', {})).status, 200);
      revokeMandate(runtime.db, tempMandate.jti, 'Security drill revocation');
      const postRevoke = await tempClient.invoke('catalog.search', {});
      assert.equal(postRevoke.status, 403);
      assert.equal(postRevoke.body.code, 'DELEGATION_REVOKED');
      return 'Blocked read-only spend, blocked untrusted merchant, and enforced instant mandate revocation';
    });

    // 3. Atomic Escrow Hold, Overspend Cap & Fulfillment Failure Refund
    await runScenario('S3', 'Payments', 'HTTP 402 Escrow Settlement, Overspend Defense & Auto-Refund', async () => {
      const beforeWallet = getWallet(runtime.db, human.did);

      // Overspend blocked atomically ($520 > $60 cap)
      const over = await client.invoke('order.create', {
        sku: 'SKU-CLUSTER-XL',
        quantity: 1,
        autoPay: true,
      });
      assert.equal(over.status, 403);
      assert.equal(over.body.code, 'BUDGET_EXCEEDED');

      // Simulated fulfillment failure must refund escrow atomically
      const failRes = await client.invoke('order.create', {
        sku: 'SKU-HANDBOOK',
        quantity: 1,
        autoPay: true,
        simulateFulfillmentFailure: true,
      });
      assert.equal(failRes.status, 502);
      assert.equal(failRes.body.paymentIntent.status, 'REFUNDED');
      const afterRefundWallet = getWallet(runtime.db, human.did);
      assert.equal(afterRefundWallet.availableCents, beforeWallet.availableCents);
      assert.equal(afterRefundWallet.heldCents, 0);

      // Happy-path HTTP 402 negotiation + Ed25519 receipt
      const paid = await client.payAndInvoke('order.create', {
        sku: 'SKU-HANDBOOK',
        quantity: 1,
      });
      assert.equal(paid.status, 200);
      assert.equal(paid.negotiated402, true);
      assert.ok(paid.body.receipt.receiptId.startsWith('rcpt_'));
      return `Overspend blocked (403); failed fulfillment refunded $18.00 atomically; 402 checkout issued receipt ${paid.body.receipt.receiptId}`;
    });

    // 4. Human-in-the-Loop Escalation & Co-Signed Approval
    await runScenario('S4', 'Permissions', 'Human-in-the-Loop Step-Up Escalation & Resume', async () => {
      // SKU-GPU-PACK costs $36.00 > $30.00 requireApprovalAboveCents (but <= $60.00 maxPerTx)
      const first = await client.invoke(
        'order.create',
        { sku: 'SKU-GPU-PACK', quantity: 1, autoPay: true },
        { idempotencyKey: 'esc-order-1' },
      );
      assert.equal(first.status, 202);
      assert.equal(first.body.code, 'APPROVAL_REQUIRED');
      const approvalId = first.body.approvalId;

      // Principal co-signs approval
      const decided = decideApproval(runtime.db, {
        approvalId,
        decision: 'APPROVED',
        actorDid: human.did,
      });
      assert.equal(decided.status, 'APPROVED');

      // Agent retries with same Idempotency-Key & X-Approval-Id
      const resumed = await client.invoke(
        'order.create',
        { sku: 'SKU-GPU-PACK', quantity: 1, autoPay: true },
        { idempotencyKey: 'esc-order-1', approvalId },
      );
      assert.equal(resumed.status, 200);
      assert.equal(resumed.body.order.totalCents, 3600);
      return `$36 order paused with 202 APPROVAL_REQUIRED (${approvalId}), co-signed by human, resumed to 200 CONFIRMED`;
    });

    // 5. Idempotent Retry Under Injected Chaos Faults
    await runScenario('S5', 'Testing & Chaos', 'Idempotent Retry Under 50% Injected 503 Chaos Faults', async () => {
      const sbxRes = await localFetch(`${baseUrl}/v1/sandboxes`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'chaos-retry-sbx', chaos: { failRate: 0.5 } }),
      });
      const { sandbox } = await sbxRes.json();
      const sbxClient = client.withSandbox(sandbox.sandboxId);

      const retried = await sbxClient.invokeWithRetry(
        'order.create',
        { sku: 'SKU-HANDBOOK', quantity: 1, autoPay: true },
        { maxRetries: 4, idempotencyKey: 'chaos-idem-001' },
      );
      assert.equal(retried.status, 200);
      assert.ok(retried.attempts >= 2);

      // Clear transient fault and verify exact replay returns cached order without double-charging
      await localFetch(`${baseUrl}/v1/sandboxes/${sandbox.sandboxId}`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ chaos: { failRate: 0 } }),
      });

      const replay = await sbxClient.invoke(
        'order.create',
        { sku: 'SKU-HANDBOOK', quantity: 1, autoPay: true },
        { idempotencyKey: 'chaos-idem-001' },
      );
      assert.equal(replay.status, 200);
      assert.equal(replay.headers['x-idempotent-replay'], 'true');
      assert.equal(replay.body.order.orderId, retried.body.order.orderId);
      return `Recovered from chaos 503 on attempt #${retried.attempts}; replay returned exact order ${retried.body.order.orderId} with zero double-charge`;
    });

    // 6. Scoped Memory, FTS5 Search, Secret Redaction & Virtual-Clock TTL Expiry
    await runScenario('S6', 'Memory', 'FTS5 Recall, AES-256-GCM Secret Redaction & TTL Expiration', async () => {
      const sbxRes = await localFetch(`${baseUrl}/v1/sandboxes`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'memory-ttl-sbx' }),
      });
      const { sandbox } = await sbxRes.json();
      const sbxClient = client.withSandbox(sandbox.sandboxId);

      const putRes = await sbxClient.putMemory({
        namespace: 'ops',
        kind: 'working',
        key: 'ephemeral_session_hint',
        value: { cluster: 'sandbox-eu-1' },
        summary: 'Ephemeral deployment cluster preference for staging',
        tags: ['staging', 'ttl-test'],
        ttlSeconds: 30,
      });
      assert.equal(putRes.status, 200);

      // Immediate FTS5 query finds it AND verifies secret stays redacted
      const q1 = await sbxClient.queryMemory({ query: 'deployment staging Visa' });
      assert.equal(q1.status, 200);
      assert.ok(q1.body.memories.some((m) => m.key === 'ephemeral_session_hint'));
      assert.equal(JSON.stringify(q1.body).includes('4111-1111'), false);

      // Advance sandbox virtual clock +60 seconds -> TTL memory expires automatically
      await localFetch(`${baseUrl}/v1/sandboxes/${sandbox.sandboxId}`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ clockOffsetMs: 60_000 }),
      });
      const q2 = await sbxClient.queryMemory({ query: 'ephemeral_session_hint staging' });
      assert.equal(q2.body.memories.some((m) => m.key === 'ephemeral_session_hint'), false);
      return 'FTS5 matched working memory & redacted secret; advancing virtual clock +60s expired TTL entry cleanly';
    });

    // 7. Shadow Sandbox Isolation, Diff & VM Escape Block
    await runScenario('S7', 'Sandboxes', 'Cloned-State Dry-Run Diff & Hardened node:vm Host Escape Block', async () => {
      const prodBefore = getWallet(runtime.db, human.did);
      const sbxRes = await localFetch(`${baseUrl}/v1/sandboxes`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'dry-run-diff-sbx' }),
      });
      const { sandbox } = await sbxRes.json();
      const sbxClient = client.withSandbox(sandbox.sandboxId);

      const sbxOrder = await sbxClient.invoke('order.create', {
        sku: 'SKU-HANDBOOK',
        quantity: 1,
        autoPay: true,
      });
      assert.equal(sbxOrder.status, 200);

      // Prod wallet must remain untouched!
      const prodAfter = getWallet(runtime.db, human.did);
      assert.equal(prodAfter.availableCents, prodBefore.availableCents);

      const diffRes = await localFetch(`${baseUrl}/v1/sandboxes/${sandbox.sandboxId}/diff`);
      const diff = await diffRes.json();
      assert.equal(diff.productionUntouched, true);
      assert.equal(diff.counts.newOrders, 1);
      assert.equal(diff.walletDiffs[0].availableDeltaCents, -1800);

      // Verify VM blocks host access / process escape
      const escapeRes = await localFetch(`${baseUrl}/v1/sandboxes/${sandbox.sandboxId}/exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          code: 'return typeof process !== "undefined" ? process.env : require("fs");',
        }),
      });
      const escapeJson = await escapeRes.json();
      assert.equal(escapeJson.ok, false);

      const safeVmRes = await localFetch(`${baseUrl}/v1/sandboxes/${sandbox.sandboxId}/exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          input: { items: [1800, 3600] },
          code: 'return { totalCents: input.items.reduce((a,b)=>a+b,0) };',
        }),
      });
      const safeVmJson = await safeVmRes.json();
      assert.equal(safeVmJson.ok, true);
      assert.equal(safeVmJson.result.totalCents, 5400);
      return 'Dry-run order isolated (-$18 sandbox delta, $0 prod mutation); VM blocked host require/process escape';
    });

    // 8. Legacy Human-Web UI Drift vs Agent-Native Benchmark + Audit Chain Integrity
    await runScenario('S8', 'Interfaces & Audit', 'Human UI Drift Failure vs Agent-Native Success + Audit Chain Integrity', async () => {
      await localFetch(`${baseUrl}/api/legacy/mode`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ uiVersion: 'v2', captchaEnabled: true }),
      });
      const benchRes = await localFetch(`${baseUrl}/api/legacy/benchmark`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ sku: 'SKU-HANDBOOK' }),
      });
      const bench = await benchRes.json();
      assert.equal(bench.legacyResult.ok, false);
      assert.equal(bench.legacyResult.errorCode, 'DOM_DRIFT_CRASH');
      assert.equal(bench.agentResult.ok, true);

      const chain = verifyAuditChain(runtime.db);
      assert.equal(chain.valid, true);
      assert.ok(chain.totalEntries >= 10);
      return `Legacy scraper crashed (${bench.legacyResult.errorCode}); Hamingo gateway succeeded (${bench.agentResult.orderId}); ${chain.totalEntries} SHA-256 audit blocks verified`;
    });

    const passed = scenarios.filter((s) => s.passed).length;
    const failed = scenarios.length - passed;
    return {
      ok: failed === 0,
      passed,
      failed,
      total: scenarios.length,
      durationMs: Number((performance.now() - suiteStart).toFixed(2)),
      scenarios,
    };
  } finally {
    runtime.close();
  }
}

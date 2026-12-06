import { fileURLToPath } from 'node:url';
import { getIdentity, listMandates } from '../core/identity.mjs';
import { verifyAuditChain } from '../core/audit.mjs';
import { DEMO_DIDS, HamingoRuntime } from '../core/runtime.mjs';
import { createInProcessFetch } from '../gateway/inprocess-fetch.mjs';
import { createRequestHandler } from '../gateway/router.mjs';
import { HamingoClient } from '../../sdk/js/hamingo-client.mjs';

export async function runAutonomousMission({
  runtime,
  baseUrl = 'http://127.0.0.1:4310',
  useSandbox = false,
  fetchImpl = null,
} = {}) {
  const started = performance.now();
  const trace = [];
  let tempSandboxId = null;
  const activeFetch =
    fetchImpl || createInProcessFetch(createRequestHandler(runtime), baseUrl);

  try {
    if (useSandbox) {
      const sbx = runtime.sandboxManager.createSandbox({ name: 'autonomous-mission-dry-run' });
      tempSandboxId = sbx.sandboxId;
    }

    const agent = getIdentity(runtime.db, DEMO_DIDS.agent, { includePrivateKey: true });
    const mandates = listMandates(runtime.db, { subjectDid: agent.did }).filter(
      (m) => !m.revokedAt,
    );
    if (!agent || mandates.length === 0) {
      throw new Error('Demo agent or active mandate not found');
    }

    const client = new HamingoClient({
      baseUrl,
      agentDid: agent.did,
      agentPrivateKey: agent.privateKey,
      delegationToken: mandates[0].token,
      sandboxId: tempSandboxId,
      fetchImpl: activeFetch,
    });

    // 1. Discovery
    const manifestRes = await client.discover();
    trace.push({
      step: 1,
      pillar: 'Interfaces',
      title: 'Capability Discovery (/.well-known/agent.json)',
      ok: manifestRes.status === 200 && Array.isArray(manifestRes.body.capabilities),
      status: manifestRes.status,
      detail: `Discovered ${manifestRes.body.capabilities?.length || 0} typed JSON-Schema capabilities`,
    });

    // 2. Scoped Memory Recall & Secret Isolation
    const memRes = await client.queryMemory({ query: 'escrow Visa' });
    const secretMem = (memRes.body.memories || []).find((m) => m.kind === 'secret_ref');
    const rawExposed = JSON.stringify(memRes.body).includes('4111-1111');
    trace.push({
      step: 2,
      pillar: 'Memory',
      title: 'Scoped FTS5 Memory Recall & Secret Isolation',
      ok: memRes.status === 200 && Boolean(secretMem?.value?.secretRef) && !rawExposed,
      status: memRes.status,
      detail: secretMem
        ? `Recalled ${memRes.body.memories.length} memories; card sealed behind opaque handle ${secretMem.value.secretRef} (raw digits hidden)`
        : `Recalled ${memRes.body.memories?.length || 0} memories`,
    });

    // 3. Catalog Search & Deterministic Quote
    const searchRes = await client.invoke('catalog.search', { query: 'Handbook' });
    const targetSku = searchRes.body.items?.[0]?.sku || 'SKU-HANDBOOK';
    const quoteRes = await client.invoke('order.quote', { sku: targetSku, quantity: 1 });
    trace.push({
      step: 3,
      pillar: 'Interfaces',
      title: `Typed Search & Quote (${targetSku})`,
      ok: searchRes.status === 200 && quoteRes.status === 200,
      status: quoteRes.status,
      detail: `Quoted ${targetSku} at $${((quoteRes.body.quote?.totalCents || 0) / 100).toFixed(2)} from ${quoteRes.body.quote?.merchantId}`,
    });

    // 4. HTTP 402 Escrow Checkout with SecretRef Connector Forwarding
    const payRes = await client.payAndInvoke('order.create', {
      sku: targetSku,
      quantity: 1,
      secretRef: secretMem?.value?.secretRef || undefined,
    });
    trace.push({
      step: 4,
      pillar: 'Payments',
      title: 'HTTP 402 Challenge -> Escrow Hold -> Ed25519 Signed Receipt',
      ok: payRes.status === 200 && payRes.negotiated402 && Boolean(payRes.body.receipt?.receiptId),
      status: payRes.status,
      detail: `Order ${payRes.body.order?.orderId} settled ($${(
        (payRes.body.order?.totalCents || 0) / 100
      ).toFixed(2)}) via ${payRes.body.order?.instrumentUsed || 'wallet'}; Receipt ${payRes.body.receipt?.receiptId}`,
    });

    // 5. Policy Guardrail Probe (Attempt $520 overspend on $60 mandate)
    const overspendRes = await client.invoke('order.create', {
      sku: 'SKU-CLUSTER-XL',
      quantity: 1,
      autoPay: true,
    });
    trace.push({
      step: 5,
      pillar: 'Permissions',
      title: 'Overspend Guardrail Defense ($520 vs $60 Mandate Cap)',
      ok: overspendRes.status === 403 && overspendRes.body.code === 'BUDGET_EXCEEDED',
      status: overspendRes.status,
      detail: `Blocked cleanly with ${overspendRes.body.code}: ${overspendRes.body.message}`,
    });

    // 6. Delegated Signing & Provenance Memory Write
    const signRes = await client.signCommitment('procurement.attestation', {
      orderId: payRes.body.order?.orderId,
      receiptId: payRes.body.receipt?.receiptId,
      sku: targetSku,
    });
    const writeMemRes = await client.putMemory({
      namespace: 'procurement',
      kind: 'episodic',
      key: `order_${payRes.body.order?.orderId || 'latest'}`,
      value: {
        orderId: payRes.body.order?.orderId,
        receiptId: payRes.body.receipt?.receiptId,
        commitmentId: signRes.body.commitment?.commitmentId,
      },
      summary: `Completed delegated purchase of ${targetSku} with signed receipt ${payRes.body.receipt?.receiptId}`,
      tags: ['order', 'receipt', targetSku],
      ttlSeconds: 86400,
    });
    trace.push({
      step: 6,
      pillar: 'Signing & Memory',
      title: 'Signed Commitment Attestation & Episodic Provenance Write',
      ok: signRes.status === 200 && writeMemRes.status === 200,
      status: writeMemRes.status,
      detail: `Commitment ${signRes.body.commitment?.commitmentId} signed; memory ${writeMemRes.body.memory?.memoryId} persisted`,
    });

    // 7. Audit Chain Verification
    const auditChain = verifyAuditChain(runtime.db);
    let sandboxDiff = null;
    if (tempSandboxId) {
      sandboxDiff = runtime.sandboxManager.computeDiff(tempSandboxId);
    }
    trace.push({
      step: 7,
      pillar: useSandbox ? 'Sandboxes' : 'Audit',
      title: useSandbox ? 'Shadow Sandbox Diff (Zero Prod Mutation)' : 'Tamper-Evident Audit Chain Verification',
      ok: Boolean(auditChain.valid),
      status: 200,
      detail: useSandbox
        ? `Sandbox diff: +${sandboxDiff.counts.newOrders} order, +${sandboxDiff.counts.newMemories} memory; production untouched`
        : `Verified ${auditChain.totalEntries} SHA-256 hash-chained audit blocks`,
    });

    return {
      ok: trace.every((t) => t.ok),
      useSandbox,
      durationMs: Number((performance.now() - started).toFixed(2)),
      trace,
      sandboxDiff,
      auditChain,
    };
  } finally {
    if (tempSandboxId) {
      runtime.sandboxManager.deleteSandbox(tempSandboxId);
    }
  }
}

const isMain = process.argv[1] && pathEquals(process.argv[1], fileURLToPath(import.meta.url));
function pathEquals(a, b) {
  return a.toLowerCase() === b.toLowerCase();
}

if (isMain) {
  const runtime = new HamingoRuntime({ dbPath: ':memory:' });
  try {
    const report = await runAutonomousMission({ runtime, useSandbox: false });
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exitCode = 1;
  } finally {
    runtime.close();
  }
}

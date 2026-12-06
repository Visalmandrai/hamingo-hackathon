import { randomId } from '../core/crypto.mjs';
import { plainRow, plainRows, runTransaction } from '../core/db.mjs';
import { appendAudit } from '../core/audit.mjs';
import { HamingoError } from '../core/identity.mjs';
import { evaluatePolicy, markApprovalConsumed } from '../core/policy.mjs';
import {
  createPaymentIntentHold,
  refundPaymentIntent,
  settlePaymentIntent,
  signCommitment,
} from '../core/payments.mjs';
import { resolveSecretForConnector } from '../core/memory.mjs';

export function validateAgainstSchema(schema, value, pathPrefix = 'input') {
  const errors = [];
  if (!schema) return errors;
  if (schema.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      errors.push(`${pathPrefix} must be an object`);
      return errors;
    }
    for (const req of schema.required || []) {
      if (value[req] === undefined || value[req] === null || value[req] === '') {
        errors.push(`${pathPrefix}.${req} is required`);
      }
    }
    for (const [prop, propSchema] of Object.entries(schema.properties || {})) {
      if (value[prop] === undefined) continue;
      const v = value[prop];
      if (propSchema.type === 'string' && typeof v !== 'string') {
        errors.push(`${pathPrefix}.${prop} must be a string`);
      } else if (propSchema.type === 'integer' && (!Number.isInteger(v) || v < (propSchema.minimum ?? -Infinity))) {
        errors.push(`${pathPrefix}.${prop} must be an integer >= ${propSchema.minimum ?? '-inf'}`);
      } else if (propSchema.type === 'number' && (typeof v !== 'number' || Number.isNaN(v))) {
        errors.push(`${pathPrefix}.${prop} must be a number`);
      } else if (propSchema.type === 'boolean' && typeof v !== 'boolean') {
        errors.push(`${pathPrefix}.${prop} must be a boolean`);
      } else if (propSchema.enum && !propSchema.enum.includes(v)) {
        errors.push(`${pathPrefix}.${prop} must be one of [${propSchema.enum.join(', ')}]`);
      }
    }
  }
  return errors;
}

export const CAPABILITIES = [
  {
    id: 'catalog.search',
    title: 'Search Structured Merchant Catalog',
    description: 'Discover available items, pricing in integer cents, stock, and merchant IDs without HTML scraping.',
    requiredScopes: ['catalog:read'],
    billable: false,
    idempotent: true,
    alwaysEscalate: false,
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string' },
        merchantId: { type: 'string' },
        maxPriceCents: { type: 'integer', minimum: 1 },
      },
    },
  },
  {
    id: 'order.quote',
    title: 'Generate Deterministic Price & Payment Challenge Quote',
    description: 'Returns exact integer-cent invoice totals, merchant ID, and HTTP 402 escrow requirements.',
    requiredScopes: ['catalog:read'],
    billable: false,
    idempotent: true,
    alwaysEscalate: false,
    inputSchema: {
      type: 'object',
      required: ['sku'],
      properties: {
        sku: { type: 'string' },
        quantity: { type: 'integer', minimum: 1 },
      },
    },
  },
  {
    id: 'order.create',
    title: 'Create Paid Order with Atomic Escrow Settlement',
    description:
      'Places an order with HTTP 402 escrow protection, optional opaque secretRef payment instrument forwarding, and Ed25519 receipt issuance.',
    requiredScopes: ['order:create', 'payment:hold'],
    billable: true,
    idempotent: true,
    alwaysEscalate: false,
    inputSchema: {
      type: 'object',
      required: ['sku'],
      properties: {
        sku: { type: 'string' },
        quantity: { type: 'integer', minimum: 1 },
        paymentIntentId: { type: 'string' },
        autoPay: { type: 'boolean' },
        secretRef: { type: 'string' },
        simulateFulfillmentFailure: { type: 'boolean' },
      },
    },
  },
  {
    id: 'compute.provision',
    title: 'Provision Ephemeral Agent Compute Quota',
    description: 'Allocates isolated compute hours billed via atomic escrow.',
    requiredScopes: ['compute:provision', 'payment:hold'],
    billable: true,
    idempotent: true,
    alwaysEscalate: false,
    inputSchema: {
      type: 'object',
      required: ['tier', 'hours'],
      properties: {
        tier: { type: 'string', enum: ['cpu-small', 'gpu-t4', 'gpu-a100'] },
        hours: { type: 'integer', minimum: 1 },
        autoPay: { type: 'boolean' },
        paymentIntentId: { type: 'string' },
      },
    },
  },
  {
    id: 'commitment.sign',
    title: 'Sign Delegated Structured Commitment',
    description: 'Produces an Ed25519 signed commitment envelope proving principal delegation without exposing human private keys.',
    requiredScopes: ['sign:commit'],
    billable: false,
    idempotent: false,
    alwaysEscalate: false,
    inputSchema: {
      type: 'object',
      required: ['kind', 'payload'],
      properties: {
        kind: { type: 'string' },
        payload: { type: 'object' },
      },
    },
  },
  {
    id: 'account.purge_archive',
    title: 'High-Risk Archive Purge (Mandatory Human Escalation)',
    description: 'Irreversible operational capability that always enforces Human-in-the-Loop co-signature approval.',
    requiredScopes: ['account:admin'],
    billable: false,
    idempotent: true,
    alwaysEscalate: true,
    inputSchema: {
      type: 'object',
      required: ['targetNamespace'],
      properties: {
        targetNamespace: { type: 'string' },
      },
    },
  },
];

export function getCapability(capabilityId) {
  return CAPABILITIES.find((c) => c.id === capabilityId) || null;
}

export function buildAgentManifest(baseUrl = 'http://127.0.0.1:4310') {
  return {
    schemaVersion: 'hamingo-agent-manifest/1.0',
    name: 'Hamingo Agent Rails Gateway',
    description:
      'Agent-native software surface: typed capabilities, Ed25519 principal delegation, HTTP 402 escrow payments, scoped memory, and isolated sandboxes.',
    baseUrl,
    auth: {
      type: 'ed25519-delegated-http',
      requiredHeaders: [
        'X-Agent-Did',
        'X-Agent-Signature',
        'X-Agent-Timestamp',
        'X-Agent-Nonce',
        'X-Delegation-Token',
      ],
      optionalHeaders: ['Idempotency-Key', 'X-Approval-Id', 'X-Agent-Sandbox'],
      signingFormat: 'METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nSHA256_HEX(BODY)',
    },
    protocols: {
      httpGateway: `${baseUrl}/v1`,
      mcpStdio: 'node src/mcp/server.mjs',
      sandboxes: `${baseUrl}/v1/sandboxes`,
      memory: `${baseUrl}/v1/memory`,
      payments: `${baseUrl}/v1/payments/intents`,
    },
    capabilities: CAPABILITIES.map((c) => ({
      ...c,
      invokeEndpoint: `${baseUrl}/v1/capabilities/${c.id}/invoke`,
    })),
  };
}

export function invokeCapability(
  db,
  {
    auth,
    capabilityId,
    input = {},
    idempotencyKey = null,
    approvalId = null,
    isSandbox = false,
    nowIso = new Date().toISOString(),
  },
) {
  const cap = getCapability(capabilityId);
  if (!cap) {
    throw new HamingoError('CAPABILITY_NOT_FOUND', 404, `Unknown capability: ${capabilityId}`);
  }

  const schemaErrors = validateAgainstSchema(cap.inputSchema, input);
  if (schemaErrors.length > 0) {
    throw new HamingoError('INVALID_INPUT', 422, schemaErrors.join('; '), {
      errors: schemaErrors,
      expectedSchema: cap.inputSchema,
    });
  }

  if (capabilityId === 'catalog.search') {
    evaluatePolicy(db, { auth, capability: cap, input, isSandbox, nowIso });
    const items = plainRows(db.prepare('SELECT * FROM catalog_items ORDER BY price_cents ASC').all());
    const q = String(input.query || '').toLowerCase().trim();
    const filtered = items
      .filter((it) => {
        if (input.merchantId && it.merchant_id !== input.merchantId) return false;
        if (input.maxPriceCents && it.price_cents > input.maxPriceCents) return false;
        if (!q) return true;
        return (
          it.title.toLowerCase().includes(q) ||
          it.category.toLowerCase().includes(q) ||
          it.sku.toLowerCase().includes(q) ||
          it.description.toLowerCase().includes(q)
        );
      })
      .map((it) => ({
        sku: it.sku,
        merchantId: it.merchant_id,
        title: it.title,
        category: it.category,
        priceCents: it.price_cents,
        currency: it.currency,
        stock: it.stock,
        description: it.description,
      }));

    return {
      status: 200,
      body: {
        ok: true,
        capabilityId,
        sandbox: isSandbox,
        items: filtered,
        _affordances: {
          nextActions: filtered.slice(0, 2).map((item) => ({
            capabilityId: 'order.quote',
            method: 'POST',
            href: '/v1/capabilities/order.quote/invoke',
            exampleInput: { sku: item.sku, quantity: 1 },
          })),
        },
      },
    };
  }

  if (capabilityId === 'order.quote') {
    const item = plainRow(db.prepare('SELECT * FROM catalog_items WHERE sku = ?').get(input.sku));
    if (!item) {
      throw new HamingoError('SKU_NOT_FOUND', 404, `Catalog SKU '${input.sku}' not found`);
    }
    const quantity = Number(input.quantity || 1);
    const totalCents = item.price_cents * quantity;
    evaluatePolicy(db, {
      auth,
      capability: cap,
      input,
      merchantId: item.merchant_id,
      isSandbox,
      nowIso,
    });

    return {
      status: 200,
      body: {
        ok: true,
        capabilityId,
        quote: {
          sku: item.sku,
          title: item.title,
          merchantId: item.merchant_id,
          quantity,
          unitPriceCents: item.price_cents,
          totalCents,
          currency: item.currency,
          inStock: item.stock >= quantity,
        },
        _affordances: {
          nextActions: [
            {
              capabilityId: 'order.create',
              href: '/v1/capabilities/order.create/invoke',
              exampleInput: { sku: item.sku, quantity, autoPay: true },
            },
          ],
        },
      },
    };
  }

  if (capabilityId === 'order.create') {
    const item = plainRow(db.prepare('SELECT * FROM catalog_items WHERE sku = ?').get(input.sku));
    if (!item) {
      throw new HamingoError('SKU_NOT_FOUND', 404, `Catalog SKU '${input.sku}' not found`);
    }
    const quantity = Number(input.quantity || 1);
    if (item.stock < quantity) {
      throw new HamingoError('OUT_OF_STOCK', 409, `Insufficient stock for ${item.sku}`);
    }
    const totalCents = item.price_cents * quantity;

    const policyDecision = evaluatePolicy(db, {
      auth,
      capability: cap,
      input,
      amountCents: totalCents,
      merchantId: item.merchant_id,
      approvalId,
      isSandbox,
      nowIso,
    });

    if (!policyDecision.allowed && policyDecision.escalated) {
      return {
        status: 202,
        body: {
          ok: false,
          status: 'APPROVAL_REQUIRED',
          code: 'APPROVAL_REQUIRED',
          approvalId: policyDecision.approval.approval_id,
          reason: policyDecision.approval.reason,
          amountCents: totalCents,
          merchantId: item.merchant_id,
          retryHint:
            'Have the human principal approve this request in the Approval Inbox, then retry with X-Approval-Id or identical payload.',
        },
      };
    }

    let intentId = input.paymentIntentId || null;
    if (!intentId && !input.autoPay) {
      const challengeId = randomId('chal');
      return {
        status: 402,
        body: {
          ok: false,
          status: 'PAYMENT_REQUIRED',
          code: 'PAYMENT_REQUIRED',
          challenge: {
            challengeId,
            amountCents: totalCents,
            currency: item.currency,
            merchantId: item.merchant_id,
            purpose: `Order ${quantity}x ${item.sku}`,
            payEndpoint: '/v1/payments/intents',
          },
          _affordances: {
            nextActions: [
              {
                step: 'Create escrow hold',
                method: 'POST',
                href: '/v1/payments/intents',
                body: {
                  amountCents: totalCents,
                  merchantId: item.merchant_id,
                  purpose: `Order ${quantity}x ${item.sku}`,
                  challengeId,
                },
              },
              {
                step: 'Retry order.create with paymentIntentId (or pass autoPay: true)',
                method: 'POST',
                href: '/v1/capabilities/order.create/invoke',
              },
            ],
          },
        },
      };
    }

    let resolvedInstrumentHint = null;
    if (input.secretRef) {
      const resolved = resolveSecretForConnector(db, {
        secretRef: input.secretRef,
        agentDid: auth.agent.did,
        capabilityId,
      });
      resolvedInstrumentHint = `${resolved.label} (${resolved.maskedHint})`;
    }

    const skipCeiling = Boolean(policyDecision.approval?.status === 'APPROVED');
    if (!intentId && input.autoPay) {
      const held = createPaymentIntentHold(db, {
        auth,
        amountCents: totalCents,
        merchantId: item.merchant_id,
        purpose: `Order ${quantity}x ${item.sku}`,
        idempotencyKey: idempotencyKey ? `${idempotencyKey}:hold` : null,
        nowIso,
        skipHardCeilingCheck: skipCeiling,
      });
      intentId = held.intentId;
    }

    if (input.simulateFulfillmentFailure) {
      const refunded = refundPaymentIntent(db, {
        intentId,
        reason: 'Simulated merchant fulfillment failure — escrow safely returned',
        nowIso,
      });
      appendAudit(db, {
        actorDid: auth.agent.did,
        principalDid: auth.principal.did,
        action: 'order.failed_refunded',
        resource: intentId,
        outcome: 'REFUNDED',
        details: { sku: item.sku, quantity, totalCents },
        timestamp: nowIso,
      });
      return {
        status: 502,
        body: {
          ok: false,
          code: 'FULFILLMENT_FAILED_ESCROW_REFUNDED',
          message: 'Fulfillment failed; escrow funds were atomically refunded to wallet.',
          paymentIntent: refunded,
        },
      };
    }

    return runTransaction(db, () => {
      const orderId = randomId('ord');
      const settled = settlePaymentIntent(db, {
        intentId,
        orderId,
        nowIso,
      });

      db.prepare('UPDATE catalog_items SET stock = stock - ? WHERE sku = ?').run(quantity, item.sku);
      db.prepare(
        `INSERT INTO orders
         (order_id, principal_did, agent_did, mandate_jti, sku, merchant_id, quantity, total_cents, payment_intent_id, receipt_id, status, source_interface, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMED', ?, ?)`,
      ).run(
        orderId,
        auth.principal.did,
        auth.agent.did,
        auth.mandate.jti,
        item.sku,
        item.merchant_id,
        quantity,
        totalCents,
        intentId,
        settled.receipt.receiptId,
        isSandbox ? 'agent-sandbox' : 'agent-gateway',
        nowIso,
      );

      if (policyDecision.approval) {
        markApprovalConsumed(db, policyDecision.approval.approval_id, nowIso);
      }

      appendAudit(db, {
        actorDid: auth.agent.did,
        principalDid: auth.principal.did,
        action: 'order.created',
        resource: orderId,
        outcome: 'SUCCESS',
        details: {
          sku: item.sku,
          quantity,
          totalCents,
          receiptId: settled.receipt.receiptId,
          instrumentHint: resolvedInstrumentHint,
          sandbox: isSandbox,
        },
        timestamp: nowIso,
      });

      return {
        status: 200,
        body: {
          ok: true,
          capabilityId,
          sandbox: isSandbox,
          order: {
            orderId,
            sku: item.sku,
            title: item.title,
            merchantId: item.merchant_id,
            quantity,
            totalCents,
            currency: item.currency,
            status: 'CONFIRMED',
            instrumentUsed: resolvedInstrumentHint,
          },
          paymentIntent: settled.intent,
          receipt: settled.receipt,
          _affordances: {
            nextActions: [
              { capabilityId: 'memory.put', href: '/v1/memory/put', description: 'Record purchase provenance' },
            ],
          },
        },
      };
    });
  }

  if (capabilityId === 'compute.provision') {
    const rateMap = { 'cpu-small': 40, 'gpu-t4': 180, 'gpu-a100': 650 };
    const unitCents = rateMap[input.tier];
    const totalCents = unitCents * input.hours;
    const merchantId = 'hamingo-compute';

    const policyDecision = evaluatePolicy(db, {
      auth,
      capability: cap,
      input,
      amountCents: totalCents,
      merchantId,
      approvalId,
      isSandbox,
      nowIso,
    });

    if (!policyDecision.allowed && policyDecision.escalated) {
      return {
        status: 202,
        body: {
          ok: false,
          status: 'APPROVAL_REQUIRED',
          code: 'APPROVAL_REQUIRED',
          approvalId: policyDecision.approval.approval_id,
          reason: policyDecision.approval.reason,
          amountCents: totalCents,
          merchantId,
        },
      };
    }

    let intentId = input.paymentIntentId || null;
    if (!intentId && !input.autoPay) {
      return {
        status: 402,
        body: {
          ok: false,
          status: 'PAYMENT_REQUIRED',
          code: 'PAYMENT_REQUIRED',
          challenge: {
            challengeId: randomId('chal'),
            amountCents: totalCents,
            currency: 'USD',
            merchantId,
            purpose: `Compute ${input.hours}h ${input.tier}`,
            payEndpoint: '/v1/payments/intents',
          },
        },
      };
    }

    if (!intentId && input.autoPay) {
      const held = createPaymentIntentHold(db, {
        auth,
        amountCents: totalCents,
        merchantId,
        purpose: `Compute ${input.hours}h ${input.tier}`,
        idempotencyKey: idempotencyKey ? `${idempotencyKey}:hold` : null,
        nowIso,
      });
      intentId = held.intentId;
    }

    const leaseId = randomId('vm');
    const settled = settlePaymentIntent(db, { intentId, orderId: leaseId, nowIso });
    if (policyDecision.approval) {
      markApprovalConsumed(db, policyDecision.approval.approval_id, nowIso);
    }
    return {
      status: 200,
      body: {
        ok: true,
        capabilityId,
        sandbox: isSandbox,
        lease: {
          leaseId,
          tier: input.tier,
          hours: input.hours,
          totalCents,
          endpoint: `ssh://agent@${leaseId}.compute.hamingo.local`,
        },
        receipt: settled.receipt,
      },
    };
  }

  if (capabilityId === 'commitment.sign') {
    evaluatePolicy(db, { auth, capability: cap, input, isSandbox, nowIso });
    const commitment = signCommitment(db, {
      auth,
      kind: input.kind,
      payload: input.payload,
      nowIso,
    });
    return {
      status: 200,
      body: {
        ok: true,
        capabilityId,
        sandbox: isSandbox,
        commitment,
      },
    };
  }

  if (capabilityId === 'account.purge_archive') {
    const decision = evaluatePolicy(db, {
      auth,
      capability: cap,
      input,
      approvalId,
      isSandbox,
      nowIso,
    });
    if (!decision.allowed && decision.escalated) {
      return {
        status: 202,
        body: {
          ok: false,
          status: 'APPROVAL_REQUIRED',
          code: 'APPROVAL_REQUIRED',
          approvalId: decision.approval.approval_id,
          reason: decision.approval.reason,
        },
      };
    }
    markApprovalConsumed(db, decision.approval?.approval_id, nowIso);
    appendAudit(db, {
      actorDid: auth.agent.did,
      principalDid: auth.principal.did,
      action: 'account.purge_archive',
      resource: input.targetNamespace,
      outcome: 'SUCCESS',
      details: { approvalId: decision.approval?.approval_id },
      timestamp: nowIso,
    });
    return {
      status: 200,
      body: {
        ok: true,
        capabilityId,
        purgedNamespace: input.targetNamespace,
        coSignedApprovalId: decision.approval?.approval_id || null,
      },
    };
  }

  throw new HamingoError('CAPABILITY_NOT_IMPLEMENTED', 501, `Capability ${capabilityId} unhandled`);
}

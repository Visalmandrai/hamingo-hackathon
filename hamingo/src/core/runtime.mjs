import { DEFAULT_CONFIG } from '../config.mjs';
import { openDatabase, plainRow, plainRows } from './db.mjs';
import {
  createIdentity,
  ensureSystemBootstrap,
  getIdentity,
  issueMandate,
  listIdentities,
  listMandates,
} from './identity.mjs';
import { getWallet, listPaymentsOverview, topupWallet } from './payments.mjs';
import { listApprovals } from './policy.mjs';
import { listSecrets, putMemory, queryMemories, registerSecret } from './memory.mjs';
import { listAuditEvents, verifyAuditChain } from './audit.mjs';
import { SandboxManager } from './sandbox.mjs';
import { LegacyHumanWeb } from '../legacy/human-web.mjs';

export const DEMO_DIDS = {
  human: 'did:hamingo:human:alex',
  agent: 'did:hamingo:agent:procure-bot',
  researchAgent: 'did:hamingo:agent:memo-analyst',
};

const SEED_CATALOG = [
  {
    sku: 'SKU-HANDBOOK',
    merchantId: 'dev-books',
    title: 'Agent-Native Systems Architecture Handbook',
    category: 'documentation',
    priceCents: 1800,
    stock: 42,
    description: 'Comprehensive guide to capability contracts, cryptographic delegation, and deterministic APIs.',
  },
  {
    sku: 'SKU-GPU-PACK',
    merchantId: 'hamingo-compute',
    title: '20-Hour Isolated T4 Sandbox Compute Pack',
    category: 'compute',
    priceCents: 3600,
    stock: 25,
    description: 'Pre-allocated sandbox compute credits billed cleanly via two-phase escrow.',
  },
  {
    sku: 'SKU-EVAL-SUITE',
    merchantId: 'acme-cloud',
    title: 'Chaos & Contract Verification Enterprise Pack',
    category: 'testing',
    priceCents: 4500,
    stock: 15,
    description: 'Continuous adversarial prompt-injection and idempotency test harness.',
  },
  {
    sku: 'SKU-CLUSTER-XL',
    merchantId: 'hamingo-compute',
    title: 'Dedicated 8x A100 Cluster Monthly Reservation',
    category: 'compute',
    priceCents: 52000,
    stock: 4,
    description: 'High-spend enterprise reservation designed to test overspend protection and approval gates.',
  },
  {
    sku: 'SKU-ROGUE-GADGET',
    merchantId: 'untrusted-bazaar',
    title: 'Unverified Third-Party Marketplace Listing',
    category: 'other',
    priceCents: 1200,
    stock: 10,
    description: 'Item from an unapproved merchant used to verify merchant allowlist enforcement.',
  },
];

export class HamingoRuntime {
  constructor({ dbPath = DEFAULT_CONFIG.dbPath, config = DEFAULT_CONFIG, seed = true } = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.db = openDatabase(dbPath);
    this.bootstrap = ensureSystemBootstrap(this.db, {
      platformDid: this.config.platformDid,
      masterKeyHex: this.config.secretMasterKeyHex,
    });
    this.sandboxManager = new SandboxManager(this.db);
    this.legacyWeb = new LegacyHumanWeb(this.db);

    if (seed) {
      this.seedDemoState();
    }
  }

  seedDemoState() {
    for (const item of SEED_CATALOG) {
      const exists = plainRow(
        this.db.prepare('SELECT sku FROM catalog_items WHERE sku = ?').get(item.sku),
      );
      if (!exists) {
        this.db
          .prepare(
            `INSERT INTO catalog_items (sku, merchant_id, title, category, price_cents, currency, stock, description)
             VALUES (?, ?, ?, ?, ?, 'USD', ?, ?)`,
          )
          .run(
            item.sku,
            item.merchantId,
            item.title,
            item.category,
            item.priceCents,
            item.stock,
            item.description,
          );
      }
    }

    let human = getIdentity(this.db, DEMO_DIDS.human);
    if (!human) {
      human = createIdentity(this.db, {
        did: DEMO_DIDS.human,
        kind: 'human',
        displayName: 'Alex Rivera (Human Principal)',
        metadata: { email: 'alex@hamingo.dev', role: 'principal_owner' },
      });
      topupWallet(this.db, {
        ownerDid: human.did,
        amountCents: 25000,
        description: 'Initial principal treasury funding ($250.00)',
      });
    }

    let procureBot = getIdentity(this.db, DEMO_DIDS.agent);
    if (!procureBot) {
      procureBot = createIdentity(this.db, {
        did: DEMO_DIDS.agent,
        kind: 'agent',
        displayName: 'ProcureBot v1 (Autonomous Purchasing Agent)',
        ownerDid: human.did,
        metadata: { runtime: 'hamingo-agent/1.0', model: 'autonomous-planner' },
      });
    }

    let analystBot = getIdentity(this.db, DEMO_DIDS.researchAgent);
    if (!analystBot) {
      analystBot = createIdentity(this.db, {
        did: DEMO_DIDS.researchAgent,
        kind: 'agent',
        displayName: 'MemoAnalyst (Read-Only Memory & Research Agent)',
        ownerDid: human.did,
        metadata: { runtime: 'hamingo-agent/1.0', tier: 'restricted-read' },
      });
    }

    const existingMandates = listMandates(this.db, { issuerDid: human.did });
    if (existingMandates.length === 0) {
      issueMandate(this.db, {
        issuerDid: human.did,
        subjectDid: procureBot.did,
        scopes: [
          'catalog:read',
          'order:create',
          'compute:provision',
          'payment:hold',
          'memory:read',
          'memory:write',
          'sign:commit',
          'account:admin',
        ],
        constraints: {
          maxPerTxCents: 6000,
          dailySpendCapCents: 15000,
          requireApprovalAboveCents: 3000,
          allowedMerchants: ['dev-books', 'hamingo-compute', 'acme-cloud'],
          allowedCapabilities: ['*'],
          sandboxOnly: false,
        },
        ttlSeconds: 86400 * 7,
      });

      issueMandate(this.db, {
        issuerDid: human.did,
        subjectDid: analystBot.did,
        scopes: ['catalog:read', 'memory:read'],
        constraints: {
          maxPerTxCents: 0,
          dailySpendCapCents: 0,
          requireApprovalAboveCents: 0,
          allowedMerchants: [],
          allowedCapabilities: ['catalog.search', 'order.quote'],
          sandboxOnly: false,
        },
        ttlSeconds: 86400 * 7,
      });
    }

    const existingMemories = queryMemories(this.db, { principalDid: human.did, limit: 5 });
    if (existingMemories.length === 0) {
      putMemory(this.db, {
        principalDid: human.did,
        agentDid: procureBot.did,
        namespace: 'procurement',
        kind: 'preference',
        key: 'preferred_compute_region',
        value: { region: 'us-west-2', preferEscrow: true, maxAutoSpendUsd: 30 },
        summary: 'User prefers us-west-2 compute and requires escrow receipts for every order',
        tags: ['compute', 'preference', 'escrow'],
        sensitivity: 'internal',
      });

      putMemory(this.db, {
        principalDid: human.did,
        agentDid: procureBot.did,
        namespace: 'procurement',
        kind: 'episodic',
        key: 'last_approved_vendor_review',
        value: { merchant: 'dev-books', rating: 5, note: 'Instant fulfillment via agent gateway' },
        summary: 'dev-books passed SLA check with instant signed fulfillment receipt',
        tags: ['dev-books', 'vendor', 'sla'],
        sensitivity: 'internal',
      });
    }

    const existingSecrets = listSecrets(this.db, { principalDid: human.did });
    if (existingSecrets.length === 0) {
      registerSecret(this.db, {
        principalDid: human.did,
        agentDid: procureBot.did,
        label: 'Corporate Virtual Visa',
        kind: 'payment_instrument',
        rawValue: '4111-1111-1111-4242-CVV-999',
        maskedHint: 'Visa •••• 4242',
        allowedAgents: [procureBot.did],
        allowedCapabilities: ['order.create'],
      });
    }
  }

  getOverview() {
    const identities = listIdentities(this.db);
    const mandates = listMandates(this.db);
    const wallet = getWallet(this.db, DEMO_DIDS.human);
    const approvals = listApprovals(this.db);
    const payments = listPaymentsOverview(this.db);
    const orders = plainRows(
      this.db.prepare('SELECT * FROM orders ORDER BY created_at DESC LIMIT 40').all(),
    );
    const catalog = plainRows(
      this.db.prepare('SELECT * FROM catalog_items ORDER BY price_cents ASC').all(),
    );
    const memories = queryMemories(this.db, { limit: 60 });
    const secrets = listSecrets(this.db);
    const auditChain = verifyAuditChain(this.db);
    const auditEvents = listAuditEvents(this.db, { limit: 50 });
    const sandboxes = this.sandboxManager.listSandboxes();
    const legacyState = this.legacyWeb.getState();

    return {
      identities,
      mandates,
      wallet,
      approvals,
      payments,
      orders,
      catalog,
      memories,
      secrets,
      auditChain,
      auditEvents,
      sandboxes,
      legacyState,
    };
  }

  close() {
    for (const sbx of this.sandboxManager.sandboxes.keys()) {
      this.sandboxManager.deleteSandbox(sbx);
    }
    try {
      this.db.close();
    } catch {
      // Ignore close error
    }
  }
}

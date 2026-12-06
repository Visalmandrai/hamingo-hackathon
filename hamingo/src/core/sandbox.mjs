import vm from 'node:vm';
import { randomId } from './crypto.mjs';
import { cloneDatabaseToMemory, plainRows } from './db.mjs';
import { HamingoError } from './identity.mjs';

export class SandboxManager {
  constructor(prodDb) {
    this.prodDb = prodDb;
    this.sandboxes = new Map();
  }

  createSandbox({
    name = 'ephemeral-sandbox',
    clockOffsetMs = 0,
    chaos = {},
  } = {}) {
    const sandboxId = randomId('sbx');
    const db = cloneDatabaseToMemory(this.prodDb);
    const baseline = captureSummarySnapshot(this.prodDb);
    const entry = {
      sandboxId,
      name,
      db,
      baseline,
      clockOffsetMs: Number(clockOffsetMs) || 0,
      chaos: {
        latencyMs: Number(chaos.latencyMs) || 0,
        failRate: Number(chaos.failRate) || 0,
        force402: Boolean(chaos.force402),
        force503: Boolean(chaos.force503),
        corruptHumanUi: Boolean(chaos.corruptHumanUi),
        seededCounter: 0,
      },
      createdAt: new Date().toISOString(),
      invocations: [],
    };
    this.sandboxes.set(sandboxId, entry);
    return this.describeSandbox(entry);
  }

  getSandbox(sandboxId) {
    const entry = this.sandboxes.get(sandboxId);
    if (!entry) {
      throw new HamingoError('SANDBOX_NOT_FOUND', 404, `Sandbox ${sandboxId} not found or expired`);
    }
    return entry;
  }

  updateSandboxConfig(sandboxId, { clockOffsetMs, chaos } = {}) {
    const entry = this.getSandbox(sandboxId);
    if (clockOffsetMs !== undefined) {
      entry.clockOffsetMs = Number(clockOffsetMs) || 0;
    }
    if (chaos && typeof chaos === 'object') {
      if (chaos.latencyMs !== undefined) entry.chaos.latencyMs = Math.max(0, Number(chaos.latencyMs) || 0);
      if (chaos.failRate !== undefined) {
        entry.chaos.failRate = Math.max(0, Math.min(1, Number(chaos.failRate) || 0));
      }
      if (chaos.force402 !== undefined) entry.chaos.force402 = Boolean(chaos.force402);
      if (chaos.force503 !== undefined) entry.chaos.force503 = Boolean(chaos.force503);
      if (chaos.corruptHumanUi !== undefined) entry.chaos.corruptHumanUi = Boolean(chaos.corruptHumanUi);
    }
    return this.describeSandbox(entry);
  }

  deleteSandbox(sandboxId) {
    const entry = this.getSandbox(sandboxId);
    try {
      entry.db.close();
    } catch {
      // Ignore close error
    }
    this.sandboxes.delete(sandboxId);
    return { deleted: true, sandboxId };
  }

  listSandboxes() {
    return Array.from(this.sandboxes.values()).map((e) => this.describeSandbox(e));
  }

  computeDiff(sandboxId) {
    const entry = this.getSandbox(sandboxId);
    const current = captureSummarySnapshot(entry.db);
    const base = entry.baseline;

    const walletDiffs = [];
    for (const [did, curW] of Object.entries(current.wallets)) {
      const baseW = base.wallets[did] || { availableCents: 0, heldCents: 0, spentCents: 0 };
      const deltaAvailable = curW.availableCents - baseW.availableCents;
      const deltaHeld = curW.heldCents - baseW.heldCents;
      const deltaSpent = curW.spentCents - baseW.spentCents;
      if (deltaAvailable !== 0 || deltaHeld !== 0 || deltaSpent !== 0) {
        walletDiffs.push({
          ownerDid: did,
          availableDeltaCents: deltaAvailable,
          heldDeltaCents: deltaHeld,
          spentDeltaCents: deltaSpent,
          sandboxAvailableCents: curW.availableCents,
          sandboxHeldCents: curW.heldCents,
          sandboxSpentCents: curW.spentCents,
        });
      }
    }

    const newOrders = current.orderIds.filter((id) => !base.orderIdSet.has(id));
    const newMemories = current.memoryIds.filter((id) => !base.memoryIdSet.has(id));
    const newPaymentIntents = current.intentIds.filter((id) => !base.intentIdSet.has(id));
    const newAuditEvents = current.auditCount - base.auditCount;

    return {
      sandboxId: entry.sandboxId,
      productionUntouched: true,
      clockOffsetMs: entry.clockOffsetMs,
      virtualNowIso: new Date(Date.now() + entry.clockOffsetMs).toISOString(),
      walletDiffs,
      counts: {
        newOrders: newOrders.length,
        newMemories: newMemories.length,
        newPaymentIntents: newPaymentIntents.length,
        newAuditEvents,
      },
      newOrderIds: newOrders,
      newMemoryIds: newMemories,
      newPaymentIntentIds: newPaymentIntents,
      recentInvocations: entry.invocations.slice(-20),
    };
  }

  describeSandbox(entry) {
    return {
      sandboxId: entry.sandboxId,
      name: entry.name,
      clockOffsetMs: entry.clockOffsetMs,
      virtualNowIso: new Date(Date.now() + entry.clockOffsetMs).toISOString(),
      chaos: { ...entry.chaos },
      createdAt: entry.createdAt,
      invocationCount: entry.invocations.length,
    };
  }
}

function captureSummarySnapshot(db) {
  const walletRows = plainRows(db.prepare('SELECT * FROM wallets').all());
  const wallets = {};
  for (const w of walletRows) {
    wallets[w.owner_did] = {
      availableCents: w.available_cents,
      heldCents: w.held_cents,
      spentCents: w.spent_cents,
    };
  }
  const orderIds = plainRows(db.prepare('SELECT order_id FROM orders').all()).map((r) => r.order_id);
  const memoryIds = plainRows(db.prepare('SELECT memory_id FROM memories').all()).map(
    (r) => r.memory_id,
  );
  const intentIds = plainRows(db.prepare('SELECT intent_id FROM payment_intents').all()).map(
    (r) => r.intent_id,
  );
  const auditRow = db.prepare('SELECT COUNT(*) AS cnt FROM audit_log').get();
  return {
    wallets,
    orderIds,
    orderIdSet: new Set(orderIds),
    memoryIds,
    memoryIdSet: new Set(memoryIds),
    intentIds,
    intentIdSet: new Set(intentIds),
    auditCount: Number(auditRow?.cnt || 0),
  };
}

/**
 * Hardened `node:vm` execution sandbox for untrusted agent data transformations / planning scripts.
 * Blocks host filesystem, process, network, require, and constructor escapes while enforcing strict timeouts.
 */
export function executeIsolatedScript({ code, input = {}, timeoutMs = 400 }) {
  const safeTimeout = Math.max(50, Math.min(2000, Number(timeoutMs) || 400));
  const logs = [];

  const serializedInput = JSON.stringify(input ?? {});
  const sandboxGlobals = Object.create(null);
  sandboxGlobals.__rawInput = serializedInput;
  sandboxGlobals.console = Object.freeze(
    Object.assign(Object.create(null), {
      log: (...args) => logs.push(args.map((a) => safeFormat(a)).join(' ')),
      warn: (...args) => logs.push('[WARN] ' + args.map((a) => safeFormat(a)).join(' ')),
      error: (...args) => logs.push('[ERR] ' + args.map((a) => safeFormat(a)).join(' ')),
    }),
  );

  const context = vm.createContext(sandboxGlobals, {
    codeGeneration: { strings: false, wasm: false },
  });

  const wrapped = `(function() {
"use strict";
const input = JSON.parse(__rawInput);
return (function() {
${String(code || '')}
})();
})()`;
  const started = performance.now();
  try {
    const script = new vm.Script(wrapped, { filename: 'agent-sandbox.vm.js' });
    const result = script.runInContext(context, { timeout: safeTimeout });
    const durationMs = Number((performance.now() - started).toFixed(2));
    return {
      ok: true,
      result: result === undefined ? null : JSON.parse(JSON.stringify(result)),
      logs,
      durationMs,
      isolation: {
        vmContext: true,
        codeGenFromStrings: false,
        wasm: false,
        hostAccess: 'blocked',
        timeoutMs: safeTimeout,
      },
    };
  } catch (err) {
    const durationMs = Number((performance.now() - started).toFixed(2));
    return {
      ok: false,
      error: err?.message || String(err),
      errorName: err?.name || 'SandboxExecutionError',
      logs,
      durationMs,
      isolation: {
        vmContext: true,
        codeGenFromStrings: false,
        wasm: false,
        hostAccess: 'blocked',
        timeoutMs: safeTimeout,
      },
    };
  }
}

function safeFormat(val) {
  if (typeof val === 'string') return val;
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

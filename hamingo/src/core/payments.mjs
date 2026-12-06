import { randomId, sha256Hex, signPayload } from './crypto.mjs';
import { plainRow, plainRows, runTransaction } from './db.mjs';
import { appendAudit } from './audit.mjs';
import { getIdentity, HamingoError } from './identity.mjs';

export function getWallet(db, ownerDid) {
  const row = plainRow(db.prepare('SELECT * FROM wallets WHERE owner_did = ?').get(ownerDid));
  if (!row) return null;
  return {
    ownerDid: row.owner_did,
    currency: row.currency,
    availableCents: row.available_cents,
    heldCents: row.held_cents,
    spentCents: row.spent_cents,
    updatedAt: row.updated_at,
  };
}

export function topupWallet(
  db,
  { ownerDid, amountCents, description = 'Principal wallet deposit', actorDid = null, nowIso },
) {
  const amt = Math.round(Number(amountCents));
  if (!Number.isFinite(amt) || amt <= 0) {
    throw new HamingoError('INVALID_AMOUNT', 400, 'Topup amountCents must be positive integer');
  }
  return runTransaction(db, () => {
    const ts = nowIso || new Date().toISOString();
    let wallet = getWallet(db, ownerDid);
    if (!wallet) {
      db.prepare(
        `INSERT INTO wallets (owner_did, currency, available_cents, held_cents, spent_cents, updated_at)
         VALUES (?, 'USD', 0, 0, 0, ?)`,
      ).run(ownerDid, ts);
      wallet = getWallet(db, ownerDid);
    }

    const nextAvailable = wallet.availableCents + amt;
    db.prepare('UPDATE wallets SET available_cents = ?, updated_at = ? WHERE owner_did = ?').run(
      nextAvailable,
      ts,
      ownerDid,
    );

    const entryId = randomId('led');
    db.prepare(
      `INSERT INTO ledger_entries
       (entry_id, intent_id, owner_did, entry_type, amount_cents, balance_after_available, balance_after_held, description, created_at)
       VALUES (?, NULL, ?, 'TOPUP', ?, ?, ?, ?, ?)`,
    ).run(entryId, ownerDid, amt, nextAvailable, wallet.heldCents, description, ts);

    appendAudit(db, {
      actorDid: actorDid || ownerDid,
      principalDid: ownerDid,
      action: 'wallet.topup',
      resource: ownerDid,
      outcome: 'SUCCESS',
      details: { amountCents: amt, availableAfterCents: nextAvailable },
      timestamp: ts,
    });

    return getWallet(db, ownerDid);
  });
}

function getOrResetDailyEnvelope(db, mandate, nowIso) {
  const today = nowIso.slice(0, 10);
  let env = plainRow(
    db.prepare('SELECT * FROM spend_envelopes WHERE mandate_jti = ?').get(mandate.jti),
  );
  if (!env) {
    db.prepare(
      `INSERT INTO spend_envelopes
       (mandate_jti, principal_did, agent_did, spent_today_cents, held_cents, total_spent_cents, day_bucket, updated_at)
       VALUES (?, ?, ?, 0, 0, 0, ?, ?)`,
    ).run(mandate.jti, mandate.issuer, mandate.subject, today, nowIso);
    env = plainRow(
      db.prepare('SELECT * FROM spend_envelopes WHERE mandate_jti = ?').get(mandate.jti),
    );
  } else if (env.day_bucket !== today) {
    db.prepare(
      'UPDATE spend_envelopes SET spent_today_cents = 0, day_bucket = ?, updated_at = ? WHERE mandate_jti = ?',
    ).run(today, nowIso, mandate.jti);
    env.spent_today_cents = 0;
    env.day_bucket = today;
  }
  return env;
}

export function createPaymentIntentHold(
  db,
  {
    auth,
    amountCents,
    merchantId,
    purpose,
    challengeId = null,
    idempotencyKey = null,
    nowIso,
    skipHardCeilingCheck = false,
  },
) {
  const amt = Math.round(Number(amountCents));
  if (!Number.isFinite(amt) || amt <= 0) {
    throw new HamingoError('INVALID_AMOUNT', 400, 'Payment amountCents must be positive');
  }

  return runTransaction(db, () => {
    const ts = nowIso || new Date().toISOString();
    const { agent, principal, mandate } = auth;

    if (idempotencyKey) {
      const existing = plainRow(
        db
          .prepare('SELECT * FROM payment_intents WHERE agent_did = ? AND idempotency_key = ?')
          .get(agent.did, idempotencyKey),
      );
      if (existing) {
        return formatPaymentIntent(existing);
      }
    }

    const constraints = mandate.constraints || {};
    const allowedMerchants = constraints.allowedMerchants || ['*'];
    if (!allowedMerchants.includes('*') && !allowedMerchants.includes(merchantId)) {
      throw new HamingoError(
        'MERCHANT_NOT_ALLOWED',
        403,
        `Merchant '${merchantId}' blocked by mandate`,
      );
    }
    if (!skipHardCeilingCheck && Number.isFinite(constraints.maxPerTxCents) && amt > constraints.maxPerTxCents) {
      throw new HamingoError(
        'BUDGET_EXCEEDED',
        403,
        `Amount $${(amt / 100).toFixed(2)} exceeds per-tx cap $${(
          constraints.maxPerTxCents / 100
        ).toFixed(2)}`,
      );
    }

    const env = getOrResetDailyEnvelope(db, mandate, ts);
    const dailyCap = constraints.dailySpendCapCents;
    if (Number.isFinite(dailyCap) && env.spent_today_cents + env.held_cents + amt > dailyCap) {
      appendAudit(db, {
        actorDid: agent.did,
        principalDid: principal.did,
        action: 'payment.daily_cap_exceeded',
        resource: mandate.jti,
        outcome: 'DENIED',
        details: {
          amountCents: amt,
          spentTodayCents: env.spent_today_cents,
          heldCents: env.held_cents,
          dailyCapCents: dailyCap,
        },
        timestamp: ts,
      });
      throw new HamingoError(
        'DAILY_SPEND_CAP_EXCEEDED',
        403,
        `Daily mandate spend cap ($${(dailyCap / 100).toFixed(2)}) would be exceeded`,
        {
          spentTodayCents: env.spent_today_cents,
          heldCents: env.held_cents,
          requestedCents: amt,
          dailyCapCents: dailyCap,
        },
      );
    }

    const wallet = getWallet(db, principal.did);
    if (!wallet || wallet.availableCents < amt) {
      throw new HamingoError(
        'INSUFFICIENT_WALLET_FUNDS',
        402,
        `Principal wallet has $${((wallet?.availableCents || 0) / 100).toFixed(
          2,
        )} available, need $${(amt / 100).toFixed(2)}`,
      );
    }

    const nextAvailable = wallet.availableCents - amt;
    const nextHeld = wallet.heldCents + amt;
    db.prepare(
      'UPDATE wallets SET available_cents = ?, held_cents = ?, updated_at = ? WHERE owner_did = ?',
    ).run(nextAvailable, nextHeld, ts, principal.did);

    db.prepare(
      'UPDATE spend_envelopes SET held_cents = held_cents + ?, updated_at = ? WHERE mandate_jti = ?',
    ).run(amt, ts, mandate.jti);

    const intentId = randomId('pi');
    db.prepare(
      `INSERT INTO payment_intents
       (intent_id, principal_did, agent_did, mandate_jti, merchant_id, amount_cents, currency, purpose, status, challenge_id, idempotency_key, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 'USD', ?, 'HELD', ?, ?, ?, ?)`,
    ).run(
      intentId,
      principal.did,
      agent.did,
      mandate.jti,
      merchantId,
      amt,
      purpose,
      challengeId,
      idempotencyKey,
      ts,
      ts,
    );

    db.prepare(
      `INSERT INTO ledger_entries
       (entry_id, intent_id, owner_did, entry_type, amount_cents, balance_after_available, balance_after_held, description, created_at)
       VALUES (?, ?, ?, 'HOLD', ?, ?, ?, ?, ?)`,
    ).run(
      randomId('led'),
      intentId,
      principal.did,
      -amt,
      nextAvailable,
      nextHeld,
      `Escrow hold for ${merchantId}: ${purpose}`,
      ts,
    );

    appendAudit(db, {
      actorDid: agent.did,
      principalDid: principal.did,
      action: 'payment.escrow_held',
      resource: intentId,
      outcome: 'HELD',
      details: { merchantId, amountCents: amt, purpose, mandateJti: mandate.jti },
      timestamp: ts,
    });

    return formatPaymentIntent(
      plainRow(db.prepare('SELECT * FROM payment_intents WHERE intent_id = ?').get(intentId)),
    );
  });
}

export function settlePaymentIntent(
  db,
  { intentId, orderId = null, platformDid = 'did:hamingo:platform:core', nowIso },
) {
  return runTransaction(db, () => {
    const ts = nowIso || new Date().toISOString();
    const intent = plainRow(
      db.prepare('SELECT * FROM payment_intents WHERE intent_id = ?').get(intentId),
    );
    if (!intent) {
      throw new HamingoError('PAYMENT_INTENT_NOT_FOUND', 404, `Payment intent ${intentId} not found`);
    }
    if (intent.status === 'SETTLED') {
      const existingReceipt = intent.receipt_id
        ? getReceipt(db, intent.receipt_id)
        : null;
      return { intent: formatPaymentIntent(intent), receipt: existingReceipt };
    }
    if (intent.status !== 'HELD') {
      throw new HamingoError(
        'INVALID_INTENT_STATE',
        409,
        `Cannot settle payment intent in status ${intent.status}`,
      );
    }

    const wallet = getWallet(db, intent.principal_did);
    if (!wallet || wallet.heldCents < intent.amount_cents) {
      throw new HamingoError('ESCROW_INVARIANT_ERROR', 500, 'Held escrow funds missing');
    }

    const nextHeld = wallet.heldCents - intent.amount_cents;
    const nextSpent = wallet.spentCents + intent.amount_cents;
    db.prepare(
      'UPDATE wallets SET held_cents = ?, spent_cents = ?, updated_at = ? WHERE owner_did = ?',
    ).run(nextHeld, nextSpent, ts, intent.principal_did);

    db.prepare(
      `UPDATE spend_envelopes
       SET held_cents = MAX(0, held_cents - ?),
           spent_today_cents = spent_today_cents + ?,
           total_spent_cents = total_spent_cents + ?,
           updated_at = ?
       WHERE mandate_jti = ?`,
    ).run(intent.amount_cents, intent.amount_cents, intent.amount_cents, ts, intent.mandate_jti);

    const receiptPayload = {
      receiptVersion: 'hamingo-receipt/1.0',
      intentId: intent.intent_id,
      orderId,
      principalDid: intent.principal_did,
      agentDid: intent.agent_did,
      mandateJti: intent.mandate_jti,
      merchantId: intent.merchant_id,
      amountCents: intent.amount_cents,
      currency: intent.currency,
      purpose: intent.purpose,
      settledAt: ts,
    };
    const payloadHash = sha256Hex(receiptPayload);
    const receiptId = randomId('rcpt');

    const agentIdentity = getIdentity(db, intent.agent_did, { includePrivateKey: true });
    const platformIdentity = getIdentity(db, platformDid, { includePrivateKey: true });
    const agentSignature = agentIdentity?.privateKey
      ? signPayload(receiptPayload, agentIdentity.privateKey)
      : null;
    const platformSignature = signPayload(
      { receiptId, payloadHash, ...receiptPayload },
      platformIdentity.privateKey,
    );

    db.prepare(
      `INSERT INTO receipts
       (receipt_id, intent_id, order_id, principal_did, agent_did, mandate_jti, merchant_id, amount_cents, currency, payload_json, payload_hash, agent_signature, platform_signature, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      receiptId,
      intent.intent_id,
      orderId,
      intent.principal_did,
      intent.agent_did,
      intent.mandate_jti,
      intent.merchant_id,
      intent.amount_cents,
      intent.currency,
      JSON.stringify(receiptPayload),
      payloadHash,
      agentSignature,
      platformSignature,
      ts,
    );

    db.prepare(
      `UPDATE payment_intents SET status = 'SETTLED', receipt_id = ?, updated_at = ? WHERE intent_id = ?`,
    ).run(receiptId, ts, intent.intent_id);

    db.prepare(
      `INSERT INTO ledger_entries
       (entry_id, intent_id, owner_did, entry_type, amount_cents, balance_after_available, balance_after_held, description, created_at)
       VALUES (?, ?, ?, 'SETTLE', ?, ?, ?, ?, ?)`,
    ).run(
      randomId('led'),
      intent.intent_id,
      intent.principal_did,
      -intent.amount_cents,
      wallet.availableCents,
      nextHeld,
      `Escrow settled to ${intent.merchant_id} (${receiptId})`,
      ts,
    );

    appendAudit(db, {
      actorDid: intent.agent_did,
      principalDid: intent.principal_did,
      action: 'payment.settled',
      resource: intent.intent_id,
      outcome: 'SETTLED',
      details: { receiptId, orderId, amountCents: intent.amount_cents, merchantId: intent.merchant_id },
      timestamp: ts,
    });

    return {
      intent: formatPaymentIntent(
        plainRow(db.prepare('SELECT * FROM payment_intents WHERE intent_id = ?').get(intentId)),
      ),
      receipt: getReceipt(db, receiptId),
    };
  });
}

export function refundPaymentIntent(db, { intentId, reason = 'Execution aborted', nowIso }) {
  return runTransaction(db, () => {
    const ts = nowIso || new Date().toISOString();
    const intent = plainRow(
      db.prepare('SELECT * FROM payment_intents WHERE intent_id = ?').get(intentId),
    );
    if (!intent) {
      throw new HamingoError('PAYMENT_INTENT_NOT_FOUND', 404, `Payment intent ${intentId} not found`);
    }
    if (intent.status === 'REFUNDED') {
      return formatPaymentIntent(intent);
    }
    if (intent.status !== 'HELD') {
      throw new HamingoError(
        'INVALID_INTENT_STATE',
        409,
        `Only HELD escrow intents can be refunded (current: ${intent.status})`,
      );
    }

    const wallet = getWallet(db, intent.principal_did);
    const nextAvailable = wallet.availableCents + intent.amount_cents;
    const nextHeld = wallet.heldCents - intent.amount_cents;

    db.prepare(
      'UPDATE wallets SET available_cents = ?, held_cents = ?, updated_at = ? WHERE owner_did = ?',
    ).run(nextAvailable, nextHeld, ts, intent.principal_did);

    db.prepare(
      'UPDATE spend_envelopes SET held_cents = MAX(0, held_cents - ?), updated_at = ? WHERE mandate_jti = ?',
    ).run(intent.amount_cents, ts, intent.mandate_jti);

    db.prepare(
      `UPDATE payment_intents SET status = 'REFUNDED', updated_at = ? WHERE intent_id = ?`,
    ).run(ts, intent.intent_id);

    db.prepare(
      `INSERT INTO ledger_entries
       (entry_id, intent_id, owner_did, entry_type, amount_cents, balance_after_available, balance_after_held, description, created_at)
       VALUES (?, ?, ?, 'REFUND', ?, ?, ?, ?, ?)`,
    ).run(
      randomId('led'),
      intent.intent_id,
      intent.principal_did,
      intent.amount_cents,
      nextAvailable,
      nextHeld,
      `Escrow refunded: ${reason}`,
      ts,
    );

    appendAudit(db, {
      actorDid: intent.agent_did,
      principalDid: intent.principal_did,
      action: 'payment.refunded',
      resource: intent.intent_id,
      outcome: 'REFUNDED',
      details: { amountCents: intent.amount_cents, reason },
      timestamp: ts,
    });

    return formatPaymentIntent(
      plainRow(db.prepare('SELECT * FROM payment_intents WHERE intent_id = ?').get(intentId)),
    );
  });
}

export function signCommitment(
  db,
  { auth, kind, payload, platformDid = 'did:hamingo:platform:core', nowIso },
) {
  return runTransaction(db, () => {
    const ts = nowIso || new Date().toISOString();
    const commitmentId = randomId('sig');
    const agentIdentity = getIdentity(db, auth.agent.did, { includePrivateKey: true });
    const platformIdentity = getIdentity(db, platformDid, { includePrivateKey: true });

    const envelope = {
      commitmentId,
      kind,
      principalDid: auth.principal.did,
      agentDid: auth.agent.did,
      mandateJti: auth.mandate.jti,
      payload,
      signedAt: ts,
    };
    const payloadHash = sha256Hex(envelope);
    const agentSignature = signPayload(envelope, agentIdentity.privateKey);
    const platformSignature = signPayload({ payloadHash, agentSignature }, platformIdentity.privateKey);

    db.prepare(
      `INSERT INTO signed_commitments
       (commitment_id, principal_did, agent_did, mandate_jti, kind, payload_json, payload_hash, agent_signature, platform_signature, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      commitmentId,
      auth.principal.did,
      auth.agent.did,
      auth.mandate.jti,
      kind,
      JSON.stringify(payload),
      payloadHash,
      agentSignature,
      platformSignature,
      ts,
    );

    appendAudit(db, {
      actorDid: auth.agent.did,
      principalDid: auth.principal.did,
      action: 'commitment.signed',
      resource: commitmentId,
      outcome: 'SUCCESS',
      details: { kind, payloadHash },
      timestamp: ts,
    });

    return {
      commitmentId,
      ...envelope,
      payloadHash,
      agentSignature,
      platformSignature,
    };
  });
}

export function formatPaymentIntent(row) {
  if (!row) return null;
  return {
    intentId: row.intent_id,
    principalDid: row.principal_did,
    agentDid: row.agent_did,
    mandateJti: row.mandate_jti,
    merchantId: row.merchant_id,
    amountCents: row.amount_cents,
    currency: row.currency,
    purpose: row.purpose,
    status: row.status,
    challengeId: row.challenge_id,
    idempotencyKey: row.idempotency_key,
    receiptId: row.receipt_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function getReceipt(db, receiptId) {
  const row = plainRow(db.prepare('SELECT * FROM receipts WHERE receipt_id = ?').get(receiptId));
  if (!row) return null;
  return {
    receiptId: row.receipt_id,
    intentId: row.intent_id,
    orderId: row.order_id,
    principalDid: row.principal_did,
    agentDid: row.agent_did,
    mandateJti: row.mandate_jti,
    merchantId: row.merchant_id,
    amountCents: row.amount_cents,
    currency: row.currency,
    payload: JSON.parse(row.payload_json),
    payloadHash: row.payload_hash,
    agentSignature: row.agent_signature,
    platformSignature: row.platform_signature,
    createdAt: row.created_at,
  };
}

export function listPaymentsOverview(db, principalDid = null) {
  const intents = principalDid
    ? plainRows(
        db
          .prepare('SELECT * FROM payment_intents WHERE principal_did = ? ORDER BY created_at DESC LIMIT 50')
          .all(principalDid),
      )
    : plainRows(db.prepare('SELECT * FROM payment_intents ORDER BY created_at DESC LIMIT 50').all());

  const ledger = principalDid
    ? plainRows(
        db
          .prepare('SELECT * FROM ledger_entries WHERE owner_did = ? ORDER BY id DESC LIMIT 60')
          .all(principalDid),
      )
    : plainRows(db.prepare('SELECT * FROM ledger_entries ORDER BY id DESC LIMIT 60').all());

  const receipts = principalDid
    ? plainRows(
        db
          .prepare('SELECT * FROM receipts WHERE principal_did = ? ORDER BY created_at DESC LIMIT 40')
          .all(principalDid),
      )
    : plainRows(db.prepare('SELECT * FROM receipts ORDER BY created_at DESC LIMIT 40').all());

  const envelopes = plainRows(db.prepare('SELECT * FROM spend_envelopes').all());

  return {
    intents: intents.map(formatPaymentIntent),
    ledger: ledger.map((l) => ({
      entryId: l.entry_id,
      intentId: l.intent_id,
      ownerDid: l.owner_did,
      entryType: l.entry_type,
      amountCents: l.amount_cents,
      balanceAfterAvailable: l.balance_after_available,
      balanceAfterHeld: l.balance_after_held,
      description: l.description,
      createdAt: l.created_at,
    })),
    receipts: receipts.map((r) => ({
      receiptId: r.receipt_id,
      intentId: r.intent_id,
      orderId: r.order_id,
      merchantId: r.merchant_id,
      amountCents: r.amount_cents,
      payloadHash: r.payload_hash,
      platformSignature: r.platform_signature,
      createdAt: r.created_at,
    })),
    envelopes,
  };
}

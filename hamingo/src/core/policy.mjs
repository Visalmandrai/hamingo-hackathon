import { randomId, sha256Hex, signPayload } from './crypto.mjs';
import { plainRow, plainRows, runTransaction } from './db.mjs';
import { appendAudit } from './audit.mjs';
import { getIdentity, HamingoError } from './identity.mjs';

export function hasRequiredScopes(grantedScopes = [], requiredScopes = []) {
  if (grantedScopes.includes('*')) return true;
  return requiredScopes.every((req) => {
    if (grantedScopes.includes(req)) return true;
    const [prefix] = req.split(':');
    return grantedScopes.includes(`${prefix}:*`);
  });
}

export function evaluatePolicy(
  db,
  {
    auth,
    capability,
    input,
    amountCents = 0,
    merchantId = null,
    approvalId = null,
    isSandbox = false,
    nowIso = new Date().toISOString(),
  },
) {
  const { agent, principal, mandate } = auth;
  const constraints = mandate.constraints || {};
  const requiredScopes = capability.requiredScopes || [];

  if (!hasRequiredScopes(mandate.scopes, requiredScopes)) {
    appendAudit(db, {
      actorDid: agent.did,
      principalDid: principal.did,
      action: 'policy.denied',
      resource: capability.id,
      outcome: 'DENIED',
      details: { reason: 'insufficient_scope', requiredScopes, grantedScopes: mandate.scopes },
      timestamp: nowIso,
    });
    throw new HamingoError(
      'INSUFFICIENT_SCOPE',
      403,
      `Mandate ${mandate.jti} lacks required scope(s): ${requiredScopes.join(', ')}`,
      { requiredScopes, grantedScopes: mandate.scopes },
    );
  }

  if (constraints.sandboxOnly && !isSandbox) {
    appendAudit(db, {
      actorDid: agent.did,
      principalDid: principal.did,
      action: 'policy.denied',
      resource: capability.id,
      outcome: 'DENIED',
      details: { reason: 'sandbox_only_mandate' },
      timestamp: nowIso,
    });
    throw new HamingoError(
      'SANDBOX_REQUIRED',
      403,
      `Mandate ${mandate.jti} is restricted to sandbox execution only`,
    );
  }

  const allowedCaps = constraints.allowedCapabilities || ['*'];
  if (!allowedCaps.includes('*') && !allowedCaps.includes(capability.id)) {
    appendAudit(db, {
      actorDid: agent.did,
      principalDid: principal.did,
      action: 'policy.denied',
      resource: capability.id,
      outcome: 'DENIED',
      details: { reason: 'capability_not_in_allowlist', allowedCaps },
      timestamp: nowIso,
    });
    throw new HamingoError(
      'CAPABILITY_NOT_ALLOWED',
      403,
      `Capability ${capability.id} is not in mandate allowlist`,
    );
  }

  if (merchantId) {
    const allowedMerchants = constraints.allowedMerchants || ['*'];
    if (!allowedMerchants.includes('*') && !allowedMerchants.includes(merchantId)) {
      appendAudit(db, {
        actorDid: agent.did,
        principalDid: principal.did,
        action: 'policy.denied',
        resource: capability.id,
        outcome: 'DENIED',
        details: { reason: 'merchant_not_allowed', merchantId, allowedMerchants },
        timestamp: nowIso,
      });
      throw new HamingoError(
        'MERCHANT_NOT_ALLOWED',
        403,
        `Merchant '${merchantId}' is not authorized by mandate ${mandate.jti}`,
        { merchantId, allowedMerchants },
      );
    }
  }

  if (amountCents > 0 && Number.isFinite(constraints.maxPerTxCents)) {
    if (amountCents > constraints.maxPerTxCents) {
      appendAudit(db, {
        actorDid: agent.did,
        principalDid: principal.did,
        action: 'policy.denied',
        resource: capability.id,
        outcome: 'DENIED',
        details: {
          reason: 'max_per_tx_exceeded',
          amountCents,
          maxPerTxCents: constraints.maxPerTxCents,
        },
        timestamp: nowIso,
      });
      throw new HamingoError(
        'BUDGET_EXCEEDED',
        403,
        `Requested amount $${(amountCents / 100).toFixed(2)} exceeds mandate hard per-transaction cap $${(
          constraints.maxPerTxCents / 100
        ).toFixed(2)}`,
        { amountCents, maxPerTxCents: constraints.maxPerTxCents },
      );
    }
  }

  const needsEscalation =
    Boolean(capability.alwaysEscalate) ||
    (amountCents > 0 &&
      Number.isFinite(constraints.requireApprovalAboveCents) &&
      amountCents > constraints.requireApprovalAboveCents);

  if (!needsEscalation) {
    return { allowed: true, escalated: false, approval: null };
  }

  const requestHash = sha256Hex({ capabilityId: capability.id, input });
  const existingApproval = approvalId
    ? plainRow(db.prepare('SELECT * FROM approvals WHERE approval_id = ?').get(approvalId))
    : plainRow(
        db
          .prepare(
            `SELECT * FROM approvals
             WHERE agent_did = ? AND capability_id = ? AND request_hash = ? AND consumed_at IS NULL
             ORDER BY created_at DESC LIMIT 1`,
          )
          .get(agent.did, capability.id, requestHash),
      );

  if (existingApproval) {
    if (existingApproval.agent_did !== agent.did || existingApproval.request_hash !== requestHash) {
      throw new HamingoError(
        'APPROVAL_MISMATCH',
        403,
        'Approval record does not match agent or request payload',
      );
    }
    if (existingApproval.status === 'APPROVED' && !existingApproval.consumed_at) {
      return { allowed: true, escalated: true, approval: existingApproval };
    }
    if (existingApproval.status === 'DENIED') {
      throw new HamingoError(
        'APPROVAL_DENIED',
        403,
        `Human principal denied approval ${existingApproval.approval_id}`,
        { approvalId: existingApproval.approval_id },
      );
    }
    if (existingApproval.status === 'PENDING') {
      return { allowed: false, escalated: true, approval: existingApproval };
    }
  }

  const newApprovalId = randomId('apr');
  const reason = capability.alwaysEscalate
    ? `Capability '${capability.id}' requires explicit human confirmation`
    : `Spend of $${(amountCents / 100).toFixed(2)} exceeds autonomous approval threshold $${(
        constraints.requireApprovalAboveCents / 100
      ).toFixed(2)}`;

  runTransaction(db, () => {
    db.prepare(
      `INSERT INTO approvals
       (approval_id, principal_did, agent_did, mandate_jti, capability_id, request_hash, amount_cents, merchant_id, reason, payload_json, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)`,
    ).run(
      newApprovalId,
      principal.did,
      agent.did,
      mandate.jti,
      capability.id,
      requestHash,
      amountCents,
      merchantId,
      reason,
      JSON.stringify(input),
      nowIso,
    );

    appendAudit(db, {
      actorDid: agent.did,
      principalDid: principal.did,
      action: 'policy.escalation_required',
      resource: newApprovalId,
      outcome: 'PENDING_APPROVAL',
      details: { capabilityId: capability.id, amountCents, merchantId, reason },
      timestamp: nowIso,
    });
  });

  const created = plainRow(
    db.prepare('SELECT * FROM approvals WHERE approval_id = ?').get(newApprovalId),
  );
  return { allowed: false, escalated: true, approval: created };
}

export function markApprovalConsumed(db, approvalId, nowIso = new Date().toISOString()) {
  if (!approvalId) return;
  db.prepare('UPDATE approvals SET consumed_at = ? WHERE approval_id = ?').run(nowIso, approvalId);
}

export function decideApproval(db, { approvalId, decision, actorDid = null, nowIso }) {
  if (decision !== 'APPROVED' && decision !== 'DENIED') {
    throw new HamingoError('INVALID_DECISION', 400, `Decision must be APPROVED or DENIED`);
  }
  return runTransaction(db, () => {
    const row = plainRow(db.prepare('SELECT * FROM approvals WHERE approval_id = ?').get(approvalId));
    if (!row) {
      throw new HamingoError('APPROVAL_NOT_FOUND', 404, `Approval ${approvalId} not found`);
    }
    if (row.status !== 'PENDING') {
      throw new HamingoError(
        'APPROVAL_ALREADY_DECIDED',
        409,
        `Approval ${approvalId} already finalized as ${row.status}`,
      );
    }

    const deciderDid = actorDid || row.principal_did;
    const decider = getIdentity(db, deciderDid, { includePrivateKey: true });
    if (!decider || !decider.privateKey) {
      throw new HamingoError('PRINCIPAL_NOT_FOUND', 404, `Principal ${deciderDid} missing signing key`);
    }

    const ts = nowIso || new Date().toISOString();
    const sig = signPayload(
      {
        approvalId,
        decision,
        requestHash: row.request_hash,
        mandateJti: row.mandate_jti,
        decidedAt: ts,
      },
      decider.privateKey,
    );

    db.prepare(
      `UPDATE approvals
       SET status = ?, decision_signature = ?, decided_by = ?, decided_at = ?
       WHERE approval_id = ?`,
    ).run(decision, sig, deciderDid, ts, approvalId);

    appendAudit(db, {
      actorDid: deciderDid,
      principalDid: row.principal_did,
      action: decision === 'APPROVED' ? 'approval.approved' : 'approval.denied',
      resource: approvalId,
      outcome: decision,
      details: {
        agentDid: row.agent_did,
        capabilityId: row.capability_id,
        amountCents: row.amount_cents,
        signaturePrefix: sig.slice(0, 16),
      },
      timestamp: ts,
    });

    return formatApproval(
      plainRow(db.prepare('SELECT * FROM approvals WHERE approval_id = ?').get(approvalId)),
    );
  });
}

export function formatApproval(row) {
  if (!row) return null;
  return {
    approvalId: row.approval_id,
    principalDid: row.principal_did,
    agentDid: row.agent_did,
    mandateJti: row.mandate_jti,
    capabilityId: row.capability_id,
    requestHash: row.request_hash,
    amountCents: row.amount_cents,
    merchantId: row.merchant_id,
    reason: row.reason,
    payload: JSON.parse(row.payload_json),
    status: row.status,
    decisionSignature: row.decision_signature,
    decidedBy: row.decided_by,
    decidedAt: row.decided_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

export function listApprovals(db, { status = null, principalDid = null } = {}) {
  const clauses = [];
  const params = [];
  if (status) {
    clauses.push('status = ?');
    params.push(status);
  }
  if (principalDid) {
    clauses.push('principal_did = ?');
    params.push(principalDid);
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = plainRows(
    db.prepare(`SELECT * FROM approvals ${where} ORDER BY created_at DESC`).all(...params),
  );
  return rows.map(formatApproval);
}

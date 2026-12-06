import crypto from 'node:crypto';
import {
  buildRequestSigningInput,
  decodeToken,
  deriveMasterKey,
  encodeToken,
  generateEd25519KeyPair,
  randomId,
  signPayload,
  verifySignature,
} from './crypto.mjs';
import { plainRow, plainRows, runTransaction } from './db.mjs';
import { appendAudit } from './audit.mjs';

export class HamingoError extends Error {
  constructor(code, status, message, details = {}) {
    super(message);
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

export function ensureSystemBootstrap(db, { platformDid, masterKeyHex } = {}) {
  return runTransaction(db, () => {
    const pid = platformDid || 'did:hamingo:platform:core';
    let platform = getIdentity(db, pid);
    if (!platform) {
      platform = createIdentity(db, {
        did: pid,
        kind: 'platform',
        displayName: 'Hamingo Core Authority',
        metadata: { role: 'platform_signer' },
      });
    }

    let keyRow = plainRow(
      db.prepare("SELECT value FROM system_config WHERE key = 'master_secret_key'").get(),
    );
    if (!keyRow) {
      const hex =
        masterKeyHex && /^[0-9a-fA-F]{64}$/.test(masterKeyHex)
          ? masterKeyHex
          : crypto.randomBytes(32).toString('hex');
      db.prepare("INSERT INTO system_config (key, value) VALUES ('master_secret_key', ?)").run(hex);
      keyRow = { value: hex };
    }

    return {
      platform,
      masterKey: deriveMasterKey(keyRow.value),
    };
  });
}

export function getMasterKey(db) {
  const row = plainRow(
    db.prepare("SELECT value FROM system_config WHERE key = 'master_secret_key'").get(),
  );
  if (!row) {
    throw new HamingoError('SYSTEM_NOT_INITIALIZED', 500, 'Master secret key missing');
  }
  return deriveMasterKey(row.value);
}

export function createIdentity(
  db,
  { did, kind, displayName, ownerDid = null, metadata = {}, nowIso },
) {
  const validKinds = new Set(['human', 'agent', 'service', 'platform']);
  if (!validKinds.has(kind)) {
    throw new HamingoError('INVALID_IDENTITY_KIND', 400, `Unsupported identity kind: ${kind}`);
  }
  const slug = String(displayName || 'entity')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 24);
  const finalDid = did || `did:hamingo:${kind}:${slug || 'entity'}-${randomId('k', 4).slice(2)}`;
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const ts = nowIso || new Date().toISOString();

  return runTransaction(db, () => {
    db.prepare(
      `INSERT INTO identities (did, kind, display_name, owner_did, public_key, private_key, status, metadata_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
    ).run(
      finalDid,
      kind,
      displayName || finalDid,
      ownerDid,
      publicKey,
      privateKey,
      JSON.stringify(metadata || {}),
      ts,
    );

    if (kind === 'human' || kind === 'service') {
      db.prepare(
        `INSERT OR IGNORE INTO wallets (owner_did, currency, available_cents, held_cents, spent_cents, updated_at)
         VALUES (?, 'USD', 0, 0, 0, ?)`,
      ).run(finalDid, ts);
    }

    appendAudit(db, {
      actorDid: ownerDid || finalDid,
      principalDid: kind === 'human' ? finalDid : ownerDid,
      action: 'identity.created',
      resource: finalDid,
      outcome: 'SUCCESS',
      details: { kind, displayName: displayName || finalDid },
      timestamp: ts,
    });

    return getIdentity(db, finalDid, { includePrivateKey: true });
  });
}

export function getIdentity(db, did, { includePrivateKey = false } = {}) {
  const row = plainRow(db.prepare('SELECT * FROM identities WHERE did = ?').get(did));
  if (!row) return null;
  const formatted = {
    did: row.did,
    kind: row.kind,
    displayName: row.display_name,
    ownerDid: row.owner_did,
    publicKey: row.public_key,
    status: row.status,
    metadata: JSON.parse(row.metadata_json || '{}'),
    createdAt: row.created_at,
  };
  if (includePrivateKey) {
    formatted.privateKey = row.private_key;
  }
  return formatted;
}

export function listIdentities(db, { kind = null } = {}) {
  const rows = kind
    ? plainRows(db.prepare('SELECT * FROM identities WHERE kind = ? ORDER BY created_at ASC').all(kind))
    : plainRows(db.prepare('SELECT * FROM identities ORDER BY created_at ASC').all());
  return rows.map((row) => ({
    did: row.did,
    kind: row.kind,
    displayName: row.display_name,
    ownerDid: row.owner_did,
    publicKey: row.public_key,
    status: row.status,
    metadata: JSON.parse(row.metadata_json || '{}'),
    createdAt: row.created_at,
  }));
}

export function setIdentityStatus(db, did, status, actorDid) {
  if (status !== 'active' && status !== 'suspended') {
    throw new HamingoError('INVALID_STATUS', 400, `Invalid identity status: ${status}`);
  }
  return runTransaction(db, () => {
    const existing = getIdentity(db, did);
    if (!existing) {
      throw new HamingoError('IDENTITY_NOT_FOUND', 404, `Identity ${did} not found`);
    }
    db.prepare('UPDATE identities SET status = ? WHERE did = ?').run(status, did);
    appendAudit(db, {
      actorDid: actorDid || existing.ownerDid || did,
      principalDid: existing.ownerDid || did,
      action: `identity.${status}`,
      resource: did,
      outcome: 'SUCCESS',
      details: { previousStatus: existing.status, newStatus: status },
    });
    return getIdentity(db, did);
  });
}

export function issueMandate(
  db,
  {
    issuerDid,
    subjectDid,
    scopes = [],
    constraints = {},
    ttlSeconds = 86400,
    nowMs = Date.now(),
  },
) {
  return runTransaction(db, () => {
    const issuer = getIdentity(db, issuerDid, { includePrivateKey: true });
    if (!issuer || !issuer.privateKey) {
      throw new HamingoError('ISSUER_NOT_FOUND', 404, `Issuer ${issuerDid} missing signing key`);
    }
    const subject = getIdentity(db, subjectDid);
    if (!subject) {
      throw new HamingoError('SUBJECT_NOT_FOUND', 404, `Agent ${subjectDid} not found`);
    }

    const issuedAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + Math.max(1, Number(ttlSeconds)) * 1000).toISOString();
    const jti = randomId('dct');

    const normalizedConstraints = {
      maxPerTxCents: Number(constraints.maxPerTxCents ?? 5000),
      dailySpendCapCents: Number(constraints.dailySpendCapCents ?? 15000),
      requireApprovalAboveCents: Number(
        constraints.requireApprovalAboveCents ?? constraints.maxPerTxCents ?? 3000,
      ),
      allowedMerchants: Array.isArray(constraints.allowedMerchants)
        ? constraints.allowedMerchants
        : ['*'],
      allowedCapabilities: Array.isArray(constraints.allowedCapabilities)
        ? constraints.allowedCapabilities
        : ['*'],
      sandboxOnly: Boolean(constraints.sandboxOnly ?? false),
    };

    const claims = {
      version: 'hamingo-dct/1.0',
      jti,
      issuer: issuer.did,
      issuerPublicKey: issuer.publicKey,
      subject: subject.did,
      subjectPublicKey: subject.publicKey,
      scopes: Array.from(new Set(scopes)),
      constraints: normalizedConstraints,
      issuedAt,
      expiresAt,
    };

    const signature = signPayload(claims, issuer.privateKey);
    const token = encodeToken({ claims, signature });

    db.prepare(
      `INSERT INTO mandates
       (jti, issuer_did, subject_did, scopes_json, constraints_json, issued_at, expires_at, token, signature)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      jti,
      issuer.did,
      subject.did,
      JSON.stringify(claims.scopes),
      JSON.stringify(normalizedConstraints),
      issuedAt,
      expiresAt,
      token,
      signature,
    );

    const dayBucket = issuedAt.slice(0, 10);
    db.prepare(
      `INSERT INTO spend_envelopes
       (mandate_jti, principal_did, agent_did, spent_today_cents, held_cents, total_spent_cents, day_bucket, updated_at)
       VALUES (?, ?, ?, 0, 0, 0, ?, ?)`,
    ).run(jti, issuer.did, subject.did, dayBucket, issuedAt);

    appendAudit(db, {
      actorDid: issuer.did,
      principalDid: issuer.did,
      action: 'mandate.issued',
      resource: jti,
      outcome: 'SUCCESS',
      details: {
        subjectDid: subject.did,
        scopes: claims.scopes,
        constraints: normalizedConstraints,
        expiresAt,
      },
      timestamp: issuedAt,
    });

    return {
      jti,
      claims,
      signature,
      token,
      revokedAt: null,
    };
  });
}

export function listMandates(db, { subjectDid = null, issuerDid = null } = {}) {
  const clauses = [];
  const params = [];
  if (subjectDid) {
    clauses.push('subject_did = ?');
    params.push(subjectDid);
  }
  if (issuerDid) {
    clauses.push('issuer_did = ?');
    params.push(issuerDid);
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = plainRows(
    db.prepare(`SELECT * FROM mandates ${where} ORDER BY issued_at DESC`).all(...params),
  );
  return rows.map((r) => ({
    jti: r.jti,
    issuerDid: r.issuer_did,
    subjectDid: r.subject_did,
    scopes: JSON.parse(r.scopes_json),
    constraints: JSON.parse(r.constraints_json),
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    token: r.token,
    signature: r.signature,
    revokedAt: r.revoked_at,
    revokeReason: r.revoke_reason,
  }));
}

export function revokeMandate(db, jti, reason = 'Revoked by principal', actorDid = null) {
  return runTransaction(db, () => {
    const row = plainRow(db.prepare('SELECT * FROM mandates WHERE jti = ?').get(jti));
    if (!row) {
      throw new HamingoError('MANDATE_NOT_FOUND', 404, `Mandate ${jti} not found`);
    }
    const ts = new Date().toISOString();
    db.prepare('UPDATE mandates SET revoked_at = ?, revoke_reason = ? WHERE jti = ?').run(
      ts,
      reason,
      jti,
    );
    appendAudit(db, {
      actorDid: actorDid || row.issuer_did,
      principalDid: row.issuer_did,
      action: 'mandate.revoked',
      resource: jti,
      outcome: 'SUCCESS',
      details: { subjectDid: row.subject_did, reason },
      timestamp: ts,
    });
    return { jti, revokedAt: ts, reason };
  });
}

export function verifyMandateToken(db, token, { nowMs = Date.now() } = {}) {
  const decoded = decodeToken(token);
  if (!decoded || !decoded.claims || !decoded.signature) {
    throw new HamingoError('MANDATE_MALFORMED', 401, 'Malformed delegation token');
  }
  const { claims, signature } = decoded;
  const issuer = getIdentity(db, claims.issuer);
  if (!issuer) {
    throw new HamingoError('ISSUER_UNKNOWN', 401, `Unknown principal ${claims.issuer}`);
  }
  if (issuer.status !== 'active') {
    throw new HamingoError('ISSUER_SUSPENDED', 403, `Principal ${claims.issuer} is suspended`);
  }
  if (claims.issuerPublicKey && claims.issuerPublicKey !== issuer.publicKey) {
    throw new HamingoError('ISSUER_KEY_MISMATCH', 401, 'Mandate issuer public key mismatch');
  }

  const sigValid = verifySignature(claims, signature, issuer.publicKey);
  if (!sigValid) {
    throw new HamingoError(
      'MANDATE_SIGNATURE_INVALID',
      401,
      'Delegation mandate cryptographic signature failed verification',
    );
  }

  const subject = getIdentity(db, claims.subject);
  if (!subject) {
    throw new HamingoError('AGENT_UNKNOWN', 401, `Unknown agent ${claims.subject}`);
  }
  if (subject.status !== 'active') {
    throw new HamingoError('AGENT_SUSPENDED', 403, `Agent ${claims.subject} is suspended`);
  }

  const stored = plainRow(db.prepare('SELECT * FROM mandates WHERE jti = ?').get(claims.jti));
  if (stored && stored.revoked_at) {
    throw new HamingoError(
      'DELEGATION_REVOKED',
      403,
      `Delegation mandate ${claims.jti} was revoked (${stored.revoke_reason || 'principal revoked'})`,
      { jti: claims.jti, revokedAt: stored.revoked_at },
    );
  }

  const expMs = Date.parse(claims.expiresAt);
  if (!Number.isFinite(expMs) || nowMs > expMs) {
    throw new HamingoError('DELEGATION_EXPIRED', 403, `Delegation mandate ${claims.jti} expired`, {
      expiresAt: claims.expiresAt,
      now: new Date(nowMs).toISOString(),
    });
  }

  return { claims, signature, issuer, subject };
}

export function verifyAgentHttpRequest(
  db,
  {
    method,
    path,
    headers,
    bodyText = '',
    nowMs = Date.now(),
    mandateNowMs = null,
    replayWindowSeconds = 300,
  },
) {
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) {
    h[k.toLowerCase()] = Array.isArray(v) ? v[0] : v;
  }

  const agentDid = h['x-agent-did'];
  const signature = h['x-agent-signature'];
  const timestamp = h['x-agent-timestamp'];
  const nonce = h['x-agent-nonce'];
  const delegationToken = h['x-delegation-token'];

  if (!agentDid || !signature || !timestamp || !nonce || !delegationToken) {
    throw new HamingoError(
      'MISSING_AGENT_AUTH_HEADERS',
      401,
      'Missing required Ed25519 agent auth headers (x-agent-did, x-agent-signature, x-agent-timestamp, x-agent-nonce, x-delegation-token)',
    );
  }

  const tsMs = /^\d+$/.test(String(timestamp)) ? Number(timestamp) : Date.parse(String(timestamp));
  if (!Number.isFinite(tsMs) || Math.abs(nowMs - tsMs) > replayWindowSeconds * 1000) {
    throw new HamingoError(
      'REQUEST_TIMESTAMP_EXPIRED',
      401,
      'Request timestamp outside replay window',
      { timestamp, now: new Date(nowMs).toISOString() },
    );
  }

  const agent = getIdentity(db, agentDid);
  if (!agent) {
    throw new HamingoError('AGENT_UNKNOWN', 401, `Unknown agent DID: ${agentDid}`);
  }
  if (agent.status !== 'active') {
    throw new HamingoError('AGENT_SUSPENDED', 403, `Agent ${agentDid} is suspended`);
  }

  const signingInput = buildRequestSigningInput({ method, path, timestamp, nonce, bodyText });
  const sigValid = verifySignature(signingInput, signature, agent.publicKey);
  if (!sigValid) {
    appendAudit(db, {
      actorDid: agentDid,
      principalDid: agent.ownerDid,
      action: 'auth.signature_rejected',
      resource: path,
      outcome: 'DENIED',
      details: { reason: 'invalid_ed25519_request_signature', method },
    });
    throw new HamingoError(
      'SIGNATURE_INVALID',
      401,
      'Agent HTTP Ed25519 request signature verification failed',
    );
  }

  const mandate = verifyMandateToken(db, delegationToken, {
    nowMs: mandateNowMs ?? nowMs,
  });
  if (mandate.claims.subject !== agentDid) {
    throw new HamingoError(
      'DELEGATION_SUBJECT_MISMATCH',
      403,
      `Delegation token is bound to ${mandate.claims.subject}, not ${agentDid}`,
    );
  }

  runTransaction(db, () => {
    const nonceKey = `${agentDid}:${nonce}`;
    const existing = plainRow(
      db.prepare('SELECT nonce_key FROM used_nonces WHERE nonce_key = ?').get(nonceKey),
    );
    if (existing) {
      throw new HamingoError('NONCE_REPLAYED', 401, 'Replay attack detected: nonce already used');
    }
    db.prepare('DELETE FROM used_nonces WHERE expires_at_ms < ?').run(nowMs);
    db.prepare('INSERT INTO used_nonces (nonce_key, expires_at_ms) VALUES (?, ?)').run(
      nonceKey,
      nowMs + replayWindowSeconds * 1000,
    );
  });

  return {
    agent,
    principal: mandate.issuer,
    mandate: mandate.claims,
    delegationToken,
  };
}

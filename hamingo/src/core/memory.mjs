import {
  decryptSecret,
  encryptSecret,
  randomId,
  signPayload,
} from './crypto.mjs';
import { plainRow, plainRows, runTransaction } from './db.mjs';
import { appendAudit } from './audit.mjs';
import { getIdentity, getMasterKey, HamingoError } from './identity.mjs';

function buildSafeFtsQuery(rawQuery) {
  const tokens = String(rawQuery || '')
    .trim()
    .split(/\s+/)
    .map((t) => t.replace(/["'*:^()\-]/g, '').trim())
    .filter(Boolean);
  if (tokens.length === 0) return null;
  return tokens.map((t) => `"${t}"*`).join(' OR ');
}

export function putMemory(
  db,
  {
    principalDid,
    agentDid,
    namespace = 'default',
    kind = 'semantic',
    key,
    value,
    summary,
    tags = [],
    sensitivity = 'internal',
    confidence = 1.0,
    sourceActionId = null,
    ttlSeconds = null,
    nowMs = Date.now(),
  },
) {
  const validKinds = new Set(['preference', 'episodic', 'semantic', 'working', 'secret_ref']);
  if (!validKinds.has(kind)) {
    throw new HamingoError('INVALID_MEMORY_KIND', 400, `Invalid memory kind: ${kind}`);
  }
  const validSensitivity = new Set(['public', 'internal', 'restricted', 'secret']);
  if (!validSensitivity.has(sensitivity)) {
    throw new HamingoError('INVALID_SENSITIVITY', 400, `Invalid sensitivity: ${sensitivity}`);
  }
  if (!key) {
    throw new HamingoError('INVALID_MEMORY_KEY', 400, 'Memory key is required');
  }

  return runTransaction(db, () => {
    const ts = new Date(nowMs).toISOString();
    const expiresAt =
      ttlSeconds !== null && ttlSeconds !== undefined && Number(ttlSeconds) > 0
        ? new Date(nowMs + Number(ttlSeconds) * 1000).toISOString()
        : null;

    const existing = plainRow(
      db
        .prepare(
          `SELECT * FROM memories
           WHERE principal_did = ? AND agent_did = ? AND namespace = ? AND mkey = ?`,
        )
        .get(principalDid, agentDid, namespace, key),
    );

    const memoryId = existing ? existing.memory_id : randomId('mem');
    const serializedVal = JSON.stringify(value ?? null);
    const summaryText =
      summary || (typeof value === 'string' ? value : `${key}: ${serializedVal.slice(0, 120)}`);
    const tagsArr = Array.isArray(tags) ? tags.map(String) : [];

    const agentIdentity = getIdentity(db, agentDid, { includePrivateKey: true });
    const signer = agentIdentity?.privateKey
      ? agentIdentity
      : getIdentity(db, 'did:hamingo:platform:core', { includePrivateKey: true });

    const provenanceSig = signPayload(
      {
        memoryId,
        principalDid,
        agentDid,
        namespace,
        kind,
        key,
        value: value ?? null,
        sourceActionId,
        timestamp: ts,
      },
      signer.privateKey,
    );

    if (existing) {
      db.prepare(
        `UPDATE memories
         SET kind = ?, value_json = ?, summary = ?, tags_json = ?, sensitivity = ?,
             confidence = ?, source_action_id = ?, provenance_sig = ?, ttl_seconds = ?,
             expires_at = ?, updated_at = ?
         WHERE memory_id = ?`,
      ).run(
        kind,
        serializedVal,
        summaryText,
        JSON.stringify(tagsArr),
        sensitivity,
        Number(confidence),
        sourceActionId,
        provenanceSig,
        ttlSeconds ? Number(ttlSeconds) : null,
        expiresAt,
        ts,
        memoryId,
      );
      db.prepare('DELETE FROM memories_fts WHERE memory_id = ?').run(memoryId);
    } else {
      db.prepare(
        `INSERT INTO memories
         (memory_id, principal_did, agent_did, namespace, kind, mkey, value_json, summary, tags_json, sensitivity, confidence, source_action_id, provenance_sig, ttl_seconds, expires_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        memoryId,
        principalDid,
        agentDid,
        namespace,
        kind,
        key,
        serializedVal,
        summaryText,
        JSON.stringify(tagsArr),
        sensitivity,
        Number(confidence),
        sourceActionId,
        provenanceSig,
        ttlSeconds ? Number(ttlSeconds) : null,
        expiresAt,
        ts,
        ts,
      );
    }

    const contentText =
      sensitivity === 'secret' ? '[SEALED_SECRET_REF]' : `${summaryText} ${serializedVal}`;
    db.prepare(
      `INSERT INTO memories_fts (memory_id, namespace, mkey, summary, tags_text, content_text)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).run(memoryId, namespace, key, summaryText, tagsArr.join(' '), contentText);

    appendAudit(db, {
      actorDid: agentDid,
      principalDid,
      action: existing ? 'memory.updated' : 'memory.created',
      resource: memoryId,
      outcome: 'SUCCESS',
      details: { namespace, kind, key, sensitivity, expiresAt },
      timestamp: ts,
    });

    return formatMemoryRow(
      plainRow(db.prepare('SELECT * FROM memories WHERE memory_id = ?').get(memoryId)),
      { redactSecrets: true },
    );
  });
}

export function queryMemories(
  db,
  {
    principalDid = null,
    agentDid = null,
    namespace = null,
    kind = null,
    query = '',
    tag = null,
    includeExpired = false,
    nowMs = Date.now(),
    limit = 30,
  } = {},
) {
  const nowIso = new Date(nowMs).toISOString();
  const ftsQuery = buildSafeFtsQuery(query);
  const clauses = [];
  const params = [];

  if (principalDid) {
    clauses.push('m.principal_did = ?');
    params.push(principalDid);
  }
  if (agentDid) {
    clauses.push('m.agent_did = ?');
    params.push(agentDid);
  }
  if (namespace) {
    clauses.push('m.namespace = ?');
    params.push(namespace);
  }
  if (kind) {
    clauses.push('m.kind = ?');
    params.push(kind);
  }
  if (!includeExpired) {
    clauses.push('(m.expires_at IS NULL OR m.expires_at > ?)');
    params.push(nowIso);
  }
  if (tag) {
    clauses.push('m.tags_json LIKE ?');
    params.push(`%${JSON.stringify(String(tag))}%`);
  }

  let sql;
  if (ftsQuery) {
    clauses.push('memories_fts MATCH ?');
    params.push(ftsQuery);
    sql = `
      SELECT m.*
      FROM memories m
      JOIN memories_fts f ON f.memory_id = m.memory_id
      WHERE ${clauses.join(' AND ')}
      ORDER BY bm25(memories_fts), m.updated_at DESC
      LIMIT ?
    `;
  } else {
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    sql = `SELECT m.* FROM memories m ${where} ORDER BY m.updated_at DESC LIMIT ?`;
  }

  params.push(Math.max(1, Math.min(200, Number(limit) || 30)));
  const rows = plainRows(db.prepare(sql).all(...params));
  return rows.map((row) => formatMemoryRow(row, { redactSecrets: true }));
}

export function deleteMemory(db, memoryId, actorDid) {
  return runTransaction(db, () => {
    const row = plainRow(db.prepare('SELECT * FROM memories WHERE memory_id = ?').get(memoryId));
    if (!row) {
      throw new HamingoError('MEMORY_NOT_FOUND', 404, `Memory ${memoryId} not found`);
    }
    db.prepare('DELETE FROM memories WHERE memory_id = ?').run(memoryId);
    db.prepare('DELETE FROM memories_fts WHERE memory_id = ?').run(memoryId);

    appendAudit(db, {
      actorDid: actorDid || row.principal_did,
      principalDid: row.principal_did,
      action: 'memory.deleted',
      resource: memoryId,
      outcome: 'SUCCESS',
      details: { key: row.mkey, namespace: row.namespace },
    });
    return { deleted: true, memoryId };
  });
}

export function registerSecret(
  db,
  {
    principalDid,
    agentDid,
    label,
    kind = 'payment_instrument',
    rawValue,
    maskedHint,
    allowedAgents = ['*'],
    allowedCapabilities = ['*'],
    nowMs = Date.now(),
  },
) {
  if (!rawValue) {
    throw new HamingoError('EMPTY_SECRET', 400, 'rawValue is required');
  }
  return runTransaction(db, () => {
    const ts = new Date(nowMs).toISOString();
    const secretRef = randomId('sec_ref');
    const masterKey = getMasterKey(db);
    const sealed = encryptSecret(rawValue, masterKey);
    const hint =
      maskedHint ||
      (String(rawValue).length > 4
        ? `••••${String(rawValue).slice(-4)}`
        : '••••');

    db.prepare(
      `INSERT INTO secrets
       (secret_ref, principal_did, label, kind, masked_hint, allowed_agents_json, allowed_capabilities_json, sealed_payload, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      secretRef,
      principalDid,
      label,
      kind,
      hint,
      JSON.stringify(allowedAgents),
      JSON.stringify(allowedCapabilities),
      sealed,
      ts,
    );

    if (agentDid) {
      putMemory(db, {
        principalDid,
        agentDid,
        namespace: 'secrets',
        kind: 'secret_ref',
        key: label.toLowerCase().replace(/[^a-z0-9]+/g, '_'),
        value: { secretRef, label, kind, maskedHint: hint },
        summary: `Opaque secret reference for ${label} (${hint})`,
        tags: ['secret_ref', kind],
        sensitivity: 'secret',
        nowMs,
      });
    }

    appendAudit(db, {
      actorDid: principalDid,
      principalDid,
      action: 'secret.registered',
      resource: secretRef,
      outcome: 'SUCCESS',
      details: { label, kind, maskedHint: hint, allowedAgents, allowedCapabilities },
      timestamp: ts,
    });

    return {
      secretRef,
      principalDid,
      label,
      kind,
      maskedHint: hint,
      allowedAgents,
      allowedCapabilities,
      createdAt: ts,
    };
  });
}

export function listSecrets(db, { principalDid = null } = {}) {
  const rows = principalDid
    ? plainRows(
        db
          .prepare('SELECT * FROM secrets WHERE principal_did = ? ORDER BY created_at DESC')
          .all(principalDid),
      )
    : plainRows(db.prepare('SELECT * FROM secrets ORDER BY created_at DESC').all());

  return rows.map((r) => ({
    secretRef: r.secret_ref,
    principalDid: r.principal_did,
    label: r.label,
    kind: r.kind,
    maskedHint: r.masked_hint,
    allowedAgents: JSON.parse(r.allowed_agents_json),
    allowedCapabilities: JSON.parse(r.allowed_capabilities_json),
    createdAt: r.created_at,
  }));
}

/**
 * Resolves a secret ONLY inside an authorized backend connector (never sent back to the agent).
 */
export function resolveSecretForConnector(db, { secretRef, agentDid, capabilityId }) {
  const row = plainRow(db.prepare('SELECT * FROM secrets WHERE secret_ref = ?').get(secretRef));
  if (!row) {
    throw new HamingoError('SECRET_NOT_FOUND', 404, `Secret ref ${secretRef} not found`);
  }
  const allowedAgents = JSON.parse(row.allowed_agents_json);
  const allowedCaps = JSON.parse(row.allowed_capabilities_json);
  if (!allowedAgents.includes('*') && !allowedAgents.includes(agentDid)) {
    throw new HamingoError(
      'SECRET_AGENT_FORBIDDEN',
      403,
      `Agent ${agentDid} is not permitted to pass secret ${secretRef}`,
    );
  }
  if (!allowedCaps.includes('*') && !allowedCaps.includes(capabilityId)) {
    throw new HamingoError(
      'SECRET_CAPABILITY_FORBIDDEN',
      403,
      `Capability ${capabilityId} is not permitted to consume secret ${secretRef}`,
    );
  }

  const plaintext = decryptSecret(row.sealed_payload, getMasterKey(db));
  appendAudit(db, {
    actorDid: agentDid,
    principalDid: row.principal_did,
    action: 'secret.connector_resolved',
    resource: secretRef,
    outcome: 'SUCCESS',
    details: { capabilityId, maskedHint: row.masked_hint },
  });

  return {
    secretRef: row.secret_ref,
    label: row.label,
    maskedHint: row.masked_hint,
    plaintext,
  };
}

export function formatMemoryRow(row, { redactSecrets = true } = {}) {
  if (!row) return null;
  let value = JSON.parse(row.value_json);
  if (redactSecrets && row.sensitivity === 'secret') {
    value = {
      redacted: true,
      secretRef: value?.secretRef || null,
      label: value?.label || row.mkey,
      maskedHint: value?.maskedHint || '••••',
      note: 'Agents hold opaque secretRef handle only; raw credential stays sealed in AES-256-GCM vault.',
    };
  }
  return {
    memoryId: row.memory_id,
    principalDid: row.principal_did,
    agentDid: row.agent_did,
    namespace: row.namespace,
    kind: row.kind,
    key: row.mkey,
    value,
    summary: row.summary,
    tags: JSON.parse(row.tags_json || '[]'),
    sensitivity: row.sensitivity,
    confidence: row.confidence,
    sourceActionId: row.source_action_id,
    provenanceSig: row.provenance_sig,
    ttlSeconds: row.ttl_seconds,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

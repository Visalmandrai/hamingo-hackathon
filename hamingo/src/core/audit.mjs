import { randomId, sha256Hex } from './crypto.mjs';
import { plainRow, plainRows, runTransaction } from './db.mjs';

export const GENESIS_HASH = '0'.repeat(64);

export function appendAudit(
  db,
  { actorDid, principalDid = null, action, resource, outcome, details = {}, timestamp },
) {
  return runTransaction(db, () => {
    const ts = timestamp || new Date().toISOString();
    const eventId = randomId('evt');
    const last = plainRow(
      db.prepare('SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1').get(),
    );
    const prevHash = last ? last.entry_hash : GENESIS_HASH;
    const canonicalDetails = details || {};
    const entryHash = sha256Hex({
      eventId,
      timestamp: ts,
      actorDid,
      principalDid,
      action,
      resource,
      outcome,
      details: canonicalDetails,
      prevHash,
    });

    db.prepare(
      `INSERT INTO audit_log
       (event_id, timestamp, actor_did, principal_did, action, resource, outcome, details_json, prev_hash, entry_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      eventId,
      ts,
      actorDid,
      principalDid,
      action,
      resource,
      outcome,
      JSON.stringify(canonicalDetails),
      prevHash,
      entryHash,
    );

    return { eventId, timestamp: ts, prevHash, entryHash };
  });
}

export function verifyAuditChain(db) {
  const rows = plainRows(db.prepare('SELECT * FROM audit_log ORDER BY seq ASC').all());
  let expectedPrev = GENESIS_HASH;
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: 'prev_hash_mismatch',
        headHash: expectedPrev,
      };
    }
    let parsedDetails = {};
    try {
      parsedDetails = JSON.parse(row.details_json);
    } catch {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: 'corrupt_details_json',
        headHash: expectedPrev,
      };
    }
    const recomputed = sha256Hex({
      eventId: row.event_id,
      timestamp: row.timestamp,
      actorDid: row.actor_did,
      principalDid: row.principal_did,
      action: row.action,
      resource: row.resource,
      outcome: row.outcome,
      details: parsedDetails,
      prevHash: row.prev_hash,
    });
    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: 'entry_hash_mismatch',
        headHash: expectedPrev,
      };
    }
    expectedPrev = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    reason: null,
    headHash: expectedPrev,
  };
}

export function listAuditEvents(db, { limit = 60, action = null, actorDid = null } = {}) {
  const clauses = [];
  const params = [];
  if (action) {
    clauses.push('action = ?');
    params.push(action);
  }
  if (actorDid) {
    clauses.push('actor_did = ?');
    params.push(actorDid);
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const safeLimit = Math.max(1, Math.min(500, Number(limit) || 60));
  params.push(safeLimit);

  const rows = plainRows(
    db
      .prepare(`SELECT * FROM audit_log ${where} ORDER BY seq DESC LIMIT ?`)
      .all(...params),
  );
  return rows.map((r) => ({
    ...r,
    details: JSON.parse(r.details_json),
  }));
}

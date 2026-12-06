import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function plainRow(row) {
  return row ? { ...row } : null;
}

export function plainRows(rows) {
  return Array.isArray(rows) ? rows.map((r) => ({ ...r })) : [];
}

const ACTIVE_TRANSACTIONS = new WeakSet();

/**
 * Execute `fn` inside a SQLite BEGIN IMMEDIATE transaction, guaranteeing atomic isolation
 * for double-entry wallet holds, settlements, and audit hash chaining.
 * Supports safe reentrancy when nested inside an outer transaction.
 */
export function runTransaction(db, fn) {
  if (ACTIVE_TRANSACTIONS.has(db)) {
    return fn();
  }
  ACTIVE_TRANSACTIONS.add(db);
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback error if transaction already closed.
    }
    throw err;
  } finally {
    ACTIVE_TRANSACTIONS.delete(db);
  }
}

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS system_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identities (
  did TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('human', 'agent', 'service', 'platform')),
  display_name TEXT NOT NULL,
  owner_did TEXT,
  public_key TEXT NOT NULL,
  private_key TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mandates (
  jti TEXT PRIMARY KEY,
  issuer_did TEXT NOT NULL,
  subject_did TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  constraints_json TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  token TEXT NOT NULL,
  signature TEXT NOT NULL,
  revoked_at TEXT,
  revoke_reason TEXT
);

CREATE TABLE IF NOT EXISTS used_nonces (
  nonce_key TEXT PRIMARY KEY,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_records (
  id_key TEXT PRIMARY KEY,
  agent_did TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wallets (
  owner_did TEXT PRIMARY KEY,
  currency TEXT NOT NULL DEFAULT 'USD',
  available_cents INTEGER NOT NULL DEFAULT 0 CHECK (available_cents >= 0),
  held_cents INTEGER NOT NULL DEFAULT 0 CHECK (held_cents >= 0),
  spent_cents INTEGER NOT NULL DEFAULT 0 CHECK (spent_cents >= 0),
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS spend_envelopes (
  mandate_jti TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  spent_today_cents INTEGER NOT NULL DEFAULT 0 CHECK (spent_today_cents >= 0),
  held_cents INTEGER NOT NULL DEFAULT 0 CHECK (held_cents >= 0),
  total_spent_cents INTEGER NOT NULL DEFAULT 0 CHECK (total_spent_cents >= 0),
  day_bucket TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_intents (
  intent_id TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  mandate_jti TEXT NOT NULL,
  merchant_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  purpose TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('HELD', 'SETTLED', 'REFUNDED')),
  challenge_id TEXT,
  idempotency_key TEXT,
  receipt_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  entry_id TEXT UNIQUE NOT NULL,
  intent_id TEXT,
  owner_did TEXT NOT NULL,
  entry_type TEXT NOT NULL CHECK (entry_type IN ('TOPUP', 'HOLD', 'SETTLE', 'REFUND', 'MERCHANT_CREDIT')),
  amount_cents INTEGER NOT NULL,
  balance_after_available INTEGER NOT NULL,
  balance_after_held INTEGER NOT NULL,
  description TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts (
  receipt_id TEXT PRIMARY KEY,
  intent_id TEXT NOT NULL,
  order_id TEXT,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  mandate_jti TEXT NOT NULL,
  merchant_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  currency TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  agent_signature TEXT,
  platform_signature TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  mandate_jti TEXT NOT NULL,
  capability_id TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  amount_cents INTEGER NOT NULL DEFAULT 0,
  merchant_id TEXT,
  reason TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED')),
  decision_signature TEXT,
  decided_by TEXT,
  decided_at TEXT,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS catalog_items (
  sku TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  price_cents INTEGER NOT NULL CHECK (price_cents > 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  stock INTEGER NOT NULL DEFAULT 100,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  order_id TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  mandate_jti TEXT NOT NULL,
  sku TEXT NOT NULL,
  merchant_id TEXT NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  total_cents INTEGER NOT NULL,
  payment_intent_id TEXT,
  receipt_id TEXT,
  status TEXT NOT NULL,
  source_interface TEXT NOT NULL DEFAULT 'agent-gateway',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memories (
  memory_id TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  namespace TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('preference', 'episodic', 'semantic', 'working', 'secret_ref')),
  mkey TEXT NOT NULL,
  value_json TEXT NOT NULL,
  summary TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  sensitivity TEXT NOT NULL DEFAULT 'internal' CHECK (sensitivity IN ('public', 'internal', 'restricted', 'secret')),
  confidence REAL NOT NULL DEFAULT 1.0,
  source_action_id TEXT,
  provenance_sig TEXT NOT NULL,
  ttl_seconds INTEGER,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  memory_id UNINDEXED,
  namespace,
  mkey,
  summary,
  tags_text,
  content_text
);

CREATE TABLE IF NOT EXISTS secrets (
  secret_ref TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  label TEXT NOT NULL,
  kind TEXT NOT NULL,
  masked_hint TEXT NOT NULL,
  allowed_agents_json TEXT NOT NULL DEFAULT '["*"]',
  allowed_capabilities_json TEXT NOT NULL DEFAULT '["*"]',
  sealed_payload TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signed_commitments (
  commitment_id TEXT PRIMARY KEY,
  principal_did TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  mandate_jti TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  agent_signature TEXT NOT NULL,
  platform_signature TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT UNIQUE NOT NULL,
  timestamp TEXT NOT NULL,
  actor_did TEXT NOT NULL,
  principal_did TEXT,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  outcome TEXT NOT NULL,
  details_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
`;

export function initSchema(db) {
  db.exec(SCHEMA_SQL);
}

export function openDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA foreign_keys = ON;');
  initSchema(db);
  return db;
}

const CLONABLE_TABLES = [
  'system_config',
  'identities',
  'mandates',
  'wallets',
  'spend_envelopes',
  'payment_intents',
  'ledger_entries',
  'receipts',
  'approvals',
  'catalog_items',
  'orders',
  'memories',
  'memories_fts',
  'secrets',
  'signed_commitments',
  'audit_log',
];

/**
 * Clones current production database state into an isolated in-memory SQLite instance
 * so agents can execute dry-runs, simulate chaos, and compute exact state diffs safely.
 */
export function cloneDatabaseToMemory(sourceDb) {
  const clone = new DatabaseSync(':memory:');
  initSchema(clone);

  runTransaction(clone, () => {
    for (const table of CLONABLE_TABLES) {
      const rows = plainRows(sourceDb.prepare(`SELECT * FROM ${table}`).all());
      if (rows.length === 0) continue;
      const cols = Object.keys(rows[0]);
      const placeholders = cols.map(() => '?').join(', ');
      const stmt = clone.prepare(`INSERT INTO ${table} (${cols.join(', ')}) VALUES (${placeholders})`);
      for (const row of rows) {
        stmt.run(...cols.map((c) => row[c]));
      }
    }
  });

  return clone;
}

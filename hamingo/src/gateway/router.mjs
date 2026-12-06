import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '../core/crypto.mjs';
import { plainRow, runTransaction } from '../core/db.mjs';
import {
  createIdentity,
  getIdentity,
  HamingoError,
  issueMandate,
  listIdentities,
  listMandates,
  revokeMandate,
  setIdentityStatus,
  verifyAgentHttpRequest,
} from '../core/identity.mjs';
import { decideApproval, hasRequiredScopes, listApprovals } from '../core/policy.mjs';
import {
  createPaymentIntentHold,
  getWallet,
  listPaymentsOverview,
  refundPaymentIntent,
  signCommitment,
  topupWallet,
} from '../core/payments.mjs';
import {
  deleteMemory,
  listSecrets,
  putMemory,
  queryMemories,
  registerSecret,
} from '../core/memory.mjs';
import { listAuditEvents, verifyAuditChain } from '../core/audit.mjs';
import { executeIsolatedScript } from '../core/sandbox.mjs';
import { buildAgentManifest, invokeCapability } from './catalog.mjs';
import { createInProcessFetch } from './inprocess-fetch.mjs';
import { HamingoClient } from '../../sdk/js/hamingo-client.mjs';
import { runAutonomousMission } from '../demo/autonomous-agent.mjs';
import { runHackathonTestSuite } from '../testing/suite.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(__dirname, '../ui');

async function readBodyText(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(payload);
}

function sendStatic(res, filePath, contentType) {
  const content = fs.readFileSync(filePath);
  res.writeHead(200, {
    'content-type': contentType,
    'cache-control': 'no-store',
  });
  res.end(content);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function createRequestHandler(runtime) {
  const selfFetch = (url, init) =>
    createInProcessFetch(handleRequest, `http://127.0.0.1:${runtime.boundPort || runtime.config.port}`)(
      url,
      init,
    );

  async function handleRequest(req, res) {
    const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = url.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // --- Static UI & Discovery ---
      if (method === 'GET' && pathname === '/') {
        return sendStatic(res, path.join(UI_DIR, 'index.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return sendStatic(res, path.join(UI_DIR, 'styles.css'), 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return sendStatic(res, path.join(UI_DIR, 'app.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/.well-known/agent.json') {
        const origin = `${url.protocol}//${url.host}`;
        return sendJson(res, 200, buildAgentManifest(origin));
      }
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'hamingo-agent-rails',
          version: '1.0.0',
          auditChain: verifyAuditChain(runtime.db),
        });
      }

      // --- Legacy Human-Only Web Simulator ---
      if (method === 'GET' && pathname === '/human-web') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(runtime.legacyWeb.renderHtml());
      }
      if (method === 'POST' && pathname === '/api/legacy/mode') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        return sendJson(res, 200, runtime.legacyWeb.setMode(body));
      }
      if (method === 'POST' && pathname === '/api/legacy/benchmark') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const sku = body.sku || 'SKU-HANDBOOK';
        const legacyResult = runtime.legacyWeb.simulateLegacyDomBot(sku);

        // Run real signed agent-native flow inside an ephemeral sandbox so benchmark never pollutes prod
        const sbx = runtime.sandboxManager.createSandbox({ name: 'benchmark-run' });
        const started = performance.now();
        let agentResult;
        try {
          const human = getIdentity(runtime.db, 'did:hamingo:human:alex', { includePrivateKey: true });
          const agent = getIdentity(runtime.db, 'did:hamingo:agent:procure-bot', {
            includePrivateKey: true,
          });
          const mandates = listMandates(runtime.db, { subjectDid: agent.did }).filter(
            (m) => !m.revokedAt,
          );
          const client = new HamingoClient({
            baseUrl: `http://127.0.0.1:${runtime.boundPort || runtime.config.port}`,
            agentDid: agent.did,
            agentPrivateKey: agent.privateKey,
            delegationToken: mandates[0].token,
            sandboxId: sbx.sandboxId,
            fetchImpl: selfFetch,
          });
          const searchRes = await client.invoke('catalog.search', { query: sku });
          const orderRes = await client.invoke('order.create', {
            sku,
            quantity: 1,
            autoPay: true,
          });
          agentResult = {
            ok: Boolean(orderRes.body?.ok),
            mode: 'hamingo-agent-gateway',
            uiVersion: runtime.legacyWeb.uiVersion,
            captchaEnabled: runtime.legacyWeb.captchaEnabled,
            durationMs: Number((performance.now() - started).toFixed(2)),
            steps: [
              {
                step: 'discover_and_search',
                ok: searchRes.status === 200,
                detail: `Typed manifest + JSON Schema search matched ${searchRes.body.items?.length || 0} SKU(s)`,
              },
              {
                step: 'signed_delegated_checkout',
                ok: orderRes.status === 200,
                detail: `Ed25519 signed request + 2-phase escrow settled order ${orderRes.body.order?.orderId} (Receipt ${orderRes.body.receipt?.receiptId})`,
              },
            ],
            orderId: orderRes.body.order?.orderId,
            receiptId: orderRes.body.receipt?.receiptId,
          };
        } finally {
          runtime.sandboxManager.deleteSandbox(sbx.sandboxId);
        }

        return sendJson(res, 200, {
          ok: true,
          sku,
          legacyState: runtime.legacyWeb.getState(),
          legacyResult,
          agentResult,
        });
      }

      // --- Control Plane Overview ---
      if (method === 'GET' && pathname === '/api/overview') {
        return sendJson(res, 200, runtime.getOverview());
      }

      // --- Autonomous Agent Mission & Hackathon Test Suite Runners ---
      if (method === 'POST' && pathname === '/api/demo/mission') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const baseUrl = `http://127.0.0.1:${runtime.boundPort || runtime.config.port}`;
        const report = await runAutonomousMission({
          runtime,
          baseUrl,
          useSandbox: Boolean(body.useSandbox),
          fetchImpl: selfFetch,
        });
        return sendJson(res, 200, report);
      }
      if (method === 'POST' && pathname === '/api/testing/run') {
        const report = await runHackathonTestSuite();
        return sendJson(res, 200, report);
      }
      if (method === 'POST' && pathname === '/api/agent-probe') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const targetAgentDid = body.agentDid || 'did:hamingo:agent:procure-bot';
        const agent = getIdentity(runtime.db, targetAgentDid, { includePrivateKey: true });
        if (!agent) {
          throw new HamingoError('AGENT_NOT_FOUND', 404, `Agent ${targetAgentDid} not found`);
        }
        const mandates = listMandates(runtime.db, { subjectDid: targetAgentDid }).filter(
          (m) => !m.revokedAt,
        );
        const mandateToken = body.delegationToken || mandates[0]?.token;
        if (!mandateToken) {
          throw new HamingoError('NO_ACTIVE_MANDATE', 400, `No active mandate for ${targetAgentDid}`);
        }
        const baseUrl = `http://127.0.0.1:${runtime.boundPort || runtime.config.port}`;
        const client = new HamingoClient({
          baseUrl,
          agentDid: agent.did,
          agentPrivateKey: agent.privateKey,
          delegationToken: mandateToken,
          sandboxId: body.sandboxId || null,
          fetchImpl: selfFetch,
        });
        const result = await client.invoke(body.capabilityId || 'catalog.search', body.input || {}, {
          idempotencyKey: body.idempotencyKey || null,
          approvalId: body.approvalId || null,
        });
        return sendJson(res, 200, {
          ok: true,
          probeStatus: result.status,
          probeHeaders: result.headers,
          probeBody: result.body,
        });
      }
      if (method === 'POST' && pathname === '/api/memory-write-signed') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const targetAgentDid = body.agentDid || 'did:hamingo:agent:procure-bot';
        const agent = getIdentity(runtime.db, targetAgentDid, { includePrivateKey: true });
        if (!agent) {
          throw new HamingoError('AGENT_NOT_FOUND', 404, `Agent ${targetAgentDid} not found`);
        }
        const mandates = listMandates(runtime.db, { subjectDid: targetAgentDid }).filter(
          (m) => !m.revokedAt,
        );
        if (!mandates[0]) {
          throw new HamingoError('NO_ACTIVE_MANDATE', 400, `No active mandate for ${targetAgentDid}`);
        }
        const baseUrl = `http://127.0.0.1:${runtime.boundPort || runtime.config.port}`;
        const client = new HamingoClient({
          baseUrl,
          agentDid: agent.did,
          agentPrivateKey: agent.privateKey,
          delegationToken: mandates[0].token,
          fetchImpl: selfFetch,
        });
        const result = await client.putMemory(body);
        return sendJson(res, result.status, result.body);
      }

      // --- Identities & Mandates ---
      if (method === 'GET' && pathname === '/v1/identities') {
        const kind = url.searchParams.get('kind');
        return sendJson(res, 200, { identities: listIdentities(runtime.db, { kind }) });
      }
      if (method === 'POST' && pathname === '/v1/identities') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const created = createIdentity(runtime.db, body);
        return sendJson(res, 201, { identity: created });
      }
      const statusMatch = pathname.match(/^\/v1\/identities\/([^/]+)\/status$/);
      if (method === 'POST' && statusMatch) {
        const did = decodeURIComponent(statusMatch[1]);
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const updated = setIdentityStatus(runtime.db, did, body.status, body.actorDid);
        return sendJson(res, 200, { identity: updated });
      }

      if (method === 'GET' && pathname === '/v1/mandates') {
        return sendJson(res, 200, {
          mandates: listMandates(runtime.db, {
            subjectDid: url.searchParams.get('subjectDid'),
            issuerDid: url.searchParams.get('issuerDid'),
          }),
        });
      }
      if (method === 'POST' && pathname === '/v1/mandates') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const mandate = issueMandate(runtime.db, body);
        return sendJson(res, 201, { mandate });
      }
      const revokeMatch = pathname.match(/^\/v1\/mandates\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeMatch) {
        const jti = decodeURIComponent(revokeMatch[1]);
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const revoked = revokeMandate(runtime.db, jti, body.reason, body.actorDid);
        return sendJson(res, 200, { revoked });
      }

      // --- Wallets & Approvals & Secrets (Control Plane) ---
      if (method === 'POST' && pathname === '/v1/wallets/topup') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const wallet = topupWallet(runtime.db, body);
        return sendJson(res, 200, { wallet });
      }
      const walletMatch = pathname.match(/^\/v1\/wallets\/([^/]+)$/);
      if (method === 'GET' && walletMatch) {
        const ownerDid = decodeURIComponent(walletMatch[1]);
        const wallet = getWallet(runtime.db, ownerDid);
        if (!wallet) throw new HamingoError('WALLET_NOT_FOUND', 404, `Wallet ${ownerDid} not found`);
        return sendJson(res, 200, { wallet });
      }

      if (method === 'GET' && pathname === '/v1/approvals') {
        return sendJson(res, 200, {
          approvals: listApprovals(runtime.db, { status: url.searchParams.get('status') }),
        });
      }
      const decideMatch = pathname.match(/^\/v1\/approvals\/([^/]+)\/decide$/);
      if (method === 'POST' && decideMatch) {
        const approvalId = decodeURIComponent(decideMatch[1]);
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const approval = decideApproval(runtime.db, {
          approvalId,
          decision: body.decision,
          actorDid: body.actorDid,
        });
        return sendJson(res, 200, { approval });
      }

      if (method === 'GET' && pathname === '/v1/secrets') {
        return sendJson(res, 200, { secrets: listSecrets(runtime.db) });
      }
      if (method === 'POST' && pathname === '/v1/secrets') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const secret = registerSecret(runtime.db, body);
        return sendJson(res, 201, { secret });
      }

      if (method === 'GET' && pathname === '/v1/memory') {
        return sendJson(res, 200, {
          memories: queryMemories(runtime.db, {
            namespace: url.searchParams.get('namespace'),
            kind: url.searchParams.get('kind'),
            query: url.searchParams.get('q') || '',
            limit: Number(url.searchParams.get('limit') || 50),
          }),
        });
      }

      if (method === 'GET' && pathname === '/v1/payments/overview') {
        return sendJson(res, 200, listPaymentsOverview(runtime.db));
      }

      if (method === 'GET' && pathname === '/v1/audit') {
        return sendJson(res, 200, {
          events: listAuditEvents(runtime.db, { limit: Number(url.searchParams.get('limit') || 60) }),
          chain: verifyAuditChain(runtime.db),
        });
      }
      if (method === 'GET' && pathname === '/v1/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(runtime.db));
      }

      // --- Sandbox Management & VM Execution ---
      if (method === 'GET' && pathname === '/v1/sandboxes') {
        return sendJson(res, 200, { sandboxes: runtime.sandboxManager.listSandboxes() });
      }
      if (method === 'POST' && pathname === '/v1/sandboxes') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const sandbox = runtime.sandboxManager.createSandbox(body);
        return sendJson(res, 201, { sandbox });
      }
      const sbxMatch = pathname.match(/^\/v1\/sandboxes\/([^/]+)$/);
      if (sbxMatch && method === 'PATCH') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        return sendJson(res, 200, {
          sandbox: runtime.sandboxManager.updateSandboxConfig(
            decodeURIComponent(sbxMatch[1]),
            body,
          ),
        });
      }
      if (sbxMatch && method === 'DELETE') {
        return sendJson(
          res,
          200,
          runtime.sandboxManager.deleteSandbox(decodeURIComponent(sbxMatch[1])),
        );
      }
      const sbxDiffMatch = pathname.match(/^\/v1\/sandboxes\/([^/]+)\/diff$/);
      if (sbxDiffMatch && method === 'GET') {
        return sendJson(
          res,
          200,
          runtime.sandboxManager.computeDiff(decodeURIComponent(sbxDiffMatch[1])),
        );
      }
      const sbxExecMatch = pathname.match(/^\/v1\/sandboxes\/([^/]+)\/exec$/);
      if (sbxExecMatch && method === 'POST') {
        const sbxId = decodeURIComponent(sbxExecMatch[1]);
        runtime.sandboxManager.getSandbox(sbxId);
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const execResult = executeIsolatedScript(body);
        return sendJson(res, 200, { sandboxId: sbxId, ...execResult });
      }
      if (method === 'POST' && pathname === '/v1/sandboxes/vm/exec') {
        const body = JSON.parse((await readBodyText(req)) || '{}');
        const execResult = executeIsolatedScript(body);
        return sendJson(res, 200, execResult);
      }

      // --- Agent-Authenticated Protocol Endpoints ---
      const isAgentRoute =
        pathname.startsWith('/v1/capabilities/') ||
        pathname === '/v1/payments/intents' ||
        /^\/v1\/payments\/intents\/[^/]+\/refund$/.test(pathname) ||
        pathname === '/v1/sign' ||
        pathname === '/v1/memory/put' ||
        pathname === '/v1/memory/query' ||
        /^\/v1\/memory\/[^/]+$/.test(pathname);

      if (isAgentRoute) {
        const bodyText = await readBodyText(req);
        const sandboxId = req.headers['x-agent-sandbox']
          ? String(req.headers['x-agent-sandbox'])
          : null;
        let sandboxEntry = null;
        let targetDb = runtime.db;
        let nowMs = Date.now();

        if (sandboxId) {
          sandboxEntry = runtime.sandboxManager.getSandbox(sandboxId);
          targetDb = sandboxEntry.db;
          nowMs = Date.now() + sandboxEntry.clockOffsetMs;

          if (sandboxEntry.chaos.latencyMs > 0) {
            await sleep(Math.min(2000, sandboxEntry.chaos.latencyMs));
          }
          if (sandboxEntry.chaos.force503) {
            sandboxEntry.invocations.push({
              timestamp: new Date(nowMs).toISOString(),
              method,
              path: pathname,
              status: 503,
              chaos: 'force503',
            });
            return sendJson(res, 503, {
              ok: false,
              code: 'CHAOS_INJECTED_503',
              message: 'Sandbox fault injection triggered simulated 503 Service Unavailable',
              retryable: true,
              sandboxId,
            });
          }
          if (sandboxEntry.chaos.failRate > 0) {
            sandboxEntry.chaos.seededCounter += 1;
            const hit =
              sandboxEntry.chaos.failRate >= 1 ||
              (sandboxEntry.chaos.failRate >= 0.5
                ? sandboxEntry.chaos.seededCounter % 2 === 1
                : Math.random() < sandboxEntry.chaos.failRate);
            if (hit) {
              sandboxEntry.invocations.push({
                timestamp: new Date(nowMs).toISOString(),
                method,
                path: pathname,
                status: 503,
                chaos: `failRate=${sandboxEntry.chaos.failRate}`,
              });
              return sendJson(res, 503, {
                ok: false,
                code: 'CHAOS_TRANSIENT_FAILURE',
                message: 'Sandbox probabilistic fault injection triggered transient 503',
                retryable: true,
                sandboxId,
              });
            }
          }
          if (sandboxEntry.chaos.force402 && pathname.includes('/invoke')) {
            sandboxEntry.invocations.push({
              timestamp: new Date(nowMs).toISOString(),
              method,
              path: pathname,
              status: 402,
              chaos: 'force402',
            });
            return sendJson(res, 402, {
              ok: false,
              code: 'CHAOS_PAYMENT_REQUIRED',
              message: 'Sandbox fault injection simulated an unpaid HTTP 402 challenge',
              sandboxId,
            });
          }
        }

        const auth = verifyAgentHttpRequest(targetDb, {
          method,
          path: pathname + url.search,
          headers: req.headers,
          bodyText,
          nowMs: Date.now(),
          mandateNowMs: nowMs,
          replayWindowSeconds: runtime.config.replayWindowSeconds,
        });

        const idempotencyKey = req.headers['idempotency-key']
          ? String(req.headers['idempotency-key'])
          : null;
        const approvalId = req.headers['x-approval-id']
          ? String(req.headers['x-approval-id'])
          : null;
        const nowIso = new Date(nowMs).toISOString();

        const reqHash = sha256Hex(bodyText || '');
        const idemRecordKey = idempotencyKey
          ? `${auth.agent.did}:${method}:${pathname}:${idempotencyKey}`
          : null;

        if (idemRecordKey && method !== 'GET') {
          const cached = plainRow(
            targetDb
              .prepare('SELECT * FROM idempotency_records WHERE id_key = ?')
              .get(idemRecordKey),
          );
          if (cached) {
            if (cached.request_hash !== reqHash) {
              return sendJson(res, 409, {
                ok: false,
                code: 'IDEMPOTENCY_CONFLICT',
                message: 'Idempotency-Key reused with a different request payload',
              });
            }
            if (cached.status_code !== 202 && cached.status_code < 500) {
              return sendJson(res, cached.status_code, JSON.parse(cached.response_json), {
                'x-idempotent-replay': 'true',
              });
            }
          }
        }

        const body = bodyText ? JSON.parse(bodyText) : {};
        let outStatus = 200;
        let outBody = {};

        const capMatch = pathname.match(/^\/v1\/capabilities\/([^/]+)\/invoke$/);
        if (method === 'POST' && capMatch) {
          const capabilityId = decodeURIComponent(capMatch[1]);
          const result = invokeCapability(targetDb, {
            auth,
            capabilityId,
            input: body,
            idempotencyKey,
            approvalId,
            isSandbox: Boolean(sandboxEntry),
            nowIso,
          });
          outStatus = result.status;
          outBody = result.body;
        } else if (method === 'POST' && pathname === '/v1/payments/intents') {
          if (!hasRequiredScopes(auth.mandate.scopes, ['payment:hold'])) {
            throw new HamingoError('INSUFFICIENT_SCOPE', 403, 'Mandate lacks payment:hold scope');
          }
          const intent = createPaymentIntentHold(targetDb, {
            auth,
            amountCents: body.amountCents,
            merchantId: body.merchantId,
            purpose: body.purpose || 'Agent payment intent',
            challengeId: body.challengeId || null,
            idempotencyKey,
            nowIso,
          });
          outStatus = 201;
          outBody = { ok: true, sandbox: Boolean(sandboxEntry), paymentIntent: intent };
        } else if (method === 'POST' && /^\/v1\/payments\/intents\/([^/]+)\/refund$/.test(pathname)) {
          if (!hasRequiredScopes(auth.mandate.scopes, ['payment:hold'])) {
            throw new HamingoError('INSUFFICIENT_SCOPE', 403, 'Mandate lacks payment:hold scope');
          }
          const intentId = decodeURIComponent(pathname.split('/')[4]);
          const intent = refundPaymentIntent(targetDb, {
            intentId,
            reason: body.reason || 'Refunded by agent',
            nowIso,
          });
          outStatus = 200;
          outBody = { ok: true, sandbox: Boolean(sandboxEntry), paymentIntent: intent };
        } else if (method === 'POST' && pathname === '/v1/sign') {
          if (!hasRequiredScopes(auth.mandate.scopes, ['sign:commit'])) {
            throw new HamingoError('INSUFFICIENT_SCOPE', 403, 'Mandate lacks sign:commit scope');
          }
          const commitment = signCommitment(targetDb, {
            auth,
            kind: body.kind || 'agent.commitment',
            payload: body.payload || {},
            nowIso,
          });
          outStatus = 200;
          outBody = { ok: true, sandbox: Boolean(sandboxEntry), commitment };
        } else if (method === 'POST' && pathname === '/v1/memory/put') {
          if (!hasRequiredScopes(auth.mandate.scopes, ['memory:write'])) {
            throw new HamingoError('INSUFFICIENT_SCOPE', 403, 'Mandate lacks memory:write scope');
          }
          const memory = putMemory(targetDb, {
            principalDid: auth.principal.did,
            agentDid: auth.agent.did,
            namespace: body.namespace || 'default',
            kind: body.kind || 'semantic',
            key: body.key,
            value: body.value,
            summary: body.summary,
            tags: body.tags || [],
            sensitivity: body.sensitivity || 'internal',
            confidence: body.confidence ?? 1.0,
            sourceActionId: body.sourceActionId || null,
            ttlSeconds: body.ttlSeconds ?? null,
            nowMs,
          });
          outStatus = 200;
          outBody = { ok: true, sandbox: Boolean(sandboxEntry), memory };
        } else if (method === 'POST' && pathname === '/v1/memory/query') {
          if (!hasRequiredScopes(auth.mandate.scopes, ['memory:read'])) {
            throw new HamingoError('INSUFFICIENT_SCOPE', 403, 'Mandate lacks memory:read scope');
          }
          const memories = queryMemories(targetDb, {
            principalDid: auth.principal.did,
            agentDid: body.agentDid || auth.agent.did,
            namespace: body.namespace || null,
            kind: body.kind || null,
            query: body.query || '',
            tag: body.tag || null,
            includeExpired: Boolean(body.includeExpired),
            nowMs,
            limit: body.limit || 30,
          });
          outStatus = 200;
          outBody = { ok: true, sandbox: Boolean(sandboxEntry), memories };
        } else if (method === 'DELETE' && /^\/v1\/memory\/([^/]+)$/.test(pathname)) {
          if (!hasRequiredScopes(auth.mandate.scopes, ['memory:write'])) {
            throw new HamingoError('INSUFFICIENT_SCOPE', 403, 'Mandate lacks memory:write scope');
          }
          const memoryId = decodeURIComponent(pathname.split('/')[3]);
          const deleted = deleteMemory(targetDb, memoryId, auth.agent.did);
          outStatus = 200;
          outBody = { ok: true, sandbox: Boolean(sandboxEntry), ...deleted };
        } else {
          throw new HamingoError('NOT_FOUND', 404, `Endpoint not found: ${method} ${pathname}`);
        }

        if (idemRecordKey && method !== 'GET' && outStatus !== 202 && outStatus < 500) {
          runTransaction(targetDb, () => {
            targetDb
              .prepare(
                `INSERT OR REPLACE INTO idempotency_records
                 (id_key, agent_did, endpoint, request_hash, status_code, response_json, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)`,
              )
              .run(
                idemRecordKey,
                auth.agent.did,
                pathname,
                reqHash,
                outStatus,
                JSON.stringify(outBody),
                nowIso,
              );
          });
        }

        if (sandboxEntry) {
          sandboxEntry.invocations.push({
            timestamp: nowIso,
            method,
            path: pathname,
            status: outStatus,
            chaos: null,
          });
        }

        return sendJson(res, outStatus, outBody);
      }

      return sendJson(res, 404, {
        ok: false,
        code: 'NOT_FOUND',
        message: `No route matched ${method} ${pathname}`,
      });
    } catch (err) {
      if (err instanceof HamingoError) {
        return sendJson(res, err.status, {
          ok: false,
          code: err.code,
          message: err.message,
          details: err.details,
        });
      }
      if (err instanceof SyntaxError) {
        return sendJson(res, 400, {
          ok: false,
          code: 'INVALID_JSON',
          message: 'Request body must be valid JSON',
        });
      }
      return sendJson(res, 500, {
        ok: false,
        code: 'INTERNAL_ERROR',
        message: err?.message || String(err),
      });
    }
  }

  return handleRequest;
}

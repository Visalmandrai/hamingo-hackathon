import readline from 'node:readline';
import { DEFAULT_CONFIG } from '../config.mjs';
import { verifyAuditChain } from '../core/audit.mjs';
import { getIdentity, listMandates } from '../core/identity.mjs';
import { putMemory, queryMemories } from '../core/memory.mjs';
import { getWallet } from '../core/payments.mjs';
import { DEMO_DIDS, HamingoRuntime } from '../core/runtime.mjs';
import { executeIsolatedScript } from '../core/sandbox.mjs';
import { buildAgentManifest, invokeCapability } from '../gateway/catalog.mjs';

/**
 * Model Context Protocol (MCP) stdio JSON-RPC 2.0 Server for Hamingo Agent Rails.
 * Allows any MCP-capable agent runtime to call Hamingo tools with cryptographic delegation.
 */
export function createMcpDispatcher(runtime) {
  const agent = getIdentity(runtime.db, DEMO_DIDS.agent, { includePrivateKey: true });
  const defaultMandate = listMandates(runtime.db, { subjectDid: agent.did }).find((m) => !m.revokedAt);

  function buildAuthContext(mandateOverride) {
    const principal = getIdentity(runtime.db, DEMO_DIDS.human);
    const activeMandate = mandateOverride || defaultMandate;
    return {
      agent,
      principal,
      mandate: activeMandate.claims || activeMandate,
    };
  }

  const TOOLS = [
    {
      name: 'hamingo_discover_capabilities',
      description: 'Return the agent-native capability manifest and JSON schemas.',
      inputSchema: { type: 'object', properties: {} },
    },
    {
      name: 'hamingo_search_catalog',
      description: 'Search structured catalog items without HTML scraping.',
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string' },
          maxPriceCents: { type: 'integer' },
        },
      },
    },
    {
      name: 'hamingo_create_order',
      description: 'Create an order with delegated policy verification, atomic escrow hold/settlement, and signed receipt.',
      inputSchema: {
        type: 'object',
        required: ['sku'],
        properties: {
          sku: { type: 'string' },
          quantity: { type: 'integer' },
          autoPay: { type: 'boolean' },
          sandboxId: { type: 'string' },
        },
      },
    },
    {
      name: 'hamingo_memory_put',
      description: 'Persist a provenance-signed, scoped memory entry with optional TTL.',
      inputSchema: {
        type: 'object',
        required: ['key', 'value'],
        properties: {
          namespace: { type: 'string' },
          kind: { type: 'string' },
          key: { type: 'string' },
          value: { type: 'object' },
          summary: { type: 'string' },
          tags: { type: 'array', items: { type: 'string' } },
          ttlSeconds: { type: 'integer' },
        },
      },
    },
    {
      name: 'hamingo_memory_query',
      description: 'Query scoped agent memory using FTS5 search; secrets remain redacted as secretRef handles.',
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string' },
          namespace: { type: 'string' },
          kind: { type: 'string' },
        },
      },
    },
    {
      name: 'hamingo_sandbox_create',
      description: 'Clone current database state into an isolated in-memory dry-run sandbox.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string' },
          clockOffsetMs: { type: 'integer' },
        },
      },
    },
    {
      name: 'hamingo_sandbox_diff',
      description: 'Inspect wallet deltas, new orders, and memory changes inside a sandbox.',
      inputSchema: {
        type: 'object',
        required: ['sandboxId'],
        properties: { sandboxId: { type: 'string' } },
      },
    },
    {
      name: 'hamingo_sandbox_exec',
      description: 'Execute untrusted JavaScript transform logic inside a locked-down node:vm sandbox.',
      inputSchema: {
        type: 'object',
        required: ['code'],
        properties: {
          code: { type: 'string' },
          input: { type: 'object' },
          timeoutMs: { type: 'integer' },
        },
      },
    },
    {
      name: 'hamingo_audit_verify',
      description: 'Cryptographically verify the SHA-256 hash-chained audit ledger.',
      inputSchema: { type: 'object', properties: {} },
    },
  ];

  return async function dispatch(msg) {
    if (!msg || typeof msg !== 'object') return null;
    const { id, method, params = {} } = msg;

    // Notifications (no id) require no response
    if (id === undefined || id === null) {
      return null;
    }

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {}, resources: {} },
            serverInfo: { name: 'hamingo-mcp', version: '1.0.0' },
          },
        };
      }

      if (method === 'ping') {
        return { jsonrpc: '2.0', id, result: {} };
      }

      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }

      if (method === 'resources/list') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            resources: [
              { uri: 'hamingo://manifest', name: 'Agent Capability Manifest', mimeType: 'application/json' },
              { uri: 'hamingo://wallet', name: 'Principal Wallet Balance', mimeType: 'application/json' },
              { uri: 'hamingo://audit-chain', name: 'Audit Chain Verification', mimeType: 'application/json' },
            ],
          },
        };
      }

      if (method === 'resources/read') {
        let payload;
        if (params.uri === 'hamingo://manifest') {
          payload = buildAgentManifest();
        } else if (params.uri === 'hamingo://wallet') {
          payload = getWallet(runtime.db, DEMO_DIDS.human);
        } else if (params.uri === 'hamingo://audit-chain') {
          payload = verifyAuditChain(runtime.db);
        } else {
          throw new Error(`Unknown resource URI: ${params.uri}`);
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri: params.uri, mimeType: 'application/json', text: JSON.stringify(payload, null, 2) }],
          },
        };
      }

      if (method === 'tools/call') {
        const toolName = params.name;
        const args = params.arguments || {};
        const auth = buildAuthContext();
        let out;

        if (toolName === 'hamingo_discover_capabilities') {
          out = buildAgentManifest();
        } else if (toolName === 'hamingo_search_catalog') {
          out = invokeCapability(runtime.db, {
            auth,
            capabilityId: 'catalog.search',
            input: args,
          });
        } else if (toolName === 'hamingo_create_order') {
          const targetDb = args.sandboxId
            ? runtime.sandboxManager.getSandbox(args.sandboxId).db
            : runtime.db;
          out = invokeCapability(targetDb, {
            auth,
            capabilityId: 'order.create',
            input: { sku: args.sku, quantity: args.quantity || 1, autoPay: args.autoPay ?? true },
            isSandbox: Boolean(args.sandboxId),
          });
        } else if (toolName === 'hamingo_memory_put') {
          out = putMemory(runtime.db, {
            principalDid: DEMO_DIDS.human,
            agentDid: DEMO_DIDS.agent,
            namespace: args.namespace || 'default',
            kind: args.kind || 'semantic',
            key: args.key,
            value: args.value,
            summary: args.summary,
            tags: args.tags || [],
            ttlSeconds: args.ttlSeconds ?? null,
          });
        } else if (toolName === 'hamingo_memory_query') {
          out = queryMemories(runtime.db, {
            principalDid: DEMO_DIDS.human,
            agentDid: DEMO_DIDS.agent,
            query: args.query || '',
            namespace: args.namespace || null,
            kind: args.kind || null,
          });
        } else if (toolName === 'hamingo_sandbox_create') {
          out = runtime.sandboxManager.createSandbox(args);
        } else if (toolName === 'hamingo_sandbox_diff') {
          out = runtime.sandboxManager.computeDiff(args.sandboxId);
        } else if (toolName === 'hamingo_sandbox_exec') {
          out = executeIsolatedScript(args);
        } else if (toolName === 'hamingo_audit_verify') {
          out = verifyAuditChain(runtime.db);
        } else {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32601, message: `Unknown tool: ${toolName}` },
          };
        }

        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
          },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startMcpStdioServer({ dbPath = DEFAULT_CONFIG.dbPath } = {}) {
  const runtime = new HamingoRuntime({ dbPath });
  const dispatch = createMcpDispatcher(runtime);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const response = await dispatch(msg);
      if (response) {
        process.stdout.write(JSON.stringify(response) + '\n');
      }
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Parse error: ${err?.message || String(err)}` },
        }) + '\n',
      );
    }
  });

  rl.on('close', () => {
    runtime.close();
  });

  return { runtime, rl };
}

const isMain =
  process.argv[1] &&
  process.argv[1].toLowerCase().endsWith('server.mjs') &&
  process.argv[1].toLowerCase().includes('mcp');

if (isMain) {
  startMcpStdioServer();
}

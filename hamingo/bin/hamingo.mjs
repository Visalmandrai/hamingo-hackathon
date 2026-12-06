#!/usr/bin/env node
import { DEFAULT_CONFIG } from '../src/config.mjs';
import { verifyAuditChain } from '../src/core/audit.mjs';
import { HamingoRuntime } from '../src/core/runtime.mjs';
import { runAutonomousMission } from '../src/demo/autonomous-agent.mjs';
import { createServer } from '../src/server.mjs';
import { runHackathonTestSuite } from '../src/testing/suite.mjs';

const cmd = process.argv[2] || 'help';

if (cmd === 'serve') {
  const { baseUrl, runtime, server } = await createServer();
  console.log(`Hamingo Agent Rails listening on ${baseUrl}`);
  console.log(`Control Plane: ${baseUrl}/`);
  console.log(`Agent Manifest: ${baseUrl}/.well-known/agent.json`);
  const stop = () => {
    server.close(() => {
      runtime.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
} else if (cmd === 'mcp') {
  const { startMcpStdioServer } = await import('../src/mcp/server.mjs');
  startMcpStdioServer();
} else if (cmd === 'demo') {
  const useSandbox = process.argv.includes('--sandbox');
  const runtime = new HamingoRuntime({ dbPath: ':memory:' });
  try {
    const report = await runAutonomousMission({ runtime, useSandbox });
    console.log(`\nHamingo Autonomous Agent Mission (${useSandbox ? 'SANDBOX' : 'LIVE'}) — ${report.durationMs}ms\n`);
    for (const step of report.trace) {
      console.log(`  [${step.ok ? 'PASS' : 'FAIL'}] #${step.step} (${step.pillar}) ${step.title}`);
      console.log(`         ${step.detail}`);
    }
    console.log('');
    if (!report.ok) process.exitCode = 1;
  } finally {
    runtime.close();
  }
} else if (cmd === 'test') {
  const report = await runHackathonTestSuite();
  console.log(`\nHamingo Agent-Native Verification Suite (${report.passed}/${report.total} passed in ${report.durationMs}ms)\n`);
  for (const s of report.scenarios) {
    console.log(`  [${s.passed ? 'PASS' : 'FAIL'}] ${s.id} [${s.pillar}] ${s.title} (${s.durationMs}ms)`);
    console.log(`         ${s.detail}`);
  }
  console.log('');
  if (!report.ok) process.exitCode = 1;
} else if (cmd === 'verify-audit') {
  const runtime = new HamingoRuntime({ dbPath: DEFAULT_CONFIG.dbPath });
  try {
    const chain = verifyAuditChain(runtime.db);
    console.log(JSON.stringify(chain, null, 2));
    if (!chain.valid) process.exitCode = 1;
  } finally {
    runtime.close();
  }
} else {
  console.log(`Hamingo CLI — Agent Rails

Usage:
  node bin/hamingo.mjs serve         Start Control Plane UI & Agent Gateway (${DEFAULT_CONFIG.host}:${DEFAULT_CONFIG.port})
  node bin/hamingo.mjs mcp           Start MCP stdio JSON-RPC 2.0 server
  node bin/hamingo.mjs demo          Run 7-step autonomous agent mission (--sandbox for dry run)
  node bin/hamingo.mjs test          Run 8-scenario security, chaos & benchmark suite
  node bin/hamingo.mjs verify-audit  Verify SHA-256 hash-chained SQLite audit log
`);
}


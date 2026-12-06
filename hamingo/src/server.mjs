import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CONFIG } from './config.mjs';
import { HamingoRuntime } from './core/runtime.mjs';
import { createRequestHandler } from './gateway/router.mjs';

export async function createServer({
  runtime = null,
  host = DEFAULT_CONFIG.host,
  port = DEFAULT_CONFIG.port,
  dbPath = DEFAULT_CONFIG.dbPath,
} = {}) {
  const activeRuntime = runtime || new HamingoRuntime({ dbPath });
  const handler = createRequestHandler(activeRuntime);
  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
      }
      res.end(JSON.stringify({ ok: false, code: 'FATAL_ERROR', message: err?.message || String(err) }));
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const boundPort = typeof addr === 'object' && addr ? addr.port : port;
  activeRuntime.boundPort = boundPort;
  const baseUrl = `http://${host}:${boundPort}`;

  return { server, runtime: activeRuntime, port: boundPort, baseUrl };
}

const isMain =
  process.argv[1] && process.argv[1].toLowerCase() === fileURLToPath(import.meta.url).toLowerCase();

if (isMain) {
  const { baseUrl, runtime, server } = await createServer();
  console.log(`Hamingo Agent Rails running at ${baseUrl}`);
  console.log(`  Control Plane UI:     ${baseUrl}/`);
  console.log(`  Agent Manifest:       ${baseUrl}/.well-known/agent.json`);
  console.log(`  Legacy Human Store:   ${baseUrl}/human-web`);

  const shutdown = () => {
    server.close(() => {
      runtime.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

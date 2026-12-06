import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

export const DEFAULT_CONFIG = {
  host: process.env.HAMINGO_HOST || '127.0.0.1',
  port: Number(process.env.HAMINGO_PORT || 4310),
  dbPath: process.env.HAMINGO_DB || path.join(ROOT_DIR, 'data', 'hamingo.sqlite'),
  replayWindowSeconds: 300,
  defaultSandboxTimeoutMs: 500,
  platformDid: 'did:hamingo:platform:core',
  secretMasterKeyHex: process.env.HAMINGO_MASTER_KEY || '',
};

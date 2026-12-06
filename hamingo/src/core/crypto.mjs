import crypto from 'node:crypto';

/**
 * Deterministic JSON serialization with lexicographically sorted keys.
 * Ensures cryptographic signatures and hash chains are invariant to key insertion order.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']';
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
  return '{' + entries.join(',') + '}';
}

export function sha256Hex(input) {
  const data = typeof input === 'string' || Buffer.isBuffer(input) ? input : canonicalJson(input);
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function randomId(prefix = 'id', bytes = 12) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('base64url')}`;
}

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

export function signPayload(payload, privateKeyPem) {
  const message = typeof payload === 'string' ? payload : canonicalJson(payload);
  const sig = crypto.sign(null, Buffer.from(message, 'utf8'), privateKeyPem);
  return sig.toString('base64url');
}

export function verifySignature(payload, signatureB64Url, publicKeyPem) {
  try {
    if (!signatureB64Url || !publicKeyPem) return false;
    const message = typeof payload === 'string' ? payload : canonicalJson(payload);
    const sigBuf = Buffer.from(signatureB64Url, 'base64url');
    return crypto.verify(null, Buffer.from(message, 'utf8'), publicKeyPem, sigBuf);
  } catch {
    return false;
  }
}

export function buildRequestSigningInput({ method, path, timestamp, nonce, bodyText = '' }) {
  const bodyHash = sha256Hex(bodyText);
  return `${String(method).toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
}

export function encodeToken(obj) {
  return Buffer.from(canonicalJson(obj), 'utf8').toString('base64url');
}

export function decodeToken(token) {
  try {
    const raw = Buffer.from(token, 'base64url').toString('utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function deriveMasterKey(seedInput) {
  if (seedInput && /^[0-9a-fA-F]{64}$/.test(seedInput)) {
    return Buffer.from(seedInput, 'hex');
  }
  return crypto.createHash('sha256').update(seedInput || crypto.randomBytes(32)).digest();
}

export function encryptSecret(plaintext, keyBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    alg: 'aes-256-gcm',
    iv: iv.toString('base64url'),
    tag: tag.toString('base64url'),
    ct: encrypted.toString('base64url'),
  });
}

export function decryptSecret(sealedJson, keyBuf) {
  const parsed = typeof sealedJson === 'string' ? JSON.parse(sealedJson) : sealedJson;
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    keyBuf,
    Buffer.from(parsed.iv, 'base64url'),
  );
  decipher.setAuthTag(Buffer.from(parsed.tag, 'base64url'));
  const dec = Buffer.concat([
    decipher.update(Buffer.from(parsed.ct, 'base64url')),
    decipher.final(),
  ]);
  return dec.toString('utf8');
}

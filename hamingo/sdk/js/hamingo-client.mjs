import { buildRequestSigningInput, randomId, signPayload } from '../../src/core/crypto.mjs';

export class HamingoClient {
  constructor({
    baseUrl = 'http://127.0.0.1:4310',
    agentDid,
    agentPrivateKey,
    delegationToken,
    sandboxId = null,
    fetchImpl = null,
  }) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.agentDid = agentDid;
    this.agentPrivateKey = agentPrivateKey;
    this.delegationToken = delegationToken;
    this.sandboxId = sandboxId;
    this.fetchImpl = fetchImpl || globalThis.fetch.bind(globalThis);
  }

  withSandbox(sandboxId) {
    return new HamingoClient({
      baseUrl: this.baseUrl,
      agentDid: this.agentDid,
      agentPrivateKey: this.agentPrivateKey,
      delegationToken: this.delegationToken,
      sandboxId,
      fetchImpl: this.fetchImpl,
    });
  }

  async discover() {
    const res = await this.fetchImpl(`${this.baseUrl}/.well-known/agent.json`);
    return { status: res.status, body: await res.json() };
  }

  async signedRequest(
    method,
    endpointPath,
    bodyObj = null,
    { idempotencyKey = null, approvalId = null, sandboxId = this.sandboxId } = {},
  ) {
    const bodyText = bodyObj !== null && bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
    const timestamp = String(Date.now());
    const nonce = randomId('nce', 10);
    const signingInput = buildRequestSigningInput({
      method,
      path: endpointPath,
      timestamp,
      nonce,
      bodyText,
    });
    const signature = signPayload(signingInput, this.agentPrivateKey);

    const headers = {
      'content-type': 'application/json',
      'x-agent-did': this.agentDid,
      'x-agent-signature': signature,
      'x-agent-timestamp': timestamp,
      'x-agent-nonce': nonce,
      'x-delegation-token': this.delegationToken,
    };
    if (idempotencyKey) headers['idempotency-key'] = idempotencyKey;
    if (approvalId) headers['x-approval-id'] = approvalId;
    if (sandboxId) headers['x-agent-sandbox'] = sandboxId;

    const res = await this.fetchImpl(`${this.baseUrl}${endpointPath}`, {
      method,
      headers,
      body: method === 'GET' || method === 'HEAD' ? undefined : bodyText,
    });

    const parsed = await res.json().catch(() => ({}));
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: parsed,
    };
  }

  invoke(capabilityId, input = {}, options = {}) {
    return this.signedRequest(
      'POST',
      `/v1/capabilities/${encodeURIComponent(capabilityId)}/invoke`,
      input,
      options,
    );
  }

  async invokeWithRetry(capabilityId, input = {}, { maxRetries = 4, ...options } = {}) {
    const idempotencyKey = options.idempotencyKey || randomId('idem', 8);
    let attempts = 0;
    let lastRes = null;
    while (attempts <= maxRetries) {
      attempts += 1;
      lastRes = await this.invoke(capabilityId, input, { ...options, idempotencyKey });
      if (lastRes.status !== 503) {
        return { ...lastRes, attempts, idempotencyKey };
      }
      await new Promise((r) => setTimeout(r, 15 * attempts));
    }
    return { ...lastRes, attempts, idempotencyKey };
  }

  createPaymentIntent({ amountCents, merchantId, purpose, challengeId = null }, options = {}) {
    return this.signedRequest(
      'POST',
      '/v1/payments/intents',
      { amountCents, merchantId, purpose, challengeId },
      options,
    );
  }

  refundPaymentIntent(intentId, reason = 'Agent requested refund', options = {}) {
    return this.signedRequest(
      'POST',
      `/v1/payments/intents/${encodeURIComponent(intentId)}/refund`,
      { reason },
      options,
    );
  }

  /**
   * Executes a capability and automatically negotiates HTTP 402 Payment Required challenges
   * by holding funds in escrow and retrying with the resulting paymentIntentId.
   */
  async payAndInvoke(capabilityId, input = {}, options = {}) {
    const idempotencyKey = options.idempotencyKey || randomId('idem', 8);
    const first = await this.invoke(capabilityId, input, { ...options, idempotencyKey });
    if (first.status !== 402 || !first.body?.challenge) {
      return { ...first, negotiated402: false };
    }
    const ch = first.body.challenge;
    const holdRes = await this.createPaymentIntent(
      {
        amountCents: ch.amountCents,
        merchantId: ch.merchantId,
        purpose: ch.purpose,
        challengeId: ch.challengeId,
      },
      { ...options, idempotencyKey: `${idempotencyKey}:escrow` },
    );
    if (holdRes.status !== 201) {
      return { ...holdRes, negotiated402: true, challenge: ch };
    }
    const second = await this.invoke(
      capabilityId,
      { ...input, paymentIntentId: holdRes.body.paymentIntent.intentId },
      { ...options, idempotencyKey: `${idempotencyKey}:paid` },
    );
    return {
      ...second,
      negotiated402: true,
      challenge: ch,
      paymentIntent: holdRes.body.paymentIntent,
    };
  }

  signCommitment(kind, payload, options = {}) {
    return this.signedRequest('POST', '/v1/sign', { kind, payload }, options);
  }

  putMemory(record, options = {}) {
    return this.signedRequest('POST', '/v1/memory/put', record, options);
  }

  queryMemory(filter = {}, options = {}) {
    return this.signedRequest('POST', '/v1/memory/query', filter, options);
  }

  deleteMemory(memoryId, options = {}) {
    return this.signedRequest('DELETE', `/v1/memory/${encodeURIComponent(memoryId)}`, null, options);
  }
}

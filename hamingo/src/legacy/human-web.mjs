import { plainRows } from '../core/db.mjs';

/**
 * Simulates a conventional human-facing web storefront with HTML forms, rotating CSS/DOM selectors,
 * session state, and visual CAPTCHA gates to demonstrate why human UIs break autonomous agents.
 */
export class LegacyHumanWeb {
  constructor(db) {
    this.db = db;
    this.uiVersion = 'v1';
    this.captchaEnabled = true;
    this.sessions = new Map();
  }

  setMode({ uiVersion, captchaEnabled } = {}) {
    if (uiVersion === 'v1' || uiVersion === 'v2') {
      this.uiVersion = uiVersion;
    }
    if (captchaEnabled !== undefined) {
      this.captchaEnabled = Boolean(captchaEnabled);
    }
    return this.getState();
  }

  getState() {
    return {
      uiVersion: this.uiVersion,
      captchaEnabled: this.captchaEnabled,
      selectors:
        this.uiVersion === 'v1'
          ? {
              skuInputName: 'sku_code',
              qtyInputName: 'qty',
              submitButtonId: 'btn-checkout-submit',
              formAction: '/human-web/checkout',
            }
          : {
              skuInputName: 'merchant_product_handle_v2',
              qtyInputName: 'order_units_count',
              submitButtonId: 'cta_primary_x94f_checkout',
              formAction: '/human-web/v2/purchase-flow',
            },
    };
  }

  renderHtml() {
    const items = plainRows(this.db.prepare('SELECT * FROM catalog_items ORDER BY price_cents ASC').all());
    const state = this.getState();
    const s = state.selectors;
    const captchaBlock = this.captchaEnabled
      ? `<div class="captcha-box" data-gate="human-only">
           <label>Verify you are human: What is <strong>7 + 5</strong>?</label>
           <input type="text" name="human_captcha_answer" placeholder="Type answer..." required />
         </div>`
      : '';

    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Legacy Human Storefront (${this.uiVersion})</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #f4f5f7; color: #1f2937; margin: 24px; }
    .card { background: #fff; border: 1px solid #d1d5db; border-radius: 10px; padding: 18px; max-width: 640px; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 99px; font-size: 12px; background: #fee2e2; color: #991b1b; }
    .captcha-box { margin: 12px 0; padding: 10px; background: #fef3c7; border: 1px dashed #d97706; border-radius: 8px; }
    input, select { padding: 8px; margin: 6px 0; width: 100%; box-sizing: border-box; }
    button { background: #111827; color: #fff; border: 0; padding: 10px 16px; border-radius: 6px; cursor: pointer; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">HUMAN-ONLY UI • DOM ${this.uiVersion} • CAPTCHA ${this.captchaEnabled ? 'ON' : 'OFF'}</span>
    <h2>Acme Legacy Web Checkout</h2>
    <p>Built for eyes &amp; mice: fragile form names, rotating button IDs, and anti-bot CAPTCHAs.</p>
    <form method="POST" action="${s.formAction}">
      <label>Item</label>
      <select name="${s.skuInputName}">
        ${items
          .map(
            (i) =>
              `<option value="${i.sku}">${i.title} ($${(i.price_cents / 100).toFixed(2)})</option>`,
          )
          .join('')}
      </select>
      <label>Quantity</label>
      <input type="number" name="${s.qtyInputName}" value="1" min="1" />
      ${captchaBlock}
      <button id="${s.submitButtonId}" type="submit">Complete Checkout</button>
    </form>
  </div>
</body>
</html>`;
  }

  /**
   * Simulates an old-world DOM scraper bot written against UI v1 trying to parse the live HTML page.
   */
  simulateLegacyDomBot(sku = 'SKU-HANDBOOK') {
    const started = performance.now();
    const html = this.renderHtml();
    const steps = [];

    // Bot hardcoded v1 selectors
    const hasForm = html.includes('action="/human-web/checkout"');
    const hasSkuInput = html.includes('name="sku_code"');
    const hasButton = html.includes('id="btn-checkout-submit"');

    steps.push({
      step: 'fetch_html',
      ok: true,
      detail: `Fetched ${html.length} bytes of HTML markup (${this.uiVersion})`,
    });

    if (!hasForm || !hasSkuInput || !hasButton) {
      steps.push({
        step: 'dom_selector_match',
        ok: false,
        errorCode: 'SELECTOR_NOT_FOUND',
        detail:
          'Scraper expected action="/human-web/checkout", name="sku_code", id="btn-checkout-submit" — UI redesign broke all selectors!',
      });
      return {
        ok: false,
        mode: 'legacy-html-scraper',
        uiVersion: this.uiVersion,
        captchaEnabled: this.captchaEnabled,
        errorCode: 'DOM_DRIFT_CRASH',
        durationMs: Number((performance.now() - started).toFixed(2)),
        steps,
      };
    }

    steps.push({
      step: 'dom_selector_match',
      ok: true,
      detail: `Matched v1 selectors for ${sku}`,
    });

    if (this.captchaEnabled && html.includes('data-gate="human-only"')) {
      steps.push({
        step: 'submit_checkout_form',
        ok: false,
        errorCode: 'CAPTCHA_BLOCKED',
        detail: 'Blocked by anti-bot CAPTCHA gate; agent has no human identity or payment escrow.',
      });
      return {
        ok: false,
        mode: 'legacy-html-scraper',
        uiVersion: this.uiVersion,
        captchaEnabled: this.captchaEnabled,
        errorCode: 'CAPTCHA_BLOCKED',
        durationMs: Number((performance.now() - started).toFixed(2)),
        steps,
      };
    }

    steps.push({
      step: 'submit_checkout_form',
      ok: true,
      detail: 'Submitted unverified form post (no delegation proof, no escrow, no receipt).',
    });

    return {
      ok: true,
      mode: 'legacy-html-scraper',
      uiVersion: this.uiVersion,
      captchaEnabled: this.captchaEnabled,
      durationMs: Number((performance.now() - started).toFixed(2)),
      steps,
    };
  }
}

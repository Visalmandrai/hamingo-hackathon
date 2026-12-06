const state = {
  overview: null,
  manifest: null,
};

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtUsd(cents) {
  return `$${(Number(cents || 0) / 100).toFixed(2)}`;
}

function setBanner(msg, tone = 'info') {
  const el = document.getElementById('status-banner');
  el.textContent = msg;
  el.style.color =
    tone === 'ok' ? '#86efac' : tone === 'err' ? '#fca5a5' : tone === 'warn' ? '#fcd34d' : '#38bdf8';
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'content-type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function refreshOverview() {
  const { data } = await api('/api/overview');
  state.overview = data;
  renderAll();
}

async function loadManifest() {
  const { data } = await api('/.well-known/agent.json');
  state.manifest = data;
  document.getElementById('manifest-viewer').textContent = JSON.stringify(data, null, 2);
}

function renderAll() {
  const ov = state.overview;
  if (!ov) return;

  // Header telemetry
  document.getElementById('hdr-wallet').textContent = fmtUsd(ov.wallet?.availableCents);
  document.getElementById('hdr-held').textContent = `Held: ${fmtUsd(ov.wallet?.heldCents)} • Spent: ${fmtUsd(ov.wallet?.spentCents)}`;

  const hdrAudit = document.getElementById('hdr-audit');
  hdrAudit.textContent = ov.auditChain?.valid ? 'SHA-256 VERIFIED' : 'TAMPER DETECTED';
  hdrAudit.className = ov.auditChain?.valid ? 'text-ok' : 'text-err';
  document.getElementById('hdr-audit-sub').textContent = `${ov.auditChain?.totalEntries || 0} chained blocks`;

  const pendingApprovals = (ov.approvals || []).filter((a) => a.status === 'PENDING');
  const hdrAppr = document.getElementById('hdr-approvals');
  hdrAppr.textContent = String(pendingApprovals.length);
  hdrAppr.className = pendingApprovals.length > 0 ? 'text-warn' : '';

  renderPillars(ov);
  renderSelectors(ov);
  renderLegacyBadge(ov.legacyState);
  renderApprovals(ov.approvals || []);
  renderIdentities(ov.identities || []);
  renderMandates(ov.mandates || []);
  renderPayments(ov);
  renderAudit(ov);
  renderMemories(ov.memories || []);
  renderSecrets(ov.secrets || []);
  renderSandboxes(ov.sandboxes || []);
}

function renderPillars(ov) {
  const activeMandates = (ov.mandates || []).filter((m) => !m.revokedAt).length;
  const agents = (ov.identities || []).filter((i) => i.kind === 'agent').length;
  const pendingCount = (ov.approvals || []).filter((a) => a.status === 'PENDING').length;

  const cards = [
    {
      name: '1. Interfaces',
      metric: '6 Typed Tools',
      desc: 'JSON-Schema + /.well-known/agent.json + MCP stdio',
    },
    {
      name: '2. Identity',
      metric: `${agents} Agents`,
      desc: 'Ed25519 DIDs + Signed Delegation Mandates',
    },
    {
      name: '3. Permissions',
      metric: `${activeMandates} Mandates`,
      desc: `${pendingCount} pending human step-up approvals`,
    },
    {
      name: '4. Payments & Sign',
      metric: `${(ov.payments?.receipts || []).length} Receipts`,
      desc: 'HTTP 402 + Atomic SQLite 2-Phase Escrow',
    },
    {
      name: '5. Memory',
      metric: `${(ov.memories || []).length} Entries`,
      desc: `FTS5 recall + ${(ov.secrets || []).length} AES-256-GCM secretRef`,
    },
    {
      name: '6. Sandboxes',
      metric: `${(ov.sandboxes || []).length} Active`,
      desc: 'Cloned SQLite dry-run + node:vm isolation',
    },
    {
      name: '7. Audit & Tests',
      metric: ov.auditChain?.valid ? 'Chain Valid' : 'Broken',
      desc: `${ov.auditChain?.totalEntries || 0} SHA-256 blocks • 8 test scenarios`,
    },
  ];

  document.getElementById('pillar-cards').innerHTML = cards
    .map(
      (c) => `<div class="pillar-card">
        <div class="pillar-name">${esc(c.name)}</div>
        <div class="pillar-metric">${esc(c.metric)}</div>
        <div class="pillar-desc">${esc(c.desc)}</div>
      </div>`,
    )
    .join('');
}

function renderSelectors(ov) {
  const agents = (ov.identities || []).filter((i) => i.kind === 'agent');
  const agentOptions = agents
    .map((a) => `<option value="${esc(a.did)}">${esc(a.displayName)} (${esc(a.did.split(':').pop())})</option>`)
    .join('');

  const probeSel = document.getElementById('probe-agent');
  const prevProbe = probeSel.value;
  probeSel.innerHTML = agentOptions;
  if (prevProbe && agents.some((a) => a.did === prevProbe)) probeSel.value = prevProbe;

  const mandSel = document.getElementById('mandate-agent');
  const prevMand = mandSel.value;
  mandSel.innerHTML = agentOptions;
  if (prevMand && agents.some((a) => a.did === prevMand)) mandSel.value = prevMand;

  const sbxSel = document.getElementById('probe-sandbox');
  const prevSbx = sbxSel.value;
  sbxSel.innerHTML =
    '<option value="">Production State</option>' +
    (ov.sandboxes || [])
      .map((s) => `<option value="${esc(s.sandboxId)}">Sandbox: ${esc(s.name)} (${esc(s.sandboxId)})</option>`)
      .join('');
  if (prevSbx) sbxSel.value = prevSbx;
}

function renderLegacyBadge(ls) {
  if (!ls) return;
  const badge = document.getElementById('legacy-state-badge');
  badge.textContent = `${ls.uiVersion} • CAPTCHA ${ls.captchaEnabled ? 'ON' : 'OFF'}`;
}

function renderApprovals(approvals) {
  const el = document.getElementById('approvals-list');
  if (approvals.length === 0) {
    el.innerHTML = '<div class="empty-state">No escalation approvals queued yet. Try probing SKU-GPU-PACK ($36 &gt; $30 threshold) from Mission Control!</div>';
    return;
  }
  el.innerHTML = approvals
    .map((a) => {
      const badgeCls =
        a.status === 'APPROVED' ? 'badge-ok' : a.status === 'DENIED' ? 'badge-err' : 'badge-warn';
      const buttons =
        a.status === 'PENDING'
          ? `<div class="row-actions">
               <button class="btn btn-ok btn-sm" data-decide-id="${esc(a.approvalId)}" data-decision="APPROVED">Approve &amp; Co-Sign</button>
               <button class="btn btn-danger btn-sm" data-decide-id="${esc(a.approvalId)}" data-decision="DENIED">Deny</button>
             </div>`
          : `<span class="mono muted">Decided by ${esc(a.decidedBy || '')} • ${a.consumedAt ? 'CONSUMED' : 'READY FOR RETRY'}</span>`;
      return `<div class="item-row">
        <div class="item-top">
          <strong>${esc(a.capabilityId)} — ${fmtUsd(a.amountCents)} (${esc(a.merchantId || 'internal')})</strong>
          <span class="badge ${badgeCls}">${esc(a.status)}</span>
        </div>
        <div class="muted">${esc(a.reason)}</div>
        <div class="mono muted">ApprovalId: ${esc(a.approvalId)} • Agent: ${esc(a.agentDid)}</div>
        ${buttons}
      </div>`;
    })
    .join('');

  el.querySelectorAll('[data-decide-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-decide-id');
      const decision = btn.getAttribute('data-decision');
      await api(`/v1/approvals/${encodeURIComponent(id)}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision }),
      });
      document.getElementById('probe-approval-id').value = id;
      setBanner(`Approval ${id} marked ${decision} with Ed25519 co-signature`, 'ok');
      await refreshOverview();
    });
  });
}

function renderIdentities(identities) {
  const el = document.getElementById('identities-list');
  el.innerHTML = identities
    .map((id) => {
      const badgeCls = id.status === 'active' ? 'badge-ok' : 'badge-err';
      const toggleNext = id.status === 'active' ? 'suspended' : 'active';
      const btn =
        id.kind === 'agent'
          ? `<button class="btn btn-ghost btn-sm" data-toggle-did="${esc(id.did)}" data-next-status="${toggleNext}">${
              id.status === 'active' ? 'Suspend' : 'Activate'
            }</button>`
          : '';
      return `<div class="item-row">
        <div class="item-top">
          <strong>${esc(id.displayName)}</strong>
          <div class="row-actions">
            <span class="badge badge-info">${esc(id.kind.toUpperCase())}</span>
            <span class="badge ${badgeCls}">${esc(id.status)}</span>
            ${btn}
          </div>
        </div>
        <div class="mono muted">${esc(id.did)}</div>
      </div>`;
    })
    .join('');

  el.querySelectorAll('[data-toggle-did]').forEach((b) => {
    b.addEventListener('click', async () => {
      const did = b.getAttribute('data-toggle-did');
      const status = b.getAttribute('data-next-status');
      await api(`/v1/identities/${encodeURIComponent(did)}/status`, {
        method: 'POST',
        body: JSON.stringify({ status }),
      });
      setBanner(`Updated ${did} status -> ${status}`, 'ok');
      await refreshOverview();
    });
  });
}

function renderMandates(mandates) {
  const el = document.getElementById('mandates-list');
  el.innerHTML = mandates
    .map((m) => {
      const revoked = Boolean(m.revokedAt);
      const badge = revoked
        ? `<span class="badge badge-err">REVOKED</span>`
        : `<span class="badge badge-ok">ACTIVE</span>`;
      const revokeBtn = revoked
        ? `<span class="mono muted">Revoked: ${esc(m.revokeReason)}</span>`
        : `<button class="btn btn-danger btn-sm" data-revoke-jti="${esc(m.jti)}">Revoke Instantly</button>`;
      return `<div class="item-row">
        <div class="item-top">
          <strong>${esc(m.subjectDid)}</strong>
          <div class="row-actions">${badge}${revokeBtn}</div>
        </div>
        <div class="mono muted">JTI: ${esc(m.jti)} • Issuer: ${esc(m.issuerDid)}</div>
        <div class="mono">Scopes: [${esc(m.scopes.join(', '))}]</div>
        <div class="mono muted">Max/Tx: ${fmtUsd(m.constraints.maxPerTxCents)} • Escalate &gt; ${fmtUsd(
          m.constraints.requireApprovalAboveCents,
        )} • Daily Cap: ${fmtUsd(m.constraints.dailySpendCapCents)} • Merchants: [${esc(
          (m.constraints.allowedMerchants || []).join(', '),
        )}]</div>
      </div>`;
    })
    .join('');

  el.querySelectorAll('[data-revoke-jti]').forEach((b) => {
    b.addEventListener('click', async () => {
      const jti = b.getAttribute('data-revoke-jti');
      await api(`/v1/mandates/${encodeURIComponent(jti)}/revoke`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Revoked via Control Plane' }),
      });
      setBanner(`Revoked mandate ${jti}`, 'warn');
      await refreshOverview();
    });
  });
}

function renderPayments(ov) {
  const w = ov.wallet;
  document.getElementById('wallet-summary').innerHTML = w
    ? `<div class="subcard">
        <div class="item-top"><strong>${esc(w.ownerDid)}</strong><span class="badge badge-ok">${esc(w.currency)}</span></div>
        <div class="mono" style="margin-top:6px;">Available: <strong>${fmtUsd(w.availableCents)}</strong> • Held in Escrow: <strong>${fmtUsd(
          w.heldCents,
        )}</strong> • Total Settled: <strong>${fmtUsd(w.spentCents)}</strong></div>
      </div>`
    : '';

  const envEl = document.getElementById('envelopes-list');
  envEl.innerHTML = (ov.payments?.envelopes || [])
    .map(
      (e) => `<div class="item-row">
        <div class="item-top"><span class="mono">${esc(e.mandate_jti)}</span><span class="mono">${esc(e.day_bucket)}</span></div>
        <div class="mono muted">Spent Today: ${fmtUsd(e.spent_today_cents)} • Held: ${fmtUsd(e.held_cents)} • Total: ${fmtUsd(e.total_spent_cents)}</div>
      </div>`,
    )
    .join('');

  const intEl = document.getElementById('intents-list');
  const intents = ov.payments?.intents || [];
  intEl.innerHTML =
    intents.length === 0
      ? '<div class="empty-state">No payment intents yet. Run an autonomous mission or probe an order!</div>'
      : intents
          .map((i) => {
            const cls = i.status === 'SETTLED' ? 'badge-ok' : i.status === 'REFUNDED' ? 'badge-warn' : 'badge-info';
            return `<div class="item-row">
              <div class="item-top">
                <strong>${esc(i.merchantId)} — ${fmtUsd(i.amountCents)}</strong>
                <span class="badge ${cls}">${esc(i.status)}</span>
              </div>
              <div class="muted">${esc(i.purpose)}</div>
              <div class="mono muted">Intent: ${esc(i.intentId)} ${i.receiptId ? `• Receipt: ${esc(i.receiptId)}` : ''}</div>
            </div>`;
          })
          .join('');

  const ledRows = ov.payments?.ledger || [];
  document.getElementById('ledger-list').innerHTML = `<table>
    <thead><tr><th>Type</th><th>Amount</th><th>Avail After</th><th>Held After</th><th>Description</th></tr></thead>
    <tbody>
      ${ledRows
        .map(
          (l) => `<tr>
            <td><span class="badge badge-info">${esc(l.entryType)}</span></td>
            <td class="mono">${fmtUsd(l.amountCents)}</td>
            <td class="mono">${fmtUsd(l.balanceAfterAvailable)}</td>
            <td class="mono">${fmtUsd(l.balanceAfterHeld)}</td>
            <td>${esc(l.description)}</td>
          </tr>`,
        )
        .join('')}
    </tbody>
  </table>`;
}

function renderAudit(ov) {
  const c = ov.auditChain;
  const banner = document.getElementById('audit-chain-banner');
  banner.textContent = c?.valid
    ? `SHA-256 Chain VALID • ${c.totalEntries} blocks verified • Head: ${c.headHash.slice(0, 24)}...`
    : `CHAIN BROKEN at seq ${c?.brokenAtSeq}: ${c?.reason}`;

  document.getElementById('audit-events-list').innerHTML = (ov.auditEvents || [])
    .slice(0, 25)
    .map(
      (e) => `<div class="item-row">
        <div class="item-top">
          <strong>#${e.seq} ${esc(e.action)}</strong>
          <span class="badge ${e.outcome === 'DENIED' ? 'badge-err' : 'badge-ok'}">${esc(e.outcome)}</span>
        </div>
        <div class="mono muted">Actor: ${esc(e.actor_did)} • Resource: ${esc(e.resource)}</div>
        <div class="mono muted">Hash: ${esc(e.entry_hash.slice(0, 20))}... ← Prev: ${esc(e.prev_hash.slice(0, 14))}...</div>
      </div>`,
    )
    .join('');
}

function renderMemories(memories) {
  const el = document.getElementById('memories-list');
  el.innerHTML =
    memories.length === 0
      ? '<div class="empty-state">No memories matched filter.</div>'
      : memories
          .map(
            (m) => `<div class="item-row">
              <div class="item-top">
                <strong>[${esc(m.namespace)}] ${esc(m.key)}</strong>
                <div class="row-actions">
                  <span class="badge badge-info">${esc(m.kind)}</span>
                  <span class="badge ${m.sensitivity === 'secret' ? 'badge-warn' : 'badge-ok'}">${esc(m.sensitivity)}</span>
                </div>
              </div>
              <div>${esc(m.summary)}</div>
              <pre class="code-box">${esc(JSON.stringify(m.value, null, 2))}</pre>
              <div class="mono muted">Provenance Ed25519: ${esc(m.provenanceSig.slice(0, 26))}... ${
                m.expiresAt ? `• Expires: ${esc(m.expiresAt)}` : '• Persistent'
              }</div>
            </div>`,
          )
          .join('');
}

function renderSecrets(secrets) {
  document.getElementById('secrets-list').innerHTML = secrets
    .map(
      (s) => `<div class="item-row">
        <div class="item-top">
          <strong>${esc(s.label)}</strong>
          <span class="badge badge-warn">${esc(s.maskedHint)}</span>
        </div>
        <div class="mono muted">Opaque Handle: ${esc(s.secretRef)} • Agents: ${esc(s.allowedAgents.join(', '))}</div>
      </div>`,
    )
    .join('');
}

function renderSandboxes(sandboxes) {
  const el = document.getElementById('sandboxes-list');
  el.innerHTML =
    sandboxes.length === 0
      ? '<div class="empty-state">No active shadow sandboxes. Spawn one to dry-run mutations or inject chaos faults!</div>'
      : sandboxes
          .map(
            (s) => `<div class="item-row">
              <div class="item-top">
                <strong>${esc(s.name)}</strong>
                <div class="row-actions">
                  <button class="btn btn-secondary btn-sm" data-diff-sbx="${esc(s.sandboxId)}">Inspect Diff</button>
                  <button class="btn btn-danger btn-sm" data-del-sbx="${esc(s.sandboxId)}">Destroy</button>
                </div>
              </div>
              <div class="mono muted">${esc(s.sandboxId)} • Calls: ${s.invocationCount} • ClockOffset: ${Math.round(
                s.clockOffsetMs / 3600000,
              )}h • failRate: ${s.chaos.failRate} • latency: ${s.chaos.latencyMs}ms</div>
            </div>`,
          )
          .join('');

  el.querySelectorAll('[data-diff-sbx]').forEach((b) => {
    b.addEventListener('click', async () => {
      const id = b.getAttribute('data-diff-sbx');
      const { data } = await api(`/v1/sandboxes/${encodeURIComponent(id)}/diff`);
      document.getElementById('sandbox-diff-output').textContent = JSON.stringify(data, null, 2);
    });
  });

  el.querySelectorAll('[data-del-sbx]').forEach((b) => {
    b.addEventListener('click', async () => {
      const id = b.getAttribute('data-del-sbx');
      await api(`/v1/sandboxes/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setBanner(`Destroyed sandbox ${id}`, 'info');
      await refreshOverview();
    });
  });
}

function renderMissionTrace(report) {
  const el = document.getElementById('mission-trace');
  document.getElementById('mission-meta').textContent = `${report.useSandbox ? 'SANDBOX DRY-RUN' : 'LIVE PRODUCTION'} • ${
    report.durationMs
  }ms • ${report.ok ? 'ALL PASSED' : 'ISSUES DETECTED'}`;
  el.innerHTML = (report.trace || [])
    .map(
      (t) => `<div class="item-row">
        <div class="item-top">
          <strong>#${t.step} [${esc(t.pillar)}] ${esc(t.title)}</strong>
          <span class="badge ${t.ok ? 'badge-ok' : 'badge-err'}">${t.ok ? 'PASS' : 'FAIL'} (HTTP ${t.status})</span>
        </div>
        <div class="muted">${esc(t.detail)}</div>
      </div>`,
    )
    .join('');
}

function renderSuiteReport(report) {
  const el = document.getElementById('suite-results');
  el.innerHTML =
    `<div class="banner-ok">${report.passed}/${report.total} Scenarios Passed in ${report.durationMs}ms</div>` +
    (report.scenarios || [])
      .map(
        (s) => `<div class="item-row">
          <div class="item-top">
            <strong>${esc(s.id)} [${esc(s.pillar)}] ${esc(s.title)}</strong>
            <span class="badge ${s.passed ? 'badge-ok' : 'badge-err'}">${s.passed ? 'PASS' : 'FAIL'} (${s.durationMs}ms)</span>
          </div>
          <div class="muted">${esc(s.detail)}</div>
        </div>`,
      )
      .join('');
}

// --- Event Listeners ---
document.getElementById('nav-tabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.tab');
  if (!btn) return;
  const tabId = btn.getAttribute('data-tab');
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === btn));
  document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tabId}`));
});

async function triggerMission(useSandbox) {
  setBanner(useSandbox ? 'Running Sandbox Dry-Run Mission...' : 'Running Autonomous Agent Mission...', 'info');
  const { data } = await api('/api/demo/mission', {
    method: 'POST',
    body: JSON.stringify({ useSandbox }),
  });
  renderMissionTrace(data);
  setBanner(
    `Mission complete (${data.trace?.filter((t) => t.ok).length}/${data.trace?.length} steps passed in ${data.durationMs}ms)`,
    data.ok ? 'ok' : 'err',
  );
  await refreshOverview();
}

document.getElementById('btn-run-mission').addEventListener('click', () => triggerMission(false));
document.getElementById('btn-run-sandbox-mission').addEventListener('click', () => triggerMission(true));

async function triggerSuite() {
  setBanner('Executing 8-scenario security, chaos & benchmark test suite...', 'info');
  const { data } = await api('/api/testing/run', { method: 'POST', body: '{}' });
  renderSuiteReport(data);
  document.querySelector('[data-tab="sandboxes"]').click();
  setBanner(`Verification Suite: ${data.passed}/${data.total} passed (${data.durationMs}ms)`, data.ok ? 'ok' : 'err');
}

document.getElementById('btn-run-suite').addEventListener('click', triggerSuite);
document.getElementById('btn-run-suite-2').addEventListener('click', triggerSuite);

document.getElementById('btn-topup-quick').addEventListener('click', async () => {
  await api('/v1/wallets/topup', {
    method: 'POST',
    body: JSON.stringify({ ownerDid: 'did:hamingo:human:alex', amountCents: 5000 }),
  });
  setBanner('Deposited $50.00 into Alex principal wallet', 'ok');
  await refreshOverview();
});

document.getElementById('btn-topup-custom').addEventListener('click', async () => {
  const dollars = Number(document.getElementById('topup-dollars').value || 50);
  await api('/v1/wallets/topup', {
    method: 'POST',
    body: JSON.stringify({ ownerDid: 'did:hamingo:human:alex', amountCents: Math.round(dollars * 100) }),
  });
  setBanner(`Deposited $${dollars.toFixed(2)}`, 'ok');
  await refreshOverview();
});

document.getElementById('btn-send-probe').addEventListener('click', async () => {
  const agentDid = document.getElementById('probe-agent').value;
  const capabilityId = document.getElementById('probe-capability').value;
  const preset = document.getElementById('probe-preset').value;
  const sandboxId = document.getElementById('probe-sandbox').value || null;
  const approvalId = document.getElementById('probe-approval-id').value.trim() || null;

  let input = {};
  if (capabilityId === 'catalog.search') {
    input = { query: '' };
  } else if (capabilityId === 'order.quote') {
    input = { sku: preset === 'gpu-pack' ? 'SKU-GPU-PACK' : 'SKU-HANDBOOK', quantity: 1 };
  } else if (capabilityId === 'order.create') {
    const skuMap = {
      handbook: 'SKU-HANDBOOK',
      'gpu-pack': 'SKU-GPU-PACK',
      cluster: 'SKU-CLUSTER-XL',
      rogue: 'SKU-ROGUE-GADGET',
      'fail-refund': 'SKU-HANDBOOK',
    };
    input = {
      sku: skuMap[preset] || 'SKU-HANDBOOK',
      quantity: 1,
      autoPay: true,
      simulateFulfillmentFailure: preset === 'fail-refund',
    };
  } else if (capabilityId === 'compute.provision') {
    input = { tier: 'gpu-t4', hours: 5, autoPay: true };
  } else if (capabilityId === 'commitment.sign') {
    input = { kind: 'agent.attestation', payload: { timestamp: new Date().toISOString(), agreed: true } };
  } else if (capabilityId === 'account.purge_archive') {
    input = { targetNamespace: 'scratch-archive' };
  }

  const { data } = await api('/api/agent-probe', {
    method: 'POST',
    body: JSON.stringify({ agentDid, capabilityId, input, sandboxId, approvalId }),
  });

  document.getElementById('probe-output').textContent = JSON.stringify(data, null, 2);
  if (data.probeStatus === 202 && data.probeBody?.approvalId) {
    document.getElementById('probe-approval-id').value = data.probeBody.approvalId;
    setBanner(`HTTP 202 APPROVAL_REQUIRED — go to Tab 3 (Approvals Inbox) to approve ${data.probeBody.approvalId}`, 'warn');
  } else {
    setBanner(`Probe finished with HTTP ${data.probeStatus}`, data.probeStatus === 200 ? 'ok' : 'warn');
  }
  await refreshOverview();
});

// Legacy UI controls & benchmark
document.getElementById('btn-toggle-ui-version').addEventListener('click', async () => {
  const next = state.overview?.legacyState?.uiVersion === 'v1' ? 'v2' : 'v1';
  await api('/api/legacy/mode', { method: 'POST', body: JSON.stringify({ uiVersion: next }) });
  document.getElementById('legacy-iframe').src = `/human-web?t=${Date.now()}`;
  setBanner(`Switched Legacy Storefront DOM to ${next}`, 'info');
  await refreshOverview();
});

document.getElementById('btn-toggle-captcha').addEventListener('click', async () => {
  const next = !state.overview?.legacyState?.captchaEnabled;
  await api('/api/legacy/mode', { method: 'POST', body: JSON.stringify({ captchaEnabled: next }) });
  document.getElementById('legacy-iframe').src = `/human-web?t=${Date.now()}`;
  setBanner(`Legacy CAPTCHA ${next ? 'ENABLED' : 'DISABLED'}`, 'info');
  await refreshOverview();
});

document.getElementById('btn-run-benchmark').addEventListener('click', async () => {
  const { data } = await api('/api/legacy/benchmark', {
    method: 'POST',
    body: JSON.stringify({ sku: 'SKU-HANDBOOK' }),
  });
  const renderSteps = (res) =>
    `<div class="item-top">
       <strong>${esc(res.mode)}</strong>
       <span class="badge ${res.ok ? 'badge-ok' : 'badge-err'}">${res.ok ? 'SUCCESS' : esc(res.errorCode)} (${res.durationMs}ms)</span>
     </div>` +
    (res.steps || [])
      .map(
        (st) => `<div class="item-row" style="margin-top:6px;">
          <div class="item-top"><span class="mono">${esc(st.step)}</span><span class="badge ${st.ok ? 'badge-ok' : 'badge-err'}">${
            st.ok ? 'OK' : esc(st.errorCode)
          }</span></div>
          <div class="muted">${esc(st.detail)}</div>
        </div>`,
      )
      .join('');

  document.getElementById('bench-legacy').innerHTML = renderSteps(data.legacyResult);
  document.getElementById('bench-agent').innerHTML = renderSteps(data.agentResult);
  setBanner('Benchmark finished: Legacy DOM Scraper vs Hamingo Agent Gateway', 'ok');
});

document.getElementById('btn-refresh-manifest').addEventListener('click', loadManifest);

// Identity & Mandates
document.getElementById('btn-create-agent').addEventListener('click', async () => {
  const name = document.getElementById('new-agent-name').value.trim() || 'CustomAgent';
  await api('/v1/identities', {
    method: 'POST',
    body: JSON.stringify({ kind: 'agent', displayName: name, ownerDid: 'did:hamingo:human:alex' }),
  });
  document.getElementById('new-agent-name').value = '';
  setBanner(`Generated Ed25519 keypair & DID for ${name}`, 'ok');
  await refreshOverview();
});

document.getElementById('btn-issue-mandate').addEventListener('click', async () => {
  const subjectDid = document.getElementById('mandate-agent').value;
  const scopes = document
    .getElementById('mandate-scopes')
    .value.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const maxPerTxCents = Math.round(Number(document.getElementById('mandate-max-tx').value || 50) * 100);
  const requireApprovalAboveCents = Math.round(
    Number(document.getElementById('mandate-escalate').value || 25) * 100,
  );
  const allowedMerchants = document
    .getElementById('mandate-merchants')
    .value.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ttlSeconds = Number(document.getElementById('mandate-ttl').value || 86400);

  await api('/v1/mandates', {
    method: 'POST',
    body: JSON.stringify({
      issuerDid: 'did:hamingo:human:alex',
      subjectDid,
      scopes,
      constraints: {
        maxPerTxCents,
        dailySpendCapCents: maxPerTxCents * 3,
        requireApprovalAboveCents,
        allowedMerchants,
      },
      ttlSeconds,
    }),
  });
  setBanner(`Signed & issued new Ed25519 delegation mandate for ${subjectDid}`, 'ok');
  await refreshOverview();
});

// Audit verify
async function checkAudit() {
  const { data } = await api('/v1/audit/verify');
  setBanner(
    data.valid
      ? `SHA-256 Audit Chain VERIFIED (${data.totalEntries} blocks, head ${data.headHash.slice(0, 12)}...)`
      : `Audit Chain FAILED at seq ${data.brokenAtSeq}`,
    data.valid ? 'ok' : 'err',
  );
  await refreshOverview();
}
document.getElementById('btn-verify-chain').addEventListener('click', checkAudit);
document.getElementById('btn-verify-audit-top').addEventListener('click', checkAudit);

// Memory & Secrets
document.getElementById('btn-put-memory').addEventListener('click', async () => {
  const namespace = document.getElementById('mem-namespace').value.trim() || 'default';
  const kind = document.getElementById('mem-kind').value;
  const key = document.getElementById('mem-key').value.trim();
  const summary = document.getElementById('mem-summary').value.trim();
  const ttlRaw = document.getElementById('mem-ttl').value.trim();
  let valueObj = {};
  try {
    valueObj = JSON.parse(document.getElementById('mem-value').value);
  } catch {
    valueObj = { raw: document.getElementById('mem-value').value };
  }
  const res = await api('/api/memory-write-signed', {
    method: 'POST',
    body: JSON.stringify({
      namespace,
      kind,
      key,
      summary,
      value: valueObj,
      ttlSeconds: ttlRaw ? Number(ttlRaw) : null,
    }),
  });
  if (res.status >= 400) {
    setBanner(res.data?.message || 'Memory write failed', 'err');
  } else {
    setBanner(`Persisted provenance-signed memory '${key}'`, 'ok');
  }
  await refreshOverview();
});

document.getElementById('btn-search-memory').addEventListener('click', async () => {
  const q = document.getElementById('mem-search-q').value;
  const { data } = await api(`/v1/memory?q=${encodeURIComponent(q)}`);
  renderMemories(data.memories || []);
  setBanner(`FTS5 query '${q}' returned ${(data.memories || []).length} record(s)`, 'info');
});

document.getElementById('btn-seal-secret').addEventListener('click', async () => {
  const label = document.getElementById('sec-label').value.trim();
  const maskedHint = document.getElementById('sec-hint').value.trim();
  const rawValue = document.getElementById('sec-raw').value;
  const { data } = await api('/v1/secrets', {
    method: 'POST',
    body: JSON.stringify({
      principalDid: 'did:hamingo:human:alex',
      agentDid: 'did:hamingo:agent:procure-bot',
      label,
      kind: 'api_credential',
      rawValue,
      maskedHint,
    }),
  });
  setBanner(`Sealed secret behind opaque handle ${data.secret?.secretRef}`, 'ok');
  await refreshOverview();
});

// Sandboxes & VM
document.getElementById('btn-create-sandbox').addEventListener('click', async () => {
  const name = document.getElementById('sbx-name').value.trim() || 'sandbox';
  const clockOffsetMs = Number(document.getElementById('sbx-clock-hrs').value || 0) * 3600 * 1000;
  const failRate = Number(document.getElementById('sbx-fail-rate').value || 0);
  const latencyMs = Number(document.getElementById('sbx-latency').value || 0);
  const { data } = await api('/v1/sandboxes', {
    method: 'POST',
    body: JSON.stringify({ name, clockOffsetMs, chaos: { failRate, latencyMs } }),
  });
  setBanner(`Spawned cloned-state sandbox ${data.sandbox?.sandboxId}`, 'ok');
  await refreshOverview();
});

document.getElementById('btn-vm-preset-safe').addEventListener('click', () => {
  document.getElementById('vm-code').value =
    'const items = input.skus || [1800, 3600];\nconst total = items.reduce((a, b) => a + b, 0);\nconsole.log("Calculated total cents:", total);\nreturn { approved: total <= 6000, totalCents: total };';
});

document.getElementById('btn-vm-preset-escape').addEventListener('click', () => {
  document.getElementById('vm-code').value =
    'console.log("Attempting host filesystem / env escape...");\nreturn { env: process.env, fs: require("fs") };';
});

document.getElementById('btn-run-vm').addEventListener('click', async () => {
  const code = document.getElementById('vm-code').value;
  const { data } = await api('/v1/sandboxes/vm/exec', {
    method: 'POST',
    body: JSON.stringify({ code, input: { skus: [1800, 3600] }, timeoutMs: 400 }),
  });
  document.getElementById('vm-output').textContent = JSON.stringify(data, null, 2);
  setBanner(
    data.ok ? `VM execution succeeded in ${data.durationMs}ms` : `VM safely blocked host access: ${data.error}`,
    data.ok ? 'ok' : 'warn',
  );
});

// Boot
await Promise.all([refreshOverview(), loadManifest()]);

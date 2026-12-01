// Strict-CSP MDN Apollo Fleet Console client v0.4.0 (zero inline scripts, safe textContent rendering).
const tokenInput = document.getElementById('operator-token');
const principalBadge = document.getElementById('principal-badge');
const authForm = document.getElementById('auth-form');
const refreshBtn = document.getElementById('refresh-btn');
const reconcileBtn = document.getElementById('reconcile-btn');
const exportAuditBtn = document.getElementById('export-audit-btn');
const chainBadge = document.getElementById('chain-badge');
const banner = document.getElementById('banner');
const kpiStrip = document.getElementById('kpi-strip');
const fleetTbody = document.getElementById('fleet-tbody');
const releasesTbody = document.getElementById('releases-tbody');
const rulesList = document.getElementById('rules-list');
const wavesList = document.getElementById('waves-list');
const crsList = document.getElementById('crs-list');
const freezesList = document.getElementById('freezes-list');
const keysList = document.getElementById('keys-list');
const webhooksList = document.getElementById('webhooks-list');
const eventsTbody = document.getElementById('events-tbody');
const freezeForm = document.getElementById('freeze-form');
const solverForm = document.getElementById('solver-form');
const solverOutput = document.getElementById('solver-output');

let operatorToken = sessionStorage.getItem('apollo_operator_token') || '';
if (operatorToken) tokenInput.value = operatorToken;

function showBanner(msg, isError = false) {
  banner.textContent = msg;
  banner.className = isError ? 'banner error' : 'banner';
}

function clearBanner() {
  banner.className = 'banner hidden';
  banner.textContent = '';
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function badgeClass(value) {
  if (['in_sync', 'healthy', 'completed', 'approved', 'release', 'active'].includes(value)) return 'badge ok';
  if (['outdated', 'overlay_outdated', 'soaking', 'rolling', 'pending', 'degraded', 'rc', 'paused', 'verify_only'].includes(value)) return 'badge warn';
  if (['unhealthy', 'blocked', 'recalled', 'halted', 'rejected', 'failed', 'revoked', 'expired'].includes(value)) return 'badge danger';
  return 'badge';
}

async function api(path, options = {}) {
  if (!operatorToken) throw new Error('Enter an RBAC Bearer Token to connect');
  const res = await fetch(path, {
    ...options,
    headers: {
      authorization: `Bearer ${operatorToken}`,
      'content-type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function renderKpis(s) {
  kpiStrip.replaceChildren();
  const items = [
    ['Installations', s.totalInstallations, ''],
    ['In Sync', s.inSync, 'ok'],
    ['Outdated', s.outdated, s.outdated ? 'warn' : ''],
    ['Paused', s.paused, s.paused ? 'warn' : ''],
    ['Stale Spokes', s.stale || 0, s.stale ? 'danger' : ''],
    ['Unhealthy / Recalled', s.unhealthyOrBlocked, s.unhealthyOrBlocked ? 'danger' : ''],
    ['Active Recalls', s.activeRecalls, s.activeRecalls ? 'danger' : ''],
    ['Active Freezes', s.activeFreezes, s.activeFreezes ? 'warn' : ''],
    ['Pending CRs', s.pendingChangeRequests, s.pendingChangeRequests ? 'warn' : ''],
    ['Active Waves', s.activeWaves, ''],
  ];
  for (const [label, value, cls] of items) {
    const box = el('div', 'kpi');
    box.append(el('div', 'kpi-label', label), el('div', `kpi-value ${cls}`, value));
    kpiStrip.append(box);
  }
}

function renderFleet(installations) {
  fleetTbody.replaceChildren();
  for (const inst of installations) {
    const tr = document.createElement('tr');
    const driftCell = document.createElement('td');
    driftCell.append(el('span', badgeClass(inst.drift), inst.drift));
    if (inst.staleNotifiedAt) {
      driftCell.append(' ', el('span', 'badge danger', 'stale'));
    }
    tr.append(
      el('td', 'mono', inst.installationId),
      el('td', '', `${inst.customer} / ${inst.stage}`),
      (() => { const td = document.createElement('td'); td.append(el('span', badgeClass(inst.channel), inst.channel)); return td; })(),
      el('td', 'mono', `${inst.desired.solution}@${inst.desired.solutionVersion}`),
      el('td', 'mono', inst.actual ? `${inst.actual.solution}@${inst.actual.solutionVersion}` : 'unreported'),
      (() => { const td = document.createElement('td'); td.append(el('span', badgeClass(inst.healthStatus), inst.healthStatus)); return td; })(),
      driftCell,
      el('td', 'mono', `${inst.maintenanceWindow ? 'window' : 'anytime'} / ${inst.requireApproval ? `CR>=${inst.minApprovals}` : 'auto'}`),
    );
    const actionsTd = document.createElement('td');
    if (inst.paused) {
      const btn = el('button', 'btn small', 'Resume');
      btn.addEventListener('click', async () => {
        try { await api(`/api/v1/installations/${encodeURIComponent(inst.installationId)}/resume`, { method: 'POST', body: '{}' }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      actionsTd.append(btn);
    } else {
      const btn = el('button', 'btn small danger', 'Pause');
      btn.addEventListener('click', async () => {
        const reason = prompt(`Pause reason for ${inst.installationId}:`, 'operator_investigation');
        if (!reason) return;
        try { await api(`/api/v1/installations/${encodeURIComponent(inst.installationId)}/pause`, { method: 'POST', body: JSON.stringify({ reason }) }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      actionsTd.append(btn);
    }
    tr.append(actionsTd);
    fleetTbody.append(tr);
  }
}

function renderReleases(releases, rules) {
  releasesTbody.replaceChildren();
  for (const rel of releases) {
    const tr = document.createElement('tr');
    tr.append(
      el('td', 'mono', rel.solution),
      el('td', 'mono', rel.kind),
      el('td', 'mono', rel.solutionVersion),
      (() => { const td = document.createElement('td'); td.append(el('span', badgeClass(rel.channel), rel.channel)); return td; })(),
      el('td', 'mono', rel.foundryVersion || '-'),
      el('td', 'mono', rel.migration ? rel.migration.mode : 'maintenance'),
      el('td', 'mono', rel.signed ? `ed25519:${rel.signature?.signature?.keyId || 'ok'}` : 'unsigned'),
      el('td', 'mono', rel.archiveDigest.slice(0, 12)),
    );
    const td = document.createElement('td');
    if (rel.recalled) {
      td.append(el('span', 'badge danger', `recalled: ${rel.recallReason}`), ' ');
      const btn = el('button', 'btn small', 'Clear');
      btn.addEventListener('click', async () => {
        try { await api(`/api/v1/recalls/${rel.archiveDigest}`, { method: 'DELETE' }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      td.append(btn);
    } else {
      const btn = el('button', 'btn small danger', 'Recall');
      btn.addEventListener('click', async () => {
        const reason = prompt(`Recall reason for ${rel.solution}@${rel.solutionVersion}:`, 'regression_detected');
        if (!reason) return;
        try { await api('/api/v1/recalls', { method: 'POST', body: JSON.stringify({ archiveDigest: rel.archiveDigest, reason }) }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      td.append(btn);
    }
    tr.append(td);
    releasesTbody.append(tr);
  }

  rulesList.replaceChildren();
  if (!rules || !rules.length) {
    rulesList.append(el('div', 'card', 'No channel auto-promotion rules configured.'));
    return;
  }
  for (const r of rules) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(
      el('strong', 'mono', `${r.solution}: ${r.fromChannel} → ${r.toChannel}`),
      el('span', r.enabled ? 'badge ok' : 'badge', `minHealthy=${r.minHealthyInstallations} · soak=${r.soakSeconds}s`),
    );
    card.append(row);
    rulesList.append(card);
  }
}

function renderWaves(waves) {
  wavesList.replaceChildren();
  if (!waves.length) { wavesList.append(el('div', 'card', 'No waves created yet.')); return; }
  for (const w of waves) {
    const card = el('div', 'card');
    const header = el('div', 'card-row');
    header.append(
      el('strong', 'mono', `${w.solution}@${w.solutionVersion} (${w.archiveDigest.slice(0, 12)})`),
      el('span', badgeClass(w.state), `${w.state} | batch ${w.currentBatch} | soak ${w.soakSeconds}s`),
    );
    const actions = el('div', 'card-row');
    if (['pending', 'rolling', 'soaking'].includes(w.state)) {
      const tickBtn = el('button', 'btn small primary', 'Tick Wave');
      tickBtn.addEventListener('click', async () => {
        try { await api(`/api/v1/waves/${encodeURIComponent(w.id)}/tick`, { method: 'POST', body: '{}' }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      const haltBtn = el('button', 'btn small danger', 'Halt');
      haltBtn.addEventListener('click', async () => {
        const reason = prompt('Halt reason:', 'operator_halt');
        if (!reason) return;
        try { await api(`/api/v1/waves/${encodeURIComponent(w.id)}/halt`, { method: 'POST', body: JSON.stringify({ reason }) }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      actions.append(tickBtn, haltBtn);
    }
    const targetsLine = el('div', 'mono', w.targets.map(t => `[B${t.batchIndex}] ${t.installationId}:${t.state}`).join('  ·  '));
    card.append(header, targetsLine, actions);
    if (w.haltReason) card.append(el('div', 'badge danger', w.haltReason));
    wavesList.append(card);
  }
}

function renderGovernance(crs, freezes) {
  crsList.replaceChildren();
  if (!crs.length) crsList.append(el('div', 'card', 'No change requests.'));
  for (const cr of crs) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(
      el('strong', 'mono', `${cr.installationId} ← ${cr.archiveDigest.slice(0, 12)}`),
      el('span', badgeClass(cr.state), `${cr.state} (${cr.approvals.length}/${cr.minApprovals})`),
    );
    card.append(row, el('div', '', `${cr.reason} (requested by ${cr.requestedBy})`));
    if (cr.state === 'pending') {
      const btns = el('div', 'card-row');
      const appBtn = el('button', 'btn small primary', 'Approve');
      appBtn.addEventListener('click', async () => {
        try { await api(`/api/v1/change-requests/${encodeURIComponent(cr.id)}/approve`, { method: 'POST', body: '{}' }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      const rejBtn = el('button', 'btn small danger', 'Reject');
      rejBtn.addEventListener('click', async () => {
        const reason = prompt('Rejection reason:', 'not_ready');
        if (!reason) return;
        try { await api(`/api/v1/change-requests/${encodeURIComponent(cr.id)}/reject`, { method: 'POST', body: JSON.stringify({ reason }) }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      btns.append(appBtn, rejBtn);
      card.append(btns);
    }
    crsList.append(card);
  }

  freezesList.replaceChildren();
  if (!freezes.length) freezesList.append(el('div', 'card', 'No active freezes.'));
  for (const f of freezes) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(el('strong', 'mono', f.scope), el('span', 'badge warn', f.reason));
    const liftBtn = el('button', 'btn small', 'Lift');
    liftBtn.addEventListener('click', async () => {
      try { await api(`/api/v1/freezes/${encodeURIComponent(f.id)}`, { method: 'DELETE' }); await refresh(); }
      catch (err) { showBanner(err.message, true); }
    });
    row.append(liftBtn);
    card.append(row);
    freezesList.append(card);
  }
}

function renderSecurity(keys, webhooks) {
  keysList.replaceChildren();
  if (!keys || !keys.length) keysList.append(el('div', 'card', 'No publisher keys registered in DB keyring.'));
  for (const k of keys || []) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(el('strong', 'mono', k.keyId), el('span', badgeClass(k.status), k.status));
    if (k.status !== 'revoked') {
      const revBtn = el('button', 'btn small danger', 'Revoke');
      revBtn.addEventListener('click', async () => {
        const reason = prompt(`Revoke publisher key ${k.keyId}:`, 'key_rotation');
        if (!reason) return;
        try { await api(`/api/v1/publisher-keys/${encodeURIComponent(k.keyId)}/revoke`, { method: 'POST', body: JSON.stringify({ reason }) }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      row.append(revBtn);
    }
    card.append(row);
    if (k.revokeReason) card.append(el('div', 'mono', `revoked: ${k.revokeReason}`));
    keysList.append(card);
  }

  webhooksList.replaceChildren();
  if (!webhooks || !webhooks.length) webhooksList.append(el('div', 'card', 'No alerting webhooks configured.'));
  for (const h of webhooks || []) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(el('strong', 'mono', h.url), el('span', h.enabled ? 'badge ok' : 'badge', h.events.join(', ')));
    const delBtn = el('button', 'btn small danger', 'Delete');
    delBtn.addEventListener('click', async () => {
      try { await api(`/api/v1/webhooks/${encodeURIComponent(h.id)}`, { method: 'DELETE' }); await refresh(); }
      catch (err) { showBanner(err.message, true); }
    });
    row.append(delBtn);
    card.append(row);
    webhooksList.append(card);
  }
}

function renderEvents(events, chain) {
  if (chain) {
    chainBadge.textContent = chain.valid ? `chain: verified (${chain.checked})` : `chain: BROKEN @ seq ${chain.brokenAtSeq}`;
    chainBadge.className = chain.valid ? 'badge ok' : 'badge danger';
  }
  eventsTbody.replaceChildren();
  for (const ev of events) {
    const tr = document.createElement('tr');
    tr.append(
      el('td', 'mono', ev.seq),
      el('td', 'mono', ev.at),
      el('td', 'mono', ev.actor || 'system'),
      el('td', 'mono', ev.installationId),
      el('td', 'mono', ev.kind),
      el('td', 'mono', ev.eventHash ? ev.eventHash.slice(0, 10) : '-'),
      el('td', 'mono', JSON.stringify(ev.detail || {})),
    );
    eventsTbody.append(tr);
  }
}

async function refresh() {
  clearBanner();
  try {
    const overview = await api('/api/v1/overview');
    if (overview.principal) {
      principalBadge.textContent = `${overview.principal.id} (${overview.principal.role})`;
      principalBadge.className = 'badge ok';
    }
    renderKpis(overview.summary);
    renderFleet(overview.installations);
    renderReleases(overview.releases, overview.channelRules);
    renderWaves(overview.waves);
    renderGovernance(overview.changeRequests, overview.freezes);
    renderSecurity(overview.publisherKeys, overview.webhooks);
    renderEvents(overview.events, overview.auditChain);
  } catch (err) {
    showBanner(err.message, true);
  }
}

authForm.addEventListener('submit', async e => {
  e.preventDefault();
  operatorToken = tokenInput.value.trim();
  sessionStorage.setItem('apollo_operator_token', operatorToken);
  await refresh();
});

refreshBtn.addEventListener('click', refresh);

reconcileBtn.addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/reconcile', { method: 'POST', body: '{}' });
    showBanner(`Reconciled: waves=${res.advancedWaves?.length || 0}, promoted=${res.autoPromotedReleases?.length || 0}, stale=${res.staleInstallations?.length || 0}`);
    await refresh();
  } catch (err) {
    showBanner(err.message, true);
  }
});

exportAuditBtn.addEventListener('click', async () => {
  try {
    const bundle = await api('/api/v1/audit/export');
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mdn-apollo-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    showBanner(err.message, true);
  }
});

freezeForm.addEventListener('submit', async e => {
  e.preventDefault();
  const scope = document.getElementById('freeze-scope').value.trim();
  const reason = document.getElementById('freeze-reason').value.trim();
  try {
    await api('/api/v1/freezes', { method: 'POST', body: JSON.stringify({ scope, reason }) });
    document.getElementById('freeze-reason').value = '';
    await refresh();
  } catch (err) {
    showBanner(err.message, true);
  }
});

solverForm.addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const plan = await api('/api/v1/solve', {
      method: 'POST',
      body: JSON.stringify({
        installationId: document.getElementById('solver-installation').value.trim(),
        targetProduct: document.getElementById('solver-product').value.trim(),
        targetVersion: document.getElementById('solver-version').value.trim() || '*',
      }),
    });
    solverOutput.textContent = JSON.stringify(plan, null, 2);
  } catch (err) {
    solverOutput.textContent = `Error: ${err.message}`;
  }
});

for (const tab of document.querySelectorAll('.tab')) {
  tab.addEventListener('click', () => {
    for (const t of document.querySelectorAll('.tab')) t.classList.remove('active');
    for (const p of document.querySelectorAll('.panel')) p.classList.remove('active');
    tab.classList.add('active');
    document.getElementById(`panel-${tab.dataset.tab}`).classList.add('active');
  });
}

if (operatorToken) refresh();

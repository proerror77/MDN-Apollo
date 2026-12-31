// Strict-CSP MDN Apollo Fleet Console client v0.8 (zero inline scripts, safe DOM textContent rendering).
const hubVersionBadge = document.getElementById('hub-version-badge');
const tokenInput = document.getElementById('operator-token');
const principalBadge = document.getElementById('principal-badge');
const authForm = document.getElementById('auth-form');
const logoutBtn = document.getElementById('logout-btn');
const refreshBtn = document.getElementById('refresh-btn');
const reconcileBtn = document.getElementById('reconcile-btn');
const verifyAuditBtn = document.getElementById('verify-audit-btn');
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

const ROLE_PERMS = {
  viewer: new Set(['read']),
  operator: new Set(['read', 'operate']),
  approver: new Set(['read', 'approve', 'recall', 'freeze']),
  admin: new Set(['read', 'operate', 'approve', 'recall', 'freeze', 'admin']),
};

let operatorToken = sessionStorage.getItem('apollo_operator_token') || '';
let currentPrincipal = null;
if (operatorToken) {
  tokenInput.value = operatorToken;
  logoutBtn.classList.remove('hidden');
}

function hasPerm(perm) {
  if (!currentPrincipal || !currentPrincipal.role) return false;
  const perms = ROLE_PERMS[currentPrincipal.role];
  return Boolean(perms && perms.has(perm));
}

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

function shortOciImage(ociImage) {
  if (!ociImage || typeof ociImage !== 'string') return null;
  const idx = ociImage.lastIndexOf('@sha256:');
  if (idx > 0) {
    const repo = ociImage.slice(0, idx);
    const shortName = repo.includes('/') ? repo.slice(repo.lastIndexOf('/') + 1) : repo;
    return `${shortName}@sha256:${ociImage.slice(idx + 8, idx + 20)}`;
  }
  return ociImage;
}

function formatIsoShort(iso) {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return String(iso);
  return new Date(ms).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

function formatContinuousHealthy(inst) {
  const iso = inst.continuousHealthySince
    || (inst.continuousHealthySinceMs !== null && inst.continuousHealthySinceMs !== undefined
      ? new Date(Number(inst.continuousHealthySinceMs)).toISOString()
      : null);
  if (!iso) return null;
  const sinceMs = Date.parse(iso);
  if (Number.isNaN(sinceMs)) return `healthy since ${iso}`;
  const elapsedSec = Math.max(0, Math.floor((Date.now() - sinceMs) / 1000));
  const dur = elapsedSec >= 3600
    ? `${Math.floor(elapsedSec / 3600)}h${Math.floor((elapsedSec % 3600) / 60)}m`
    : (elapsedSec >= 60 ? `${Math.floor(elapsedSec / 60)}m${elapsedSec % 60}s` : `${elapsedSec}s`);
  return `soak ${dur} (since ${formatIsoShort(iso)})`;
}

function badgeClass(value) {
  if (['in_sync', 'healthy', 'completed', 'approved', 'release', 'active', 'full'].includes(value)) return 'badge ok';
  if (['outdated', 'overlay_outdated', 'soaking', 'rolling', 'pending', 'degraded', 'rc', 'paused', 'verify_only', 'partial', 'tracked', 'incremental'].includes(value)) return 'badge warn';
  if (['unhealthy', 'blocked', 'recalled', 'component_recalled', 'halted', 'rejected', 'failed', 'revoked', 'expired', 'probe_failed', 'broken'].includes(value)) return 'badge danger';
  return 'badge';
}

async function fetchHubHealth() {
  try {
    const res = await fetch('/health', { headers: { accept: 'application/json' } });
    if (!res.ok) return null;
    const health = await res.json();
    if (health && health.version && hubVersionBadge) {
      hubVersionBadge.textContent = `v${health.version}`;
      const meta = [health.storageBackend, health.hubId].filter(Boolean).join(' · ');
      if (meta) hubVersionBadge.title = meta;
    }
    return health;
  } catch {
    return null;
  }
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
  if (!res.ok) {
    const serverMsg = data.error || `HTTP ${res.status}`;
    throw new Error(data.code ? `${serverMsg} (${data.code})` : serverMsg);
  }
  return data;
}

function clearDashboardViews() {
  kpiStrip.replaceChildren();
  fleetTbody.replaceChildren();
  releasesTbody.replaceChildren();
  rulesList.replaceChildren();
  wavesList.replaceChildren();
  crsList.replaceChildren();
  freezesList.replaceChildren();
  keysList.replaceChildren();
  webhooksList.replaceChildren();
  eventsTbody.replaceChildren();
  chainBadge.textContent = 'chain: unknown';
  chainBadge.className = 'badge';
}

function logout() {
  operatorToken = '';
  currentPrincipal = null;
  sessionStorage.removeItem('apollo_operator_token');
  tokenInput.value = '';
  principalBadge.textContent = '';
  principalBadge.className = 'badge hidden';
  logoutBtn.classList.add('hidden');
  reconcileBtn.disabled = false;
  clearDashboardViews();
  showBanner('Signed out. Session token cleared.');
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

function renderRollbackInfo(healthCell, inst) {
  const rb = inst.rollbackStatus || inst.healthChecks?.rollback || null;
  const rbProbes = inst.healthChecks?.rollbackProbes || null;
  if (rb && typeof rb === 'object') {
    const rbBadge = el(
      'span',
      badgeClass(rb.status),
      `rollback: ${rb.status}${rb.postRollbackProbeOk === true ? ' (probe ok)' : (rb.postRollbackProbeOk === false ? ' (probe failed)' : '')}`,
    );
    healthCell.append(rbBadge);
    if (Array.isArray(rb.unrevertedProducts) && rb.unrevertedProducts.length > 0) {
      healthCell.append(el('div', 'meta-danger', `unreverted: ${rb.unrevertedProducts.join(', ')}`));
    }
    if (Array.isArray(rb.revertedProducts) && rb.revertedProducts.length > 0) {
      healthCell.append(el('div', 'meta-line', `reverted: ${rb.revertedProducts.join(', ')}`));
    }
  }
  if (rbProbes && typeof rbProbes === 'object') {
    const entries = Object.entries(rbProbes)
      .filter(([k]) => !k.startsWith('_'))
      .map(([k, v]) => `${k}:${v?.ok ? 'ok' : (v?.error || 'fail')}`);
    if (entries.length > 0) {
      healthCell.append(el('div', 'meta-line', `rollback checks: ${entries.join(', ')}`));
    }
  } else if (inst.healthChecks && typeof inst.healthChecks === 'object') {
    const checkEntries = Object.entries(inst.healthChecks)
      .filter(([k]) => !k.startsWith('_') && k !== 'rollback' && k !== 'rollbackProbes')
      .map(([k, v]) => `${k}:${v?.ok ? 'ok' : (v?.error || 'fail')}`);
    if (checkEntries.length > 0) {
      healthCell.append(el('div', 'meta-line', `checks: ${checkEntries.join(', ')}`));
    }
  }
  if (inst.failedTargetDigest) {
    const cb = el('span', 'badge danger', `circuit-break: ${inst.failedTargetDigest.slice(0, 12)}`);
    cb.title = `Failed target digest: ${inst.failedTargetDigest}`;
    healthCell.append(cb);
  }
}

function renderFleet(installations, releases = []) {
  fleetTbody.replaceChildren();
  const releaseByDigest = new Map();
  for (const r of releases || []) {
    if (r && r.archiveDigest) releaseByDigest.set(r.archiveDigest, r);
  }
  const canOperate = hasPerm('operate');

  for (const inst of installations) {
    const tr = document.createElement('tr');

    // Installation ID cell
    const idTd = document.createElement('td');
    const idStack = el('div', 'meta-stack');
    idStack.append(el('div', 'mono', inst.installationId));
    if (inst.paused && inst.pauseReason) {
      idStack.append(el('div', 'meta-line', `paused: ${inst.pauseReason}`));
    }
    idTd.append(idStack);

    // Desired + OCI cell
    const desiredTd = document.createElement('td');
    const desiredStack = el('div', 'meta-stack');
    desiredStack.append(el('div', 'mono', `${inst.desired.solution}@${inst.desired.solutionVersion}`));
    const desiredOci = inst.desired?.ociImage
      || (inst.desired?.archiveDigest ? releaseByDigest.get(inst.desired.archiveDigest)?.ociImage : null)
      || null;
    if (desiredOci) {
      const ociLine = el('div', 'meta-line', `oci: ${shortOciImage(desiredOci)}`);
      ociLine.title = desiredOci;
      desiredStack.append(ociLine);
    }
    if (inst.desired?.overlayDigest) {
      desiredStack.append(el('div', 'meta-line', `overlay: ${inst.desired.overlayDigest.slice(0, 12)}`));
    }
    desiredTd.append(desiredStack);

    // Actual + Components + Actual OCI cell
    const actualTd = document.createElement('td');
    const actualStack = el('div', 'meta-stack');
    actualStack.append(
      el('div', 'mono', inst.actual ? `${inst.actual.solution}@${inst.actual.solutionVersion}` : 'unreported'),
    );
    const actualOci = inst.actual?.ociImage
      || (inst.actual?.archiveDigest ? releaseByDigest.get(inst.actual.archiveDigest)?.ociImage : null)
      || null;
    if (actualOci) {
      const ociEl = el('div', 'meta-line', `oci: ${shortOciImage(actualOci)}`);
      ociEl.title = actualOci;
      actualStack.append(ociEl);
    }
    if (inst.actual?.ontologyRelease) {
      actualStack.append(el('div', 'meta-line', `ontology: ${inst.actual.ontologyRelease}`));
    }
    const compMap = inst.components || inst.actual?.components || null;
    if (compMap && typeof compMap === 'object' && Object.keys(compMap).length > 0) {
      const compWrap = el('div', 'comp-list');
      for (const [name, info] of Object.entries(compMap)) {
        if (!info || typeof info !== 'object') continue;
        const ver = info.version ? `@${info.version}` : '';
        const kindTag = info.kind ? `[${info.kind}] ` : '';
        const chip = el('span', 'comp-chip', `${kindTag}${name}${ver}`);
        const details = [
          info.archiveDigest ? `digest=${info.archiveDigest.slice(0, 12)}` : null,
          info.ociImage ? `oci=${info.ociImage}` : null,
          info.implementationDigest ? `impl=${info.implementationDigest.slice(0, 12)}` : null,
        ].filter(Boolean).join(' · ');
        if (details) chip.title = details;
        compWrap.append(chip);
      }
      actualStack.append(compWrap);
    }
    actualTd.append(actualStack);

    // Health + blockedReason + Rollback verification cell
    const healthTd = document.createElement('td');
    const healthStack = el('div', 'meta-stack');
    const healthRow = document.createElement('div');
    healthRow.append(el('span', badgeClass(inst.healthStatus), inst.healthStatus));
    healthStack.append(healthRow);
    if (inst.blockedReason) {
      healthStack.append(el('div', 'meta-danger', `blocked: ${inst.blockedReason}`));
    }
    if (inst.lastVerifiedAt) {
      healthStack.append(el('div', 'meta-line', `verified: ${formatIsoShort(inst.lastVerifiedAt)}`));
    }
    renderRollbackInfo(healthStack, inst);
    healthTd.append(healthStack);

    // Drift + continuousHealthySince cell
    const driftCell = document.createElement('td');
    const driftStack = el('div', 'meta-stack');
    const driftBadges = document.createElement('div');
    driftBadges.append(el('span', badgeClass(inst.drift), inst.drift));
    if (inst.staleNotifiedAt) {
      driftBadges.append(' ', el('span', 'badge danger', 'stale'));
    }
    driftStack.append(driftBadges);
    const soakText = formatContinuousHealthy(inst);
    if (soakText) {
      driftStack.append(el('div', 'meta-line', soakText));
    }
    driftCell.append(driftStack);

    // Channel cell
    const chanTd = document.createElement('td');
    chanTd.append(el('span', badgeClass(inst.channel), inst.channel));

    tr.append(
      idTd,
      el('td', '', `${inst.customer} / ${inst.stage}`),
      chanTd,
      desiredTd,
      actualTd,
      healthTd,
      driftCell,
      el('td', 'mono', `${inst.maintenanceWindow ? 'window' : 'anytime'} / ${inst.requireApproval ? `CR>=${inst.minApprovals}` : 'auto'}`),
    );

    const actionsTd = document.createElement('td');
    if (inst.paused) {
      const btn = el('button', 'btn small', 'Resume');
      if (!canOperate) {
        btn.disabled = true;
        btn.title = 'Requires operator or admin role';
      }
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/v1/installations/${encodeURIComponent(inst.installationId)}/resume`, { method: 'POST', body: '{}' });
          showBanner(`Resumed installation ${inst.installationId}`);
          await refresh();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      actionsTd.append(btn);
    } else {
      const btn = el('button', 'btn small danger', 'Pause');
      if (!canOperate) {
        btn.disabled = true;
        btn.title = 'Requires operator or admin role';
      }
      btn.addEventListener('click', async () => {
        const reason = prompt(`Pause reason for ${inst.installationId}:`, 'operator_investigation');
        if (!reason) return;
        try {
          await api(`/api/v1/installations/${encodeURIComponent(inst.installationId)}/pause`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
          });
          showBanner(`Paused installation ${inst.installationId}`);
          await refresh();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      actionsTd.append(btn);
    }
    tr.append(actionsTd);
    fleetTbody.append(tr);
  }
}

function renderReleases(releases, rules) {
  releasesTbody.replaceChildren();
  const canRecall = hasPerm('recall');
  for (const rel of releases) {
    const tr = document.createElement('tr');
    const ociTd = el('td', 'mono', rel.ociImage ? shortOciImage(rel.ociImage) : '-');
    if (rel.ociImage) ociTd.title = rel.ociImage;
    tr.append(
      el('td', 'mono', rel.solution),
      el('td', 'mono', rel.kind),
      el('td', 'mono', rel.solutionVersion),
      (() => { const td = document.createElement('td'); td.append(el('span', badgeClass(rel.channel), rel.channel)); return td; })(),
      el('td', 'mono', rel.foundryVersion || '-'),
      el('td', 'mono', rel.migration ? rel.migration.mode : 'maintenance'),
      el('td', 'mono', rel.signed ? `ed25519:${rel.signature?.signature?.keyId || 'ok'}` : 'unsigned'),
      ociTd,
      el('td', 'mono', rel.archiveDigest.slice(0, 12)),
    );
    const td = document.createElement('td');
    if (rel.recalled) {
      td.append(el('span', 'badge danger', `recalled: ${rel.recallReason}`), ' ');
      const btn = el('button', 'btn small', 'Clear');
      if (!canRecall) {
        btn.disabled = true;
        btn.title = 'Requires approver or admin role';
      }
      btn.addEventListener('click', async () => {
        try { await api(`/api/v1/recalls/${rel.archiveDigest}`, { method: 'DELETE' }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      td.append(btn);
    } else {
      const btn = el('button', 'btn small danger', 'Recall');
      if (!canRecall) {
        btn.disabled = true;
        btn.title = 'Requires approver or admin role';
      }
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
  const canOperate = hasPerm('operate');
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
      const haltBtn = el('button', 'btn small danger', 'Halt & Restore');
      if (!canOperate) {
        tickBtn.disabled = true;
        haltBtn.disabled = true;
        tickBtn.title = 'Requires operator or admin role';
        haltBtn.title = 'Requires operator or admin role';
      }
      tickBtn.addEventListener('click', async () => {
        try { await api(`/api/v1/waves/${encodeURIComponent(w.id)}/tick`, { method: 'POST', body: '{}' }); await refresh(); }
        catch (err) { showBanner(err.message, true); }
      });
      haltBtn.addEventListener('click', async () => {
        const reason = prompt('Halt reason (will restore prior desired state for active targets):', 'operator_halt');
        if (!reason) return;
        try {
          await api(`/api/v1/waves/${encodeURIComponent(w.id)}/halt`, {
            method: 'POST',
            body: JSON.stringify({ reason, restoreDesired: true }),
          });
          showBanner(`Halted wave ${w.id.slice(0, 8)} and restored previous desired state`);
          await refresh();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      actions.append(tickBtn, haltBtn);
    }
    const targetsLine = el(
      'div',
      'mono',
      w.targets.map(t => {
        const prev = t.previousDesiredVersion ? ` (prev:${t.previousDesiredVersion})` : '';
        return `[B${t.batchIndex}] ${t.installationId}:${t.state}${prev}`;
      }).join('  ·  '),
    );
    card.append(header, targetsLine, actions);
    if (w.haltReason) card.append(el('div', 'badge danger', w.haltReason));
    wavesList.append(card);
  }
}

function renderGovernance(crs, freezes) {
  crsList.replaceChildren();
  const canApprove = hasPerm('approve');
  const canFreeze = hasPerm('freeze');
  if (!crs.length) crsList.append(el('div', 'card', 'No change requests.'));
  for (const cr of crs) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(
      el('strong', 'mono', `${cr.installationId} ← ${cr.archiveDigest.slice(0, 12)}`),
      el('span', badgeClass(cr.state), `${cr.state} (${cr.approvals.length}/${cr.minApprovals})`),
    );
    card.append(row, el('div', '', `${cr.reason} (requested by ${cr.requestedBy})`));
    if (cr.planDigest) {
      card.append(el('div', 'meta-line', `planDigest: ${cr.planDigest.slice(0, 16)}`));
    }
    if (cr.state === 'pending') {
      const btns = el('div', 'card-row');
      const appBtn = el('button', 'btn small primary', 'Approve');
      const rejBtn = el('button', 'btn small danger', 'Reject');
      if (!canApprove) {
        appBtn.disabled = true;
        rejBtn.disabled = true;
        appBtn.title = 'Requires approver or admin role';
        rejBtn.title = 'Requires approver or admin role';
      }
      appBtn.addEventListener('click', async () => {
        try {
          await api(`/api/v1/change-requests/${encodeURIComponent(cr.id)}/approve`, { method: 'POST', body: '{}' });
          showBanner(`Approved change request ${cr.id.slice(0, 8)}`);
          await refresh();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      rejBtn.addEventListener('click', async () => {
        const reason = prompt('Rejection reason:', 'not_ready');
        if (!reason) return;
        try {
          await api(`/api/v1/change-requests/${encodeURIComponent(cr.id)}/reject`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
          });
          showBanner(`Rejected change request ${cr.id.slice(0, 8)}`);
          await refresh();
        } catch (err) {
          showBanner(err.message, true);
        }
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
    if (!canFreeze) {
      liftBtn.disabled = true;
      liftBtn.title = 'Requires approver or admin role';
    }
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
  const canAdmin = hasPerm('admin');
  keysList.replaceChildren();
  if (!keys || !keys.length) keysList.append(el('div', 'card', 'No publisher keys registered in DB keyring.'));
  for (const k of keys || []) {
    const card = el('div', 'card');
    const row = el('div', 'card-row');
    row.append(el('strong', 'mono', k.keyId), el('span', badgeClass(k.status), k.status));
    if (k.status !== 'revoked') {
      const revBtn = el('button', 'btn small danger', 'Revoke');
      if (!canAdmin) {
        revBtn.disabled = true;
        revBtn.title = 'Requires admin role';
      }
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
    if (!canAdmin) {
      delBtn.disabled = true;
      delBtn.title = 'Requires admin role';
    }
    delBtn.addEventListener('click', async () => {
      try { await api(`/api/v1/webhooks/${encodeURIComponent(h.id)}`, { method: 'DELETE' }); await refresh(); }
      catch (err) { showBanner(err.message, true); }
    });
    row.append(delBtn);
    card.append(row);
    webhooksList.append(card);
  }
}

function renderAuditChainBadge(chain) {
  if (!chain) return;
  if (chain.valid === false) {
    chainBadge.textContent = `chain: BROKEN @ seq ${chain.brokenAtSeq ?? '?'}`;
    chainBadge.className = 'badge danger';
    return;
  }
  const label = chain.verified ? 'verified' : (chain.status || 'tracked');
  chainBadge.textContent = `chain: ${label} (${chain.checked ?? 0})`;
  chainBadge.className = chain.verified ? 'badge ok' : 'badge warn';
}

function renderEvents(events, chain) {
  renderAuditChainBadge(chain);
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
  await fetchHubHealth();
  try {
    const overview = await api('/api/v1/overview');
    if (overview.version && hubVersionBadge) {
      hubVersionBadge.textContent = `v${overview.version}`;
    }
    currentPrincipal = overview.principal || null;
    if (currentPrincipal) {
      principalBadge.textContent = `${currentPrincipal.id} (${currentPrincipal.role})`;
      principalBadge.className = 'badge ok';
      logoutBtn.classList.remove('hidden');
      reconcileBtn.disabled = !hasPerm('operate');
      reconcileBtn.title = hasPerm('operate') ? '' : 'Requires operator or admin role';
    }
    renderKpis(overview.summary);
    renderFleet(overview.installations, overview.releases);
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
  if (operatorToken) {
    sessionStorage.setItem('apollo_operator_token', operatorToken);
    logoutBtn.classList.remove('hidden');
  } else {
    sessionStorage.removeItem('apollo_operator_token');
    logoutBtn.classList.add('hidden');
  }
  await refresh();
});

logoutBtn.addEventListener('click', logout);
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

verifyAuditBtn.addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/audit/verify');
    renderAuditChainBadge({ ...res, verified: true, status: res.valid ? 'verified' : 'broken' });
    showBanner(res.valid
      ? `Audit chain verified cleanly (${res.checked} events).`
      : `Audit chain BROKEN at seq ${res.brokenAtSeq}: ${res.reason}`, !res.valid);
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

fetchHubHealth();
if (operatorToken) refresh();

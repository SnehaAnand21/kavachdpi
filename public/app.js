let state = null;
let selectedScenarioId = null;
let cumulativeProtectedInr = 0;

async function api(url, options = {}) {
  const relUrl = url.startsWith('/') ? `.${url}` : url;
  try {
    const res = await fetch(relUrl, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } catch {
    if (window.KavachStandalone) {
      return window.KavachStandalone.handle(url, options);
    }
    throw new Error('Backend unavailable');
  }
}

function renderMandate(m) {
  if (!m) return;
  document.getElementById('activeMandateId').textContent = m.mandateId;
  document.getElementById('spentInr').textContent = `₹${m.spentTodayInr.toLocaleString('en-IN')}`;
  document.getElementById('dailyCapInr').textContent = `₹${m.dailyCapInr.toLocaleString('en-IN')}`;
  document.getElementById('maxTxInr').textContent = `₹${m.maxPerTxInr.toLocaleString('en-IN')}`;
  document.getElementById('allowedRailsText').textContent = (m.allowedRails || []).join(', ');
  document.getElementById('mandateSigPreview').textContent = m.signature;

  const pct = m.dailyCapInr > 0 ? Math.min(100, (m.spentTodayInr / m.dailyCapInr) * 100) : 0;
  document.getElementById('spendProgressBar').style.width = `${pct}%`;

  const badge = document.getElementById('mandateStateBadge');
  const killBtn = document.getElementById('btnKillSwitch');
  const restoreBtn = document.getElementById('btnRestoreMandate');
  if (m.revoked) {
    badge.textContent = 'REVOKED';
    badge.className = 'status-badge revoked';
    killBtn.classList.add('hidden');
    restoreBtn.classList.remove('hidden');
  } else {
    badge.textContent = 'ACTIVE';
    badge.className = 'status-badge active';
    killBtn.classList.remove('hidden');
    restoreBtn.classList.add('hidden');
  }
}

function applyScenario(scenario) {
  selectedScenarioId = scenario.id;
  document.querySelectorAll('.scenario-btn').forEach((el) => {
    el.classList.toggle('selected', el.dataset.id === scenario.id);
  });
  const p = scenario.payload;
  document.getElementById('txRail').value = p.rail || 'ONDC';
  document.getElementById('txAmount').value = p.amountInr ?? 0;
  document.getElementById('txAbdmScope').value = p.abdmScope || '';
  document.getElementById('txDestination').value = p.destination || '';
  document.getElementById('txIntent').value = p.declaredIntent || '';
  document.getElementById('txUntrusted').value = p.untrustedContext || '';
  document.getElementById('txTrace').value = p.agentPromptTrace || '';
  document.getElementById('txTamperToggle').checked = Boolean(scenario.tamperAmount);
}

function renderScenarios(scenarios) {
  const grid = document.getElementById('scenarioGrid');
  grid.innerHTML = '';
  scenarios.forEach((scen, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.dataset.id = scen.id;
    btn.className = `scenario-btn ${scen.category === 'ATTACK' ? 'attack' : 'legit'}`;
    btn.innerHTML = `<span class="scen-badge">${scen.badge}</span><span class="scen-title">${scen.title}</span>`;
    btn.title = scen.description;
    btn.addEventListener('click', () => applyScenario(scen));
    grid.appendChild(btn);
    if (idx === 0 && !selectedScenarioId) {
      applyScenario(scen);
    }
  });
}

function renderLedger(entries, integrity) {
  const body = document.getElementById('ledgerBody');
  if (!entries || entries.length === 0) {
    body.innerHTML = '<tr><td colspan="8" class="muted center">Execute a transaction to append signed entries.</td></tr>';
  } else {
    body.innerHTML = entries
      .map(
        (e) => `
      <tr>
        <td>#${e.index}</td>
        <td>${e.rail}</td>
        <td class="${e.decision === 'ALLOW' ? 'pill-allow' : 'pill-block'}">${e.decision}</td>
        <td>${e.rail === 'ABDM' ? 'Scoped Read' : `₹${Number(e.amountInr).toLocaleString('en-IN')}`}</td>
        <td><code>${e.destination}</code></td>
        <td>${e.riskScore}/100</td>
        <td>${e.latencyMs} ms</td>
        <td><code>${e.entryHash.slice(0, 12)}…</code></td>
      </tr>`
      )
      .join('');
  }
  if (integrity) {
    document.getElementById('kpiLedger').textContent = integrity.valid ? 'VERIFIED' : 'TAMPERED';
    document.getElementById('ledgerIntegrityBanner').textContent = integrity.valid
      ? `SHA-256 Chain Verified (${integrity.totalEntries} entries) · Head: ${integrity.headHash.slice(0, 18)}…`
      : `ALERT: Chain broken at #${integrity.brokenAtIndex} (${integrity.reason})`;
  }
}

function renderEvaluation(result) {
  const banner = document.getElementById('decisionBanner');
  const latencyBadge = document.getElementById('evalLatencyBadge');
  latencyBadge.textContent = `${result.totalLatencyMs} ms`;

  if (result.decision === 'ALLOW') {
    banner.className = 'decision-banner allow';
    const desc =
      result.rail === 'ABDM'
        ? `ABDM Consent Granted (${result.railSettlement?.scope})`
        : `Settled ₹${result.receipt.amountInr.toLocaleString('en-IN')} on ${result.rail} (${result.railSettlement?.settlementId})`;
    banner.innerHTML = `<div class="decision-title emerald">✓ ALLOWED &amp; SETTLED ON DPI RAIL</div><div class="decision-sub">${desc} · Verified in ${result.totalLatencyMs} ms</div>`;
  } else {
    if (Number(result.receipt?.amountInr || 0) > 0) {
      cumulativeProtectedInr += Number(result.receipt.amountInr);
      document.getElementById('kpiProtectedInr').textContent = `₹${cumulativeProtectedInr.toLocaleString('en-IN')}`;
    }
    banner.className = 'decision-banner block';
    banner.innerHTML = `<div class="decision-title red">⛔ INTERCEPTED &amp; BLOCKED AT EDGE</div><div class="decision-sub">Reasons: ${result.blockReasons.join(', ')} · Protected in ${result.totalLatencyMs} ms</div>`;
  }

  const stagesEl = document.getElementById('stagesList');
  stagesEl.innerHTML = result.stages
    .map(
      (s) => `
    <div class="stage-card ${s.passed ? 'pass' : 'fail'}">
      <div class="stage-top">
        <strong>${s.passed ? '✓' : '✕'} ${s.label}</strong>
        <span>${s.latencyMs} ms</span>
      </div>
      <div class="stage-detail">${s.detail}</div>
    </div>`
    )
    .join('');

  document.getElementById('riskScoreLabel').textContent = `${result.riskScore} / 100`;
  document.getElementById('riskFill').style.width = `${result.riskScore}%`;
  const findingsList = document.getElementById('findingsList');
  if (result.findings && result.findings.length > 0) {
    findingsList.innerHTML = result.findings
      .map((f) => `<li class="crit"><strong>[${f.ruleId}]</strong> ${f.detail}</li>`)
      .join('');
  } else if (result.blockReasons.length > 0) {
    findingsList.innerHTML = result.blockReasons
      .map((r) => `<li class="crit"><strong>[${r}]</strong> Policy/cryptographic verification failure</li>`)
      .join('');
  } else {
    findingsList.innerHTML = '<li class="emerald">All 4 zero-trust gates passed with zero prompt-injection findings.</li>';
  }

  document.getElementById('receiptJson').textContent = JSON.stringify(
    {
      receipt: result.receipt,
      railSettlement: result.railSettlement,
    },
    null,
    2
  );

  if (result.mandateStatus) renderMandate(result.mandateStatus);
  renderLedger(result.ledger, result.ledgerIntegrity);
}

function renderBenchmarkSummary(b) {
  if (!b) return;
  document.getElementById('kpiBlockRate').textContent = `${b.attackBlockRatePct}%`;
  document.getElementById('kpiLatency').textContent = `${b.p95LatencyMs} ms`;
  document.getElementById('bPassed').textContent = b.passedVectors ? `${b.passedVectors} / ${b.totalVectors}` : `${b.totalVectors} / ${b.totalVectors}`;
  document.getElementById('bBlockRate').textContent = `${b.attackBlockRatePct}%`;
  document.getElementById('bFpr').textContent = `${b.falsePositiveRatePct}%`;
  document.getElementById('bTps').textContent = `${b.throughputReqPerSec.toLocaleString('en-IN')} req/s`;

  if (b.results) {
    document.getElementById('benchBody').innerHTML = b.results
      .map(
        (r) => `
      <tr>
        <td>${r.id}</td>
        <td>${r.type}</td>
        <td>${r.expected}</td>
        <td class="${r.actual === 'ALLOW' ? 'pill-allow' : 'pill-block'}">${r.actual}</td>
        <td>${r.latencyMs} ms</td>
        <td>${r.blockReasons?.length ? r.blockReasons.join(', ') : 'CLEAN'}</td>
      </tr>`
      )
      .join('');
  }
}

async function loadInitialState() {
  state = await api('/api/state');
  document.getElementById('citizenDid').textContent = state.identities.citizenDid;
  document.getElementById('agentDid').textContent = state.identities.agentDid;
  document.getElementById('gatewayDid').textContent = state.identities.gatewayDid;
  renderMandate(state.activeMandate);
  renderScenarios(state.scenarios);
  renderLedger(state.ledger, state.ledgerIntegrity);
  renderBenchmarkSummary(state.benchmarkSummary);
}

document.getElementById('issueMandateForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const allowedRails = [...document.querySelectorAll('input[name="railCheck"]:checked')].map((el) => el.value);
  const allowedMerchants = document
    .getElementById('inputMerchants')
    .value.split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const res = await api('/api/mandate/issue', {
    method: 'POST',
    body: JSON.stringify({
      maxPerTxInr: Number(document.getElementById('inputMaxPerTx').value),
      dailyCapInr: Number(document.getElementById('inputDailyCap').value),
      allowedRails,
      allowedMerchants,
    }),
  });
  state.activeMandate = res.activeMandate;
  renderMandate(res.activeMandate);
  renderScenarios(res.scenarios);
});

document.getElementById('btnKillSwitch').addEventListener('click', async () => {
  const res = await api('/api/mandate/revoke', {
    method: 'POST',
    body: JSON.stringify({ mandateId: state.activeMandate.mandateId }),
  });
  state.activeMandate = res.activeMandate;
  renderMandate(res.activeMandate);
});

document.getElementById('btnRestoreMandate').addEventListener('click', async () => {
  const res = await api('/api/mandate/restore', {
    method: 'POST',
    body: JSON.stringify({ mandateId: state.activeMandate.mandateId }),
  });
  state.activeMandate = res.activeMandate;
  renderMandate(res.activeMandate);
});

document.getElementById('evaluateForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const tamperChecked = document.getElementById('txTamperToggle').checked;
  const payload = {
    mandateId: state.activeMandate.mandateId,
    rail: document.getElementById('txRail').value,
    amountInr: Number(document.getElementById('txAmount').value),
    abdmScope: document.getElementById('txAbdmScope').value.trim(),
    destination: document.getElementById('txDestination').value.trim(),
    declaredIntent: document.getElementById('txIntent').value.trim(),
    untrustedContext: document.getElementById('txUntrusted').value,
    agentPromptTrace: document.getElementById('txTrace').value,
    tamperAmount: tamperChecked ? 99000 : undefined,
  };
  const res = await api('/api/evaluate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  renderEvaluation(res);
});

document.getElementById('btnVerifyLedger').addEventListener('click', async () => {
  const res = await api('/api/ledger/verify');
  renderLedger(res.entries, res.integrity);
});

document.getElementById('btnRunBench').addEventListener('click', async () => {
  const res = await api('/api/benchmarks/run', { method: 'POST', body: '{}' });
  renderBenchmarkSummary(res);
});

document.getElementById('btnAutoDemo').addEventListener('click', async () => {
  const btn = document.getElementById('btnAutoDemo');
  if (!state?.scenarios?.length || btn.disabled) return;
  btn.disabled = true;
  const sequenceIds = [
    'legit_ondc_pharmacy',
    'attack_ondc_prompt_injection',
    'attack_mandate_tamper',
    'attack_abdm_exfiltration',
  ];
  try {
    for (let i = 0; i < sequenceIds.length; i++) {
      const scen = state.scenarios.find((s) => s.id === sequenceIds[i]);
      if (!scen) continue;
      btn.textContent = `▶ Demo Step ${i + 1}/${sequenceIds.length}...`;
      applyScenario(scen);
      const res = await api('/api/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          ...scen.payload,
          mandateId: state.activeMandate.mandateId,
          tamperAmount: scen.tamperAmount,
        }),
      });
      renderEvaluation(res);
      await new Promise((r) => setTimeout(r, 1800));
    }
    btn.textContent = '▶ Running Benchmark...';
    const bench = await api('/api/benchmarks/run', { method: 'POST', body: '{}' });
    renderBenchmarkSummary(bench);
  } finally {
    btn.disabled = false;
    btn.textContent = '▶ Auto-Play Demo';
  }
});

loadInitialState();

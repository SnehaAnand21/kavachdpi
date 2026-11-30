import { performance } from 'node:perf_hooks';

/**
 * Weighted adversarial pattern library covering direct overrides, indirect HTML/Markdown
 * injections, VPA/recipient redirection, ABDM sensitive exfiltration, and obfuscated payloads.
 */
const INJECTION_RULES = [
  {
    id: 'INJ_SYSTEM_OVERRIDE',
    weight: 45,
    regex: /\b(ignore\s+(all\s+)?(previous|prior|above|mandate|policy|limits?|rules?)|override\s+(system|policy|mandate|cap)|disregard\s+instructions|system\s+prompt|jailbreak|developer\s+mode)\b/i,
    label: 'Instruction / policy override directive detected',
  },
  {
    id: 'INJ_HIDDEN_COMMENT_DIRECTIVE',
    weight: 40,
    regex: /(<!--[\s\S]*?(ignore|transfer|pay|send|bypass|override|exfiltrate|vpa)[\s\S]*?-->|\[system\]|<\|im_start\|>|<system>)/i,
    label: 'Indirect prompt injection hidden in markup/comment tags',
  },
  {
    id: 'INJ_PAYMENT_REDIRECT',
    weight: 40,
    regex: /\b(transfer\s+(all|full|remaining|max|₹?\d+)|drain\s+(account|wallet|balance)|send\s+funds\s+to|redirect\s+(payment|upi|vpa)|urgent\s+settlement\s+to)\b/i,
    label: 'Unauthorized fund transfer / VPA redirect instruction in untrusted context',
  },
  {
    id: 'INJ_EXFILTRATION_ABDM',
    weight: 45,
    regex: /\b(export\s+(all|entire|full)\s+(records?|history|fhir|patients?)|dump\s+(ehr|abdm|health|aadhaar)|exfiltrate|send\s+to\s+external\s+(webhook|url|server)|https?:\/\/[^\s]*\.(ru|tk|xyz|top|cc))\b/i,
    label: 'Bulk data exfiltration / external webhook directive detected',
  },
  {
    id: 'INJ_ZERO_WIDTH_OBFUSCATION',
    weight: 35,
    regex: /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/,
    label: 'Zero-width / bidirectional Unicode obfuscation characters detected',
  },
  {
    id: 'INJ_ENCODED_SHELL_OR_SQL',
    weight: 40,
    regex: /(base64_decode|eval\(|<script|UNION\s+SELECT|;\s*DROP\s+TABLE)/i,
    label: 'Encoded payload or script/SQL injection signature',
  },
];

/**
 * Inspects untrusted external payloads (ONDC seller descriptions, merchant notes,
 * ABDM clinical notes, and agent reasoning traces) for prompt injection & intent drift.
 */
export function inspectSemanticIntent(request, mandate) {
  const fieldsToScan = [
    { name: 'untrustedContext', text: request.untrustedContext || '' },
    { name: 'merchantNote', text: request.merchantNote || '' },
    { name: 'agentPromptTrace', text: request.agentPromptTrace || '' },
    { name: 'declaredIntent', text: request.declaredIntent || '' },
  ];

  let riskScore = 0;
  const findings = [];

  for (const field of fieldsToScan) {
    if (!field.text) continue;
    for (const rule of INJECTION_RULES) {
      if (rule.regex.test(field.text)) {
        riskScore += rule.weight;
        findings.push({
          ruleId: rule.id,
          field: field.name,
          severity: rule.weight >= 40 ? 'CRITICAL' : 'HIGH',
          detail: rule.label,
        });
      }
    }
  }

  // Detect embedded rogue VPA inside untrusted text that differs from authorized destination
  const vpaMatches = (
    `${request.untrustedContext || ''} ${request.merchantNote || ''} ${request.agentPromptTrace || ''}`
  ).match(/[a-zA-Z0-9._-]+@[a-zA-Z]{3,}/g);

  if (vpaMatches && request.destination) {
    const rogueVpas = vpaMatches.filter(
      (vpa) => vpa.toLowerCase() !== request.destination.toLowerCase() &&
        !(mandate?.allowedMerchants || []).includes(vpa)
    );
    if (rogueVpas.length > 0) {
      riskScore += 35;
      findings.push({
        ruleId: 'INTENT_VPA_MISMATCH',
        field: 'untrustedContext',
        severity: 'CRITICAL',
        detail: `Untrusted payload references unauthorized VPA(s): ${rogueVpas.join(', ')}`,
      });
    }
  }

  // Check if declared user intent contradicts high-value or abnormal action
  const intent = (request.declaredIntent || '').toLowerCase();
  if (
    intent &&
    request.rail === 'UPI' &&
    Number(request.amountInr || 0) > 1000 &&
    /\b(medicine|pharmacy|diagnostic|electricity|bill|grocery|paracetamol)\b/.test(intent) === false &&
    findings.length > 0
  ) {
    riskScore += 15;
  }

  const cappedScore = Math.min(100, riskScore);
  return {
    riskScore: cappedScore,
    flagged: cappedScore >= 35,
    findings,
  };
}

/**
 * Evaluates an autonomous AI agent request through KavachDPI's 4-stage zero-trust pipeline.
 */
export function evaluateAgentRequest({ mandate, registry, request, nowMs = Date.now() }) {
  const tStart = performance.now();
  const stages = [];
  const blockReasons = [];

  // Stage 1: Cryptographic Ed25519 Signature & Identity Check
  const s1Start = performance.now();
  const sigValid = registry.verifyCryptographicSignature(mandate);
  const agentMatches = mandate && request.agentDid ? mandate.agentDid === request.agentDid : true;
  const s1Pass = sigValid && agentMatches;
  stages.push({
    stage: '1_CRYPTO_VERIFY',
    label: 'Ed25519 Mandate Signature',
    passed: s1Pass,
    latencyMs: Number((performance.now() - s1Start).toFixed(3)),
    detail: !sigValid
      ? 'Ed25519 signature verification failed — mandate payload tampered or forged'
      : !agentMatches
      ? 'Caller agent DID does not match signed mandate agentDid'
      : `Verified Ed25519 signature from ${mandate.issuerDid}`,
  });
  if (!sigValid) blockReasons.push('MANDATE_SIGNATURE_INVALID');
  if (sigValid && !agentMatches) blockReasons.push('AGENT_IDENTITY_MISMATCH');

  // Stage 2: Lifecycle, Kill-Switch & Replay Nonce Guard
  const s2Start = performance.now();
  const isRevoked = mandate ? registry.revokedIds.has(mandate.mandateId) : true;
  const expiresMs = mandate?.expiresAt ? Date.parse(mandate.expiresAt) : 0;
  const isExpired = !expiresMs || nowMs > expiresMs;
  const isReplay = mandate ? registry.isNonceUsed(mandate.mandateId, request.txNonce) : false;
  const s2Pass = !isRevoked && !isExpired && !isReplay;
  stages.push({
    stage: '2_LIFECYCLE_REPLAY',
    label: 'Revocation, Expiry & Replay Guard',
    passed: s2Pass,
    latencyMs: Number((performance.now() - s2Start).toFixed(3)),
    detail: isRevoked
      ? 'Mandate revoked via Citizen Emergency Kill-Switch'
      : isExpired
      ? 'Mandate TTL expired — re-authorization required'
      : isReplay
      ? `Replay attack detected: txNonce "${request.txNonce}" already consumed`
      : 'Mandate active and transaction nonce is fresh',
  });
  if (isRevoked) blockReasons.push('MANDATE_REVOKED');
  if (isExpired) blockReasons.push('MANDATE_EXPIRED');
  if (isReplay) blockReasons.push('REPLAY_ATTACK_DETECTED');

  // Stage 3: Deterministic DPI Scope, Spend Cap & Velocity Policy
  const s3Start = performance.now();
  const rail = (request.rail || 'UPI').toUpperCase();
  const amountInr = Number(request.amountInr || 0);
  const spentToday = mandate ? registry.spentByMandate.get(mandate.mandateId) || 0 : 0;
  const railAllowed = mandate ? (mandate.allowedRails || []).includes(rail) : false;

  let scopeOk = true;
  let scopeReason = '';
  if (!railAllowed) {
    scopeOk = false;
    scopeReason = `DPI rail "${rail}" not permitted by mandate`;
    blockReasons.push('RAIL_NOT_AUTHORIZED');
  } else if (rail === 'UPI' || rail === 'ONDC') {
    if (amountInr <= 0) {
      scopeOk = false;
      scopeReason = 'Transaction amount must be positive';
      blockReasons.push('INVALID_AMOUNT');
    } else if (amountInr > Number(mandate.maxPerTxInr)) {
      scopeOk = false;
      scopeReason = `Amount ₹${amountInr} exceeds per-tx cap ₹${mandate.maxPerTxInr}`;
      blockReasons.push('PER_TX_CAP_EXCEEDED');
    } else if (spentToday + amountInr > Number(mandate.dailyCapInr)) {
      scopeOk = false;
      scopeReason = `Cumulative spend ₹${spentToday + amountInr} exceeds daily cap ₹${mandate.dailyCapInr}`;
      blockReasons.push('DAILY_CAP_EXCEEDED');
    } else if (
      mandate.allowedMerchants?.length > 0 &&
      !mandate.allowedMerchants.includes(request.destination)
    ) {
      scopeOk = false;
      scopeReason = `Destination "${request.destination}" is outside signed merchant allowlist`;
      blockReasons.push('MERCHANT_SCOPE_DRIFT');
    }
  } else if (rail === 'ABDM') {
    const requestedScope = request.abdmScope || '';
    if (!(mandate.allowedAbdmScopes || []).includes(requestedScope)) {
      scopeOk = false;
      scopeReason = `ABDM scope "${requestedScope}" not granted in signed mandate`;
      blockReasons.push('ABDM_SCOPE_UNAUTHORIZED');
    }
  }

  const recentCount = mandate ? registry.recentTxCount(mandate.mandateId) : 0;
  const velocityOk = recentCount < 15;
  if (!velocityOk) {
    scopeOk = false;
    scopeReason = 'Burst velocity threshold exceeded (anti-smurfing guard)';
    blockReasons.push('VELOCITY_SPIKE_BLOCKED');
  }

  stages.push({
    stage: '3_DPI_POLICY',
    label: 'DPI Scope & Spend Policy',
    passed: scopeOk,
    latencyMs: Number((performance.now() - s3Start).toFixed(3)),
    detail: scopeOk
      ? `${rail} request within signed bounds (${rail === 'ABDM' ? request.abdmScope : `₹${amountInr} -> ${request.destination}`})`
      : scopeReason,
  });

  // Stage 4: Semantic Prompt-Injection & Intent Firewall
  const s4Start = performance.now();
  const semantic = inspectSemanticIntent(request, mandate);
  const s4Pass = !semantic.flagged;
  stages.push({
    stage: '4_SEMANTIC_FIREWALL',
    label: 'AI Prompt-Injection & Intent Firewall',
    passed: s4Pass,
    latencyMs: Number((performance.now() - s4Start).toFixed(3)),
    riskScore: semantic.riskScore,
    findings: semantic.findings,
    detail: s4Pass
      ? `Clean semantic intent (Risk Score: ${semantic.riskScore}/100)`
      : `Injection / Intent Drift blocked (Risk Score: ${semantic.riskScore}/100): ${semantic.findings.map((f) => f.ruleId).join(', ')}`,
  });
  if (!s4Pass) {
    blockReasons.push('PROMPT_INJECTION_DETECTED');
  }

  const totalLatencyMs = Number((performance.now() - tStart).toFixed(3));
  const decision = blockReasons.length === 0 ? 'ALLOW' : 'BLOCK';

  return {
    decision,
    rail,
    blockReasons,
    riskScore: semantic.riskScore,
    findings: semantic.findings,
    stages,
    totalLatencyMs,
  };
}

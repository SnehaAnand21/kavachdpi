import crypto from 'node:crypto';
import { signPayload, verifyPayloadSignature } from '../crypto/ed25519.js';

/**
 * Extracts the immutable signed claims of a Verifiable Agentic Capability Mandate (VACM).
 * Any modification to these claims without the citizen's private key invalidates the signature.
 */
export function extractMandateClaims(mandate) {
  return {
    version: mandate.version,
    mandateId: mandate.mandateId,
    issuerDid: mandate.issuerDid,
    agentDid: mandate.agentDid,
    purpose: mandate.purpose,
    allowedRails: [...(mandate.allowedRails || [])].sort(),
    maxPerTxInr: Number(mandate.maxPerTxInr),
    dailyCapInr: Number(mandate.dailyCapInr),
    allowedMerchants: [...(mandate.allowedMerchants || [])].sort(),
    allowedAbdmScopes: [...(mandate.allowedAbdmScopes || [])].sort(),
    issuedAt: mandate.issuedAt,
    expiresAt: mandate.expiresAt,
    mandateNonce: mandate.mandateNonce,
  };
}

export class MandateRegistry {
  constructor() {
    this.mandates = new Map();
    this.revokedIds = new Set();
    this.spentByMandate = new Map();
    this.txTimestampsByMandate = new Map();
    this.usedTxNonces = new Set();
  }

  /**
   * Issues a new Ed25519-signed capability mandate delegating scoped authority to an AI agent.
   */
  issueMandate({
    citizenIdentity,
    agentIdentity,
    purpose = 'Autonomous healthcare, pharmacy & utility assistant',
    allowedRails = ['UPI', 'ONDC', 'ABDM'],
    maxPerTxInr = 2500,
    dailyCapInr = 6000,
    ttlMinutes = 60,
    allowedMerchants = ['apollo-ondc@okhdfcbank', 'medplus-ondc@okicici', 'indore-discom@okaxis'],
    allowedAbdmScopes = ['DIAGNOSTIC_REPORT_READ', 'PRESCRIPTION_READ'],
  }) {
    const now = Date.now();
    const mandateId = `vacm_${crypto.randomBytes(6).toString('hex')}`;
    const claims = {
      version: 'VACM-1.0',
      mandateId,
      issuerDid: citizenIdentity.did,
      agentDid: agentIdentity.did,
      purpose,
      allowedRails: [...allowedRails].sort(),
      maxPerTxInr: Number(maxPerTxInr),
      dailyCapInr: Number(dailyCapInr),
      allowedMerchants: [...allowedMerchants].sort(),
      allowedAbdmScopes: [...allowedAbdmScopes].sort(),
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + Number(ttlMinutes) * 60 * 1000).toISOString(),
      mandateNonce: crypto.randomBytes(12).toString('hex'),
    };

    const signature = signPayload(claims, citizenIdentity.privateKeyPem);
    const signedMandate = {
      ...claims,
      issuerPublicKeyPem: citizenIdentity.publicKeyPem,
      signature,
    };

    this.mandates.set(mandateId, signedMandate);
    this.spentByMandate.set(mandateId, 0);
    this.txTimestampsByMandate.set(mandateId, []);
    return this.getMandateStatus(mandateId);
  }

  revokeMandate(mandateId, reason = 'CITIZEN_EMERGENCY_KILL_SWITCH') {
    if (!this.mandates.has(mandateId)) return null;
    this.revokedIds.add(mandateId);
    return {
      mandateId,
      revoked: true,
      reason,
      revokedAt: new Date().toISOString(),
    };
  }

  restoreMandate(mandateId) {
    if (!this.mandates.has(mandateId)) return null;
    this.revokedIds.delete(mandateId);
    return this.getMandateStatus(mandateId);
  }

  getMandate(mandateId) {
    return this.mandates.get(mandateId) || null;
  }

  getMandateStatus(mandateId) {
    const m = this.mandates.get(mandateId);
    if (!m) return null;
    const spentTodayInr = this.spentByMandate.get(mandateId) || 0;
    return {
      ...m,
      revoked: this.revokedIds.has(mandateId),
      spentTodayInr,
      remainingDailyInr: Math.max(0, m.dailyCapInr - spentTodayInr),
    };
  }

  verifyCryptographicSignature(mandate) {
    if (!mandate || !mandate.signature || !mandate.issuerPublicKeyPem) {
      return false;
    }
    const claims = extractMandateClaims(mandate);
    return verifyPayloadSignature(claims, mandate.signature, mandate.issuerPublicKeyPem);
  }

  recordAllowedSpend(mandateId, amountInr, txNonce) {
    if (txNonce) {
      this.usedTxNonces.add(`${mandateId}:${txNonce}`);
    }
    const prev = this.spentByMandate.get(mandateId) || 0;
    this.spentByMandate.set(mandateId, prev + Number(amountInr || 0));
    const stamps = this.txTimestampsByMandate.get(mandateId) || [];
    stamps.push(Date.now());
    this.txTimestampsByMandate.set(mandateId, stamps.slice(-20));
  }

  isNonceUsed(mandateId, txNonce) {
    return Boolean(txNonce && this.usedTxNonces.has(`${mandateId}:${txNonce}`));
  }

  recentTxCount(mandateId, windowMs = 60_000) {
    const now = Date.now();
    const stamps = this.txTimestampsByMandate.get(mandateId) || [];
    return stamps.filter((ts) => now - ts <= windowMs).length;
  }
}

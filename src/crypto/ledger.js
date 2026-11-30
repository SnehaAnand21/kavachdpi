import { canonicalStringify, sha256Hex, signPayload, verifyPayloadSignature } from './ed25519.js';

/**
 * Tamper-evident SHA-256 hash-chained & gateway-signed audit ledger.
 * Every ALLOW or BLOCK decision across UPI / ONDC / ABDM is chained to the prior entry.
 */
export class AuditLedger {
  constructor(gatewayIdentity) {
    this.gatewayIdentity = gatewayIdentity;
    this.entries = [];
  }

  append(event) {
    const index = this.entries.length;
    const prevHash = index === 0 ? '0'.repeat(64) : this.entries[index - 1].entryHash;
    const timestamp = new Date().toISOString();

    const body = {
      index,
      timestamp,
      prevHash,
      ...event,
    };

    const entryHash = sha256Hex(canonicalStringify(body));
    const gatewaySignature = signPayload(
      { entryHash, index, decision: event.decision, rail: event.rail },
      this.gatewayIdentity.privateKeyPem
    );

    const record = {
      ...body,
      entryHash,
      gatewaySignature,
    };
    this.entries.push(record);
    return record;
  }

  list(limit = 50) {
    return this.entries.slice(-limit).reverse();
  }

  verifyIntegrity() {
    for (let i = 0; i < this.entries.length; i++) {
      const entry = this.entries[i];
      const expectedPrev = i === 0 ? '0'.repeat(64) : this.entries[i - 1].entryHash;
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, brokenAtIndex: i, reason: 'PREV_HASH_MISMATCH' };
      }

      const { entryHash, gatewaySignature, ...body } = entry;
      const recomputedHash = sha256Hex(canonicalStringify(body));
      if (recomputedHash !== entryHash) {
        return { valid: false, brokenAtIndex: i, reason: 'ENTRY_HASH_TAMPERED' };
      }

      const sigValid = verifyPayloadSignature(
        { entryHash, index: entry.index, decision: entry.decision, rail: entry.rail },
        gatewaySignature,
        this.gatewayIdentity.publicKeyPem
      );
      if (!sigValid) {
        return { valid: false, brokenAtIndex: i, reason: 'GATEWAY_SIGNATURE_INVALID' };
      }
    }
    return {
      valid: true,
      totalEntries: this.entries.length,
      headHash: this.entries.length ? this.entries[this.entries.length - 1].entryHash : '0'.repeat(64),
    };
  }
}

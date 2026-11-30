import crypto from 'node:crypto';

/**
 * Recursively canonicalizes a JSON-compatible value so signatures remain
 * deterministic regardless of object key insertion order.
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
  return `{${entries.join(',')}}`;
}

/**
 * Generates an Ed25519 keypair in PEM format along with a short DID fingerprint.
 */
export function generateEd25519Identity(prefix = 'citizen') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const fingerprint = sha256Hex(publicKey).slice(0, 16);
  return {
    did: `did:dpi:in:${prefix}:${fingerprint}`,
    fingerprint,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
  };
}

/**
 * Signs a canonical JSON payload using an Ed25519 private key (PKCS#8 PEM).
 */
export function signPayload(payload, privateKeyPem) {
  const canonical = canonicalStringify(payload);
  const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKeyPem);
  return signature.toString('base64url');
}

/**
 * Verifies a base64url Ed25519 signature over a canonical JSON payload.
 */
export function verifyPayloadSignature(payload, signatureB64Url, publicKeyPem) {
  try {
    const canonical = canonicalStringify(payload);
    const sigBuf = Buffer.from(signatureB64Url, 'base64url');
    return crypto.verify(null, Buffer.from(canonical, 'utf8'), publicKeyPem, sigBuf);
  } catch {
    return false;
  }
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

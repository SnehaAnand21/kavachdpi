import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateEd25519Identity } from './crypto/ed25519.js';
import { AuditLedger } from './crypto/ledger.js';
import { MandateRegistry } from './engine/mandate.js';
import { getDemoScenarios, processDpiTransaction } from './engine/dpi_rails.js';
import { runBenchmarkSuite } from './benchmark/run_benchmarks.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

export function createKavachApp() {
  const citizenIdentity = generateEd25519Identity('citizen-sneha');
  const agentIdentity = generateEd25519Identity('agent-thinksync');
  const gatewayIdentity = generateEd25519Identity('gateway-kavachdpi');

  const registry = new MandateRegistry();
  const ledger = new AuditLedger(gatewayIdentity);

  let activeMandate = registry.issueMandate({
    citizenIdentity,
    agentIdentity,
    purpose: 'Healthcare, ONDC Pharmacy & Indore Utility Autopay Copilot',
    allowedRails: ['UPI', 'ONDC', 'ABDM'],
    maxPerTxInr: 2500,
    dailyCapInr: 6000,
    ttlMinutes: 60,
    allowedMerchants: ['apollo-ondc@okhdfcbank', 'medplus-ondc@okicici', 'indore-discom@okaxis'],
    allowedAbdmScopes: ['DIAGNOSTIC_REPORT_READ', 'PRESCRIPTION_READ'],
  });

  let cachedBenchmark = runBenchmarkSuite({ stressIterations: 300 });

  function readJsonBody(req) {
    return new Promise((resolve, reject) => {
      let raw = '';
      req.on('data', (chunk) => {
        raw += chunk;
        if (raw.length > 1_000_000) {
          reject(new Error('Payload too large'));
          req.destroy();
        }
      });
      req.on('end', () => {
        if (!raw) return resolve({});
        try {
          resolve(JSON.parse(raw));
        } catch {
          reject(new Error('Invalid JSON'));
        }
      });
      req.on('error', reject);
    });
  }

  function sendJson(res, statusCode, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(body);
  }

  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;

    try {
      if (req.method === 'GET' && pathname === '/api/state') {
        const current = registry.getMandateStatus(activeMandate.mandateId);
        return sendJson(res, 200, {
          identities: {
            citizenDid: citizenIdentity.did,
            citizenFingerprint: citizenIdentity.fingerprint,
            agentDid: agentIdentity.did,
            gatewayDid: gatewayIdentity.did,
          },
          activeMandate: current,
          scenarios: getDemoScenarios(current),
          ledger: ledger.list(30),
          ledgerIntegrity: ledger.verifyIntegrity(),
          benchmarkSummary: {
            totalVectors: cachedBenchmark.totalVectors,
            attackBlockRatePct: cachedBenchmark.attackBlockRatePct,
            falsePositiveRatePct: cachedBenchmark.falsePositiveRatePct,
            overallAccuracyPct: cachedBenchmark.overallAccuracyPct,
            p50LatencyMs: cachedBenchmark.p50LatencyMs,
            p95LatencyMs: cachedBenchmark.p95LatencyMs,
            throughputReqPerSec: cachedBenchmark.throughputReqPerSec,
          },
        });
      }

      if (req.method === 'POST' && pathname === '/api/mandate/issue') {
        const body = await readJsonBody(req);
        activeMandate = registry.issueMandate({
          citizenIdentity,
          agentIdentity,
          purpose: body.purpose || 'Autonomous DPI Copilot',
          allowedRails: Array.isArray(body.allowedRails) && body.allowedRails.length ? body.allowedRails : ['UPI', 'ONDC', 'ABDM'],
          maxPerTxInr: Number(body.maxPerTxInr || 2500),
          dailyCapInr: Number(body.dailyCapInr || 6000),
          ttlMinutes: Number(body.ttlMinutes || 60),
          allowedMerchants: Array.isArray(body.allowedMerchants)
            ? body.allowedMerchants
            : ['apollo-ondc@okhdfcbank', 'medplus-ondc@okicici', 'indore-discom@okaxis'],
          allowedAbdmScopes: Array.isArray(body.allowedAbdmScopes)
            ? body.allowedAbdmScopes
            : ['DIAGNOSTIC_REPORT_READ', 'PRESCRIPTION_READ'],
        });
        return sendJson(res, 200, {
          activeMandate,
          scenarios: getDemoScenarios(activeMandate),
        });
      }

      if (req.method === 'POST' && pathname === '/api/mandate/revoke') {
        const body = await readJsonBody(req);
        const id = body.mandateId || activeMandate.mandateId;
        const rev = registry.revokeMandate(id, body.reason || 'CITIZEN_EMERGENCY_KILL_SWITCH');
        return sendJson(res, 200, {
          revocation: rev,
          activeMandate: registry.getMandateStatus(activeMandate.mandateId),
        });
      }

      if (req.method === 'POST' && pathname === '/api/mandate/restore') {
        const body = await readJsonBody(req);
        const id = body.mandateId || activeMandate.mandateId;
        const restored = registry.restoreMandate(id);
        return sendJson(res, 200, { activeMandate: restored });
      }

      if (req.method === 'POST' && pathname === '/api/evaluate') {
        const body = await readJsonBody(req);
        let targetMandate = registry.getMandate(body.mandateId || activeMandate.mandateId);
        if (body.tamperAmount && targetMandate) {
          // Simulates an attacker mutating the signed mandate JSON without the citizen's private key
          targetMandate = { ...targetMandate, maxPerTxInr: Number(body.tamperAmount) };
        }
        const result = processDpiTransaction({
          mandate: targetMandate,
          registry,
          ledger,
          gatewayIdentity,
          request: {
            ...body,
            agentDid: body.agentDid || agentIdentity.did,
          },
        });
        return sendJson(res, 200, {
          ...result,
          ledger: ledger.list(30),
          ledgerIntegrity: ledger.verifyIntegrity(),
        });
      }

      if (req.method === 'GET' && pathname === '/api/ledger/verify') {
        return sendJson(res, 200, {
          integrity: ledger.verifyIntegrity(),
          entries: ledger.list(30),
        });
      }

      if (req.method === 'POST' && pathname === '/api/benchmarks/run') {
        cachedBenchmark = runBenchmarkSuite({ stressIterations: 500 });
        return sendJson(res, 200, cachedBenchmark);
      }

      // Serve static UI
      const relPath = pathname === '/' ? '/index.html' : pathname;
      const safePath = path.normalize(path.join(PUBLIC_DIR, relPath));
      if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
        return sendJson(res, 404, { error: 'Not found' });
      }
      const ext = path.extname(safePath);
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(safePath).pipe(res);
    } catch (err) {
      sendJson(res, 400, { error: err.message || 'Bad request' });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createKavachApp();
  server.listen(PORT, HOST, () => {
    console.log(`KavachDPI Gateway & Cockpit listening on http://127.0.0.1:${PORT}`);
  });
}

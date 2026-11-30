# KavachDPI — Zero-Trust Agentic Firewall & Verifiable Mandate Layer for India's DPI (2036)

> **Build 2036 (TiE Global Summit Indore × Hack2skill)**  
> **Challenge:** Digital Infrastructure (`DPI · Cybersecurity · Cloud · Trust`)  
> **Team:** ThinkSync | **Team Leader:** Gopika.S  
> **Solution Deck:** [Build_2036_KavachDPI_ThinkSync.pptx](./Build_2036_KavachDPI_ThinkSync.pptx) · [Build_2036_KavachDPI_ThinkSync.pdf](./Build_2036_KavachDPI_ThinkSync.pdf)  
> **Live Interactive Prototype:** https://snehaanand21.github.io/kavachdpi/  
> **Demo Video (`Team_ThinkSync_Demovideo_KavachDPI.mp4`):** https://drive.google.com/file/d/1wis2fABM1VpWpB1wk-XyKpIlQSSg/view?usp=sharing

---

## Live Prototype Preview (Desktop & Mobile Responsive)

![KavachDPI Live Desktop Cockpit](./docs/assets/live_desktop_cockpit.png)

<p align="center">
  <img src="./docs/assets/live_mobile_cockpit.png" alt="KavachDPI Responsive Mobile View" width="320" />
  <img src="./docs/assets/architecture.png" alt="KavachDPI Layered Architecture" width="540" />
</p>

---

## The 2036 Problem
India's Digital Public Infrastructure (**UPI, ONDC, ABDM, Account Aggregator**) was engineered to authenticate **humans** (via Aadhaar, OTP, and device binding).  
By **2036**, millions of **autonomous AI agents** will initiate payments, negotiate ONDC commerce, and fetch ABDM health records on citizens' behalf. Today's DPI has **zero cryptographic mechanism** to verify:
1. Whether a human *actually delegated* scoped authority to an AI agent,
2. Whether the agent's action stays within spend/merchant/data limits, or
3. Whether the agent was **hijacked mid-flight via indirect prompt injection** inside a malicious merchant listing or clinical note.

## What KavachDPI Does
**KavachDPI** sits as a sub-millisecond **Zero-Trust Edge Gateway** between AI Agents and India's DPI rails:

1. **Ed25519 Verifiable Agentic Capability Mandates (`VACM-1.0`):** Citizens cryptographically sign scoped mandates (`maxPerTxInr`, `dailyCapInr`, `allowedRails`, `allowedMerchants`, `allowedAbdmScopes`, `expiresAt`, `mandateNonce`). Any tampering invalidates the Ed25519 signature immediately.
2. **4-Stage Real-Time Verification Pipeline:**
   - **Gate 1 — Ed25519 Signature & DID Binding:** Rejects forged or mutated mandates and rogue agent DIDs.
   - **Gate 2 — Kill-Switch, TTL & Replay Guard:** Instant citizen revocation (`EMERGENCY_KILL_SWITCH`) + consumed `txNonce` replay prevention.
   - **Gate 3 — Deterministic DPI Scope & Spend Policy:** Enforces per-transaction caps, cumulative daily spend limits, merchant VPA allowlists, ABDM FHIR read scopes, and anti-smurfing velocity bounds.
   - **Gate 4 — AI-Resilient Prompt-Injection & Intent Firewall:** Detects hidden HTML/Markdown comment injections, system overrides, zero-width Unicode obfuscation, external webhook exfiltration, and VPA hijack mismatches.
3. **Tamper-Evident SHA-256 Hash-Chained Audit Ledger:** Every `ALLOW` and `BLOCK` decision is chained (`prevHash` → `entryHash`) and gateway-signed for regulatory/dispute auditability.

---

## Solution Deck (PPT & PDF — Build 2036 Template)
Both presentation formats follow the official **14-slide Build 2036 (TiE Global Summit Indore × Hack2skill)** template and include generated system architecture, process flow, wireframe, prototype snapshot, and benchmark visuals:
- **PowerPoint Deck (`.pptx`):** [`Build_2036_KavachDPI_ThinkSync.pptx`](./Build_2036_KavachDPI_ThinkSync.pptx) (`851.8 KB`)
- **Submission PDF (`.pdf`):** [`Build_2036_KavachDPI_ThinkSync.pdf`](./Build_2036_KavachDPI_ThinkSync.pdf) (`924.1 KB`, ready for Hack2skill upload under 5 MB)
- **Deck Generator & Diagrams:** [`docs/generate_deck.py`](./docs/generate_deck.py) and [`docs/assets/`](./docs/assets)

---

## Verified Benchmark Results (`node src/benchmark/run_benchmarks.js`)
Evaluated across **24 adversarial & legitimate vectors** (8 legitimate UPI/ONDC/ABDM flows + 16 attack vectors) plus **500 stress iterations**:
- **Overall Accuracy:** `100%` (`24 / 24` passed)
- **Attack Block Rate:** `100%` (`16 / 16` blocked)
- **False Positive Rate:** `0%` (`0 / 8` false blocks)
- **Edge Latency:** `0.432 ms` (p50) · `0.655 ms` (p95) · `0.987 ms` (p99)
- **Single-Node Throughput:** `~2,088 req/s`

---

## Quick Start (Zero External Dependencies — Node.js >= 20)

```bash
# 1. Run unit & adversarial test suite
npm test

# 2. Run 24-vector security & latency benchmark
npm run bench

# 3. Start the KavachDPI Gateway & Live Red-Team Cockpit
npm start
# Open http://127.0.0.1:8787
```

---

## Project Structure
```text
kavachdpi/
├── src/
│   ├── crypto/
│   │   ├── ed25519.js           # Canonical JSON serialization & Ed25519 signing/verification
│   │   └── ledger.js            # SHA-256 hash-chained & gateway-signed audit ledger
│   ├── engine/
│   │   ├── mandate.js           # VACM-1.0 mandate registry, spend tracker & emergency kill-switch
│   │   ├── firewall.js          # 4-stage zero-trust pipeline & prompt-injection detector
│   │   └── dpi_rails.js         # UPI, ONDC & ABDM rail simulator + verifiable receipts
│   ├── benchmark/
│   │   └── run_benchmarks.js    # 24-vector security + 500-iteration latency benchmark
│   └── server.js                # HTTP REST API & static cockpit server
├── public/                      # Interactive Trust Cockpit & Red-Team Attack Lab UI
├── tests/                       # Automated test suite (node:test)
└── docs/                        # Architecture diagrams, PPTX & PDF solution deck
```

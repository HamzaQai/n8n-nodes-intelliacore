# `n8n-nodes-intelliacore` (`v1.1.0`)

**Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it.**

Official [n8n](https://n8n.io) community node + **4 importable JSON workflows** for **Intelliacore** (`https://intelliacore.fr/en/`) — covering **Threat Check API**, **Brand Watch**, and **Supplier & Invoice Check**, and separating **proven** findings from **reported** sightings on open threat lists with source origin and observation date.

Also supports **`usableAsTool: true`** so n8n **AI Agent** nodes can invoke Intelliacore autonomously.

---

## Ready-to-Import JSON Workflows (Zero Setup)

Import any JSON file from [`workflows/`](./workflows/) directly into n8n (**Workflows → Import from File**):

| Workflow | Use Case | File |
| --- | --- | --- |
| **SEPA IBAN & Supplier Wire Gate** | Screen supplier IBANs & payment requests before executing wires | [`workflows/sepa-iban-fraud-gate.json`](./workflows/sepa-iban-fraud-gate.json) |
| **Brand Impersonation & Lookalike Scan** | Spot third-party lookalike domains targeting your brand (official domain excluded) | [`workflows/brand-impersonation-scan.json`](./workflows/brand-impersonation-scan.json) |
| **Crypto Withdrawal OFAC & Drainer Guard** | Screen 7-chain wallets (5-chain OFAC SDN + live BTC/ETH/TRX intel) before OTC/exchange payout | [`workflows/crypto-withdrawal-guard.json`](./workflows/crypto-withdrawal-guard.json) |
| **Batch Phishing URL & Domain SOC Triage** | Screen up to 100 mixed indicators in a single synchronous API call | [`workflows/phishing-url-soc-triage.json`](./workflows/phishing-url-soc-triage.json) |

---

## Get Your API Key (or Run No-Code Reports)

- **Free Sandbox API key (500 checks/month, no credit card)**: https://intelliacore.fr/en/offer/#abonnement-direct
- **Prepaid Credit Packs (no subscription — €29 / €99 / €299)**: https://intelliacore.fr/en/offer/
- **No-Code One-Time A4 Reports (€9–€29 EUR, 1-click live public previews)**: [Supplier & Invoice Check (€19)](https://intelliacore.fr/en/products/supplier-rib-compliance/) · [Brand Watch (€29)](https://intelliacore.fr/en/products/brand-phishing-monitoring/) · [Crypto Wallet & OFAC Check (€19)](https://intelliacore.fr/en/products/crypto-wallet-investigation/) · [Website Audit (€9)](https://intelliacore.fr/en/products/merchant-website-trust-audit/)
- **Browser Extension (Chrome & Edge MV3, zero tracking)**: [Intelliacore Guardian v2.0 (Chrome Web Store)](https://chromewebstore.google.com/detail/dndekfddancdmcedkkaggdpcnlkaicop)
- **MCP Server (Official MCP Registry)**: https://github.com/HamzaQai/intelliacore-mcp-afip (`https://api.intelliacore.fr/mcp`)

*(Note: `Inspect Invoice / Bank Details` and `Inspect Email (.EML)` also work without an API key.)*

---

## 8 Built-In Operations

| Operation | Offer | Endpoint | Description |
| --- | --- | --- | --- |
| **Screen Identifier** (`screenIdentifier`) | **Threat Check API** | `POST /api/v1/screening/check` | Check an IBAN, E.164 phone, 7-chain crypto wallet (`BTC/ETH/TRX/LTC/XRP/TON/SOL`), domain, URL, email, or BIC. |
| **Screen Batch** (`screenBatch`) | **Threat Check API** | `POST /api/v1/screening/batch` | Check 1 to 100 mixed identifiers in a single synchronous request. |
| **Inspect Invoice / Bank Details** (`inspectInvoiceRib`) | **Supplier & Invoice Check** | `POST /api/v1/acquisition/inspect-document` | Zero-storage RAM check of supplier invoices & bank details (text or base64 PDF `<= 5 MB`): Mod-97, IBAN/BIC alignment, bank/company registries where covered (`not_checked` otherwise — see [Coverage](https://intelliacore.fr/en/coverage/)), and `%%EOF >= 3` PDF edit markers. |
| **Inspect Email (.EML)** (`inspectEmailEml`) | **Supplier & Invoice Check** | `POST /api/v1/acquisition/ingest-eml` | Zero-network RFC 5322 `.eml` header & body spoofing/BEC/link analyzer. |
| **Audit Storefront** (`auditStorefront`) | **Threat Check API** | `POST /api/v1/self-serve/storefront-audit` | Merchant & e-commerce website risk check: live RDAP domain age, TLS cert, DNS MX/SPF/DMARC, lexical ML (`v4`), HTTP liveness, and attributed threat signals. |
| **Monitor Brand** (`monitorBrand`) | **Brand Watch** | `POST /api/v1/self-serve/brand-monitor` | Detect typosquatting, Punycode homograph, and 24-permutation live DNS + CT log lookalike domains targeting your brand while excluding official domains. *(Recurring monitoring subscriptions: coming soon.)* |
| **Crypto Wallet Intel** (`cryptoWalletIntel`) | **Threat Check API** | `POST /api/v1/self-serve/crypto-intel` | Inspect 5-chain OFAC SDN status, live `BTC`/`ETH`/`TRX`/`SOL`/`TON` RPC balance & activity, and BTC 1-hop outbound recipients. |
| **Company KYB Check** (`companyKybCheck`) | **Supplier & Invoice Check** | `GET /api/v1/self-serve/regulator-cross-check` | Corporate registry & public warning-list cross-check: France (`INSEE/SIRENE`), UK (`Companies House`), EU VAT (`VIES`), global `GLEIF LEI`, and 11-country bank directory (`not_checked` when unconnected). |

---

## Build From Source

```bash
npm install
npm run typecheck
npm run build
npm test
```

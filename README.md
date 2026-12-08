# `n8n-nodes-intelliacore` (`v1.2.0`)

**Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it.**

Official [n8n](https://n8n.io) community node + **7 importable JSON workflows** for **Intelliacore** (`https://intelliacore.fr/en/`) — covering **Threat Check API**, **Brand Watch**, **Supplier & Invoice Check**, and **Document API v1** (PDF, Factur-X/CII/UBL XML, ZIP batch up to 50 invoices, bank-details-change comparison, ISO 20022 SEPA `pain.001` batch audit with N vs N-1 diff, and inbound `.eml` BEC triage), separating **proven** findings from **reported** sightings on open threat lists with source origin and observation date.

Also supports **`usableAsTool: true`** so n8n **AI Agent** nodes can invoke Intelliacore autonomously.

---

## Ready-to-Import JSON Workflows (Zero Setup)

Import any JSON file from [`workflows/`](./workflows/) directly into n8n (**Workflows → Import from File**):

| Workflow | Use Case | File |
| --- | --- | --- |
| **Pre-Bank SEPA XML `pain.001` Batch Audit** *(New)* | Audit ISO 20022 SEPA `pain.001` payment files up to 500 transfers (IBAN/BIC, shared IBANs, duplicates, threat feeds, optional N vs N-1 diff) via `POST /api/v1/documents/sepa/inspect` | [`workflows/sepa-pain001-batch-audit.json`](./workflows/sepa-pain001-batch-audit.json) |
| **Inbound Supplier Email (`.EML`) BEC Triage** *(New)* | Inspect forwarded `.eml` / Postmark / Mailgun webhooks (RFC 5322 headers, nested forwards, PDF/Factur-X attachments) in RAM via `POST /api/v1/documents/inbound-email/inspect` | [`workflows/inbound-email-bec-triage.json`](./workflows/inbound-email-bec-triage.json) |
| **Invoice Inbox Factur-X & IBAN Check** | Auto-inspect incoming email PDF/Factur-X/UBL attachments and route by forensic level (`high` / `medium` / `low`) | [`workflows/invoice-inbox-facturx-check.json`](./workflows/invoice-inbox-facturx-check.json) |
| **SEPA IBAN & Supplier Wire Gate** | Screen supplier IBANs & payment requests before executing wires | [`workflows/sepa-iban-fraud-gate.json`](./workflows/sepa-iban-fraud-gate.json) |
| **Brand Impersonation & Lookalike Scan** | Spot third-party lookalike domains targeting your brand (official domain excluded) | [`workflows/brand-impersonation-scan.json`](./workflows/brand-impersonation-scan.json) |
| **Crypto Withdrawal OFAC & Drainer Guard** | Screen 7-chain wallets (5-chain OFAC SDN + live BTC/ETH/TRX intel) before OTC/exchange payout | [`workflows/crypto-withdrawal-guard.json`](./workflows/crypto-withdrawal-guard.json) |
| **Batch Phishing URL & Domain SOC Triage** | Screen up to 100 mixed indicators in a single synchronous API call | [`workflows/phishing-url-soc-triage.json`](./workflows/phishing-url-soc-triage.json) |

---

## Installation

In your n8n instance, go to **Settings → Community Nodes → Install** and enter:

```text
n8n-nodes-intelliacore
```

## Get Your API Key, Free Browser Tools, or No-Code Reports

- **Free Sandbox API key (500 checks/month, no credit card)**: https://intelliacore.fr/en/offer/#abonnement-direct
- **Prepaid Credit Packs (no subscription, 365-day validity — €29 / €99 / €299)**: https://intelliacore.fr/en/offer/
- **Free Zero-Upload Browser Tools (100 % local in your browser)**: [SEPA XML `pain.001` Checker](https://intelliacore.fr/en/tools/sepa-xml-checker/) · [Factur-X / ZUGFeRD / UBL Reader](https://intelliacore.fr/en/tools/factur-x-reader/) · [Supplier CSV Checker](https://intelliacore.fr/en/tools/supplier-csv-checker/)
- **No-Code One-Time A4 Reports (€9–€99 EUR net — VAT not applicable, FR art. 293 B CGI)**: [SEPA XML `pain.001` Batch Audit (€39 / €99)](https://intelliacore.fr/en/products/sepa-pain001-batch-audit/) · [Supplier & Invoice Check (€19)](https://intelliacore.fr/en/products/supplier-rib-compliance/) · [Bank Details Change Double Check (€29)](https://intelliacore.fr/en/products/rib-change-double-check/) · [Invoice Batch Analysis — up to 50 PDF/XML (€39 / €99)](https://intelliacore.fr/en/products/invoice-batch-analysis/) · [Brand Watch (€29)](https://intelliacore.fr/en/products/brand-phishing-monitoring/) · [Crypto Wallet & OFAC Check (€19)](https://intelliacore.fr/en/products/crypto-wallet-investigation/) · [Website Audit (€9)](https://intelliacore.fr/en/products/merchant-website-trust-audit/)
- **Browser Extension (Chrome & Edge MV3, zero tracking)**: [Intelliacore Guardian (Chrome Web Store)](https://chromewebstore.google.com/detail/dndekfddancdmcedkkaggdpcnlkaicop)
- **MCP Server (Official MCP Registry, 16 tools / 12 remote)**: https://github.com/HamzaQai/intelliacore-mcp-afip (`https://api.intelliacore.fr/mcp`)

*(Note: `Inspect Invoice / RIB` and `Inspect Email (.EML)` also work without an API key.)*

---

## 11 Built-In Operations (`v1.2.0`)

| Operation | Offer | Endpoint | Description |
| --- | --- | --- | --- |
| **Screen Identifier** (`screenIdentifier`) | **Threat Check API** | `POST /api/v1/screening/check` | Check an IBAN, E.164 phone, 7-chain crypto wallet (`BTC/ETH/TRX/LTC/XRP/TON/SOL`), domain, URL, email, or BIC. |
| **Screen Batch** (`screenBatch`) | **Threat Check API** | `POST /api/v1/screening/batch` | Check 1 to 100 mixed identifiers in a single synchronous request. |
| **Inspect Invoice / RIB** (`inspectInvoiceRib`) | **Supplier & Invoice Check** | `POST /api/v1/acquisition/inspect-document` | Zero-storage RAM check of supplier invoices & bank details (text, PDF `<= 5 MB`, or Factur-X/UBL XML): Mod-97, IBAN/BIC alignment, bank/company registries where covered (`not_checked` otherwise — see [Coverage](https://intelliacore.fr/en/coverage/)), and `%%EOF >= 3` PDF edit markers. |
| **Inspect Email (.EML)** (`inspectEmailEml`) | **Supplier & Invoice Check** | `POST /api/v1/acquisition/ingest-eml` | Zero-network RFC 5322 `.eml` header & body spoofing/BEC/link analyzer. |
| **Audit Storefront** (`auditStorefront`) | **Threat Check API** | `POST /api/v1/self-serve/storefront-audit` | Merchant & e-commerce website risk check: live RDAP domain age, TLS cert, DNS MX/SPF/DMARC, lexical ML (`v4`), HTTP liveness, and attributed threat signals. |
| **Monitor Brand** (`monitorBrand`) | **Brand Watch** | `POST /api/v1/self-serve/brand-monitor` | Detect typosquatting, Punycode homograph, and 24-permutation live DNS + CT log lookalike domains targeting your brand while excluding official domains. *(Recurring monitoring subscriptions: coming soon.)* |
| **Crypto Wallet Intel** (`cryptoWalletIntel`) | **Threat Check API** | `POST /api/v1/self-serve/crypto-intel` | Inspect 5-chain OFAC SDN status, live `BTC`/`ETH`/`TRX`/`SOL`/`TON` RPC balance & activity, and BTC 1-hop outbound recipients. |
| **Company KYB Check** (`companyKybCheck`) | **Supplier & Invoice Check** | `GET /api/v1/self-serve/regulator-cross-check` | Corporate registry & public warning-list cross-check: France (`INSEE/SIRENE`), UK (`Companies House`), EU VAT (`VIES`), global `GLEIF LEI`, and 11-country bank directory (`not_checked` when unconnected). |
| **Inspect Invoice (Binary / XML)** (`inspectInvoice`) | **Document API v1** | `POST /api/v1/documents/invoice/inspect` | Authenticated zero-storage check of a binary PDF (`<= 10 MiB`) or Factur-X/CII/UBL XML (`<= 2 MB`) invoice in RAM (15 credits, retry-safe SHA-256 idempotency key). |
| **Inspect Invoice Batch (ZIP)** (`inspectInvoiceBatch`) | **Document API v1** | `POST /api/v1/documents/lot/inspect` | Authenticated zero-storage check of a binary ZIP archive of up to 50 PDF/XML invoices (`<= 25 MiB`) with cross-invoice IBAN/entity/duplicate checks (10 credits/file, retry-safe idempotency). |
| **Compare Bank Details Change** (`compareRibChange`) | **Document API v1** | `POST /api/v1/documents/rib-change/compare` | Authenticated zero-storage before/after bank-details-change comparison (new PDF/XML vs previous document or previous IBAN) with structured diff and two-validator callback checklist (20 credits, retry-safe idempotency). |

> **Governance**: Every output is a timestamped technical signal, verifiable with Intelliacore — **a signal, not proof**. Missing score = `not_measured` (`null`), inconclusive = `inconclusive`, unconnected country sub-check = `not_checked`.

---

## Build From Source

```bash
npm ci
npm run typecheck
npm run build
npm test
```

# `n8n-nodes-intelliacore` (`v1.1.0`)

**Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it.**

Official [n8n](https://n8n.io) community node for **Intelliacore** (`https://intelliacore.fr/en/`) — covering **Threat Check API**, **Brand Watch**, and **Supplier & Invoice Check**, and separating **proven** findings from **reported** sightings on open threat lists with source origin and observation date.

Also supports **`usableAsTool: true`** so n8n **AI Agent** nodes can invoke Intelliacore autonomously.

---

## Installation

In your n8n instance, go to **Settings → Community Nodes → Install** and enter:

```text
n8n-nodes-intelliacore
```

Get a **free 500-check/month Sandbox API key** at **[https://intelliacore.fr/en/offer/](https://intelliacore.fr/en/offer/)** *(note: `Inspect Invoice / Bank Details` and `Inspect Email (.EML)` also work without an API key)*.

---

## 8 Built-In Operations

| Operation | Offer | Endpoint | Description |
| --- | --- | --- | --- |
| **Screen Identifier** (`screenIdentifier`) | **Threat Check API** | `POST /api/v1/screening/check` | Check an IBAN, E.164 phone, 7-chain crypto wallet (`BTC/ETH/TRX/LTC/XRP/TON/SOL`), domain, URL, email, or BIC. |
| **Screen Batch** (`screenBatch`) | **Threat Check API** | `POST /api/v1/screening/batch` | Check 1 to 100 mixed identifiers in a single synchronous request. |
| **Inspect Invoice / Bank Details** (`inspectInvoiceRib`) | **Supplier & Invoice Check** | `POST /api/v1/acquisition/inspect-document` | Zero-storage RAM check of supplier invoices & bank details (text or base64 PDF `<= 5 MB`): Mod-97, IBAN/BIC alignment, bank/company registries where covered (`not_checked` otherwise — see [Coverage](https://intelliacore.fr/en/coverage/)), and `%%EOF >= 3` PDF edit markers. |
| **Inspect Email (.EML)** (`inspectEmailEml`) | **Supplier & Invoice Check** | `POST /api/v1/acquisition/ingest-eml` | Zero-network RFC 5322 `.eml` header & body spoofing/BEC/link analyzer. |
| **Audit Storefront** (`auditStorefront`) | **Threat Check API** | `POST /api/v1/self-serve/storefront-audit` | Merchant & e-commerce website risk check, DNS/HTTP liveness, and attributed threat signals. |
| **Monitor Brand** (`monitorBrand`) | **Brand Watch** | `POST /api/v1/self-serve/brand-monitor` | Detect typosquatting, Punycode homograph, and lookalike phishing domains targeting your brand while excluding official domains. *(Recurring monitoring subscriptions: coming soon.)* |
| **Crypto Wallet Intel** (`cryptoWalletIntel`) | **Threat Check API** | `POST /api/v1/self-serve/crypto-intel` | Inspect 5-chain OFAC SDN status, live BTC/ETH/TRX RPC balance/activity, and BTC 1-hop outbound recipients. |
| **Company KYB Check** (`companyKybCheck`) | **Supplier & Invoice Check** | `GET /api/v1/self-serve/regulator-cross-check` | Corporate registry & public warning-list cross-check where covered (`not_checked` when no local registry is connected). |

---

## Build From Source

```bash
npm install
npm run typecheck
npm run build
npm test
```

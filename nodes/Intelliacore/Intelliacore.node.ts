import { createHash } from "node:crypto";
import type {
  IDataObject,
  IExecuteFunctions,
  IHttpRequestMethods,
  IHttpRequestOptions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
} from "n8n-workflow";

class FallbackNodeOperationError extends Error {
  readonly node: unknown;
  readonly itemIndex?: number;
  constructor(
    node: unknown,
    message: string,
    options?: { itemIndex?: number },
  ) {
    super(message);
    this.name = "NodeOperationError";
    this.node = node;
    this.itemIndex = options?.itemIndex;
  }
}

class FallbackNodeApiError extends Error {
  readonly node: unknown;
  readonly httpCode?: string;
  readonly itemIndex?: number;
  constructor(
    node: unknown,
    errorResponse: Record<string, unknown>,
    options?: { itemIndex?: number },
  ) {
    super(String(errorResponse?.message ?? "API Error"));
    this.name = "NodeApiError";
    this.node = node;
    const code = errorResponse?.httpCode ?? errorResponse?.statusCode;
    if (code !== undefined) {
      this.httpCode = String(code);
    }
    this.itemIndex = options?.itemIndex;
  }
}

function loadWorkflowErrors(): Pick<
  typeof import("n8n-workflow"),
  "NodeApiError" | "NodeOperationError"
> {
  // Lazy-load n8n-workflow error constructors at execution time so the host n8n
  // runtime provides its own peerDependency instance and static node inspection
  // does not eagerly import n8n-workflow's expression runtime.
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require("n8n-workflow") as typeof import("n8n-workflow");
  } catch {
    return {
      NodeOperationError:
        FallbackNodeOperationError as unknown as typeof import("n8n-workflow").NodeOperationError,
      NodeApiError:
        FallbackNodeApiError as unknown as typeof import("n8n-workflow").NodeApiError,
    };
  }
}

type IntelliacoreOperation =
  | "screenIdentifier"
  | "screenBatch"
  | "inspectInvoiceRib"
  | "inspectEmailEml"
  | "auditStorefront"
  | "monitorBrand"
  | "cryptoWalletIntel"
  | "companyKybCheck"
  | "inspectInvoice"
  | "inspectInvoiceBatch"
  | "compareRibChange";

function isXmlBuffer(buf: Buffer): boolean {
  let i = 0;
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    i = 3;
  }
  while (i < Math.min(buf.length, 256)) {
    const b = buf[i]!;
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
      i += 1;
      continue;
    }
    return b === 0x3c; // '<'
  }
  return false;
}

function extractHostname(urlOrDomain: string): string {
  const trimmed = urlOrDomain.trim();
  try {
    const parsed = new URL(
      trimmed.includes("://") ? trimmed : `https://${trimmed}`,
    );
    return parsed.hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return (trimmed.split("/")[0] ?? trimmed).toLowerCase().replace(/\.+$/, "");
  }
}

export class Intelliacore implements INodeType {
  description: INodeTypeDescription = {
    displayName: "Intelliacore Fraud Intelligence",
    name: "intelliacore",
    icon: "file:intelliacore.svg",
    group: ["transform"],
    version: 1,
    subtitle: '={{$parameter["operation"]}}',
    description:
      "Worldwide fraud intelligence: check any website, link, crypto wallet, brand or supplier before you trust it. 11 n8n operations + AI Agent tool for Threat Check API, Brand Watch, and zero-storage Document & Invoice Check.",
    defaults: {
      name: "Intelliacore",
    },
    inputs: ["main"],
    outputs: ["main"],
    usableAsTool: true,
    credentials: [
      {
        name: "intelliacoreApi",
        required: false,
      },
    ],
    properties: [
      {
        displayName: "Operation",
        name: "operation",
        type: "options",
        noDataExpression: true,
        options: [
          {
            name: "Audit Storefront",
            value: "auditStorefront",
            description:
              "Audit an e-commerce merchant URL/domain for scam infrastructure, liveness & threat score",
            action: "Audit an e-commerce storefront",
          },
          {
            name: "Company KYB Check",
            value: "companyKybCheck",
            description:
              "Cross-check a company name, domain, or registration ID against connected corporate & public warning registries (coverage varies by country)",
            action: "Run a company registry & warning-list cross-check",
          },
          {
            name: "Compare Bank Details Change",
            value: "compareRibChange",
            description:
              "Compare a new PDF/XML invoice or bank notice against a previous reference document or IBAN (20 credits)",
            action: "Compare a bank-details change before paying",
          },
          {
            name: "Crypto Wallet Intel",
            value: "cryptoWalletIntel",
            description:
              "Inspect live BTC/ETH/TRX on-chain balance, velocity & 1-hop consolidation counterparties",
            action: "Inspect a crypto wallet on-chain",
          },
          {
            name: "Inspect Email (.EML)",
            value: "inspectEmailEml",
            description:
              "Zero-network forensic check of raw .eml headers, SPF/DKIM/DMARC spoofing & embedded BEC links",
            action: "Inspect a raw .EML email for spoofing",
          },
          {
            name: "Inspect Invoice (Binary / XML)",
            value: "inspectInvoice",
            description:
              "Authenticated zero-storage check of a binary PDF or Factur-X/UBL XML invoice (15 credits)",
            action: "Inspect a binary PDF or Factur-X/UBL XML invoice",
          },
          {
            name: "Inspect Invoice Batch (ZIP)",
            value: "inspectInvoiceBatch",
            description:
              "Authenticated zero-storage check of a binary ZIP archive of up to 50 PDF/XML invoices (10 credits/file)",
            action: "Inspect a ZIP batch of supplier invoices",
          },
          {
            name: "Inspect Invoice / RIB",
            value: "inspectInvoiceRib",
            description:
              "Zero-storage forensic check of a supplier invoice or bank RIB (text, PDF, or XML base64)",
            action: "Inspect a supplier invoice or RIB for fraud",
          },
          {
            name: "Monitor Brand",
            value: "monitorBrand",
            description:
              "Scan confirmed threat feeds & Certificate Transparency logs for typosquatting & lookalike domains",
            action: "Monitor brand impersonation domains",
          },
          {
            name: "Screen Batch",
            value: "screenBatch",
            description:
              "Screen up to 100 mixed identifiers (IBANs, phones, wallets, domains, URLs, emails) in one call",
            action: "Screen a batch of identifiers",
          },
          {
            name: "Screen Identifier",
            value: "screenIdentifier",
            description:
              "Check a single IBAN, E.164 phone, 7-chain crypto wallet, domain, URL, email, or BIC",
            action: "Check a single identifier",
          },
        ],
        default: "screenIdentifier",
      },

      // --- 1. screenIdentifier fields ---
      {
        displayName: "Identifier",
        name: "identifier",
        type: "string",
        required: true,
        default: "",
        placeholder: "GB82 WEST 1234 5698 7654 32",
        description:
          "IBAN, E.164 phone, BTC/ETH/TRX/LTC/XRP/TON/SOL wallet, domain, URL, email, or BIC",
        displayOptions: {
          show: {
            operation: ["screenIdentifier"],
          },
        },
      },
      {
        displayName: "Identifier Type",
        name: "identifierType",
        type: "options",
        options: [
          { name: "Auto-Detect", value: "auto" },
          { name: "Bank Account (IBAN / RIB)", value: "bank_account" },
          { name: "BIC / SWIFT", value: "bic" },
          { name: "Crypto Wallet", value: "crypto_wallet" },
          { name: "Domain", value: "domain" },
          { name: "Email", value: "email" },
          { name: "Phone Number", value: "phone" },
          { name: "URL", value: "url" },
        ],
        default: "auto",
        displayOptions: {
          show: {
            operation: ["screenIdentifier", "screenBatch"],
          },
        },
      },
      {
        displayName: "Context Reference",
        name: "reference",
        type: "string",
        default: "",
        placeholder: "INV-2026-0042",
        description: "Optional non-PII transaction or invoice reference",
        displayOptions: {
          show: {
            operation: ["screenIdentifier"],
          },
        },
      },

      // --- 2. screenBatch fields ---
      {
        displayName: "Identifiers (Newline/Comma List or JSON Array)",
        name: "identifiersList",
        type: "string",
        typeOptions: {
          rows: 4,
        },
        required: true,
        default: "",
        placeholder: "phishing-login.top\n1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        description:
          "1 to 100 identifiers separated by newlines/commas, or a JSON string array",
        displayOptions: {
          show: {
            operation: ["screenBatch"],
          },
        },
      },

      // --- 3. inspectInvoiceRib fields ---
      {
        displayName: "Invoice / RIB Text",
        name: "invoiceText",
        type: "string",
        typeOptions: {
          rows: 4,
        },
        default: "",
        description:
          "Extracted text of the supplier invoice, payment-change email, or bank RIB",
        displayOptions: {
          show: {
            operation: ["inspectInvoiceRib"],
          },
        },
      },
      {
        displayName: "Stated Bank or Supplier",
        name: "statedBankOrSupplier",
        type: "string",
        default: "",
        placeholder: "BNP Paribas",
        description:
          "Expected bank or supplier name to cross-check against the IBAN issuer code",
        displayOptions: {
          show: {
            operation: ["inspectInvoiceRib"],
          },
        },
      },
      {
        displayName: "PDF Base64 (Optional)",
        name: "pdfBase64",
        type: "string",
        default: "",
        description:
          "Optional base64-encoded text-selectable PDF (<= 5 MB) for incremental %%EOF binary save inspection",
        displayOptions: {
          show: {
            operation: ["inspectInvoiceRib"],
          },
        },
      },
      {
        displayName: "XML Base64 (Optional)",
        name: "xmlBase64",
        type: "string",
        default: "",
        description:
          "Optional base64-encoded Factur-X/CII or UBL XML invoice (<= 2 MB)",
        displayOptions: {
          show: {
            operation: ["inspectInvoiceRib"],
          },
        },
      },
      {
        displayName: "Filename (Optional)",
        name: "filename",
        type: "string",
        default: "",
        placeholder: "invoice-2026.pdf",
        displayOptions: {
          show: {
            operation: ["inspectInvoiceRib"],
          },
        },
      },

      // --- 4. inspectEmailEml fields ---
      {
        displayName: "Raw .EML Source",
        name: "rawEml",
        type: "string",
        typeOptions: {
          rows: 6,
        },
        required: true,
        default: "",
        description:
          "Full RFC 5322 .eml message source including Authentication-Results, From, Reply-To, and body",
        displayOptions: {
          show: {
            operation: ["inspectEmailEml"],
          },
        },
      },

      // --- 5. auditStorefront fields ---
      {
        displayName: "Storefront URL or Domain",
        name: "storefrontUrl",
        type: "string",
        required: true,
        default: "",
        placeholder: "https://luxury-outlet-paris.shop",
        description: "E-commerce or merchant website URL/domain to audit",
        displayOptions: {
          show: {
            operation: ["auditStorefront"],
          },
        },
      },
      {
        displayName: "Merchant Name (Optional)",
        name: "merchantName",
        type: "string",
        default: "",
        displayOptions: {
          show: {
            operation: ["auditStorefront"],
          },
        },
      },
      {
        displayName: "Company Registration ID (Optional)",
        name: "siret",
        type: "string",
        default: "",
        displayOptions: {
          show: {
            operation: ["auditStorefront"],
          },
        },
      },

      // --- 6. monitorBrand fields ---
      {
        displayName: "Brand Keyword",
        name: "brand",
        type: "string",
        required: true,
        default: "",
        placeholder: "revolut",
        description: "Brand keyword or slug (3-64 chars) to scan for lookalikes",
        displayOptions: {
          show: {
            operation: ["monitorBrand"],
          },
        },
      },
      {
        displayName: "Official Domains (Comma-Separated)",
        name: "officialDomains",
        type: "string",
        default: "",
        placeholder: "revolut.com, revolut.fr",
        description: "Legitimate brand domains excluded from results",
        displayOptions: {
          show: {
            operation: ["monitorBrand"],
          },
        },
      },
      {
        displayName: "Limit",
        name: "limit",
        type: "number",
        typeOptions: {
          minValue: 1,
          maxValue: 200,
        },
        default: 50,
        displayOptions: {
          show: {
            operation: ["monitorBrand"],
          },
        },
      },

      // --- 7. cryptoWalletIntel fields ---
      {
        displayName: "Wallet Address",
        name: "walletAddress",
        type: "string",
        required: true,
        default: "",
        placeholder: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
        description: "BTC, ETH/EVM (0x...), or TRON (T...) wallet address",
        displayOptions: {
          show: {
            operation: ["cryptoWalletIntel"],
          },
        },
      },
      {
        displayName: "Max 1-Hop Counterparties",
        name: "maxHops",
        type: "number",
        typeOptions: {
          minValue: 1,
          maxValue: 25,
        },
        default: 10,
        displayOptions: {
          show: {
            operation: ["cryptoWalletIntel"],
          },
        },
      },

      // --- 8. companyKybCheck fields ---
      {
        displayName: "Company Name or Registration ID",
        name: "companyQuery",
        type: "string",
        required: true,
        default: "",
        placeholder: "Example Supplies Ltd",
        description:
          "Company name, domain, or registration ID to cross-check against connected corporate & warning registries (coverage varies by country)",
        displayOptions: {
          show: {
            operation: ["companyKybCheck"],
          },
        },
      },
      {
        displayName: "Public Warning List Code (Optional)",
        name: "regulator",
        type: "string",
        default: "",
        description: "Optional warning-list code when supported for the target jurisdiction",
        displayOptions: {
          show: {
            operation: ["companyKybCheck"],
          },
        },
      },

      // --- 9-11. Document Intelligence binary fields ---
      {
        displayName: "Binary Property",
        name: "binaryPropertyName",
        type: "string",
        required: true,
        default: "data",
        description:
          "Name of the incoming n8n binary property holding the PDF/XML invoice, ZIP batch, or new bank-change document",
        displayOptions: {
          show: {
            operation: ["inspectInvoice", "inspectInvoiceBatch", "compareRibChange"],
          },
        },
      },
      {
        displayName: "Previous Reference Source",
        name: "previousSource",
        type: "options",
        options: [
          { name: "Previous Binary Document (PDF/XML)", value: "binary" },
          { name: "Previous IBAN String", value: "iban" },
        ],
        default: "binary",
        displayOptions: {
          show: {
            operation: ["compareRibChange"],
          },
        },
      },
      {
        displayName: "Previous Binary Property",
        name: "previousBinaryPropertyName",
        type: "string",
        default: "previous",
        description:
          "Name of the incoming n8n binary property holding the previous reference invoice or bank notice",
        displayOptions: {
          show: {
            operation: ["compareRibChange"],
            previousSource: ["binary"],
          },
        },
      },
      {
        displayName: "Previous IBAN",
        name: "previousIban",
        type: "string",
        default: "",
        placeholder: "DE89370400440532013000",
        description: "Previous known IBAN to compare against the new document",
        displayOptions: {
          show: {
            operation: ["compareRibChange"],
            previousSource: ["iban"],
          },
        },
      },
      {
        displayName: "Stated Bank or Supplier (Optional)",
        name: "docStatedSupplierOrBank",
        type: "string",
        default: "",
        description: "Optional expected bank or supplier name to cross-check against the IBAN",
        displayOptions: {
          show: {
            operation: ["inspectInvoice"],
          },
        },
      },
      {
        displayName: "Language",
        name: "language",
        type: "options",
        options: [
          { name: "English", value: "en" },
          { name: "Français", value: "fr" },
        ],
        default: "en",
        displayOptions: {
          show: {
            operation: ["inspectInvoice", "inspectInvoiceBatch", "compareRibChange"],
          },
        },
      },
      {
        displayName: "Idempotency Key (Optional)",
        name: "idempotencyKey",
        type: "string",
        default: "",
        description:
          "Optional idempotency key to prevent duplicate credit debits on retry (auto-generated UUID v4 if left blank)",
        displayOptions: {
          show: {
            operation: ["inspectInvoice", "inspectInvoiceBatch", "compareRibChange"],
          },
        },
      },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const returnData: INodeExecutionData[] = [];

    let apiKey = "";
    let baseUrl = "https://api.intelliacore.fr";
    try {
      const creds = await this.getCredentials("intelliacoreApi");
      if (creds) {
        apiKey = String(creds.apiKey ?? "").trim();
        const rawUrl = String(creds.baseUrl ?? "").trim();
        if (rawUrl) {
          baseUrl = rawUrl.replace(/\/+$/, "");
        }
      }
    } catch {
      // Credentials are optional for public forensic operations (inspectInvoiceRib, inspectEmailEml)
    }

    const requestApi = async (
      method: IHttpRequestMethods,
      path: string,
      options: {
        body?: IDataObject | FormData;
        qs?: IDataObject;
        requireAuth?: boolean;
        extraHeaders?: IDataObject;
        isMultipart?: boolean;
      } = {},
    ): Promise<IDataObject> => {
      if (options.requireAuth && !apiKey) {
        const { NodeOperationError } = loadWorkflowErrors();
        throw new NodeOperationError(
          this.getNode(),
          "Intelliacore API key is required for this commercial operation. Configure 'Intelliacore API' credentials with a free Sandbox or paid key from https://intelliacore.fr/offre/.",
        );
      }

      const headers: IDataObject = {
        Accept: "application/json",
        "User-Agent": "n8n-nodes-intelliacore/1.2.0",
        ...(options.extraHeaders ?? {}),
      };
      if (apiKey) {
        headers["X-API-Key"] = apiKey;
      }

      const reqOptions: IHttpRequestOptions = {
        method,
        url: `${baseUrl}${path}`,
        headers,
        ...(options.isMultipart ? {} : { json: true }),
        ...(options.qs ? { qs: options.qs } : {}),
        ...(options.body ? { body: options.body } : {}),
      };

      const rawResp = await this.helpers.httpRequest(reqOptions);
      if (typeof rawResp === "string") {
        return JSON.parse(rawResp) as IDataObject;
      }
      return rawResp as IDataObject;
    };

    const readRequiredBinary = async (
      itemIndex: number,
      propertyName: string,
    ): Promise<{ buffer: Buffer; filename: string; mimeType: string }> => {
      const prop = propertyName.trim();
      const itemBinary = items[itemIndex]?.binary;
      if (!prop || !itemBinary || !itemBinary[prop]) {
        const { NodeOperationError } = loadWorkflowErrors();
        throw new NodeOperationError(
          this.getNode(),
          `Binary property '${prop || "(empty)"}' is missing on input item ${itemIndex}.`,
          { itemIndex },
        );
      }
      const buffer = await this.helpers.getBinaryDataBuffer(itemIndex, prop);
      if (!buffer || buffer.length === 0) {
        const { NodeOperationError } = loadWorkflowErrors();
        throw new NodeOperationError(
          this.getNode(),
          `Binary property '${prop}' on input item ${itemIndex} is empty.`,
          { itemIndex },
        );
      }
      const meta = itemBinary[prop]!;
      return {
        buffer,
        filename: String(meta.fileName || "document.bin"),
        mimeType: String(meta.mimeType || "application/octet-stream"),
      };
    };

    const resolveIdempotencyKey = (
      itemIndex: number,
      operation: string,
      explicitKey: string,
      payloadParts: Array<Buffer | string>,
    ): string => {
      if (explicitKey) return explicitKey;
      const execFn = this as unknown as {
        getWorkflow?: () => { id?: string } | undefined;
      };
      // Scope automatic keys to workflow + node + operation + itemIndex + exact payload
      // (deliberately excluding executionId because n8n's "Retry failed execution" allocates
      // a new executionId; keeping the key stable prevents double-billing already-succeeded items).
      const workflowId = String(execFn.getWorkflow?.()?.id || "local").trim();
      const nodeName = String(this.getNode?.()?.name || "Intelliacore").trim();
      const hash = createHash("sha256");
      hash.update(`wf:${workflowId}|node:${nodeName}|op:${operation}|idx:${itemIndex}`);
      for (const part of payloadParts) {
        const byteLen = Buffer.isBuffer(part)
          ? part.length
          : Buffer.byteLength(part, "utf8");
        hash.update(`|${byteLen}:`);
        hash.update(part);
      }
      return `n8n-${hash.digest("hex").slice(0, 40)}`;
    };

    for (let i = 0; i < items.length; i += 1) {
      try {
        const operation = this.getNodeParameter(
          "operation",
          i,
        ) as IntelliacoreOperation;
        let responseData: IDataObject;

        switch (operation) {
          case "screenIdentifier": {
            const identifier = this.getNodeParameter(
              "identifier",
              i,
            ) as string;
            const identifierType = this.getNodeParameter(
              "identifierType",
              i,
              "auto",
            ) as string;
            const reference = (
              this.getNodeParameter("reference", i, "") as string
            ).trim();

            const body: IDataObject = {
              identifier: identifier.trim(),
              identifier_type: identifierType,
            };
            if (reference) {
              body.context = { reference };
            }
            responseData = await requestApi(
              "POST",
              "/api/v1/screening/check",
              { body, requireAuth: true },
            );
            break;
          }

          case "screenBatch": {
            const rawList = (
              this.getNodeParameter("identifiersList", i) as string
            ).trim();
            const identifierType = this.getNodeParameter(
              "identifierType",
              i,
              "auto",
            ) as string;

            let parsedList: string[];
            if (rawList.startsWith("[")) {
              const jsonArr = JSON.parse(rawList) as unknown;
              if (!Array.isArray(jsonArr)) {
                const { NodeOperationError } = loadWorkflowErrors();
                throw new NodeOperationError(
                  this.getNode(),
                  "Expected a JSON array of identifier strings.",
                  { itemIndex: i },
                );
              }
              parsedList = jsonArr.map((v) => String(v).trim()).filter(Boolean);
            } else {
              parsedList = rawList
                .split(/[\r\n,;]+/)
                .map((s) => s.trim())
                .filter(Boolean);
            }

            if (parsedList.length === 0 || parsedList.length > 100) {
              const { NodeOperationError } = loadWorkflowErrors();
              throw new NodeOperationError(
                this.getNode(),
                "Provide between 1 and 100 identifiers for Screen Batch.",
                { itemIndex: i },
              );
            }

            responseData = await requestApi(
              "POST",
              "/api/v1/screening/batch",
              {
                body: {
                  items: parsedList.map((identifier) => ({
                    identifier,
                    identifier_type: identifierType,
                  })),
                },
                requireAuth: true,
              },
            );
            break;
          }

          case "inspectInvoiceRib": {
            const invoiceText = (
              this.getNodeParameter("invoiceText", i, "") as string
            ).trim();
            const statedBankOrSupplier = (
              this.getNodeParameter("statedBankOrSupplier", i, "") as string
            ).trim();
            const pdfBase64 = (
              this.getNodeParameter("pdfBase64", i, "") as string
            ).trim();
            const xmlBase64 = (
              this.getNodeParameter("xmlBase64", i, "") as string
            ).trim();
            const filename = (
              this.getNodeParameter("filename", i, "") as string
            ).trim();

            if (!invoiceText && !pdfBase64 && !xmlBase64) {
              const { NodeOperationError } = loadWorkflowErrors();
              throw new NodeOperationError(
                this.getNode(),
                "Provide 'Invoice / RIB Text', 'PDF Base64', or 'XML Base64' for Inspect Invoice / RIB.",
                { itemIndex: i },
              );
            }

            responseData = await requestApi(
              "POST",
              "/api/v1/acquisition/inspect-document",
              {
                body: {
                  text_content: invoiceText,
                  ...(pdfBase64 ? { pdf_base64: pdfBase64 } : {}),
                  ...(xmlBase64 ? { xml_base64: xmlBase64 } : {}),
                  ...(filename ? { filename } : {}),
                  ...(statedBankOrSupplier
                    ? { stated_supplier_or_bank: statedBankOrSupplier }
                    : {}),
                },
                requireAuth: false,
              },
            );
            break;
          }

          case "inspectEmailEml": {
            const rawEml = this.getNodeParameter("rawEml", i) as string;
            responseData = await requestApi(
              "POST",
              "/api/v1/acquisition/ingest-eml",
              {
                body: { raw_eml: rawEml },
                requireAuth: false,
              },
            );
            break;
          }

          case "auditStorefront": {
            const storefrontUrl = (
              this.getNodeParameter("storefrontUrl", i) as string
            ).trim();
            const merchantName = (
              this.getNodeParameter("merchantName", i, "") as string
            ).trim();
            const siret = (
              this.getNodeParameter("siret", i, "") as string
            ).trim();
            const domain = extractHostname(storefrontUrl);

            const statedCompanyOrSiret = siret || merchantName;

            try {
              responseData = await requestApi(
                "POST",
                "/api/v1/self-serve/storefront-audit",
                {
                  body: {
                    url_or_domain: storefrontUrl,
                    ...(statedCompanyOrSiret
                      ? { stated_company_or_siret: statedCompanyOrSiret }
                      : {}),
                  },
                  requireAuth: true,
                },
              );
            } catch (err) {
              const statusCode = Number(
                (err as { httpCode?: string | number; statusCode?: number })
                  .statusCode ??
                  (err as { httpCode?: string | number }).httpCode ??
                  (err as { response?: { status?: number } }).response
                    ?.status ??
                  0,
              );
              if (statusCode === 404 || statusCode === 405) {
                const fallback = await requestApi(
                  "POST",
                  "/api/v1/self-serve/threat-intel",
                  {
                    body: { domains: [domain] },
                    requireAuth: true,
                  },
                );
                responseData = {
                  audited_url: storefrontUrl,
                  audited_domain: domain,
                  endpoint_used: "/api/v1/self-serve/threat-intel",
                  ...fallback,
                };
              } else {
                throw err;
              }
            }
            break;
          }

          case "monitorBrand": {
            const brand = (
              this.getNodeParameter("brand", i) as string
            ).trim();
            const officialDomainsRaw = (
              this.getNodeParameter("officialDomains", i, "") as string
            ).trim();
            const limit = this.getNodeParameter("limit", i, 50) as number;

            const officialDomains = officialDomainsRaw
              ? officialDomainsRaw
                  .split(/[\r\n,;]+/)
                  .map((d) => d.trim())
                  .filter(Boolean)
              : [];

            responseData = await requestApi(
              "POST",
              "/api/v1/self-serve/brand-monitor",
              {
                body: {
                  brand,
                  official_domains: officialDomains,
                  limit,
                },
                requireAuth: true,
              },
            );
            break;
          }

          case "cryptoWalletIntel": {
            const walletAddress = (
              this.getNodeParameter("walletAddress", i) as string
            ).trim();
            const maxHops = this.getNodeParameter("maxHops", i, 10) as number;

            responseData = await requestApi(
              "POST",
              "/api/v1/self-serve/crypto-intel",
              {
                body: {
                  address: walletAddress,
                  max_hops: maxHops,
                },
                requireAuth: true,
              },
            );
            break;
          }

          case "companyKybCheck": {
            const companyQuery = (
              this.getNodeParameter("companyQuery", i) as string
            ).trim();
            const regulator = (
              this.getNodeParameter("regulator", i, "") as string
            ).trim();
            const qs: Record<string, string> = {
              q: companyQuery,
              entity: companyQuery,
            };
            if (regulator) {
              qs.regulator = regulator;
            }

            responseData = await requestApi(
              "GET",
              "/api/v1/self-serve/regulator-cross-check",
              {
                qs,
                requireAuth: true,
              },
            );
            break;
          }

          case "inspectInvoice": {
            const binaryProp = (
              this.getNodeParameter("binaryPropertyName", i, "data") as string
            ).trim();
            const language =
              (
                this.getNodeParameter("language", i, "en") as string
              ).trim() || "en";
            const statedSupplier = (
              this.getNodeParameter("docStatedSupplierOrBank", i, "") as string
            ).trim();
            const explicitKey = (
              this.getNodeParameter("idempotencyKey", i, "") as string
            ).trim();

            const { buffer } = await readRequiredBinary(i, binaryProp);
            const idempotencyKey = resolveIdempotencyKey(
              i,
              "inspectInvoice",
              explicitKey,
              [buffer, statedSupplier, language],
            );
            const b64 = buffer.toString("base64");
            const isXml = isXmlBuffer(buffer);
            const body: IDataObject = {
              ...(isXml ? { xml_base64: b64 } : { pdf_base64: b64 }),
              language,
              ...(statedSupplier ? { stated_supplier_or_bank: statedSupplier } : {}),
            };
            responseData = await requestApi(
              "POST",
              "/api/v1/documents/invoice/inspect",
              {
                body,
                requireAuth: true,
                extraHeaders: { "Idempotency-Key": idempotencyKey },
              },
            );
            break;
          }

          case "inspectInvoiceBatch": {
            const binaryProp = (
              this.getNodeParameter("binaryPropertyName", i, "data") as string
            ).trim();
            const language =
              (
                this.getNodeParameter("language", i, "en") as string
              ).trim() || "en";
            const explicitKey = (
              this.getNodeParameter("idempotencyKey", i, "") as string
            ).trim();

            const { buffer, filename } = await readRequiredBinary(i, binaryProp);
            const idempotencyKey = resolveIdempotencyKey(
              i,
              "inspectInvoiceBatch",
              explicitKey,
              [buffer, language],
            );
            const form = new FormData();
            form.append(
              "archive",
              new Blob([new Uint8Array(buffer)], {
                type: "application/zip",
              }),
              filename || "batch.zip",
            );
            form.append("language", language);

            responseData = await requestApi(
              "POST",
              "/api/v1/documents/lot/inspect",
              {
                body: form,
                requireAuth: true,
                isMultipart: true,
                extraHeaders: { "Idempotency-Key": idempotencyKey },
              },
            );
            break;
          }

          case "compareRibChange": {
            const binaryProp = (
              this.getNodeParameter("binaryPropertyName", i, "data") as string
            ).trim();
            const previousSource = (
              this.getNodeParameter("previousSource", i, "binary") as string
            ).trim();
            const language =
              (
                this.getNodeParameter("language", i, "en") as string
              ).trim() || "en";
            const explicitKey = (
              this.getNodeParameter("idempotencyKey", i, "") as string
            ).trim();

            const newFile = await readRequiredBinary(i, binaryProp);
            const form = new FormData();
            form.append(
              "new_file",
              new Blob([new Uint8Array(newFile.buffer)], {
                type: newFile.mimeType,
              }),
              newFile.filename || "new_document.pdf",
            );

            let prevFingerprint: Buffer | string = "";
            if (previousSource === "iban") {
              const prevIban = (
                this.getNodeParameter("previousIban", i, "") as string
              ).trim();
              if (!prevIban) {
                const { NodeOperationError } = loadWorkflowErrors();
                throw new NodeOperationError(
                  this.getNode(),
                  "Parameter 'previousIban' is required when Previous Reference Source is 'iban'.",
                  { itemIndex: i },
                );
              }
              prevFingerprint = prevIban;
              form.append("previous_iban", prevIban);
            } else {
              const prevProp = (
                this.getNodeParameter(
                  "previousBinaryPropertyName",
                  i,
                  "previous",
                ) as string
              ).trim();
              const prevFile = await readRequiredBinary(i, prevProp);
              prevFingerprint = prevFile.buffer;
              form.append(
                "previous_file",
                new Blob([new Uint8Array(prevFile.buffer)], {
                  type: prevFile.mimeType,
                }),
                prevFile.filename || "previous_document.pdf",
              );
            }
            const idempotencyKey = resolveIdempotencyKey(
              i,
              "compareRibChange",
              explicitKey,
              [newFile.buffer, prevFingerprint, language],
            );
            form.append("language", language);

            responseData = await requestApi(
              "POST",
              "/api/v1/documents/rib-change/compare",
              {
                body: form,
                requireAuth: true,
                isMultipart: true,
                extraHeaders: { "Idempotency-Key": idempotencyKey },
              },
            );
            break;
          }
        }

        returnData.push({
          json: responseData,
          pairedItem: { item: i },
        });
      } catch (error) {
        if (this.continueOnFail()) {
          returnData.push({
            json: {
              error:
                error instanceof Error ? error.message : "Unknown API error",
            },
            pairedItem: { item: i },
          });
          continue;
        }
        const { NodeApiError, NodeOperationError } = loadWorkflowErrors();
        if (error instanceof NodeOperationError) {
          throw error;
        }
        throw new NodeApiError(
          this.getNode(),
          error as Record<string, string>,
          { itemIndex: i },
        );
      }
    }

    return [returnData];
  }
}

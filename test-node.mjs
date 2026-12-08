import assert from "node:assert/strict";
import { Intelliacore } from "./dist/nodes/Intelliacore/Intelliacore.node.js";

const node = new Intelliacore();
assert.equal(node.description.name, "intelliacore");
assert.equal(node.description.usableAsTool, true);
const opProp = node.description.properties.find((p) => p.name === "operation");
assert.equal(opProp.options.length, 11, "Expected 11 built-in n8n operations");

function buildMockContext({
  params,
  binary = {},
  httpRequest,
  apiKey = "afip_test_n8n_key",
}) {
  const item = {
    json: {},
    ...(Object.keys(binary).length > 0
      ? {
          binary: Object.fromEntries(
            Object.entries(binary).map(([k, v]) => [
              k,
              {
                fileName: v.fileName || `${k}.bin`,
                mimeType: v.mimeType || "application/octet-stream",
              },
            ]),
          ),
        }
      : {}),
  };
  return {
    getInputData: () => [item],
    getCredentials: async () => ({
      apiKey,
      baseUrl: "https://api.intelliacore.fr",
    }),
    getNodeParameter: (name, _idx, fallback) =>
      name in params ? params[name] : fallback,
    getNode: () => ({ name: "Intelliacore", type: "n8n-nodes-intelliacore.intelliacore" }),
    continueOnFail: () => false,
    helpers: {
      getBinaryDataBuffer: async (_idx, prop) => {
        if (!binary[prop]) throw new Error(`Missing binary ${prop}`);
        return binary[prop].buffer;
      },
      httpRequest,
    },
  };
}

// 1. inspectInvoice — (a) request built (b) missing binary -> clear error (c) 402 propagated
{
  const captured = [];
  const ctx = buildMockContext({
    params: {
      operation: "inspectInvoice",
      binaryPropertyName: "data",
      language: "en",
      idempotencyKey: "n8n-inv-1",
    },
    binary: {
      data: {
        buffer: Buffer.from("<Invoice><ID>1</ID></Invoice>", "utf8"),
        fileName: "invoice.xml",
        mimeType: "application/xml",
      },
    },
    httpRequest: async (opts) => {
      captured.push(opts);
      return { request_id: "doc_inv", level: "low", credits: { charged: 15, balance_after: 85 } };
    },
  });
  const [out] = await node.execute.call(ctx);
  assert.equal(out[0].json.request_id, "doc_inv");
  assert.equal(captured[0].method, "POST");
  assert.equal(captured[0].url, "https://api.intelliacore.fr/api/v1/documents/invoice/inspect");
  assert.equal(captured[0].headers["X-API-Key"], "afip_test_n8n_key");
  assert.equal(captured[0].headers["Idempotency-Key"], "n8n-inv-1");
  assert.ok(typeof captured[0].body.xml_base64 === "string" && captured[0].body.xml_base64.length > 0);

  const missingCtx = buildMockContext({
    params: { operation: "inspectInvoice", binaryPropertyName: "attachment_0" },
    binary: {},
    httpRequest: async () => ({}),
  });
  await assert.rejects(
    () => node.execute.call(missingCtx),
    /Binary property 'attachment_0' is missing/i,
  );

  const ctx402 = buildMockContext({
    params: { operation: "inspectInvoice", binaryPropertyName: "data" },
    binary: { data: { buffer: Buffer.from("%PDF-1.4\n%%EOF", "latin1") } },
    httpRequest: async () => {
      const err = new Error("Insufficient prepaid credits");
      err.statusCode = 402;
      err.httpCode = "402";
      throw err;
    },
  });
  await assert.rejects(() => node.execute.call(ctx402), (err) => {
    assert.equal(String(err.httpCode), "402");
    return true;
  });
}

// 2. inspectInvoiceBatch — (a) multipart FormData built (b) missing binary (c) 402 propagated
{
  const captured = [];
  const ctx = buildMockContext({
    params: {
      operation: "inspectInvoiceBatch",
      binaryPropertyName: "zipData",
      language: "en",
      idempotencyKey: "n8n-lot-1",
    },
    binary: {
      zipData: {
        buffer: Buffer.from("PK\x03\x04zipbytes", "latin1"),
        fileName: "invoices.zip",
        mimeType: "application/zip",
      },
    },
    httpRequest: async (opts) => {
      captured.push(opts);
      return { request_id: "doc_lot", level: "medium", lot: { files_analyzed: 2 } };
    },
  });
  const [out] = await node.execute.call(ctx);
  assert.equal(out[0].json.request_id, "doc_lot");
  assert.equal(captured[0].url, "https://api.intelliacore.fr/api/v1/documents/lot/inspect");
  assert.equal(captured[0].headers["Idempotency-Key"], "n8n-lot-1");
  assert.ok(captured[0].body instanceof FormData);
  assert.ok(captured[0].body.get("archive") instanceof Blob);

  const missingCtx = buildMockContext({
    params: { operation: "inspectInvoiceBatch", binaryPropertyName: "missingZip" },
    binary: {},
    httpRequest: async () => ({}),
  });
  await assert.rejects(
    () => node.execute.call(missingCtx),
    /Binary property 'missingZip' is missing/i,
  );

  const ctx402 = buildMockContext({
    params: { operation: "inspectInvoiceBatch", binaryPropertyName: "data" },
    binary: { data: { buffer: Buffer.from("PK\x03\x04zip", "latin1") } },
    httpRequest: async () => {
      const err = new Error("Insufficient prepaid credits");
      err.statusCode = 402;
      err.httpCode = "402";
      throw err;
    },
  });
  await assert.rejects(() => node.execute.call(ctx402), (err) => {
    assert.equal(String(err.httpCode), "402");
    return true;
  });
}

// 3. compareRibChange — (a) multipart FormData built (b) missing binary (c) 402 propagated
{
  const captured = [];
  const ctx = buildMockContext({
    params: {
      operation: "compareRibChange",
      binaryPropertyName: "data",
      previousSource: "binary",
      previousBinaryPropertyName: "prevDoc",
      language: "en",
      idempotencyKey: "n8n-rib-1",
    },
    binary: {
      data: { buffer: Buffer.from("%PDF-1.4\nnew\n%%EOF", "latin1"), fileName: "new.pdf", mimeType: "application/pdf" },
      prevDoc: { buffer: Buffer.from("%PDF-1.4\nold\n%%EOF", "latin1"), fileName: "old.pdf", mimeType: "application/pdf" },
    },
    httpRequest: async (opts) => {
      captured.push(opts);
      return { request_id: "doc_rib", level: "high", rib_change: { diff: [] } };
    },
  });
  const [out] = await node.execute.call(ctx);
  assert.equal(out[0].json.request_id, "doc_rib");
  assert.equal(captured[0].url, "https://api.intelliacore.fr/api/v1/documents/rib-change/compare");
  assert.equal(captured[0].headers["Idempotency-Key"], "n8n-rib-1");
  assert.ok(captured[0].body instanceof FormData);
  assert.ok(captured[0].body.get("new_file") instanceof Blob);
  assert.ok(captured[0].body.get("previous_file") instanceof Blob);

  const missingPrevCtx = buildMockContext({
    params: {
      operation: "compareRibChange",
      binaryPropertyName: "data",
      previousSource: "binary",
      previousBinaryPropertyName: "missingPrev",
    },
    binary: {
      data: { buffer: Buffer.from("%PDF-1.4\nnew\n%%EOF", "latin1") },
    },
    httpRequest: async () => ({}),
  });
  await assert.rejects(
    () => node.execute.call(missingPrevCtx),
    /Binary property 'missingPrev' is missing/i,
  );

  const ctx402 = buildMockContext({
    params: {
      operation: "compareRibChange",
      binaryPropertyName: "data",
      previousSource: "iban",
      previousIban: "DE89370400440532013000",
    },
    binary: { data: { buffer: Buffer.from("%PDF-1.4\nnew\n%%EOF", "latin1") } },
    httpRequest: async () => {
      const err = new Error("Insufficient prepaid credits");
      err.statusCode = 402;
      err.httpCode = "402";
      throw err;
    },
  });
  await assert.rejects(() => node.execute.call(ctx402), (err) => {
    assert.equal(String(err.httpCode), "402");
    return true;
  });
}

// 4. Multi-item execution retry (new executionId from n8n "Retry failed execution") preserves
//    exact Idempotency-Key for item 0 (zero double-billing on retry!)
{
  const billedKeys = new Set();
  const seenKeysAttempt1 = [];
  const seenKeysAttempt2 = [];
  let attempt = 0;

  const makeTwoItemContext = (executionId) => {
    const items = [
      {
        json: {},
        binary: { data: { fileName: "inv1.xml", mimeType: "application/xml" } },
      },
      {
        json: {},
        binary: { data: { fileName: "inv2.xml", mimeType: "application/xml" } },
      },
    ];
    const bufs = [
      Buffer.from("<Invoice><ID>A</ID></Invoice>", "utf8"),
      Buffer.from("<Invoice><ID>B</ID></Invoice>", "utf8"),
    ];
    return {
      getInputData: () => items,
      getExecutionId: () => executionId,
      getWorkflow: () => ({ id: "wf-ap-inbox-99" }),
      getCredentials: async () => ({
        apiKey: "afip_test_n8n_key",
        baseUrl: "https://api.intelliacore.fr",
      }),
      getNodeParameter: (name, _idx, fallback) =>
        ({ operation: "inspectInvoice", binaryPropertyName: "data", language: "en" }[name] ?? fallback),
      getNode: () => ({ name: "Intelliacore", type: "n8n-nodes-intelliacore.intelliacore" }),
      continueOnFail: () => false,
      helpers: {
        getBinaryDataBuffer: async (idx) => bufs[idx],
        httpRequest: async (opts) => {
          const key = opts.headers["Idempotency-Key"];
          if (attempt === 1) {
            seenKeysAttempt1.push(key);
            if (seenKeysAttempt1.length === 2) {
              const err = new Error("Busy");
              err.statusCode = 429;
              err.httpCode = "429";
              throw err;
            }
          } else {
            seenKeysAttempt2.push(key);
          }
          billedKeys.add(key);
          return { request_id: "doc_retry", level: "low", credits: { charged: 15, balance_after: 50 } };
        },
      },
    };
  };

  attempt = 1;
  await assert.rejects(() => node.execute.call(makeTwoItemContext("exec-retry-42")));
  attempt = 2;
  // n8n "Retry failed execution" creates a NEW execution ID (exec-retry-43)
  const [out] = await node.execute.call(makeTwoItemContext("exec-retry-43"));
  assert.equal(out.length, 2);
  assert.equal(
    seenKeysAttempt1[0],
    seenKeysAttempt2[0],
    "Execution retry with new executionId must preserve exact Idempotency-Key for item 0",
  );
  assert.notEqual(seenKeysAttempt2[0], seenKeysAttempt2[1], "Distinct items must produce distinct keys");
  assert.equal(billedKeys.size, 2, "2 items retried after 429 must produce exactly 2 unique billable keys");
}

// 5. Public inspectInvoiceRib forwards xml_base64 when supplied
{
  const captured = [];
  const xmlB64 = Buffer.from("<Invoice/>", "utf8").toString("base64");
  const ctx = buildMockContext({
    params: { operation: "inspectInvoiceRib", xmlBase64: xmlB64 },
    apiKey: "",
    httpRequest: async (opts) => {
      captured.push(opts);
      return { verdict: "no_structural_anomaly", facturx: { detected: true } };
    },
  });
  await node.execute.call(ctx);
  assert.equal(captured[0].url, "https://api.intelliacore.fr/api/v1/acquisition/inspect-document");
  assert.equal(captured[0].body.xml_base64, xmlB64);
}

console.log(
  "n8n-nodes-intelliacore verified: 11 operations + usableAsTool=true + retry idempotency + XML parity tests passed.",
);

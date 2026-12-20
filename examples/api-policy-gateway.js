#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * Minimal runnable example for `vibeslayer-policy-kit`:
 *  - `server-only` proprietary pricing formula with parameter validation & field redaction
 *  - `client-sealed` ECDH P-256 envelope via `client.invokeSealed()` (zero plaintext leaseKey on the wire)
 */

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { definePolicy, createGateway, createClient } = require("../vibeslayer-policy-kit");

async function main() {
  const policy = definePolicy({
    enabled: true,
    signingSecret: crypto.randomBytes(32),
    defaultLeaseTtlMs: 30_000,
    actions: {
      "pricing.quote": {
        mode: "server-only",
        requiredScopes: ["quote:read"],
        allowedOrigins: ["https://shop.example.com"],
        maxUses: 1,
        rateLimit: { max: 10, windowMs: 60_000 },
        redactFields: ["internalMargin"],
        params: {
          sku: { type: "string", minLength: 3, maxLength: 32, pattern: /^[A-Z0-9-]+$/ },
          qty: { type: "int", min: 1, max: 100 },
        },
        handler: async ({ params }) => ({
          sku: params.sku,
          totalUsd: params.qty * 49,
          internalMargin: 0.62,
        }),
      },
      "spec.unlock": {
        mode: "client-sealed",
        requiredScopes: ["spec:read"],
        allowedOrigins: ["https://shop.example.com"],
        maxUses: 1,
        rateLimit: { max: 5, windowMs: 60_000 },
        params: {
          docId: { type: "string", minLength: 2, maxLength: 32 },
        },
        handler: async ({ params }) => ({
          assetBytes: Buffer.from(
            JSON.stringify({ docId: params.docId, cadToleranceMm: 0.015 }),
            "utf8"
          ),
        }),
      },
    },
  });

  const gateway = createGateway(policy);
  await gateway.listen(0);
  try {
    const quoteLease = gateway.issueLease({
      subject: "buyer-1",
      scopes: ["quote:read"],
      origin: "https://shop.example.com",
      action: "pricing.quote",
    });
    const quoteClient = createClient({
      baseUrl: gateway.url,
      origin: "https://shop.example.com",
      leaseToken: quoteLease,
    });
    const quote = await quoteClient.invoke("pricing.quote", { sku: "SKU-42", qty: 3 });
    assert.equal(quote.totalUsd, 147);
    assert.equal("internalMargin" in quote, false);

    const specLease = gateway.issueLease({
      subject: "buyer-1",
      scopes: ["spec:read"],
      origin: "https://shop.example.com",
      action: "spec.unlock",
    });
    const specClient = createClient({
      baseUrl: gateway.url,
      origin: "https://shop.example.com",
      leaseToken: specLease,
    });
    const decrypted = JSON.parse(
      (await specClient.invokeSealed("spec.unlock", { docId: "D-01" })).toString("utf8")
    );
    assert.equal(decrypted.cadToleranceMm, 0.015);
    console.log("api-policy-gateway example OK:", { quote, decrypted });
  } finally {
    await gateway.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

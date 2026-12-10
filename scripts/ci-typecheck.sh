#!/usr/bin/env bash
set -euo pipefail

# Single-source-of-truth TypeScript declaration checks for vibeslayer-suite
# (Node + DOM clients) and vibeslayer-policy-kit.
TS_VERSION="${TS_VERSION:-5.9.3}"
NODE_TYPES_VERSION="${NODE_TYPES_VERSION:-22.20.8}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TOOLS_DIR="$(mktemp -d)"
cleanup() {
  rm -rf \
    "$TOOLS_DIR" \
    "${REPO_ROOT}/vibeslayer-suite/.ci_typecheck.mts" \
    "${REPO_ROOT}/vibeslayer-suite/.ci_dom_typecheck.mts" \
    "${REPO_ROOT}/vibeslayer-suite/.ci_dom_tsconfig.json" \
    "${REPO_ROOT}/vibeslayer-policy-kit/.ci_typecheck.mts"
}
trap cleanup EXIT

npm --prefix "$TOOLS_DIR" install --no-save --no-package-lock --ignore-scripts --silent \
  "typescript@${TS_VERSION}" "@types/node@${NODE_TYPES_VERSION}"

TSC="${TOOLS_DIR}/node_modules/.bin/tsc"
NODE_TYPES_ROOT="${TOOLS_DIR}/node_modules/@types"

echo "=== Type-checking vibeslayer-suite (Node + subpath exports + DOM clients) ==="
(
  cd "${REPO_ROOT}/vibeslayer-suite"
  cat <<'EOF' > .ci_typecheck.mts
import {
  CONFIG,
  defineSuitePolicy,
  createLeaseAuthority,
  webProduct,
  wasmProduct,
  spatial3dProduct,
  nativeProduct,
  desktopProduct,
  mobileProduct,
  dataAiProduct,
  autoProtect,
} from "vibeslayer-suite";
import { createBrowserEphemeralSession, unsealVspkClient } from "vibeslayer-suite/web-client";
import { unsealToGpuBuffersClient } from "vibeslayer-suite/spatial3d-client";
import { instantiateSealedWasmClient } from "vibeslayer-suite/wasm-client";
import { packRandomAccessWeights } from "vibeslayer-suite/data-ai";
import { unsealSingleChunkBytesClient } from "vibeslayer-suite/data-ai-client";
import { scanTarget } from "vibeslayer-suite/auto";

const policy = defineSuitePolicy({
  enabled: true,
  masterKey: "00".repeat(32),
  signingPrivateKeyPem: "pem",
  signingPublicKeyPem: "pem",
  actions: {
    "web.load": { product: "web", params: { seats: { type: "int", min: 1, max: 100 } } },
  },
});
const auth = createLeaseAuthority(policy);
const issued = auth.authorizeAndWrapKey({
  action: "web.load",
  params: { seats: 5 },
  subject: "u1",
  assetId: "a1",
});
const _exp: number = issued.claims.exp;
void _exp; void CONFIG; void auth; void webProduct; void wasmProduct; void spatial3dProduct;
void nativeProduct; void desktopProduct; void mobileProduct; void dataAiProduct; void autoProtect;
void createBrowserEphemeralSession; void unsealVspkClient; void unsealToGpuBuffersClient;
void instantiateSealedWasmClient; void packRandomAccessWeights; void unsealSingleChunkBytesClient;
void scanTarget;
EOF
  "$TSC" --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
    --typeRoots "$NODE_TYPES_ROOT" --types node .ci_typecheck.mts

  cat <<'EOF' > .ci_dom_typecheck.mts
import {
  createBrowserEphemeralSession,
  unsealVspkClient,
  verifyGrantEd25519Client,
} from "./src/client/web-client.js";
import { instantiateSealedWasmClient } from "./src/client/wasm-client.js";
import { unsealToGpuBuffersClient } from "./src/client/spatial3d-client.js";
import { unsealSingleChunkBytesClient } from "./src/client/data-ai-client.js";
import type { IssuedSuiteGrant, SuiteGrant, SuiteGrantClaims } from "./src/client/types.js";
void createBrowserEphemeralSession; void unsealVspkClient; void verifyGrantEd25519Client;
void instantiateSealedWasmClient; void unsealToGpuBuffersClient; void unsealSingleChunkBytesClient;
export type _DomChecks = [IssuedSuiteGrant, SuiteGrant, SuiteGrantClaims];
EOF
  cat <<'EOF' > .ci_dom_tsconfig.json
{
  "compilerOptions": {
    "noEmit": true,
    "strict": true,
    "module": "nodenext",
    "moduleResolution": "nodenext",
    "target": "es2022",
    "lib": ["ES2022", "DOM"],
    "types": []
  },
  "files": [".ci_dom_typecheck.mts"]
}
EOF
  "$TSC" -p .ci_dom_tsconfig.json
)

echo "=== Type-checking vibeslayer-policy-kit ==="
(
  cd "${REPO_ROOT}/vibeslayer-policy-kit"
  cat <<'EOF' > .ci_typecheck.mts
import {
  definePolicy,
  createGateway,
  createNodeMiddleware,
  createFetchHandler,
  createClient,
  verifyStealthRequest,
  buildStealthAttestation,
  buildBoundingBoxPreviewGlb,
  sealAssetAes256Gcm,
  unsealAssetAes256Gcm,
} from "vibeslayer-policy-kit";

const policy = definePolicy({
  signingSecret: "test-secret-0123456789abcdef0123456789",
  actions: {
    ping: {
      mode: "server-only",
      allowedOrigins: ["https://app.example.com"],
      params: { seats: { type: "int", min: 1, max: 1000 } },
      handler: ({ params }: { params: { seats: number } }) => ({ ok: true, quoteUsd: params.seats * 49 }),
    },
  },
});
const gw = createGateway(policy);
const mw = createNodeMiddleware(gw, { prefix: "/v1/action/" });
const fh = createFetchHandler(gw, { prefix: "/v1/action/", getClientIp: (req) => req.headers.get("x-real-ip") });
const fhNull = createFetchHandler(gw, { prefix: "/v1/action/", getClientIp: null });
const cli = createClient({ baseUrl: "https://app.example.com" });
const att = buildStealthAttestation({ mode: "strict", actionName: "ping", origin: "https://app.example.com" });
const sv = verifyStealthRequest({ mode: "strict", headers: {}, attest: att });
void mw; void fh; void fhNull; void cli; void sv;
void buildBoundingBoxPreviewGlb; void sealAssetAes256Gcm; void unsealAssetAes256Gcm;
EOF
  "$TSC" --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
    --typeRoots "$NODE_TYPES_ROOT" --types node .ci_typecheck.mts
)

echo "TypeScript checks passed (typescript@${TS_VERSION}, @types/node@${NODE_TYPES_VERSION})"

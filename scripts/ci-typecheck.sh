#!/usr/bin/env bash
set -euo pipefail

# Single-source-of-truth TypeScript declaration checks for vibeslayer-suite
# (Node + DOM clients) and vibeslayer-policy-kit.
TS_VERSION="${TS_VERSION:-5.9.3}"
NODE_TYPES_VERSION="${NODE_TYPES_VERSION:-22.20.8}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TOOLS_DIR="$(mktemp -d)"
PIDS=()
cleanup() {
  if [ "${#PIDS[@]}" -gt 0 ]; then
    kill "${PIDS[@]}" 2>/dev/null || true
    wait "${PIDS[@]}" 2>/dev/null || true
  fi
  rm -rf \
    "$TOOLS_DIR" \
    "${REPO_ROOT}/vibeslayer-suite/.ci_typecheck.mts" \
    "${REPO_ROOT}/vibeslayer-suite/.ci_dom_typecheck.mts" \
    "${REPO_ROOT}/vibeslayer-suite/.ci_dom_tsconfig.json" \
    "${REPO_ROOT}/vibeslayer-policy-kit/.ci_typecheck.mts" \
    "${REPO_ROOT}/vibeslayer-policy-kit/.ci_dom_typecheck.mts" \
    "${REPO_ROOT}/vibeslayer-policy-kit/.ci_dom_tsconfig.json"
}
trap cleanup EXIT

npm --prefix "$TOOLS_DIR" install --prefer-offline --no-save --no-package-lock --ignore-scripts --silent \
  "typescript@${TS_VERSION}" "@types/node@${NODE_TYPES_VERSION}"

TSC="${TOOLS_DIR}/node_modules/.bin/tsc"
NODE_TYPES_ROOT="${TOOLS_DIR}/node_modules/@types"

cat <<'EOF' > "${REPO_ROOT}/vibeslayer-suite/.ci_typecheck.mts"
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
import {
  NATIVE_HARDENING_PROFILES,
  resolveNativeHardening,
  inspectRunnableBinary,
  buildProtectedElf,
  buildProtectedPe,
  buildProtectedMachO,
  buildProtectedBinary,
  protectElfBinary,
  protectPeBinary,
  protectMachOBinary,
  protectBinary,
  auditProtectedElf,
  auditProtectedPe,
  auditProtectedMachO,
  auditProtectedBinary,
} from "vibeslayer-suite/native";
import {
  scanTarget,
  ensureNativeBinary,
  sealVspk3V2File,
  unsealVspk3V2File,
} from "vibeslayer-suite/auto";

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
void NATIVE_HARDENING_PROFILES; void resolveNativeHardening; void inspectRunnableBinary;
void buildProtectedElf; void buildProtectedPe; void buildProtectedMachO; void buildProtectedBinary;
void protectElfBinary; void protectPeBinary; void protectMachOBinary; void protectBinary;
void auditProtectedElf; void auditProtectedPe; void auditProtectedMachO; void auditProtectedBinary;
function _checkAutoDelegation(): void {
  const bin: string | null = ensureNativeBinary({
    env: process.env,
    platform: process.platform,
    candidates: [],
  });
  const sealRes = sealVspk3V2File("00".repeat(32), "code", "app.js", "prod", "in.js", "out.vspk3", {
    preferNative: true,
    requireNative: false,
    nativeCliBin: bin,
  });
  const unsealRes = unsealVspk3V2File(
    "00".repeat(32),
    "code",
    "app.js",
    "prod",
    sealRes.outputPath,
    "restored.js",
    {
      preferNative: true,
      requireNative: false,
      nativeCliBin: bin,
      mode: 0o600,
    }
  );
  const _backend: "native-cli" | "js-fallback" = unsealRes.backend;
  void _backend;
}
void _checkAutoDelegation;
void scanTarget;
EOF

cat <<'EOF' > "${REPO_ROOT}/vibeslayer-suite/.ci_dom_typecheck.mts"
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

cat <<'EOF' > "${REPO_ROOT}/vibeslayer-suite/.ci_dom_tsconfig.json"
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

cat <<'EOF' > "${REPO_ROOT}/vibeslayer-policy-kit/.ci_typecheck.mts"
import {
  definePolicy,
  createGateway,
  createNodeMiddleware,
  createFetchHandler,
  createClient,
  verifyVeilBreakHandoff,
  verifyStealthRequest,
  buildStealthAttestation,
  buildBoundingBoxPreviewGlb,
  sealAssetAes256Gcm,
  unsealAssetAes256Gcm,
  unsealClientSealedEnvelope,
  unsealClientSealedEnvelopeWebCrypto,
  type ClientSealedEnvelope,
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
const vbOk: boolean = verifyVeilBreakHandoff("0".repeat(32), "v1.1700000000." + "a".repeat(64), "POST", "/v1/action/ping");
const sv = verifyStealthRequest({ mode: "strict", headers: {}, attest: att, veilbreakKey: "0".repeat(32), method: "POST", urlPath: "/v1/action/ping" });
void mw; void fh; void fhNull; void cli; void vbOk; void sv;
void buildBoundingBoxPreviewGlb; void sealAssetAes256Gcm; void unsealAssetAes256Gcm;
void unsealClientSealedEnvelope; void unsealClientSealedEnvelopeWebCrypto;
export type _NodeSealedEnv = ClientSealedEnvelope;
EOF

cat <<'EOF' > "${REPO_ROOT}/vibeslayer-policy-kit/.ci_dom_typecheck.mts"
import {
  unsealClientSealedEnvelopeWebCrypto,
  SEALED_KEY_EXCHANGE_V1,
  SEALED_HKDF_MAX_INFO_BYTES,
  type ClientSealedEnvelope,
} from "vibeslayer-policy-kit/browser";

async function _verifyDomWebCrypto(env: ClientSealedEnvelope): Promise<Uint8Array> {
  const kp = await globalThis.crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  return unsealClientSealedEnvelopeWebCrypto(env, kp, env.aad, globalThis.crypto.subtle);
}
void _verifyDomWebCrypto;
void SEALED_KEY_EXCHANGE_V1;
void SEALED_HKDF_MAX_INFO_BYTES;
EOF

cat <<'EOF' > "${REPO_ROOT}/vibeslayer-policy-kit/.ci_dom_tsconfig.json"
{
  "compilerOptions": {
    "noEmit": true,
    "strict": true,
    "skipLibCheck": false,
    "module": "nodenext",
    "moduleResolution": "nodenext",
    "target": "es2022",
    "lib": ["ES2022", "DOM"],
    "types": []
  },
  "files": [".ci_dom_typecheck.mts"]
}
EOF

echo "=== Type-checking vibeslayer-suite (Node + DOM clients) & vibeslayer-policy-kit (Node-only + DOM browser) in parallel ==="
(
  cd "${REPO_ROOT}/vibeslayer-suite"
  "$TSC" --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
    --typeRoots "$NODE_TYPES_ROOT" --types node .ci_typecheck.mts
) >"${TOOLS_DIR}/suite-node.log" 2>&1 &
PID_SUITE_NODE=$!
PIDS+=("$PID_SUITE_NODE")

(
  cd "${REPO_ROOT}/vibeslayer-suite"
  "$TSC" -p .ci_dom_tsconfig.json
) >"${TOOLS_DIR}/suite-dom.log" 2>&1 &
PID_SUITE_DOM=$!
PIDS+=("$PID_SUITE_DOM")

(
  cd "${REPO_ROOT}/vibeslayer-policy-kit"
  "$TSC" --noEmit --strict --skipLibCheck false --lib es2022 --module nodenext --moduleResolution nodenext --target es2022 \
    --typeRoots "$NODE_TYPES_ROOT" --types node .ci_typecheck.mts
) >"${TOOLS_DIR}/policy-kit.log" 2>&1 &
PID_POLICY=$!
PIDS+=("$PID_POLICY")

(
  cd "${REPO_ROOT}/vibeslayer-policy-kit"
  "$TSC" -p .ci_dom_tsconfig.json
) >"${TOOLS_DIR}/policy-kit-dom.log" 2>&1 &
PID_POLICY_DOM=$!
PIDS+=("$PID_POLICY_DOM")

FAILED=0
check_worker() {
  local label="$1"
  local pid="$2"
  local log_file="$3"
  local rc=0
  wait "$pid" || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "FAILED: ${label} (exit ${rc})" >&2
    if [ -f "$log_file" ]; then
      cat "$log_file" >&2
    fi
    FAILED=1
  elif [ -f "$log_file" ] && [ -s "$log_file" ]; then
    cat "$log_file"
  fi
}

check_worker "vibeslayer-suite (Node)" "$PID_SUITE_NODE" "${TOOLS_DIR}/suite-node.log"
check_worker "vibeslayer-suite (DOM)" "$PID_SUITE_DOM" "${TOOLS_DIR}/suite-dom.log"
check_worker "vibeslayer-policy-kit (Node-only ES2022)" "$PID_POLICY" "${TOOLS_DIR}/policy-kit.log"
check_worker "vibeslayer-policy-kit/browser (DOM)" "$PID_POLICY_DOM" "${TOOLS_DIR}/policy-kit-dom.log"
PIDS=()

if [ "$FAILED" -ne 0 ]; then
  exit 1
fi

echo "TypeScript checks passed (typescript@${TS_VERSION}, @types/node@${NODE_TYPES_VERSION})"

import type { ECDH } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type {
  ClientSealedEnvelope,
  SubtleCryptoLike,
  WebCryptoKeyLike,
  WebCryptoKeyPairLike,
} from "./browser.js";

export type {
  ClientSealedEnvelope,
  SubtleCryptoLike,
  WebCryptoKeyLike,
  WebCryptoKeyPairLike,
};

export type ActionMode = "public-preview" | "server-only" | "client-sealed";
export type AntiStealthMode = "off" | "observe" | "balanced" | "strict";

export interface StealthTelemetry {
  webdriver?: boolean;
  cdpRuntimeEnable?: boolean;
  canvas2dUniqueColors?: number;
  webglClearUniqueColors?: number;
  silentAudioNonZeroSamples?: number;
  domRectSubpixelDrift?: boolean;
  osFontLie?: boolean;
  d3d11ExtMismatch?: boolean;
  platform?: string;
}

export interface StealthAttestation {
  s: number;
  f: number;
  p: string;
  d: string;
}

export interface StealthVerdict {
  mode: AntiStealthMode;
  riskScore: number;
  signals: string[];
  blocked: boolean;
  veilbreakVerified?: boolean;
}

export interface VeilBreakHandoffOptions {
  /** Override current UNIX epoch seconds (defaults to `Math.floor(Date.now() / 1000)`). */
  nowSec?: number;
  /** Maximum allowed clock skew in seconds (defaults to `30`). */
  maxSkewSec?: number;
}

export interface PolicyDecisionEvent {
  action: string;
  origin: string;
  antiStealth?: AntiStealthMode;
  riskScore?: number;
  signals?: string[];
  blocked: boolean;
  code?: string;
  status?: number;
  ts: number;
}

export type ParamRule =
  | { type: "int"; min?: number; max?: number; optional?: boolean }
  | { type: "number"; min?: number; max?: number; optional?: boolean }
  | { type: "string"; minLength?: number; maxLength?: number; pattern?: RegExp; optional?: boolean }
  | { type: "boolean"; optional?: boolean }
  | { type: "enum"; values: readonly (string | number)[]; optional?: boolean };

export interface ActionDefinition<P = Record<string, unknown>, R = unknown> {
  mode: ActionMode;
  antiStealth?: AntiStealthMode;
  params?: Record<string, ParamRule>;
  requiredScopes?: readonly string[];
  allowedOrigins?: readonly string[];
  replayWindowMs?: number;
  maxUses?: number;
  rateLimit?: { max: number; windowMs?: number };
  redactFields?: readonly string[];
  handler: (ctx: {
    params: P;
    subject: string;
    origin: string;
    leaseId: string;
  }) => Promise<R> | R;
}

export interface PolicyConfig {
  version?: string;
  enabled?: boolean;
  /**
   * @deprecated Legacy standalone `antiStealth` heuristics are deprecated when fronted by
   * `veilbreak` + `X-VeilBreak-Verified` (`VB_VERIFIED_V1`); configure `veilbreakKey` instead.
   */
  antiStealth?: AntiStealthMode;
  signingSecret: Buffer | string;
  /**
   * Optional shared secret (>= 32 UTF-8 bytes) enforcing `X-VeilBreak-Verified` (`VB_VERIFIED_V1`)
   * upstream handoff verification fail-closed on gateway action requests.
   */
  veilbreakKey?: Buffer | Uint8Array | string | null;
  defaultLeaseTtlMs?: number;
  maxBodyBytes?: number;
  bodyTimeoutMs?: number;
  onDecision?: (event: PolicyDecisionEvent) => void;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  actions: Record<string, ActionDefinition<any, any>>;
}

export interface PolicyGateway {
  readonly url: string | null;
  readonly policy: Readonly<PolicyConfig>;
  handleNodeRequest(req: IncomingMessage, res: ServerResponse, opts?: { prefix?: string }): Promise<void>;
  issueLease(opts: {
    subject: string;
    scopes?: readonly string[];
    origin?: string;
    action?: string;
    ttlMs?: number;
    maxUses?: number;
  }): string;
  listen(port?: number, host?: string): Promise<string>;
  close(): Promise<void>;
}

export declare const CONFIG: Readonly<Record<string, unknown>>;
export declare function definePolicy(config: PolicyConfig): Readonly<PolicyConfig>;
export declare function validateActionParams(
  paramRules: Record<string, ParamRule>,
  candidate: unknown
): Record<string, unknown>;
/**
 * Verify a VeilBreak `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) upstream handoff header in constant time.
 * Requires a key of at least 32 UTF-8 bytes; fails closed (`false`) on invalid key, malformed header,
 * MAC mismatch, wrong method/path, or clock skew exceeding `maxSkewSec` (default 30s).
 */
export declare function verifyVeilBreakHandoff(
  key: Buffer | Uint8Array | string,
  headerValue: unknown,
  method: string,
  urlPath: string,
  opts?: VeilBreakHandoffOptions
): boolean;
/**
 * Verify request anti-stealth posture.
 *
 * When `veilbreakKey` (>= 32 UTF-8 bytes) is set, enforces `X-VeilBreak-Verified` (`VB_VERIFIED_V1`)
 * fail-closed and short-circuits legacy heuristics on valid handoff.
 * Standalone `antiStealth` heuristics are legacy/deprecated when fronted by `veilbreak` + `X-VeilBreak-Verified`.
 */
export declare function verifyStealthRequest(opts: {
  mode?: AntiStealthMode;
  headers?: Record<string, unknown>;
  attest?: StealthAttestation | null;
  actionName?: string;
  origin?: string;
  veilbreakKey?: Buffer | Uint8Array | string | null;
  method?: string;
  urlPath?: string;
  nowSec?: number;
  maxSkewSec?: number;
}): StealthVerdict;
export declare function buildBoundingBoxPreviewGlb(
  sourceGlbBytes: Buffer | Uint8Array,
  opts?: { generator?: string; nodeName?: string }
): Buffer;
export declare function sealAssetAes256Gcm(
  plainBytes: Buffer | Uint8Array,
  keyBytes: Buffer | Uint8Array,
  aadText?: string
): { iv: Buffer; tag: Buffer; ciphertext: Buffer; aad: string };
export declare function unsealAssetAes256Gcm(
  envelope: {
    iv: Buffer | Uint8Array | string;
    tag: Buffer | Uint8Array | string;
    ciphertext: Buffer | Uint8Array | string;
  },
  keyBytes: Buffer | Uint8Array,
  expectedAadText?: string
): Buffer;
/**
 * Unseal a `client-sealed` wire envelope using an initialized Node `crypto.ECDH("prime256v1")` instance.
 * Validates canonical base64url fields, curve membership, optional `expectedAad`, and zeroizes
 * derived key material before returning.
 */
export declare function unsealClientSealedEnvelope(
  envelope: ClientSealedEnvelope,
  clientEcdh: ECDH,
  expectedAad?: string
): Buffer;
/**
 * Unseal a `client-sealed` wire envelope using WebCrypto (`SubtleCrypto`) in Node 20+.
 * For browser bundles without Node shims, import from `"vibeslayer-policy-kit/browser"`.
 * Expects an ECDH P-256 `CryptoKeyPair` whose raw uncompressed public key was sent as `clientPubKeyB64`.
 */
export declare function unsealClientSealedEnvelopeWebCrypto(
  envelope: ClientSealedEnvelope,
  clientKeyPair: WebCryptoKeyPairLike,
  expectedAad?: string,
  subtleImpl?: SubtleCryptoLike
): Promise<Buffer>;
export declare function createGateway(policy: Readonly<PolicyConfig>): PolicyGateway;
export declare function createNodeMiddleware(
  gateway: PolicyGateway,
  opts?: { prefix?: string }
): (req: IncomingMessage & { originalUrl?: string }, res: ServerResponse, next?: () => void) => void;
export declare function createFetchHandler(
  gateway: PolicyGateway,
  opts?: { prefix?: string; getClientIp?: ((request: Request) => string | null | undefined) | null }
): (request: Request) => Promise<Response>;
/**
 * @deprecated Legacy standalone `antiStealth` heuristics are deprecated when fronted by
 * `veilbreak` + `X-VeilBreak-Verified` (`VB_VERIFIED_V1`).
 */
export declare function buildStealthAttestation(opts?: {
  mode?: AntiStealthMode;
  actionName?: string;
  origin?: string;
  telemetry?: StealthTelemetry;
}): StealthAttestation | null;
export declare function createClient(opts: {
  baseUrl: string;
  origin?: string;
  leaseToken?: string;
  antiStealth?: AntiStealthMode;
  telemetry?: StealthTelemetry | null;
  extraHeaders?: Record<string, string>;
  fetchImpl?: typeof fetch;
}): {
  invoke<T = unknown>(actionName: string, params?: Record<string, unknown>): Promise<T>;
  invokeBinary(actionName: string, params?: Record<string, unknown>): Promise<Buffer>;
  /**
   * Invoke a `client-sealed` action with a fresh ephemeral P-256 ECDH keypair,
   * verify `mode`, `act`, `org`, and lease `jti` AAD bindings, and return decrypted bytes.
   */
  invokeSealed(actionName: string, params?: Record<string, unknown>): Promise<Buffer>;
};

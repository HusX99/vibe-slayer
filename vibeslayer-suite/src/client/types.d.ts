export type SuiteProduct =
  | "web"
  | "wasm"
  | "spatial-3d"
  | "native"
  | "desktop"
  | "mobile"
  | "data-ai";

export type SuiteAntiStealthMode = "off" | "balanced" | "strict";

export interface EcdhWrappedKeyClaims {
  serverPublicKeySpkiB64: string;
  wrapIvB64: string;
  wrappedKeyWithTagB64: string;
}

export interface SuiteGrantClaims {
  v: string;
  jti: string;
  sub: string;
  act: string;
  prd: SuiteProduct;
  aid: string;
  org: string;
  iat: number;
  exp: number;
  wmId: string;
  ecdh: EcdhWrappedKeyClaims | null;
}

export interface SuiteGrant {
  token: string;
  authorityPublicKeySpkiB64?: string | null;
  watermarkIdHex?: string;
  claims?: SuiteGrantClaims;
}

export interface IssuedSuiteGrant extends SuiteGrant {
  authorityPublicKeySpkiB64: string | null;
  watermarkIdHex: string;
  claims: SuiteGrantClaims;
}

export interface SuiteStealthTelemetry {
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

export interface SuiteStealthAttestation {
  s: number;
  f: number;
  p: string;
  d: string;
}

export interface BrowserEphemeralSession {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  privateKeyExtractable: boolean;
  publicKeySpkiB64: string;
  attest: SuiteStealthAttestation | null;
}

export interface GpuBuffersResult {
  vertexCount: number;
  indexCount: number;
  boundsMin: number[];
  boundsMax: number[];
  positionsInt16: Int16Array;
  gpuStreamBytes: Uint8Array;
}

export type WeightDtype =
  | "RAW"
  | "F32"
  | "BF16"
  | "F16"
  | "F8_E4M3"
  | "F8_E5M2"
  | "I8"
  | "U8"
  | "I4";

export interface ChunkLeaseGrant {
  subject: string;
  tensorId: string;
  chunkIndex: number;
  jti: string;
  watermarkIdHex: string;
  chunkKeyHex: string;
}

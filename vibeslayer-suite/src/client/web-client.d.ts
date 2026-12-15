import type {
  BrowserEphemeralSession,
  IssuedSuiteGrant,
  SuiteAntiStealthMode,
  SuiteGrant,
  SuiteGrantClaims,
  SuiteProduct,
  SuiteStealthAttestation,
  SuiteStealthFlags,
  SuiteStealthTelemetry,
} from "./types.js";

export type {
  BrowserEphemeralSession,
  IssuedSuiteGrant,
  SuiteAntiStealthMode,
  SuiteGrant,
  SuiteGrantClaims,
  SuiteProduct,
  SuiteStealthAttestation,
  SuiteStealthFlags,
  SuiteStealthTelemetry,
};

export declare const STEALTH_FLAGS: Readonly<SuiteStealthFlags>;
export declare const STEALTH_FLAG_MASK: number;

export declare function parseAntiStealthMode(mode?: string): SuiteAntiStealthMode;
export declare function collectStealthAttestation(opts?: {
  mode?: string;
  ticket?: string;
  publicKey?: string;
  telemetry?: SuiteStealthTelemetry | null;
}): Promise<SuiteStealthAttestation | null>;
export declare function verifyStealthAttestation(opts?: {
  mode?: string;
  headers?: Record<string, unknown>;
  attest?: SuiteStealthAttestation | null;
  ticket?: string;
  publicKey?: string;
}): Promise<{ ok: boolean; score?: number; flags?: number }>;
export declare function createBrowserEphemeralSession(opts?: {
  antiStealth?: string;
  ticket?: string;
  telemetry?: SuiteStealthTelemetry | null;
}): Promise<BrowserEphemeralSession>;
export declare function verifyGrantEd25519Client(
  grant: SuiteGrant,
  authorityPublicKeySpkiB64: string
): Promise<SuiteGrantClaims>;
export declare function unsealVspkClient(opts: {
  vspkBytes: ArrayBuffer | ArrayBufferView;
  grant: SuiteGrant;
  session: BrowserEphemeralSession;
  expectedProduct: SuiteProduct;
  expectedOrigin?: string;
  authorityPublicKeySpkiB64: string;
  antiStealth?: string;
  telemetry?: SuiteStealthTelemetry | null;
}): Promise<Uint8Array>;
export declare function bytesToBase64Url(bytes: ArrayBuffer | ArrayBufferView): string;
export declare function base64UrlToBytes(str: string): Uint8Array;

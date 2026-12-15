import type { WebProductModule } from "../index.js";

export declare const STEALTH_FLAGS: WebProductModule["STEALTH_FLAGS"];
export declare const STEALTH_FLAG_MASK: WebProductModule["STEALTH_FLAG_MASK"];
export declare const packWebAsset: WebProductModule["packWebAsset"];
export declare const createBrowserEphemeralSession: WebProductModule["createBrowserEphemeralSession"];
export declare const deriveNonExtractableContentKey: WebProductModule["deriveNonExtractableContentKey"];
export declare const unsealVspkWithWebCrypto: WebProductModule["unsealVspkWithWebCrypto"];
export declare const unsealWebAssetWithSession: WebProductModule["unsealWebAssetWithSession"];
export declare const collectStealthAttestation: WebProductModule["collectStealthAttestation"];
export declare const verifyStealthAttestation: WebProductModule["verifyStealthAttestation"];
export declare const parseAntiStealthMode: WebProductModule["parseAntiStealthMode"];

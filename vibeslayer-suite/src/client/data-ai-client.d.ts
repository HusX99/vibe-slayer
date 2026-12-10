import type { ChunkLeaseGrant, WeightDtype } from "./types.js";

export type { ChunkLeaseGrant, WeightDtype };

export declare const DTYPE_CODE_TO_STR: Readonly<Record<number, WeightDtype>>;
export declare function parseVsraForGrant(
  vspkRaBytes: Uint8Array,
  grant: ChunkLeaseGrant
): Record<string, unknown>;
export declare function parseAuthenticatedVsraMeta(
  parsed: Record<string, unknown>
): Array<{ start: number; end: number }>;
export declare function unsealWeightChunkClient(opts: {
  vspkRaBytes: Uint8Array;
  grant: ChunkLeaseGrant;
}): Float32Array | Uint8Array;
export declare function unsealWeightChunkBytesClient(opts: {
  vspkRaBytes: Uint8Array;
  grant: ChunkLeaseGrant;
}): Uint8Array;
export declare function unsealSingleChunkBytesClient(opts: {
  sealedChunk: Uint8Array;
  grant: ChunkLeaseGrant;
}): Uint8Array;

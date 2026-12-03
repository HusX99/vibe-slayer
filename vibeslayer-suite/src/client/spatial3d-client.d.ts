import type { BrowserEphemeralSession, GpuBuffersResult, SuiteGrant } from "./types.js";

export declare function unsealToGpuBuffersClient(opts: {
  vspkBytes: ArrayBuffer | ArrayBufferView;
  grant: SuiteGrant;
  session: BrowserEphemeralSession;
  expectedOrigin?: string;
  authorityPublicKeySpkiB64: string;
}): Promise<GpuBuffersResult>;

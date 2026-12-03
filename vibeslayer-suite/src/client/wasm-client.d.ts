import type { BrowserEphemeralSession, SuiteGrant } from "./types.js";

export declare function instantiateSealedWasmClient(opts: {
  vspkBytes: ArrayBuffer | ArrayBufferView;
  grant: SuiteGrant;
  session: BrowserEphemeralSession;
  expectedOrigin?: string;
  authorityPublicKeySpkiB64: string;
  imports?: WebAssembly.Imports;
}): Promise<WebAssembly.Instance>;

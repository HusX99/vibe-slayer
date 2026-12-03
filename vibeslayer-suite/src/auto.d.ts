import type { AutoProtectModule } from "./index.js";

export declare const WORKSPACE_ROOT: AutoProtectModule["WORKSPACE_ROOT"];
export declare const NATIVE_BIN: AutoProtectModule["NATIVE_BIN"];
export declare const ensureNativeBinary: AutoProtectModule["ensureNativeBinary"];
export declare const sealVspk3V2Buffer: AutoProtectModule["sealVspk3V2Buffer"];
export declare const unsealVspk3V2Buffer: AutoProtectModule["unsealVspk3V2Buffer"];
export declare const scanSecretsInBuffer: AutoProtectModule["scanSecretsInBuffer"];
export declare const scanTarget: AutoProtectModule["scanTarget"];
export declare const protectTarget: AutoProtectModule["protectTarget"];
export declare const testProtectedTarget: AutoProtectModule["testProtectedTarget"];
export declare const verifyTarget: AutoProtectModule["verifyTarget"];
export declare const spawnProtectedAsync: AutoProtectModule["spawnProtectedAsync"];
export declare const unsealTarget: AutoProtectModule["unsealTarget"];
export declare const watermarkModel: AutoProtectModule["watermarkModel"];
export declare const traceLeakedPositions: AutoProtectModule["traceLeakedPositions"];
export declare const runBeginnerDemo: AutoProtectModule["runBeginnerDemo"];
export declare const runDemo: AutoProtectModule["runDemo"];
export declare const shannonEntropy: AutoProtectModule["shannonEntropy"];

import type {
  NativeHardeningLevel,
  NativeHardeningOptions,
  NativeHardeningResolved,
  NativeElfAuditReport,
  NativeProductModule,
} from "../index.js";

export type {
  NativeHardeningLevel,
  NativeHardeningOptions,
  NativeHardeningResolved,
  NativeElfAuditReport,
};

export declare const NATIVE_HARDENING_PROFILES: NativeProductModule["NATIVE_HARDENING_PROFILES"];
export declare const resolveNativeHardening: NativeProductModule["resolveNativeHardening"];
export declare const inspectRunnableElf64: NativeProductModule["inspectRunnableElf64"];
export declare const buildProtectedElf: NativeProductModule["buildProtectedElf"];
export declare const protectElfBinary: NativeProductModule["protectElfBinary"];
export declare const issueNativeLease: NativeProductModule["issueNativeLease"];
export declare const auditProtectedElf: NativeProductModule["auditProtectedElf"];

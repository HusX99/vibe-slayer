import type {
  NativeBinaryFormat,
  NativeHardeningLevel,
  NativeHardeningOptions,
  NativeHardeningResolved,
  NativeElfAuditReport,
  NativePeAuditReport,
  NativeMachOAuditReport,
  NativeBinaryAuditReport,
  BuildProtectedBinaryOptions,
  BuildProtectedBinaryResult,
  ProtectBinaryOptions,
  ProtectBinaryResult,
  NativeProductModule,
} from "../index.js";

export type {
  NativeBinaryFormat,
  NativeHardeningLevel,
  NativeHardeningOptions,
  NativeHardeningResolved,
  NativeElfAuditReport,
  NativePeAuditReport,
  NativeMachOAuditReport,
  NativeBinaryAuditReport,
  BuildProtectedBinaryOptions,
  BuildProtectedBinaryResult,
  ProtectBinaryOptions,
  ProtectBinaryResult,
};

export declare const NATIVE_HARDENING_PROFILES: NativeProductModule["NATIVE_HARDENING_PROFILES"];
export declare const resolveNativeHardening: NativeProductModule["resolveNativeHardening"];
export declare const isFatMachOBuffer: NativeProductModule["isFatMachOBuffer"];
export declare const inspectRunnableElf64: NativeProductModule["inspectRunnableElf64"];
export declare const inspectRunnablePe64: NativeProductModule["inspectRunnablePe64"];
export declare const inspectRunnableMachO64: NativeProductModule["inspectRunnableMachO64"];
export declare const inspectRunnableBinary: NativeProductModule["inspectRunnableBinary"];
export declare const buildProtectedElf: NativeProductModule["buildProtectedElf"];
export declare const buildProtectedPe: NativeProductModule["buildProtectedPe"];
export declare const buildProtectedMachO: NativeProductModule["buildProtectedMachO"];
export declare const buildProtectedBinary: NativeProductModule["buildProtectedBinary"];
export declare const protectElfBinary: NativeProductModule["protectElfBinary"];
export declare const protectPeBinary: NativeProductModule["protectPeBinary"];
export declare const protectMachOBinary: NativeProductModule["protectMachOBinary"];
export declare const protectBinary: NativeProductModule["protectBinary"];
export declare const issueNativeLease: NativeProductModule["issueNativeLease"];
export declare const auditProtectedElf: NativeProductModule["auditProtectedElf"];
export declare const auditProtectedPe: NativeProductModule["auditProtectedPe"];
export declare const auditProtectedMachO: NativeProductModule["auditProtectedMachO"];
export declare const auditProtectedBinary: NativeProductModule["auditProtectedBinary"];

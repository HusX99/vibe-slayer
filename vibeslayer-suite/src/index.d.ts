import type {
  BrowserEphemeralSession,
  ChunkLeaseGrant,
  EcdhWrappedKeyClaims,
  GpuBuffersResult,
  IssuedSuiteGrant,
  SuiteAntiStealthMode,
  SuiteGrant,
  SuiteGrantClaims,
  SuiteProduct,
  SuiteStealthAttestation,
  SuiteStealthFlags,
  SuiteStealthTelemetry,
  WeightDtype,
} from "./client/types.js";

export type {
  BrowserEphemeralSession,
  ChunkLeaseGrant,
  EcdhWrappedKeyClaims,
  GpuBuffersResult,
  IssuedSuiteGrant,
  SuiteAntiStealthMode,
  SuiteGrant,
  SuiteGrantClaims,
  SuiteProduct,
  SuiteStealthAttestation,
  SuiteStealthFlags,
  SuiteStealthTelemetry,
  WeightDtype,
};

export type SuiteParamRule =
  | { type: "int"; min?: number; max?: number; optional?: boolean }
  | { type: "number"; min?: number; max?: number; optional?: boolean }
  | { type: "string"; minLength?: number; maxLength?: number; optional?: boolean }
  | { type: "boolean"; optional?: boolean }
  | { type: "enum"; values: readonly (string | number)[]; optional?: boolean };

export interface SuiteActionSpec {
  product: SuiteProduct;
  params?: Record<string, SuiteParamRule>;
  allowedOrigins?: readonly string[];
  requiredScopes?: readonly string[];
  ttlMs?: number;
  maxUses?: number;
  watermark?: boolean;
}

export interface SuiteActionNormalized {
  readonly name: string;
  readonly product: SuiteProduct;
  readonly params: Readonly<Record<string, SuiteParamRule>>;
  readonly allowedOrigins: readonly string[];
  readonly requiredScopes: readonly string[];
  readonly ttlMs: number;
  readonly maxUses: number;
  readonly watermark: boolean;
}

export interface SuitePolicyConfig {
  version?: string;
  enabled?: boolean;
  masterKey: Buffer | Uint8Array | string;
  signingPrivateKeyPem: string;
  signingPublicKeyPem: string;
  actions: Record<string, SuiteActionSpec>;
}

export interface SuitePolicy {
  readonly version: string;
  readonly enabled: boolean;
  readonly masterKey: Buffer;
  readonly signingPrivateKeyPem: string;
  readonly signingPublicKeyPem: string;
  readonly actions: Readonly<Record<string, SuiteActionNormalized>>;
}

export interface WatermarkLedgerRecord {
  subject: string;
  action: string;
  assetId: string;
  origin: string;
  jti: string;
  issuedAt: number;
}

export interface LeaseAuthority {
  readonly policy: Readonly<SuitePolicy>;
  deriveAssetKey(domain: string, assetId: string, origin?: string): Buffer;
  computeWatermarkCarrierSeed(assetId: string, watermarkIdHex: string): Buffer;
  signGrantPayload(payloadObj: Record<string, unknown>): string;
  verifyGrantToken(token: string): SuiteGrantClaims;
  resolveLeaker(watermarkIdHex: string): WatermarkLedgerRecord | null;
  recordWatermark(watermarkIdHex: string, record: WatermarkLedgerRecord): void;
  authorizeAndWrapKey(opts: {
    action: string;
    params?: Record<string, unknown>;
    subject: string;
    scopes?: string[];
    origin?: string;
    assetId: string;
    clientEphemeralPublicKeySpkiB64?: string;
  }): IssuedSuiteGrant;
  checkPolicyAction(
    actionName: string,
    params: unknown,
    scopes?: string[],
    origin?: string
  ): SuiteActionNormalized;
}

export interface VspkHeader {
  domain: string;
  assetId: string;
  origin: string;
}

export interface ParsedVspk {
  version: number;
  cipherId: number;
  iv: Buffer;
  tag: Buffer;
  header: VspkHeader;
  ciphertext: Buffer;
}

export interface SafetensorsTensorEntry {
  name: string;
  dtype: string;
  start: number;
  end: number;
}

export interface SafetensorsLayout {
  isSafetensors: boolean;
  dataStart: number;
  tensors: SafetensorsTensorEntry[];
  f32Ranges: Array<{ start: number; end: number }>;
}

export declare const CONFIG: Readonly<{
  VERSION: string;
  DEFAULT_ENABLED: boolean;
  DEFAULT_TTL_MS: number;
  MAX_WATERMARK_LEDGER_ENTRIES: number;
  MAGIC_VSPK: string;
  MAGIC_VSRA: string;
  PRODUCTS: ReadonlySet<string>;
  PARAM_TYPES: ReadonlySet<string>;
}>;

export declare const SERVER_ONLY_GRANT_SEEDS: WeakMap<object, Record<string, unknown>>;
export declare function vsError(code: string, message: string): Error & { code: string };
export declare function defineSuitePolicy(raw: SuitePolicyConfig): Readonly<SuitePolicy>;
export declare function validateActionParams(
  rules: Record<string, SuiteParamRule>,
  candidate: unknown
): Record<string, unknown>;
export declare function deriveAssetKey32(
  masterKey: Buffer | Uint8Array,
  domain: string,
  assetId: string,
  origin?: string
): Buffer;
export declare function packVspk(opts: {
  key32: Buffer | Uint8Array;
  domain: string;
  assetId: string;
  origin?: string;
  cipher?: "aes-256-gcm" | "chacha20-poly1305";
  plainBytes: Buffer | Uint8Array;
}): Buffer;
export declare function parseVspkHeader(vspkBytes: Buffer | Uint8Array): ParsedVspk;
export declare function unpackVspk(opts: {
  vspkBytes: Buffer | Uint8Array;
  key32: Buffer | Uint8Array;
  expectedDomain?: string;
  expectedOrigin?: string;
}): Buffer;
export declare function createLeaseAuthority(policy: Readonly<SuitePolicy>): LeaseAuthority;

export interface WebProductModule {
  readonly STEALTH_FLAGS: Readonly<SuiteStealthFlags>;
  readonly STEALTH_FLAG_MASK: number;
  packWebAsset(opts: {
    authority: LeaseAuthority;
    assetId: string;
    origin: string;
    plainBytes: Buffer | Uint8Array;
  }): { assetId: string; origin: string; vspkBytes: Buffer };
  createBrowserEphemeralSession(opts?: {
    antiStealth?: string;
    ticket?: string;
    telemetry?: SuiteStealthTelemetry | null;
  }): Promise<BrowserEphemeralSession>;
  deriveNonExtractableContentKey(opts: {
    grant: SuiteGrant;
    session: BrowserEphemeralSession;
    expectedProduct?: SuiteProduct;
    expectedOrigin?: string;
    authorityPublicKeySpkiB64?: string | null;
  }): Promise<{ contentCryptoKey: CryptoKey; claims: SuiteGrantClaims }>;
  unsealVspkWithWebCrypto(opts: {
    vspkBytes: Buffer | Uint8Array;
    grant: SuiteGrant;
    session: BrowserEphemeralSession;
    expectedProduct: SuiteProduct;
    expectedOrigin?: string;
    authorityPublicKeySpkiB64?: string | null;
    antiStealth?: string;
    telemetry?: SuiteStealthTelemetry | null;
  }): Promise<Buffer>;
  unsealWebAssetWithSession(opts: {
    vspkBytes: Buffer | Uint8Array;
    grant: SuiteGrant;
    session: BrowserEphemeralSession;
    expectedOrigin?: string;
    authorityPublicKeySpkiB64?: string | null;
    antiStealth?: string;
    telemetry?: SuiteStealthTelemetry | null;
  }): Promise<Buffer>;
  collectStealthAttestation(opts?: {
    mode?: string;
    ticket?: string;
    publicKey?: string;
    telemetry?: SuiteStealthTelemetry | null;
  }): Promise<SuiteStealthAttestation | null>;
  verifyStealthAttestation(opts?: {
    mode?: string;
    headers?: Record<string, unknown>;
    attest?: SuiteStealthAttestation | null;
    ticket?: string;
    publicKey?: string;
  }): Promise<{ ok: boolean; score?: number; flags?: number }>;
  parseAntiStealthMode(mode?: string): SuiteAntiStealthMode;
}

export interface WasmProductModule {
  compileCompactComputeWasm(): Buffer;
  packWasmModule(opts: {
    authority: LeaseAuthority;
    moduleId: string;
    origin: string;
    wasmBytes: Buffer | Uint8Array;
  }): { moduleId: string; origin: string; vspkBytes: Buffer };
  instantiateSealedWasm(opts: {
    vspkBytes: Buffer | Uint8Array;
    grant: SuiteGrant;
    session: BrowserEphemeralSession;
    expectedOrigin?: string;
    authorityPublicKeySpkiB64?: string | null;
    imports?: WebAssembly.Imports;
  }): Promise<WebAssembly.Instance>;
}

export interface Spatial3dProductModule {
  readonly WM_AMPLITUDE: number;
  cookGlbToProtectedStream(opts: {
    authority: LeaseAuthority;
    modelId: string;
    origin: string;
    glbBytes: Buffer | Uint8Array;
  }): {
    modelId: string;
    origin: string;
    vspkBytes: Buffer;
    ownerReferencePositionsInt16: Int16Array;
    vertexCount: number;
    indexCount: number;
  };
  sealWatermarkedStreamForGrant(opts: {
    masterKey: Buffer;
    vspkBytes: Buffer | Uint8Array;
    grant: SuiteGrant & { claims: SuiteGrantClaims };
    wmCarrierSeed: Buffer;
  }): Buffer;
  unsealToGpuBuffers(opts: {
    vspkBytes: Buffer | Uint8Array;
    grant: SuiteGrant;
    session: BrowserEphemeralSession;
    expectedOrigin?: string;
    authorityPublicKeySpkiB64?: string | null;
  }): Promise<GpuBuffersResult>;
  embedLeaseWatermark64(opts: {
    authority?: LeaseAuthority;
    masterKey?: Buffer;
    modelId: string;
    positionsInt16: Int16Array;
    watermarkIdHex?: string;
    wmIdU64?: bigint | number;
  }): { positionsInt16: Int16Array; wmIdU64: bigint; watermarkIdHex: string };
  decodeLeaseWatermark64O1(opts: {
    authority?: LeaseAuthority;
    masterKey?: Buffer;
    modelId: string;
    basePositionsInt16?: Int16Array;
    ownerReferencePositionsInt16?: Int16Array;
    capturedPositionsInt16: Int16Array;
  }): {
    detected: boolean;
    decodedWatermarkIdHex: string;
    wmIdU64: bigint;
    meanChipConfidence: number;
    leakerRecord: WatermarkLedgerRecord | null;
  };
  extractLeaseWatermark(opts: {
    authority: LeaseAuthority;
    modelId: string;
    basePositionsInt16: Int16Array;
    capturedPositionsInt16: Int16Array;
    candidateWatermarkIds: readonly string[];
    threshold?: number;
  }): {
    detected: boolean;
    matchedWatermarkIdHex: string | null;
    bitMatchRatio: number;
    leakerRecord: WatermarkLedgerRecord | null;
  };
}

export type NativeHardeningLevel = "standard" | "hardened" | "paranoid" | "fortress";

export interface NativeHardeningOptions {
  level?: NativeHardeningLevel;
  encryptText?: boolean;
  obfuscateStrings?: boolean;
  bindRodata?: boolean;
  antiDebug?: boolean;
  antiPreload?: boolean;
  antiInstrumentation?: boolean;
  timingGuard?: boolean;
  timingBudgetMs?: number;
  requireStdinLease?: boolean;
  stripMetadata?: boolean;
  stripUnwindTables?: boolean;
  stripSectionHeaders?: boolean;
  zeroCallUsedRegs?: boolean;
  directSyscalls?: boolean;
  wipeAfterExec?: boolean;
}

export interface NativeHardeningResolved {
  readonly level: NativeHardeningLevel;
  readonly encryptText: boolean;
  readonly obfuscateStrings: boolean;
  readonly bindRodata: boolean;
  readonly antiDebug: boolean;
  readonly antiPreload: boolean;
  readonly antiInstrumentation: boolean;
  readonly timingGuard: boolean;
  readonly timingBudgetMs: number;
  readonly requireStdinLease: boolean;
  readonly stripMetadata: boolean;
  readonly stripUnwindTables: boolean;
  readonly stripSectionHeaders: boolean;
  readonly zeroCallUsedRegs: boolean;
  readonly directSyscalls: boolean;
  readonly wipeAfterExec: boolean;
  readonly policyFlags: number;
}

export type NativeBinaryFormat = "elf64" | "pe64" | "macho64";

export interface NativeElfAuditReport {
  format: "elf64";
  isElf64: boolean;
  bytes: number;
  loadSegmentCount: number;
  isPie: boolean;
  hasNxStack: boolean;
  hasRelro: boolean;
  hasBindNow: boolean;
  hasRwxSegment: boolean;
  hasSectionHeaders: boolean;
  sectionCount: number;
  hasSymtab: boolean;
  hasCommentSection: boolean;
  hasBuildIdNote: boolean;
  hasEhFramePhdr: boolean;
  hasUnwindTables: boolean | null;
  hasVsblobSectionName: boolean;
  leakedBuildPaths: string[];
  leakedHostPaths: string[];
  leakedProtocolStrings: string[];
  entropyBitsPerByte: number;
  hardeningScore: number;
}

export interface NativePeAuditReport {
  format: "pe64";
  isPe64: boolean;
  bytes: number;
  sectionCount: number;
  isPie: boolean;
  hasAslr: boolean;
  hasHighEntropyVa: boolean;
  hasNxStack: boolean;
  hasNxCompat: boolean;
  hasGuardCf: boolean;
  hasRwxSegment: boolean;
  hasRwxSection: boolean;
  hasRichHeader: boolean;
  hasDebugDir: boolean;
  hasSymtab: boolean;
  hasCoffSymbols: boolean;
  hasUnwindTables: boolean;
  importedDlls: string[];
  leakedRuntimeDlls: string[];
  leakedBuildPaths: string[];
  leakedProtocolStrings: string[];
  entropyBitsPerByte: number;
  hardeningScore: number;
}

export interface NativeMachOAuditReport {
  format: "macho64";
  isMachO64: boolean;
  bytes: number;
  sectionCount: number;
  isPie: boolean;
  hasNxStack: boolean;
  hasNoHeapExec: boolean;
  hasRwxSegment: boolean;
  hasRestrictSegment: boolean;
  hasCodeSignature: boolean;
  hasLocalSymbols: boolean;
  hasUnwindTables: boolean;
  leakedBuildPaths: string[];
  leakedProtocolStrings: string[];
  entropyBitsPerByte: number;
  hardeningScore: number;
}

export type NativeBinaryAuditReport =
  | NativeElfAuditReport
  | NativePeAuditReport
  | NativeMachOAuditReport;

export interface BuildProtectedBinaryOptions {
  authority: LeaseAuthority;
  outDir: string;
  binaryName?: string;
  assetId: string;
  plainPayload: Buffer | Uint8Array | string;
  hardening?: NativeHardeningLevel | NativeHardeningOptions;
  kernelSource?: string;
  kernelCodeBytes?: Buffer | Uint8Array;
  targetPlatform?: "linux" | "win32" | "darwin";
}

export interface BuildProtectedBinaryResult {
  format: NativeBinaryFormat;
  elfPath: string;
  binaryPath: string;
  bytes: number;
  textSectionSha256Hex: string;
  rodataSha256Hex: string;
  guardDigestHex: string;
  patchableTextFileOffset: number;
  patchableRodataFileOffset: number;
  blobFileOffset: number;
  encryptedCodeBytes: number;
  hardening: NativeHardeningResolved;
}

export interface ProtectBinaryOptions {
  authority: LeaseAuthority;
  inputPath?: string;
  inputBytes?: Buffer | Uint8Array;
  inputElfPath?: string;
  inputElfBytes?: Buffer | Uint8Array;
  outPath?: string;
  outDir?: string;
  binaryName?: string;
  assetId: string;
  hardening?: NativeHardeningLevel | NativeHardeningOptions;
  targetPlatform?: "linux" | "win32" | "darwin";
}

export interface ProtectBinaryResult {
  format: NativeBinaryFormat;
  elfPath: string;
  binaryPath: string;
  bytes: number;
  targetBytes: number;
  stubBytes: number;
  textSectionSha256Hex: string;
  rodataSha256Hex: string;
  guardDigestHex: string;
  patchableTextFileOffset: number;
  patchableRodataFileOffset: number;
  patchableCiphertextFileOffset: number;
  payloadSectionFileOffset?: number;
  hardening: NativeHardeningResolved;
}

export interface NativeProductModule {
  readonly NATIVE_HARDENING_PROFILES: Readonly<
    Record<NativeHardeningLevel, Readonly<Omit<NativeHardeningResolved, "policyFlags">>>
  >;
  resolveNativeHardening(
    input?: NativeHardeningLevel | NativeHardeningOptions | null
  ): NativeHardeningResolved;
  isFatMachOBuffer(buf: Buffer): boolean;
  inspectRunnableElf64(
    elfBuf: Buffer,
    opts?: { checkHostArch?: boolean; allowOriginRpath?: boolean; checkSize?: boolean; maxBytes?: number }
  ):
    | { runnable: true; hdr: Record<string, number> }
    | { runnable: false; code: string; reason: string };
  inspectRunnablePe64(
    peBuf: Buffer,
    opts?: { checkHostArch?: boolean; expectedMachine?: number; checkSize?: boolean; maxBytes?: number }
  ):
    | { runnable: true; pe: Record<string, unknown> }
    | { runnable: false; code: string; reason: string };
  inspectRunnableMachO64(
    machoBuf: Buffer,
    opts?: { checkHostArch?: boolean; allowRelativeDylibs?: boolean; checkSize?: boolean; maxBytes?: number }
  ):
    | { runnable: true; mo: Record<string, unknown> }
    | { runnable: false; code: string; reason: string };
  inspectRunnableBinary(
    buf: Buffer,
    opts?: {
      checkHostArch?: boolean;
      expectedMachine?: number;
      allowOriginRpath?: boolean;
      allowRelativeDylibs?: boolean;
      checkSize?: boolean;
      maxBytes?: number;
    }
  ):
    | { runnable: true; format: "elf64"; hdr: Record<string, number> }
    | { runnable: true; format: "pe64"; pe: Record<string, unknown> }
    | { runnable: true; format: "macho64"; mo: Record<string, unknown> }
    | { runnable: false; format: NativeBinaryFormat | "macho-fat" | null; code: string; reason: string };
  buildProtectedElf(opts: BuildProtectedBinaryOptions): Omit<BuildProtectedBinaryResult, "format" | "binaryPath">;
  buildProtectedPe(opts: BuildProtectedBinaryOptions): BuildProtectedBinaryResult;
  buildProtectedMachO(opts: BuildProtectedBinaryOptions): BuildProtectedBinaryResult;
  buildProtectedBinary(opts: BuildProtectedBinaryOptions): BuildProtectedBinaryResult;
  protectElfBinary(opts: ProtectBinaryOptions): Omit<ProtectBinaryResult, "format" | "binaryPath">;
  protectPeBinary(opts: ProtectBinaryOptions): ProtectBinaryResult;
  protectMachOBinary(opts: ProtectBinaryOptions): ProtectBinaryResult;
  protectBinary(opts: ProtectBinaryOptions): ProtectBinaryResult;
  issueNativeLease(opts: {
    authority: LeaseAuthority;
    action: string;
    params: Record<string, unknown>;
    subject: string;
    scopes: string[];
    assetId: string;
    textSectionSha256Hex: string;
  }): string;
  auditProtectedElf(elfPathOrBuf: string | Buffer): NativeElfAuditReport;
  auditProtectedPe(pePathOrBuf: string | Buffer): NativePeAuditReport;
  auditProtectedMachO(machoPathOrBuf: string | Buffer): NativeMachOAuditReport;
  auditProtectedBinary(binPathOrBuf: string | Buffer): NativeBinaryAuditReport;
}

export interface DesktopEnclaveHandle {
  readonly enclaveDumpable: number;
  invokeIpc(opts: {
    action: string;
    params: Record<string, unknown>;
    subject: string;
    scopes: string[];
  }): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}

export interface DesktopProductModule {
  packDesktopBundle(opts: {
    authority: LeaseAuthority;
    outPath: string;
    appId: string;
    files: Record<string, Buffer | Uint8Array | string>;
  }): { outPath: string; fileCount: number };
  spawnDesktopEnclave(opts: {
    authority: LeaseAuthority;
    bundlePath: string;
    appId: string;
  }): Promise<DesktopEnclaveHandle>;
}

export interface MobileLease {
  subject: string;
  assetId: string;
  expectedCertSha256Hex: string;
  leaseKeyHex: string;
}

export interface MobileProductModule {
  packMobileAsset(opts: {
    authority: LeaseAuthority;
    packageName: string;
    apkCertSha256Hex: string;
    assetId: string;
    plainBytes: Buffer | Uint8Array;
  }): { assetId: string; vspkBytes: Buffer };
  issueMobileLease(opts: {
    authority: LeaseAuthority;
    action: string;
    params: Record<string, unknown>;
    subject: string;
    scopes: string[];
    packageName: string;
    apkCertSha256Hex: string;
    assetId: string;
  }): MobileLease;
  unsealViaNativeSo(opts: {
    vspkBytes: Buffer | Uint8Array;
    lease: MobileLease;
    packageName: string;
    runtimeApkCertSha256Hex: string;
  }): Buffer;
}

export interface DataAiProductModule {
  readonly WATERMARK_DETECTION_THRESHOLD: number;
  parseSafetensorsLayout(buf: Buffer): SafetensorsLayout;
  packRandomAccessWeights(opts: {
    authority: LeaseAuthority;
    tensorId: string;
    plainBytes: Buffer | Uint8Array;
    chunkBytes?: number;
    dtype?: WeightDtype;
  }): {
    tensorId: string;
    chunkBytes: number;
    chunkCount: number;
    dtype: WeightDtype;
    safetensorsLayout: SafetensorsLayout;
    vspkRaBytes: Buffer;
  };
  issueChunkLease(opts: {
    authority: LeaseAuthority;
    action: string;
    params: Record<string, unknown>;
    subject: string;
    scopes: string[];
    tensorId: string;
    chunkIndex: number;
    dtype?: WeightDtype | null;
    safetensorsLayout?: SafetensorsLayout | null;
  }): ChunkLeaseGrant;
  sealSingleChunkForGrant(opts: {
    masterKey?: Buffer;
    authority?: LeaseAuthority;
    vspkRaBytes: Buffer | Uint8Array;
    grant: ChunkLeaseGrant;
    wmSeed?: Buffer | null;
    dtype?: WeightDtype;
    safetensorsLayout?: SafetensorsLayout | null;
  }): Buffer;
  sealWatermarkedChunkForGrant(opts: {
    masterKey?: Buffer;
    authority?: LeaseAuthority;
    vspkRaBytes: Buffer | Uint8Array;
    grant: ChunkLeaseGrant;
    wmSeed?: Buffer | null;
    dtype?: WeightDtype;
    safetensorsLayout?: SafetensorsLayout | null;
  }): Buffer;
  unsealWeightChunk(opts: {
    vspkRaBytes: Buffer | Uint8Array;
    grant: ChunkLeaseGrant;
  }): Float32Array | Buffer;
  unsealWeightChunkClient(opts: {
    vspkRaBytes: Buffer | Uint8Array;
    grant: ChunkLeaseGrant;
  }): Float32Array | Buffer;
  unsealWeightChunkBytesClient(opts: {
    vspkRaBytes: Buffer | Uint8Array;
    grant: ChunkLeaseGrant;
  }): Buffer;
  unsealSingleChunkBytesClient(opts: {
    sealedChunk: Buffer | Uint8Array;
    grant: ChunkLeaseGrant;
  }): Buffer;
  extractTensorWatermark(opts: {
    authority: LeaseAuthority;
    tensorId: string;
    chunkIndex?: number;
    baseFloats?: Float32Array;
    leakedFloats?: Float32Array;
    baseBytes?: Buffer | Uint8Array;
    leakedBytes?: Buffer | Uint8Array;
    chunkBytes?: number;
    safetensorsLayout?: SafetensorsLayout | null;
    candidateWatermarkIds: readonly string[];
    threshold?: number;
  }): {
    matchedWatermarkIdHex: string | null;
    detected: boolean;
    bitMatchRatio: number;
  };
}

export interface Vspk3FileDelegationOptions {
  preferNative?: boolean;
  requireNative?: boolean;
  nativeCliBin?: string | null;
  env?: Record<string, string | undefined>;
  platform?: string;
  candidates?: readonly string[];
  plainBuf?: Buffer;
  mode?: number;
}

export interface Vspk3FileDelegationResult {
  backend: "native-cli" | "js-fallback";
  binaryPath: string | null;
  outputPath: string;
  plainSha256?: string;
  plainBytes?: number;
}

export interface AutoProtectModule {
  readonly WORKSPACE_ROOT: string;
  readonly NATIVE_BIN: string;
  ensureNativeBinary(opts?: {
    env?: Record<string, string | undefined>;
    platform?: string;
    candidates?: readonly string[];
  }): string | null;
  /**
   * File-based VSPK3 v2 STREAM seal that prefers the native `vibe-slayer` binary via
   * `ensureNativeBinary()` and falls back explicitly to pure-JS `sealVspk3V2Buffer`.
   */
  sealVspk3V2File(
    masterKeyHex: string,
    domain: string,
    assetId: string,
    context: string,
    inPath: string,
    outPath: string,
    opts?: Vspk3FileDelegationOptions
  ): Vspk3FileDelegationResult;
  /**
   * File-based VSPK3 v2 STREAM unseal that prefers the native `vibe-slayer` binary via
   * `ensureNativeBinary()` and falls back explicitly to pure-JS `unsealVspk3V2Buffer`.
   */
  unsealVspk3V2File(
    masterKeyHex: string,
    domain: string,
    assetId: string,
    context: string,
    inPath: string,
    outPath: string,
    opts?: Vspk3FileDelegationOptions
  ): Vspk3FileDelegationResult;
  /** Explicit zero-binary pure-JS fallback (and in-memory Buffer API) for VSPK3 v2 STREAM seal. */
  sealVspk3V2Buffer(
    masterKeyHex: string,
    domain: string,
    assetId: string,
    context: string,
    plainBuf: Buffer | Uint8Array
  ): Buffer;
  /** Explicit zero-binary pure-JS fallback (and in-memory Buffer API) for VSPK3 v2 STREAM unseal. */
  unsealVspk3V2Buffer(
    masterKeyHex: string,
    domain: string,
    assetId: string,
    context: string,
    sealedBuf: Buffer | Uint8Array
  ): Buffer;
  scanSecretsInBuffer(
    buf: Buffer,
    relPath?: string
  ): Array<{ relPath: string; line: number; kind: string; preview: string }>;
  scanTarget(inputPath: string, opts?: Record<string, unknown>): Record<string, unknown>;
  protectTarget(inputPath: string, opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
  testProtectedTarget(targetPath: string, opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
  verifyTarget(targetPath: string, opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
  spawnProtectedAsync(
    targetPath: string,
    passArgs?: string[],
    opts?: Record<string, unknown>
  ): Promise<{ status: number; signal: NodeJS.Signals | null; stdout: string; stderr: string }>;
  unsealTarget(targetPath: string, opts?: Record<string, unknown>): Record<string, unknown>;
  watermarkModel(vs3dPath: string, opts?: Record<string, unknown>): Record<string, unknown>;
  traceLeakedPositions(capturedPath: string, opts?: Record<string, unknown>): Record<string, unknown>;
  runBeginnerDemo(opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
  runDemo(opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
  shannonEntropy(buf: Buffer | Uint8Array): number;
}

export declare const webProduct: WebProductModule;
export declare const wasmProduct: WasmProductModule;
export declare const spatial3dProduct: Spatial3dProductModule;
export declare const nativeProduct: NativeProductModule;
export declare const desktopProduct: DesktopProductModule;
export declare const mobileProduct: MobileProductModule;
export declare const dataAiProduct: DataAiProductModule;
export declare const autoProtect: AutoProtectModule;

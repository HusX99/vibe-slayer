"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { vsError } = require("../core/authority.js");
const {
  ensureVibeslayerFfi,
  getLinuxCompilerFlags,
  stripElfComments,
  stripElfUnwindSections,
} = require("../../scripts/build-native.js");
const { createPeNativeModule } = require("./native-pe.js");
const { createMacosNativeModule, isFatMachOBuffer } = require("./native-macho.js");

const NATIVE_SRC_DIR = path.resolve(__dirname, "../../native_src");
const TEMPLATE_C = path.join(NATIVE_SRC_DIR, "vs_native_template.c");
const LOADER_TEMPLATE_C = path.join(NATIVE_SRC_DIR, "vs_elf_loader_template.c");
const DEFAULT_KERNEL_C = path.join(NATIVE_SRC_DIR, "vs_protected_kernel.c");

const MAX_PROTECTED_ELF_BYTES = 128 * 1024 * 1024;
/* Audit accepts largest valid protectElfBinary output (128 MiB target + loader stub + trailer). */
const MAX_AUDIT_ELF_BYTES = MAX_PROTECTED_ELF_BYTES + 16 * 1024 * 1024;
const VS_BLOB_SIZE = 8352;
const VS_TRAILER_SIZE = 120;

const HOST_ELF_MACHINES = Object.freeze({
  x64: 62,      // EM_X86_64
  arm64: 183,   // EM_AARCH64
  riscv64: 243, // EM_RISCV
  ppc64: 21,    // EM_PPC64
  s390x: 22,    // EM_S390
  loong64: 258, // EM_LOONGARCH
});

/* Policy flags (must stay 100% bit-identical to native_src/vs_runtime_guards.h). */
const VS_POL = Object.freeze({
  ENCRYPT_TEXT: 1 << 0,
  OBF_STRINGS: 1 << 1,
  BIND_RODATA: 1 << 2,
  ANTI_DEBUG: 1 << 3,
  ANTI_PRELOAD: 1 << 4,
  ANTI_INSTRUMENT: 1 << 5,
  TIMING_GUARD: 1 << 6,
  STDIN_ONLY: 1 << 7,
  WIPE_AFTER_EXEC: 1 << 8,
  DIRECT_SYSCALLS: 1 << 9,
});

const NATIVE_HARDENING_PROFILES = Object.freeze({
  standard: Object.freeze({
    level: "standard",
    encryptText: true,
    obfuscateStrings: false,
    bindRodata: false,
    antiDebug: false,
    antiPreload: false,
    antiInstrumentation: false,
    timingGuard: false,
    timingBudgetMs: 0,
    requireStdinLease: false,
    stripMetadata: true,
    stripUnwindTables: false,
    stripSectionHeaders: false,
    zeroCallUsedRegs: false,
    directSyscalls: false,
    wipeAfterExec: true,
  }),
  hardened: Object.freeze({
    level: "hardened",
    encryptText: true,
    obfuscateStrings: true,
    bindRodata: true,
    antiDebug: true,
    antiPreload: true,
    antiInstrumentation: false,
    timingGuard: false,
    timingBudgetMs: 0,
    requireStdinLease: false,
    stripMetadata: true,
    stripUnwindTables: true,
    stripSectionHeaders: false,
    zeroCallUsedRegs: true,
    directSyscalls: true,
    wipeAfterExec: true,
  }),
  paranoid: Object.freeze({
    level: "paranoid",
    encryptText: true,
    obfuscateStrings: true,
    bindRodata: true,
    antiDebug: true,
    antiPreload: true,
    antiInstrumentation: true,
    timingGuard: true,
    timingBudgetMs: 2500,
    requireStdinLease: true,
    stripMetadata: true,
    stripUnwindTables: true,
    stripSectionHeaders: false,
    zeroCallUsedRegs: true,
    directSyscalls: true,
    wipeAfterExec: true,
  }),
  fortress: Object.freeze({
    level: "fortress",
    encryptText: true,
    obfuscateStrings: true,
    bindRodata: true,
    antiDebug: true,
    antiPreload: true,
    antiInstrumentation: true,
    timingGuard: true,
    timingBudgetMs: 1000,
    requireStdinLease: true,
    stripMetadata: true,
    stripUnwindTables: true,
    stripSectionHeaders: true,
    zeroCallUsedRegs: true,
    directSyscalls: true,
    wipeAfterExec: true,
  }),
});

const BOOLEAN_HARDENING_KEYS = Object.freeze([
  "encryptText",
  "obfuscateStrings",
  "bindRodata",
  "antiDebug",
  "antiPreload",
  "antiInstrumentation",
  "timingGuard",
  "requireStdinLease",
  "stripMetadata",
  "stripUnwindTables",
  "stripSectionHeaders",
  "zeroCallUsedRegs",
  "directSyscalls",
  "wipeAfterExec",
]);

const ALLOWED_HARDENING_KEYS = new Set(["level", "timingBudgetMs", ...BOOLEAN_HARDENING_KEYS]);

function resolveNativeHardening(input) {
  let rawObj;
  if (input === undefined || input === null) {
    rawObj = { level: "hardened" };
  } else if (typeof input === "string") {
    rawObj = { level: input };
  } else if (typeof input === "object" && !Array.isArray(input)) {
    rawObj = input;
  } else {
    throw vsError("INVALID_HARDENING_OPTION", "hardening must be a preset string or options object");
  }

  for (const key of Object.keys(rawObj)) {
    if (!ALLOWED_HARDENING_KEYS.has(key)) {
      throw vsError("INVALID_HARDENING_OPTION", `Unknown native hardening parameter: ${key}`);
    }
  }

  const level = rawObj.level === undefined ? "hardened" : rawObj.level;
  if (typeof level !== "string" || !Object.prototype.hasOwnProperty.call(NATIVE_HARDENING_PROFILES, level)) {
    throw vsError(
      "INVALID_HARDENING_LEVEL",
      `Unsupported native hardening level '${String(level)}' (expected standard|hardened|paranoid|fortress)`
    );
  }

  const merged = { ...NATIVE_HARDENING_PROFILES[level] };
  for (const key of BOOLEAN_HARDENING_KEYS) {
    if (rawObj[key] !== undefined) {
      if (typeof rawObj[key] !== "boolean") {
        throw vsError("INVALID_HARDENING_OPTION", `Native hardening option '${key}' must be boolean`);
      }
      merged[key] = rawObj[key];
    }
  }

  if (rawObj.timingBudgetMs !== undefined) {
    if (
      typeof rawObj.timingBudgetMs !== "number" ||
      !Number.isInteger(rawObj.timingBudgetMs) ||
      rawObj.timingBudgetMs < 0 ||
      rawObj.timingBudgetMs > 600000
    ) {
      throw vsError("INVALID_HARDENING_OPTION", "timingBudgetMs must be an integer in 0..600000");
    }
    merged.timingBudgetMs = rawObj.timingBudgetMs;
  }
  if (merged.timingGuard && merged.timingBudgetMs <= 0) {
    merged.timingBudgetMs = 2500;
  }
  if (!merged.timingGuard) {
    merged.timingBudgetMs = 0;
  }

  let policyFlags = 0;
  if (merged.encryptText) policyFlags |= VS_POL.ENCRYPT_TEXT;
  if (merged.obfuscateStrings) policyFlags |= VS_POL.OBF_STRINGS;
  if (merged.bindRodata) policyFlags |= VS_POL.BIND_RODATA;
  if (merged.antiDebug) policyFlags |= VS_POL.ANTI_DEBUG;
  if (merged.antiPreload) policyFlags |= VS_POL.ANTI_PRELOAD;
  if (merged.antiInstrumentation) policyFlags |= VS_POL.ANTI_INSTRUMENT;
  if (merged.timingGuard) policyFlags |= VS_POL.TIMING_GUARD;
  if (merged.requireStdinLease) policyFlags |= VS_POL.STDIN_ONLY;
  if (merged.wipeAfterExec) policyFlags |= VS_POL.WIPE_AFTER_EXEC;
  if (merged.directSyscalls) policyFlags |= VS_POL.DIRECT_SYSCALLS;

  return Object.freeze({ ...merged, policyFlags });
}

function randomNonZeroU32() {
  return ((crypto.randomBytes(4).readUInt32LE(0) | 1) >>> 0);
}

function computeExpectedGuardDigestHex(hardening, tokens) {
  const transcript = Buffer.alloc(32);
  transcript.writeUInt32LE(hardening.policyFlags >>> 0, 0);
  transcript.writeUInt32LE(hardening.antiPreload ? tokens.ANTI_PRELOAD : 0, 4);
  transcript.writeUInt32LE(hardening.antiDebug ? tokens.ANTI_DEBUG_PRE : 0, 8);
  transcript.writeUInt32LE(hardening.antiInstrumentation ? tokens.ANTI_INSTRUMENT : 0, 12);
  transcript.writeUInt32LE(hardening.bindRodata ? tokens.BIND_RODATA : 0, 16);
  transcript.writeUInt32LE(hardening.encryptText ? tokens.ENCRYPT_TEXT : 0, 20);
  transcript.writeUInt32LE(hardening.requireStdinLease ? tokens.STDIN_ONLY : 0, 24);
  transcript.writeUInt32LE(hardening.antiDebug ? tokens.ANTI_DEBUG_POST : 0, 28);
  return crypto.createHash("sha256").update(transcript).digest("hex");
}

function encodeObfBytesEx(buf, key32, mul, add, enabled) {
  if (!enabled) return Buffer.from(buf);
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const mask = (((key32 >>> ((i & 3) * 8)) & 0xff) ^ (((i * mul) + add) & 0xff)) & 0xff;
    out[i] = buf[i] ^ mask;
  }
  return out;
}

const BUILD_STRINGS = Object.freeze({
  ENV_LD_PRELOAD: "LD_PRELOAD",
  ENV_LD_AUDIT: "LD_AUDIT",
  ENV_LD_DEBUG: "LD_DEBUG",
  ENV_LD_DYNAMIC_WEAK: "LD_DYNAMIC_WEAK",
  ENV_LD_PROFILE: "LD_PROFILE",
  ENV_LD_ORIGIN_PATH: "LD_ORIGIN_PATH",
  ENV_GCONV_PATH: "GCONV_PATH",
  ENV_GLIBC_TUNABLES: "GLIBC_TUNABLES",
  ENV_LD_LIBRARY_PATH: "LD_LIBRARY_PATH",
  CENV_LD_: "LD_",
  CENV_DYLD_: "DYLD_",
  CENV_LOCPATH: "LOCPATH=",
  CENV_HOSTALIASES: "HOSTALIASES=",
  CENV_BASH_ENV: "BASH_ENV=",
  CENV_ENV: "ENV=",
  CENV_IFS: "IFS=",
  CENV_CDPATH: "CDPATH=",
  CENV_GLIBC_TUNABLES: "GLIBC_TUNABLES=",
  CENV_MALLOC_: "MALLOC_",
  CENV_NLSPATH: "NLSPATH=",
  CENV_RESOLV_HOST_CONF: "RESOLV_HOST_CONF=",
  CENV_GETCONF_DIR: "GETCONF_DIR=",
  PROC_ENVIRON: "/proc/self/environ",
  PROC_STATUS: "/proc/self/status",
  PROC_MAPS: "/proc/self/maps",
  PROC_EXE: "/proc/self/exe",
  STATUS_TRACER_PID: "TracerPid:",
  STATUS_SECCOMP: "Seccomp:",
  INST_FRIDA: "frida",
  INST_GUMJS: "gum-js",
  INST_VGPRELOAD: "vgpreload",
  INST_LIBPRELOAD: "libpreload",
  INST_GDBSERVER: "gdbserver",
  FLAG_STDIN: "--stdin",
  FLAG_LEASE_FD: "--vs-lease-fd",
  FLAG_LEASE_ARG: "--vs-lease",
  FLAG_VERIFY_ONLY: "--vs-verify-only",
  DOM_NATIVE_ELF: "VS_NATIVE_ELF_V2|",
  DOM_NATIVE_CODE: "VS_NATIVE_CODE_V2|",
  DOM_ELF_LOADER: "VS_ELF_LOADER_V2|",
  ERR_MISSING: "MISSING_NATIVE_LEASE\n",
  ERR_MALFORMED: "MALFORMED_NATIVE_LEASE\n",
  ERR_AEAD: "NATIVE_AEAD_OR_CODE_INTEGRITY_FAILED\n",
  ERR_SECURITY: "NATIVE_SECURITY_VIOLATION\n",
  JSON_PART_1: "{\"ok\":true,\"dumpable\":",
  JSON_PART_2: ",\"kernelTag\":",
  JSON_PART_3: ",\"textProtected\":",
  JSON_PART_4: ",\"payloadSha256\":\"",
  JSON_PART_5: "\"}\n",
  WIN_ENV_COR_PROF: "COR_ENABLE_PROFILING=",
  WIN_ENV_CORECLR_PROF: "CORECLR_ENABLE_PROFILING=",
  WIN_ENV_DOTNET_HOOKS: "DOTNET_STARTUP_HOOKS=",
  WIN_ENV_NODE_OPTIONS: "NODE_OPTIONS=",
  WIN_DLL_KERNEL32: "kernel32.dll",
  WIN_DLL_KERNELBASE: "kernelbase.dll",
  WIN_DLL_NTDLL: "ntdll.dll",
  WIN_API_SET_MITIGATION: "SetProcessMitigationPolicy",
  WIN_API_SET_CFG_TARGETS: "SetProcessValidCallTargets",
  WIN_API_GET_TEMP_PATH2: "GetTempPath2W",
  WIN_API_NT_QUERY_PROC: "NtQueryInformationProcess",
  WIN_API_NT_SET_THREAD: "NtSetInformationThread",
  WIN_API_NT_PROTECT_VM: "NtProtectVirtualMemory",
  WIN_API_VIRTUAL_PROTECT: "VirtualProtect",
  WIN_INST_X64DBG: "x64dbg",
  WIN_INST_SCYLLA: "scylla",
  WIN_INST_DETOURS: "detours",
  WIN_INST_MINHOOK: "minhook",
  CENV_MALLOC_MIXED: "Malloc",
  CENV_PYTHON: "PYTHON",
  CENV_JAVA_TOOL: "JAVA_TOOL_OPTIONS=",
  CENV_JAVA_OPT: "_JAVA_OPTIONS=",
  CENV_RUBYOPT: "RUBYOPT=",
  CENV_PERL5OPT: "PERL5OPT=",
  CENV_COR_: "COR_",
  CENV_CORECLR_: "CORECLR_",
  CENV_COMPLUS_: "COMPLUS_",
  CENV_DOTNET_: "DOTNET_",
  CENV_ELECTRON_: "ELECTRON_",
  CENV_OPENSSL_: "OPENSSL_",
  CENV_SSLKEYLOG: "SSLKEYLOGFILE=",
  MAC_ENV_DYLD_INSERT: "DYLD_INSERT_LIBRARIES=",
  MAC_ENV_DYLD_LIB_PATH: "DYLD_LIBRARY_PATH=",
  MAC_ENV_DYLD_FW_PATH: "DYLD_FRAMEWORK_PATH=",
  MAC_ENV_DYLD_FALLBACK: "DYLD_FALLBACK_LIBRARY_PATH=",
  MAC_ENV_DYLD_FLAT: "DYLD_FORCE_FLAT_NAMESPACE=",
  MAC_ENV_DYLD_PRINT: "DYLD_PRINT_TO_FILE=",
  MAC_ENV_DYLD_SHARED: "DYLD_SHARED_REGION=",
  MAC_ENV_MALLOC_LOG: "MallocStackLogging=",
  MAC_INST_SUBSTRATE: "substrate",
  MAC_INST_CYCRIPT: "cycript",
  MAC_INST_SUBSTITUTE: "substitute",
});

function formatCByteArray(buf) {
  return Array.from(buf, (b) => `0x${b.toString(16).padStart(2, "0")}U`).join(", ");
}

function generateBuildConfigHeader(hardening) {
  const obf = hardening.obfuscateStrings;
  const blobMagic = obf ? crypto.randomBytes(8) : Buffer.from("VSBLB002", "ascii");
  const blobMagicMask = crypto.randomBytes(8);
  const blobMagicEnc = Buffer.alloc(8);
  for (let i = 0; i < 8; i++) blobMagicEnc[i] = blobMagic[i] ^ blobMagicMask[i];

  const blobSectionName = obf ? `.rodata.c${crypto.randomBytes(3).toString("hex")}` : ".vsblob";
  const blobPlaceholderSentinel = crypto.randomBytes(16);
  const macPayloadSecName = obf ? `__c${crypto.randomBytes(5).toString("hex")}` : "__vs_payload";

  /* Per-build randomized guard tokens, metadata XOR masks, and anchors (zero static VibeSlayer fingerprints). */
  const tokens = {
    ANTI_PRELOAD: randomNonZeroU32(),
    ANTI_DEBUG_PRE: randomNonZeroU32(),
    ANTI_INSTRUMENT: randomNonZeroU32(),
    BIND_RODATA: randomNonZeroU32(),
    ENCRYPT_TEXT: randomNonZeroU32(),
    STDIN_ONLY: randomNonZeroU32(),
    ANTI_DEBUG_POST: randomNonZeroU32(),
  };

  const metaMask32 = obf ? randomNonZeroU32() : 0;
  const metaMask64 = obf ? (crypto.randomBytes(8).readBigUInt64LE(0) | 1n) : 0n;
  const metaMask8 = obf ? (crypto.randomBytes(1)[0] | 1) : 0;

  const assetKey = obf ? randomNonZeroU32() : 0;
  const assetMul = obf ? (crypto.randomBytes(1)[0] | 1) : 1;
  const assetAdd = obf ? crypto.randomBytes(1)[0] : 0;

  const rodataAnchor = crypto.randomBytes(32);
  const textAnchorC1 = randomNonZeroU32();
  const textAnchorC2 = randomNonZeroU32();
  const textAnchorC3 = randomNonZeroU32() | 1;

  const lines = [
    "#ifndef VIBESLAYER_BUILD_CFG_H",
    "#define VIBESLAYER_BUILD_CFG_H",
    "#include <stdint.h>",
    `#define VS_POLICY_FLAGS (${hardening.policyFlags >>> 0}U)`,
    `#define VS_OBF_STRINGS (${obf ? 1 : 0})`,
    `#define VS_DIRECT_SYSCALLS (${hardening.directSyscalls ? 1 : 0})`,
    `#define VS_TIMING_BUDGET_MS (${hardening.timingBudgetMs >>> 0}U)`,
    `#define VS_BLOB_SECTION_NAME "${blobSectionName}"`,
    `#define VS_MAC_PAYLOAD_SEC_NAME "${macPayloadSecName}"`,
    `#define VS_BLOB_PLACEHOLDER_INIT { ${formatCByteArray(blobPlaceholderSentinel)} }`,
    `#define VS_BLOB_MAGIC_INIT { ${formatCByteArray(blobMagic)} }`,
    `#define VS_BLOB_MAGIC_ENC { ${formatCByteArray(blobMagicEnc)} }`,
    `#define VS_BLOB_MAGIC_MASK { ${formatCByteArray(blobMagicMask)} }`,
    `#define VS_META_MASK_32 (${metaMask32 >>> 0}U)`,
    `#define VS_META_MASK_64 (0x${metaMask64.toString(16)}ULL)`,
    `#define VS_META_MASK_8 (${metaMask8 & 0xff}U)`,
    `#define VS_ASSET_KEY (${assetKey >>> 0}U)`,
    `#define VS_ASSET_MUL (${assetMul & 0xff}U)`,
    `#define VS_ASSET_ADD (${assetAdd & 0xff}U)`,
    `#define VS_RODATA_ANCHOR_INIT { ${formatCByteArray(rodataAnchor)} }`,
    `#define VS_TEXT_ANCHOR_C1 (${textAnchorC1 >>> 0}U)`,
    `#define VS_TEXT_ANCHOR_C2 (${textAnchorC2 >>> 0}U)`,
    `#define VS_TEXT_ANCHOR_C3 (${textAnchorC3 >>> 0}U)`,
    `#define VS_TOK_ANTI_PRELOAD (${tokens.ANTI_PRELOAD >>> 0}U)`,
    `#define VS_TOK_ANTI_DEBUG_PRE (${tokens.ANTI_DEBUG_PRE >>> 0}U)`,
    `#define VS_TOK_ANTI_INSTRUMENT (${tokens.ANTI_INSTRUMENT >>> 0}U)`,
    `#define VS_TOK_BIND_RODATA (${tokens.BIND_RODATA >>> 0}U)`,
    `#define VS_TOK_ENCRYPT_TEXT (${tokens.ENCRYPT_TEXT >>> 0}U)`,
    `#define VS_TOK_STDIN_ONLY (${tokens.STDIN_ONLY >>> 0}U)`,
    `#define VS_TOK_ANTI_DEBUG_POST (${tokens.ANTI_DEBUG_POST >>> 0}U)`,
  ];

  /* Unique per-string random (key32, mul, add) so no single key decodes multiple strings. */
  for (const [id, text] of Object.entries(BUILD_STRINGS)) {
    const sKey = obf ? randomNonZeroU32() : 0;
    const sMul = obf ? (crypto.randomBytes(1)[0] | 1) : 1;
    const sAdd = obf ? crypto.randomBytes(1)[0] : 0;
    const encoded = encodeObfBytesEx(Buffer.from(text, "utf8"), sKey, sMul, sAdd, obf);
    lines.push(`#define VS_S_${id}_LEN (${encoded.length}U)`);
    lines.push(`#define VS_S_${id}_KEY (${sKey >>> 0}U)`);
    lines.push(`#define VS_S_${id}_MUL (${sMul & 0xff}U)`);
    lines.push(`#define VS_S_${id}_ADD (${sAdd & 0xff}U)`);
    lines.push(`static const uint8_t VS_S_${id}[${encoded.length}] = { ${formatCByteArray(encoded)} };`);
  }
  lines.push("#endif", "");

  return {
    headerText: lines.join("\n"),
    blobMagic,
    blobPlaceholderSentinel,
    blobSectionName,
    macPayloadSecName,
    rodataAnchor,
    textAnchorC1,
    tokens,
    metaMask32,
    metaMask64,
    metaMask8,
    assetKey,
    assetMul,
    assetAdd,
  };
}

function validateElf64Header(elfBuf) {
  if (!Buffer.isBuffer(elfBuf) || elfBuf.length < 64 || elfBuf.subarray(0, 4).toString("hex") !== "7f454c46") {
    throw vsError("NOT_ELF64", "Invalid ELF magic");
  }
  if (elfBuf[4] !== 2 || elfBuf[5] !== 1) {
    throw vsError("NOT_ELF64", "Expected 64-bit little-endian ELF");
  }
  const eType = elfBuf.readUInt16LE(16);
  const eMachine = elfBuf.readUInt16LE(18);
  const ePhoff = Number(elfBuf.readBigUInt64LE(32));
  const eShoff = Number(elfBuf.readBigUInt64LE(40));
  const ePhentsize = elfBuf.readUInt16LE(54);
  const ePhnum = elfBuf.readUInt16LE(56);
  const eShentsize = elfBuf.readUInt16LE(58);
  const rawShnum = elfBuf.readUInt16LE(60);
  const rawShstrndx = elfBuf.readUInt16LE(62);

  if (
    ePhnum > 0 &&
    (ePhentsize < 56 ||
      !Number.isSafeInteger(ePhoff) ||
      ePhoff < 0 ||
      ePhoff + ePhnum * ePhentsize > elfBuf.length)
  ) {
    throw vsError("MALFORMED_ELF64", "ELF64 program header table exceeds file bounds");
  }

  let eShnum = rawShnum;
  let eShstrndx = rawShstrndx;
  /* ELF64 gABI extended section numbering: e_shnum == 0 && e_shoff != 0 stores real count in shdr[0].sh_size. */
  if (rawShnum === 0 && eShoff > 0) {
    if (eShentsize < 64 || !Number.isSafeInteger(eShoff) || eShoff + eShentsize > elfBuf.length) {
      throw vsError("MALFORMED_ELF64", "ELF64 extended section header 0 exceeds file bounds");
    }
    const extShnum = Number(elfBuf.readBigUInt64LE(eShoff + 32));
    if (!Number.isSafeInteger(extShnum) || extShnum < 0) {
      throw vsError("MALFORMED_ELF64", "ELF64 extended section count is out of range");
    }
    eShnum = extShnum;
  }

  if (
    eShnum > 0 &&
    (eShentsize < 64 ||
      !Number.isSafeInteger(eShoff) ||
      eShoff < 0 ||
      eShoff + eShnum * eShentsize > elfBuf.length)
  ) {
    throw vsError("MALFORMED_ELF64", "ELF64 section header table exceeds file bounds");
  }

  /* ELF64 gABI SHN_XINDEX (0xffff): real shstrndx is stored in shdr[0].sh_link. */
  if (rawShstrndx === 0xffff && eShnum > 0) {
    eShstrndx = elfBuf.readUInt32LE(eShoff + 40);
  }

  return { eType, eMachine, ePhoff, eShoff, ePhentsize, ePhnum, eShentsize, eShnum, eShstrndx };
}

function parseElf64SectionsAndSymbols(elfBuf, blobSectionName = ".vsblob") {
  const hdr = validateElf64Header(elfBuf);
  if (hdr.eShnum === 0 || hdr.eShstrndx >= hdr.eShnum) {
    throw vsError("MALFORMED_ELF64", "ELF64 section headers missing prior to strip");
  }

  const shStrOff = Number(elfBuf.readBigUInt64LE(hdr.eShoff + hdr.eShstrndx * hdr.eShentsize + 24));
  const shStrSize = Number(elfBuf.readBigUInt64LE(hdr.eShoff + hdr.eShstrndx * hdr.eShentsize + 32));
  if (!Number.isSafeInteger(shStrOff) || !Number.isSafeInteger(shStrSize) || shStrOff + shStrSize > elfBuf.length) {
    throw vsError("MALFORMED_ELF64", "Section string table exceeds file bounds");
  }
  const strTab = elfBuf.subarray(shStrOff, shStrOff + shStrSize);

  const sections = [];
  let symtab = null;
  let symStr = null;

  for (let i = 0; i < hdr.eShnum; i++) {
    const soff = hdr.eShoff + i * hdr.eShentsize;
    const nameIdx = elfBuf.readUInt32LE(soff);
    let name = "";
    if (nameIdx < strTab.length) {
      let end = nameIdx;
      while (end < strTab.length && strTab[end] !== 0) end++;
      name = strTab.subarray(nameIdx, end).toString("ascii");
    }
    const shType = elfBuf.readUInt32LE(soff + 4);
    const shAddr = Number(elfBuf.readBigUInt64LE(soff + 16));
    const fileOff = Number(elfBuf.readBigUInt64LE(soff + 24));
    const size = Number(elfBuf.readBigUInt64LE(soff + 32));
    const shLink = elfBuf.readUInt32LE(soff + 40);
    const shEntSize = Number(elfBuf.readBigUInt64LE(soff + 56));
    const sec = { index: i, name, shType, shAddr, fileOff, size, shLink, shEntSize };
    sections.push(sec);

    if (shType === 2 && name === ".symtab" && shLink < hdr.eShnum) {
      const strSoff = hdr.eShoff + shLink * hdr.eShentsize;
      const symStrOff = Number(elfBuf.readBigUInt64LE(strSoff + 24));
      const symStrSize = Number(elfBuf.readBigUInt64LE(strSoff + 32));
      if (
        Number.isSafeInteger(fileOff) &&
        Number.isSafeInteger(size) &&
        fileOff + size <= elfBuf.length &&
        Number.isSafeInteger(symStrOff) &&
        Number.isSafeInteger(symStrSize) &&
        symStrOff + symStrSize <= elfBuf.length
      ) {
        symtab = { fileOff, size, entSize: shEntSize >= 24 ? shEntSize : 24 };
        symStr = elfBuf.subarray(symStrOff, symStrOff + symStrSize);
      }
    }
  }

  const findSection = (name) => sections.find((s) => s.name === name) || null;
  const blobSec = findSection(blobSectionName);
  const textSec = findSection(".text");
  const rodataSec = findSection(".rodata");

  const symbols = new Map();
  if (symtab && symStr) {
    for (let pos = 0; pos + symtab.entSize <= symtab.size; pos += symtab.entSize) {
      const off = symtab.fileOff + pos;
      const stName = elfBuf.readUInt32LE(off);
      const stShndx = elfBuf.readUInt16LE(off + 6);
      const stValue = Number(elfBuf.readBigUInt64LE(off + 8));
      const stSize = Number(elfBuf.readBigUInt64LE(off + 16));
      if (stName < symStr.length) {
        let sEnd = stName;
        while (sEnd < symStr.length && symStr[sEnd] !== 0) sEnd++;
        const sName = symStr.subarray(stName, sEnd).toString("ascii");
        if (sName) {
          symbols.set(sName, { name: sName, stShndx, stValue, stSize });
        }
      }
    }
  }

  let patchableTextFileOffset = textSec ? textSec.fileOff + Math.floor(textSec.size / 2) : -1;
  if (textSec) {
    const anchor = symbols.get("vs_text_integrity_anchor");
    if (
      anchor &&
      anchor.stValue >= textSec.shAddr &&
      anchor.stValue + 4 < textSec.shAddr + textSec.size &&
      anchor.stSize > 4
    ) {
      patchableTextFileOffset = textSec.fileOff + (anchor.stValue - textSec.shAddr) + 4;
    }
  }

  let patchableRodataFileOffset = -1;
  if (rodataSec) {
    const roAnchor = symbols.get("vs_rodata_integrity_anchor");
    if (roAnchor && roAnchor.stValue >= rodataSec.shAddr && roAnchor.stValue < rodataSec.shAddr + rodataSec.size) {
      patchableRodataFileOffset = rodataSec.fileOff + (roAnchor.stValue - rodataSec.shAddr);
    }
  }

  return {
    hdr,
    sections,
    symbols,
    blobSec,
    textSec,
    rodataSec,
    patchableTextFileOffset,
    patchableRodataFileOffset,
  };
}

function hashElf64PtLoadSegments(elfBuf, { excludeOffset = -1, excludeLength = 0, computeRo = true } = {}) {
  const hdr = validateElf64Header(elfBuf);
  const rxSha = crypto.createHash("sha256");
  const roSha = crypto.createHash("sha256");
  let rxFound = false;
  let roFound = false;

  const exStart = excludeOffset;
  const exEnd = excludeOffset >= 0 && excludeLength > 0 ? excludeOffset + excludeLength : -1;

  for (let i = 0; i < hdr.ePhnum; i++) {
    const off = hdr.ePhoff + i * hdr.ePhentsize;
    const pType = elfBuf.readUInt32LE(off);
    const pFlags = elfBuf.readUInt32LE(off + 4);
    const pOffset = Number(elfBuf.readBigUInt64LE(off + 8));
    const pFilesz = Number(elfBuf.readBigUInt64LE(off + 32));
    if (pType !== 1 || pFilesz === 0) continue;
    if (!Number.isSafeInteger(pOffset) || !Number.isSafeInteger(pFilesz) || pOffset + pFilesz > elfBuf.length) {
      throw vsError("MALFORMED_ELF64", "PT_LOAD segment exceeds file bounds");
    }

    if ((pFlags & 1) !== 0) {
      rxSha.update(elfBuf.subarray(pOffset, pOffset + pFilesz));
      rxFound = true;
    } else if (computeRo && (pFlags & 7) === 4) {
      const segStart = pOffset;
      const segEnd = pOffset + pFilesz;
      if (exEnd > exStart && exEnd > segStart && exStart < segEnd) {
        if (exStart > segStart) {
          roSha.update(elfBuf.subarray(segStart, exStart));
          roFound = true;
        }
        if (exEnd < segEnd) {
          roSha.update(elfBuf.subarray(exEnd, segEnd));
          roFound = true;
        }
      } else {
        roSha.update(elfBuf.subarray(segStart, segEnd));
        roFound = true;
      }
    }
  }

  if (!rxFound) throw vsError("NO_RX_SEGMENT", "No executable PT_LOAD segment found");
  if (computeRo && !roFound) throw vsError("NO_RO_SEGMENT", "No read-only PT_LOAD segment found");

  return {
    rxSha256Hex: rxSha.digest("hex"),
    roSha256Hex: computeRo ? roSha.digest("hex") : "0".repeat(64),
  };
}

function stripElf64SectionHeaders(elfBuf) {
  const hdr = validateElf64Header(elfBuf);
  let maxPhdrEnd = Math.max(64, hdr.ePhoff + hdr.ePhnum * hdr.ePhentsize);
  for (let i = 0; i < hdr.ePhnum; i++) {
    const off = hdr.ePhoff + i * hdr.ePhentsize;
    const pType = elfBuf.readUInt32LE(off);
    if (pType === 0) continue;
    const pOffset = Number(elfBuf.readBigUInt64LE(off + 8));
    const pFilesz = Number(elfBuf.readBigUInt64LE(off + 32));
    if (!Number.isSafeInteger(pOffset) || !Number.isSafeInteger(pFilesz) || pOffset + pFilesz > elfBuf.length) {
      throw vsError("MALFORMED_ELF64", "Program header segment exceeds file bounds during SHT strip");
    }
    if (pOffset + pFilesz > maxPhdrEnd) maxPhdrEnd = pOffset + pFilesz;
  }
  const out = Buffer.from(elfBuf.subarray(0, maxPhdrEnd));
  out.writeBigUInt64LE(0n, 40); // e_shoff = 0
  out.writeUInt16LE(0, 60);     // e_shnum = 0
  out.writeUInt16LE(0, 62);     // e_shstrndx = 0
  return out;
}

function compilePicKernel({ kernelSource, kernelCodeBytes, tmpDir }) {
  if (kernelCodeBytes !== undefined && kernelCodeBytes !== null) {
    const raw = Buffer.isBuffer(kernelCodeBytes) ? Buffer.from(kernelCodeBytes) : Buffer.from(kernelCodeBytes);
    if (raw.length === 0 || raw.length > 4096) {
      throw vsError("KERNEL_BOUNDS", "kernelCodeBytes must be 1..4096 bytes");
    }
    return { codeBytes: raw, entryOffset: 0 };
  }

  let srcPath = DEFAULT_KERNEL_C;
  if (kernelSource !== undefined && kernelSource !== null) {
    if (typeof kernelSource !== "string" || kernelSource.trim().length === 0) {
      throw vsError("INVALID_KERNEL_SOURCE", "kernelSource must be a non-empty C source string");
    }
    srcPath = path.join(tmpDir, "vs_user_kernel.c");
    fs.writeFileSync(srcPath, kernelSource, { mode: 0o600 });
  }

  const objPath = path.join(tmpDir, "vs_kernel.o");
  const picFlags = [
    "-O2",
    "-fPIC",
    "-fno-plt",
    "-ffreestanding",
    "-fno-stack-protector",
    "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables",
    "-fno-ident",
    "-fno-jump-tables",
    "-fomit-frame-pointer",
    "-Wall",
    "-Wextra",
  ];
  if (process.platform === "linux" && process.arch === "x64") {
    picFlags.push("-fcf-protection=branch");
  }
  execFileSync("gcc", [...picFlags, "-c", srcPath, "-o", objPath]);

  const objBuf = fs.readFileSync(objPath);
  const parsed = parseElf64SectionsAndSymbols(objBuf, ".vsblob");

  for (const sec of parsed.sections) {
    if ((sec.shType === 4 || sec.shType === 9) && sec.size > 0) {
      throw vsError(
        "KERNEL_NOT_PIC",
        `Protected .text kernel contains relocations in ${sec.name}; kernel must be pure freestanding PIC without globals or external calls`
      );
    }
  }
  if (
    !parsed.textSec ||
    parsed.textSec.shType !== 1 ||
    parsed.textSec.size === 0 ||
    parsed.textSec.size > 4096 ||
    !Number.isSafeInteger(parsed.textSec.fileOff) ||
    parsed.textSec.fileOff + parsed.textSec.size > objBuf.length
  ) {
    throw vsError("KERNEL_BOUNDS", "Compiled PIC kernel .text section must be 1..4096 in-bounds PROGBITS bytes");
  }
  const entrySym = parsed.symbols.get("vs_protected_kernel");
  if (!entrySym || entrySym.stShndx !== parsed.textSec.index) {
    throw vsError(
      "KERNEL_ENTRY_MISSING",
      "Protected kernel must define `int vs_protected_kernel(const uint8_t *, size_t)` inside .text"
    );
  }
  if (entrySym.stValue < 0 || entrySym.stValue >= parsed.textSec.size) {
    throw vsError("KERNEL_ENTRY_BOUNDS", "Protected kernel entry offset exceeds .text bounds");
  }

  const codeBytes = Buffer.from(
    objBuf.subarray(parsed.textSec.fileOff, parsed.textSec.fileOff + parsed.textSec.size)
  );
  return { codeBytes, entryOffset: entrySym.stValue };
}

function validateSafeBinaryName(binaryName) {
  if (
    typeof binaryName !== "string" ||
    !/^[a-zA-Z0-9._-]+$/.test(binaryName) ||
    binaryName === "." ||
    binaryName === ".."
  ) {
    throw vsError("INVALID_BINARY_NAME", "binaryName must be a safe basename without path separators");
  }
}

function validateAssetId(assetId) {
  if (
    typeof assetId !== "string" ||
    assetId.length === 0 ||
    Buffer.byteLength(assetId, "utf8") > 63 ||
    assetId.includes("|") ||
    assetId.includes("\0")
  ) {
    throw vsError("INVALID_ASSET_ID", "Native assetId must be 1..63 UTF-8 bytes without '|' or NUL");
  }
}

function aeadSealChaCha20Poly1305(key32, aadBuf, plainBuf) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("chacha20-poly1305", key32, nonce, { authTagLength: 16 });
  cipher.setAAD(aadBuf, { plaintextLength: plainBuf.length });
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce, ciphertext, tag };
}

function buildProtectedElf({
  authority,
  outDir,
  binaryName = "vs_protected_elf",
  assetId,
  plainPayload,
  hardening: hardeningInput,
  kernelSource,
  kernelCodeBytes,
}) {
  validateSafeBinaryName(binaryName);
  validateAssetId(assetId);
  const plain = Buffer.isBuffer(plainPayload) ? plainPayload : Buffer.from(plainPayload);
  if (plain.length === 0 || plain.length > 4096) {
    throw vsError("PAYLOAD_BOUNDS", "Native embedded payload must be 1..4096 bytes");
  }

  const hardening = resolveNativeHardening(hardeningInput);
  fs.mkdirSync(outDir, { recursive: true });
  const elfPath = path.join(outDir, binaryName);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-native-build-"));
  try {
    fs.chmodSync(tmpDir, 0o700);
    const buildCfg = generateBuildConfigHeader(hardening);
    fs.writeFileSync(path.join(tmpDir, "vs_build_cfg.h"), buildCfg.headerText, { mode: 0o600 });

    const kernel = hardening.encryptText
      ? compilePicKernel({ kernelSource, kernelCodeBytes, tmpDir })
      : { codeBytes: Buffer.alloc(0), entryOffset: 0 };

    const { cetCflags, hardeningLdflags, extraCflags, extraLdflags } = getLinuxCompilerFlags({
      stripMetadata: hardening.stripMetadata,
      stripUnwindTables: hardening.stripUnwindTables,
      zeroCallUsedRegs: hardening.zeroCallUsedRegs,
      noPlt: hardening.antiPreload,
    });
    const ffi = ensureVibeslayerFfi({ noUnwind: hardening.stripUnwindTables });

    /* Stage unstripped binary strictly inside 0700 tmpDir (never expose unstripped symbols in outDir). */
    const stagedPath = path.join(tmpDir, "vs_staged_vault");
    execFileSync("gcc", [
      "-O2",
      "-fPIE",
      "-pie",
      "-fstack-protector-strong",
      "-U_FORTIFY_SOURCE",
      "-D_FORTIFY_SOURCE=2",
      ...cetCflags,
      ...extraCflags,
      ...ffi.gcFlags,
      ...hardeningLdflags,
      ...extraLdflags,
      "-Wall",
      "-Wextra",
      `-I${tmpDir}`,
      `-I${NATIVE_SRC_DIR}`,
      `-I${ffi.includeDir}`,
      TEMPLATE_C,
      ffi.staticLib,
      ...ffi.sysLibs,
      "-o",
      stagedPath,
    ]);

    const preStripBuf = fs.readFileSync(stagedPath);
    const preInfo = parseElf64SectionsAndSymbols(preStripBuf, buildCfg.blobSectionName);
    let vsblobOffset = -1;
    let vsblobSize = 0;
    if (preInfo.blobSec && preInfo.blobSec.size === VS_BLOB_SIZE) {
      vsblobOffset = preInfo.blobSec.fileOff;
      vsblobSize = preInfo.blobSec.size;
    } else {
      const blobSym = preInfo.symbols.get("VS_SEALED_BLOB");
      if (blobSym && blobSym.stSize === VS_BLOB_SIZE && blobSym.stShndx < preInfo.sections.length) {
        const hostSec = preInfo.sections[blobSym.stShndx];
        if (
          hostSec &&
          blobSym.stValue >= hostSec.shAddr &&
          blobSym.stValue + blobSym.stSize <= hostSec.shAddr + hostSec.size
        ) {
          vsblobOffset = hostSec.fileOff + (blobSym.stValue - hostSec.shAddr);
          vsblobSize = blobSym.stSize;
        }
      }
    }
    if (vsblobOffset < 0 || vsblobSize !== VS_BLOB_SIZE || vsblobOffset + vsblobSize > preStripBuf.length) {
      throw vsError(
        "MISSING_ELF_SECTIONS",
        `Expected ${VS_BLOB_SIZE}-byte sealed blob symbol in '${buildCfg.blobSectionName}' or .rodata`
      );
    }

    execFileSync("strip", ["-s", stagedPath]);
    if (hardening.stripMetadata) {
      stripElfComments(stagedPath);
    }
    if (hardening.stripUnwindTables) {
      stripElfUnwindSections(stagedPath);
    }

    let elfBuf = fs.readFileSync(stagedPath);
    if (!elfBuf.subarray(vsblobOffset, vsblobOffset + 8).equals(buildCfg.blobMagic)) {
      throw vsError("BLOB_OFFSET_SHIFTED", "Post-strip sealed blob section offset shifted unexpectedly");
    }

    if (hardening.stripSectionHeaders) {
      elfBuf = stripElf64SectionHeaders(elfBuf);
    }

    const hashes = hashElf64PtLoadSegments(elfBuf, {
      excludeOffset: vsblobOffset,
      excludeLength: vsblobSize,
      computeRo: hardening.bindRodata,
    });
    const guardDigestHex = computeExpectedGuardDigestHex(hardening, buildCfg.tokens);

    const leaseRootKey = authority.deriveAssetKey("native", assetId, hashes.rxSha256Hex);
    const payloadInfoStr = `VS_NATIVE_ELF_V2|${assetId}|${hashes.rxSha256Hex}|${hashes.roSha256Hex}|${guardDigestHex}`;
    /* Cryptographically bind `code_entry_offset` into `codeInfoStr` (HKDF + Poly1305 AAD)! */
    const codeInfoStr = `VS_NATIVE_CODE_V2|${assetId}|${hashes.rxSha256Hex}|${hashes.roSha256Hex}|${guardDigestHex}|${kernel.entryOffset}`;
    const assetSalt = Buffer.from(assetId, "utf8");

    const payloadKey = Buffer.from(
      crypto.hkdfSync("sha256", leaseRootKey, assetSalt, Buffer.from(payloadInfoStr, "utf8"), 32)
    );
    const codeKey = hardening.encryptText
      ? Buffer.from(crypto.hkdfSync("sha256", leaseRootKey, assetSalt, Buffer.from(codeInfoStr, "utf8"), 32))
      : Buffer.alloc(32);

    let payloadSealed;
    let codeSealed;
    try {
      payloadSealed = aeadSealChaCha20Poly1305(payloadKey, Buffer.from(payloadInfoStr, "utf8"), plain);
      codeSealed = hardening.encryptText
        ? aeadSealChaCha20Poly1305(codeKey, Buffer.from(codeInfoStr, "utf8"), kernel.codeBytes)
        : { nonce: crypto.randomBytes(12), ciphertext: Buffer.alloc(0), tag: crypto.randomBytes(16) };
    } finally {
      payloadKey.fill(0);
      codeKey.fill(0);
      leaseRootKey.fill(0);
    }

    const blobBuf = crypto.randomBytes(VS_BLOB_SIZE);
    buildCfg.blobMagic.copy(blobBuf, 0);
    blobBuf.writeUInt32LE(((hardening.policyFlags ^ buildCfg.metaMask32) >>> 0), 8);
    blobBuf.writeUInt32LE(((payloadSealed.ciphertext.length ^ buildCfg.metaMask32) >>> 0), 12);
    blobBuf.writeUInt32LE(((codeSealed.ciphertext.length ^ buildCfg.metaMask32) >>> 0), 16);
    blobBuf.writeUInt32LE(((kernel.entryOffset ^ buildCfg.metaMask32) >>> 0), 20);
    payloadSealed.nonce.copy(blobBuf, 24);
    payloadSealed.tag.copy(blobBuf, 36);
    codeSealed.nonce.copy(blobBuf, 52);
    codeSealed.tag.copy(blobBuf, 64);

    const encAssetId = encodeObfBytesEx(
      assetSalt,
      buildCfg.assetKey,
      buildCfg.assetMul,
      buildCfg.assetAdd,
      hardening.obfuscateStrings
    );
    encAssetId.copy(blobBuf, 80);
    blobBuf.writeUInt8((assetSalt.length ^ buildCfg.metaMask8) & 0xff, 144);
    blobBuf.fill(0, 145, 160); /* Authenticated zero reserved[15] */
    payloadSealed.ciphertext.copy(blobBuf, 160);
    codeSealed.ciphertext.copy(blobBuf, 4256);

    blobBuf.copy(elfBuf, vsblobOffset);

    const postHashes = hashElf64PtLoadSegments(elfBuf, {
      excludeOffset: vsblobOffset,
      excludeLength: vsblobSize,
      computeRo: hardening.bindRodata,
    });
    if (postHashes.rxSha256Hex !== hashes.rxSha256Hex || postHashes.roSha256Hex !== hashes.roSha256Hex) {
      throw vsError("RX_MUTATED", "Unexpected PT_LOAD segment change during sealed blob patching");
    }

    const tmpOut = `${elfPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    try {
      fs.writeFileSync(tmpOut, elfBuf, { mode: 0o755 });
      fs.renameSync(tmpOut, elfPath);
    } catch (err) {
      try {
        fs.unlinkSync(tmpOut);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }

    return {
      elfPath,
      bytes: elfBuf.length,
      textSectionSha256Hex: hashes.rxSha256Hex,
      rodataSha256Hex: hashes.roSha256Hex,
      guardDigestHex,
      patchableTextFileOffset: preInfo.patchableTextFileOffset,
      patchableRodataFileOffset: preInfo.patchableRodataFileOffset,
      blobFileOffset: vsblobOffset,
      encryptedCodeBytes: kernel.codeBytes.length,
      hardening,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Seal ANY existing compiled Linux ELF64 executable (100% of its `.text`, `.rodata`, `.data`,
 * symbols, and strings AEAD-encrypted on disk) inside a hardened self-verifying loader that
 * decrypts in-place in locked RAM and executes purely from an execute-only sealed `memfd` (`dumpable=0`).
 */
function readFileBounded(filePath, maxBytes, minBytes = 64) {
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw vsError("TARGET_ELF_BOUNDS", "Target ELF64 input must be a regular file");
    }
    if (st.size < minBytes || st.size > maxBytes) {
      throw vsError("TARGET_ELF_BOUNDS", `Target ELF64 size must be ${minBytes}..${maxBytes} bytes`);
    }
    const chunks = [];
    let total = 0;
    const chunkBuf = Buffer.allocUnsafe(65536);
    for (;;) {
      const n = fs.readSync(fd, chunkBuf, 0, chunkBuf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw vsError("TARGET_ELF_BOUNDS", `Target ELF64 size must be ${minBytes}..${maxBytes} bytes`);
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
    }
    if (total < minBytes) {
      throw vsError("TARGET_ELF_BOUNDS", `Target ELF64 size must be ${minBytes}..${maxBytes} bytes`);
    }
    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

function hasExecutableEntryPoint(elfBuf, hdr) {
  const eEntry = elfBuf.readBigUInt64LE(24);
  if (eEntry === 0n) return false;
  for (let i = 0; i < hdr.ePhnum; i++) {
    const off = hdr.ePhoff + i * hdr.ePhentsize;
    const pType = elfBuf.readUInt32LE(off);
    const pFlags = elfBuf.readUInt32LE(off + 4);
    if (pType !== 1 || (pFlags & 1) === 0) continue;
    const pOffset = elfBuf.readBigUInt64LE(off + 8);
    const pVaddr = elfBuf.readBigUInt64LE(off + 16);
    const pFilesz = elfBuf.readBigUInt64LE(off + 32);
    const pMemsz = elfBuf.readBigUInt64LE(off + 40);
    if (pFilesz > pMemsz || pOffset + pFilesz > BigInt(elfBuf.length)) continue;
    if (eEntry >= pVaddr && eEntry < pVaddr + pFilesz) {
      return true;
    }
  }
  return false;
}

function elf64VaddrToFileOffset(elfBuf, hdr, targetVaddr) {
  for (let i = 0; i < hdr.ePhnum; i++) {
    const off = hdr.ePhoff + i * hdr.ePhentsize;
    if (elfBuf.readUInt32LE(off) !== 1) continue; // PT_LOAD
    const pOffset = elfBuf.readBigUInt64LE(off + 8);
    const pVaddr = elfBuf.readBigUInt64LE(off + 16);
    const pFilesz = elfBuf.readBigUInt64LE(off + 32);
    if (targetVaddr >= pVaddr && targetVaddr < pVaddr + pFilesz) {
      const resolved = Number(pOffset + (targetVaddr - pVaddr));
      if (Number.isSafeInteger(resolved) && resolved >= 0 && resolved < elfBuf.length) {
        return resolved;
      }
    }
  }
  return -1;
}

function hasOriginDynamicPath(elfBuf, hdr) {
  let strtabVaddr = null;
  let strsz = 0;
  const rpathOffsets = [];
  for (let i = 0; i < hdr.ePhnum; i++) {
    const off = hdr.ePhoff + i * hdr.ePhentsize;
    if (elfBuf.readUInt32LE(off) !== 2) continue; // PT_DYNAMIC
    const pOffset = Number(elfBuf.readBigUInt64LE(off + 8));
    const pFilesz = Number(elfBuf.readBigUInt64LE(off + 32));
    if (!Number.isSafeInteger(pOffset) || !Number.isSafeInteger(pFilesz) || pOffset < 0 || pOffset + pFilesz > elfBuf.length) {
      continue;
    }
    for (let dp = pOffset; dp + 16 <= pOffset + pFilesz; dp += 16) {
      const dTag = elfBuf.readBigInt64LE(dp);
      const dVal = elfBuf.readBigUInt64LE(dp + 8);
      if (dTag === 0n) break;
      if (dTag === 5n) strtabVaddr = dVal;          // DT_STRTAB
      else if (dTag === 10n) strsz = Number(dVal);  // DT_STRSZ
      else if (dTag === 1n || dTag === 15n || dTag === 29n) { // DT_NEEDED / DT_RPATH / DT_RUNPATH
        rpathOffsets.push(Number(dVal));
      }
    }
  }
  if (rpathOffsets.length === 0 || strtabVaddr === null || !Number.isSafeInteger(strsz) || strsz <= 0) {
    return { hasOrigin: false, value: null };
  }
  const strtabOff = elf64VaddrToFileOffset(elfBuf, hdr, strtabVaddr);
  if (strtabOff < 0 || strtabOff + strsz > elfBuf.length) {
    return { hasOrigin: false, value: null };
  }
  for (const rel of rpathOffsets) {
    if (!Number.isSafeInteger(rel) || rel < 0 || rel >= strsz) continue;
    const start = strtabOff + rel;
    let end = start;
    const limit = strtabOff + strsz;
    while (end < limit && elfBuf[end] !== 0) end++;
    const val = elfBuf.subarray(start, end).toString("utf8");
    if (/\$(?:ORIGIN|\{ORIGIN\})/.test(val)) {
      return { hasOrigin: true, value: val };
    }
  }
  return { hasOrigin: false, value: null };
}

function inspectRunnableElf64(elfBuf, opts = {}) {
  const checkHostArch = opts.checkHostArch !== false;
  const allowOriginRpath = opts.allowOriginRpath === true;
  const checkSize = opts.checkSize !== false;
  const maxBytes = opts.maxBytes !== undefined ? opts.maxBytes : MAX_PROTECTED_ELF_BYTES;
  if (
    checkSize &&
    (!Number.isFinite(maxBytes) || maxBytes < 0 || !Buffer.isBuffer(elfBuf) || elfBuf.length < 64 || elfBuf.length > maxBytes)
  ) {
    return {
      runnable: false,
      code: "TARGET_ELF_BOUNDS",
      reason: `Target ELF64 size must be 64..${maxBytes} bytes`,
    };
  }
  let hdr;
  try {
    hdr = validateElf64Header(elfBuf);
  } catch (err) {
    return { runnable: false, code: err.code || "NOT_ELF64", reason: err.message };
  }
  if ((hdr.eType !== 2 && hdr.eType !== 3) || hdr.ePhnum === 0 || !hasExecutableEntryPoint(elfBuf, hdr)) {
    return {
      runnable: false,
      code: "NOT_RUNNABLE_ELF64",
      reason: "Target ELF64 must be a runnable executable (ET_EXEC/ET_DYN with an executable entry point)",
    };
  }
  if (checkHostArch) {
    const expectedMachine = HOST_ELF_MACHINES[process.arch];
    if (expectedMachine !== undefined && hdr.eMachine !== expectedMachine) {
      return {
        runnable: false,
        code: "ARCH_MISMATCH_ELF64",
        reason: `Target ELF64 e_machine (${hdr.eMachine}) does not match host architecture '${process.arch}' (expected ${expectedMachine})`,
      };
    }
  }
  if (!allowOriginRpath) {
    const originCheck = hasOriginDynamicPath(elfBuf, hdr);
    if (originCheck.hasOrigin) {
      return {
        runnable: false,
        code: "ORIGIN_RPATH_UNSUPPORTED",
        reason: `Target ELF64 uses $ORIGIN in DT_NEEDED/DT_RPATH/DT_RUNPATH ('${originCheck.value}'), which cannot resolve from an anonymous memfd (/proc/self/exe)`,
      };
    }
  }
  return { runnable: true, hdr };
}

function protectElfBinary({
  authority,
  inputPath,
  inputBytes,
  inputElfPath,
  inputElfBytes,
  outPath,
  outDir,
  binaryName,
  assetId,
  hardening: hardeningInput,
}) {
  validateAssetId(assetId);
  const srcPath = inputElfPath || inputPath;
  const srcBytes = inputElfBytes !== undefined ? inputElfBytes : inputBytes;
  let targetBuf;
  if (srcBytes !== undefined && srcBytes !== null) {
    const byteLen = srcBytes.byteLength ?? srcBytes.length;
    if (typeof byteLen !== "number" || byteLen < 64 || byteLen > MAX_PROTECTED_ELF_BYTES) {
      throw vsError("TARGET_ELF_BOUNDS", `Target ELF64 size must be 64..${MAX_PROTECTED_ELF_BYTES} bytes`);
    }
    targetBuf = Buffer.isBuffer(srcBytes) ? Buffer.from(srcBytes) : Buffer.from(srcBytes);
  } else if (typeof srcPath === "string" && srcPath.length > 0) {
    targetBuf = readFileBounded(srcPath, MAX_PROTECTED_ELF_BYTES, 64);
  } else {
    throw vsError("MISSING_TARGET_ELF", "Provide inputElfPath or inputElfBytes");
  }

  const targetCheck = inspectRunnableElf64(targetBuf);
  if (!targetCheck.runnable) {
    throw vsError(targetCheck.code, targetCheck.reason);
  }

  let finalElfPath;
  if (typeof outPath === "string" && outPath.length > 0) {
    finalElfPath = path.resolve(outPath);
    fs.mkdirSync(path.dirname(finalElfPath), { recursive: true });
  } else if (typeof outDir === "string" && outDir.length > 0) {
    const safeName = binaryName || (srcPath ? `${path.basename(srcPath)}.protected` : "vs_sealed_elf");
    validateSafeBinaryName(safeName);
    fs.mkdirSync(outDir, { recursive: true });
    finalElfPath = path.join(outDir, safeName);
  } else {
    throw vsError("MISSING_OUTPUT_PATH", "Provide outPath or outDir");
  }

  if (typeof srcPath === "string" && srcPath.length > 0) {
    let realIn = path.resolve(srcPath);
    try {
      realIn = fs.realpathSync(realIn);
    } catch {
      // keep resolved path
    }
    let realOut = path.resolve(finalElfPath);
    try {
      realOut = fs.realpathSync(realOut);
    } catch {
      const parentReal = (() => {
        try {
          return fs.realpathSync(path.dirname(realOut));
        } catch {
          return path.dirname(realOut);
        }
      })();
      realOut = path.join(parentReal, path.basename(realOut));
    }
    if (realIn === realOut) {
      throw vsError(
        "SAME_INPUT_OUTPUT_PATH",
        "Refusing to overwrite inputElfPath in place; choose a distinct output path"
      );
    }
  }

  const hardening = resolveNativeHardening(hardeningInput);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-elf-seal-"));
  try {
    fs.chmodSync(tmpDir, 0o700);
    const buildCfg = generateBuildConfigHeader(hardening);
    fs.writeFileSync(path.join(tmpDir, "vs_build_cfg.h"), buildCfg.headerText, { mode: 0o600 });

    const stubPath = path.join(tmpDir, "vs_loader_stub");
    const { cetCflags, hardeningLdflags, extraCflags, extraLdflags } = getLinuxCompilerFlags({
      stripMetadata: hardening.stripMetadata,
      stripUnwindTables: hardening.stripUnwindTables,
      zeroCallUsedRegs: hardening.zeroCallUsedRegs,
      noPlt: hardening.antiPreload,
    });
    const ffi = ensureVibeslayerFfi({ noUnwind: hardening.stripUnwindTables });

    execFileSync("gcc", [
      "-O2",
      "-fPIE",
      "-pie",
      "-fstack-protector-strong",
      "-U_FORTIFY_SOURCE",
      "-D_FORTIFY_SOURCE=2",
      ...cetCflags,
      ...extraCflags,
      ...ffi.gcFlags,
      ...hardeningLdflags,
      ...extraLdflags,
      "-Wall",
      "-Wextra",
      `-I${tmpDir}`,
      `-I${NATIVE_SRC_DIR}`,
      `-I${ffi.includeDir}`,
      LOADER_TEMPLATE_C,
      ffi.staticLib,
      ...ffi.sysLibs,
      "-o",
      stubPath,
    ]);

    const preInfo = parseElf64SectionsAndSymbols(fs.readFileSync(stubPath), buildCfg.blobSectionName);
    execFileSync("strip", ["-s", stubPath]);
    if (hardening.stripMetadata) {
      stripElfComments(stubPath);
    }
    if (hardening.stripUnwindTables) {
      stripElfUnwindSections(stubPath);
    }

    let stubBuf = fs.readFileSync(stubPath);
    if (hardening.stripSectionHeaders) {
      stubBuf = stripElf64SectionHeaders(stubBuf);
    }

    const hashes = hashElf64PtLoadSegments(stubBuf, {
      excludeOffset: -1,
      excludeLength: 0,
      computeRo: hardening.bindRodata,
    });
    const guardDigestHex = computeExpectedGuardDigestHex(hardening, buildCfg.tokens);

    const leaseRootKey = authority.deriveAssetKey("native", assetId, hashes.rxSha256Hex);
    const infoStr = `VS_ELF_LOADER_V2|${assetId}|${hashes.rxSha256Hex}|${hashes.roSha256Hex}|${guardDigestHex}`;
    const assetSalt = Buffer.from(assetId, "utf8");
    const elfKey = Buffer.from(
      crypto.hkdfSync("sha256", leaseRootKey, assetSalt, Buffer.from(infoStr, "utf8"), 32)
    );
    let sealed;
    try {
      sealed = aeadSealChaCha20Poly1305(elfKey, Buffer.from(infoStr, "utf8"), targetBuf);
    } finally {
      elfKey.fill(0);
      leaseRootKey.fill(0);
    }

    const trailer = crypto.randomBytes(VS_TRAILER_SIZE);
    buildCfg.blobMagic.copy(trailer, 0);
    trailer.writeUInt32LE(((hardening.policyFlags ^ buildCfg.metaMask32) >>> 0), 8);
    trailer.writeUInt32LE(0, 12);
    trailer.writeBigUInt64LE(BigInt(sealed.ciphertext.length) ^ buildCfg.metaMask64, 16);
    sealed.nonce.copy(trailer, 24);
    sealed.tag.copy(trailer, 36);
    const encAssetId = encodeObfBytesEx(
      assetSalt,
      buildCfg.assetKey,
      buildCfg.assetMul,
      buildCfg.assetAdd,
      hardening.obfuscateStrings
    );
    encAssetId.copy(trailer, 52);
    trailer.writeUInt8((assetSalt.length ^ buildCfg.metaMask8) & 0xff, 116);
    trailer.fill(0, 117, 120); /* Authenticated zero pad[3] */

    const finalBuf = Buffer.concat([stubBuf, sealed.ciphertext, trailer]);
    const tmpOut = `${finalElfPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    try {
      fs.writeFileSync(tmpOut, finalBuf, { mode: 0o755 });
      fs.renameSync(tmpOut, finalElfPath);
    } catch (err) {
      try {
        fs.unlinkSync(tmpOut);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }

    return {
      elfPath: finalElfPath,
      bytes: finalBuf.length,
      targetBytes: targetBuf.length,
      stubBytes: stubBuf.length,
      textSectionSha256Hex: hashes.rxSha256Hex,
      rodataSha256Hex: hashes.roSha256Hex,
      guardDigestHex,
      patchableTextFileOffset: preInfo.patchableTextFileOffset,
      patchableRodataFileOffset: preInfo.patchableRodataFileOffset,
      patchableCiphertextFileOffset: stubBuf.length,
      hardening,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function issueNativeLease({
  authority,
  action,
  params,
  subject,
  scopes,
  assetId,
  textSectionSha256Hex,
}) {
  validateAssetId(assetId);
  authority.checkPolicyAction(action, params, scopes, "");
  if (!/^[a-f0-9]{64}$/.test(textSectionSha256Hex)) {
    throw vsError("BAD_TEXT_HASH", "64-hex RX segment SHA-256 required");
  }
  const leaseRootKey = authority.deriveAssetKey("native", assetId, textSectionSha256Hex);
  try {
    return leaseRootKey.toString("hex");
  } finally {
    leaseRootKey.fill(0);
  }
}

function computeBufferEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / buf.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(4));
}

function alignUpChecked(val, align) {
  const rem = val % align;
  return rem === 0 ? val : val + (align - rem);
}

function auditProtectedElf(elfPathOrBuf) {
  const buf = Buffer.isBuffer(elfPathOrBuf)
    ? elfPathOrBuf
    : readFileBounded(elfPathOrBuf, MAX_AUDIT_ELF_BYTES, 64);
  const hdr = validateElf64Header(buf);

  let loadSegmentCount = 0;
  let hasInterp = false;
  let hasDf1Pie = false;
  let hasNxStack = false;
  let hasRelro = false;
  let hasBindNow = false;
  let hasRwxSegment = false;
  let hasEhFramePhdr = false;
  let hasBuildIdNote = false;
  let scannedNoteBytes = 0;
  let scannedDynBytes = 0;
  const maxPhdrScanBytes = Math.min(buf.length, 4 * 1024 * 1024);

  for (let i = 0; i < hdr.ePhnum; i++) {
    const off = hdr.ePhoff + i * hdr.ePhentsize;
    const pType = buf.readUInt32LE(off);
    const pFlags = buf.readUInt32LE(off + 4);
    const pOffset = Number(buf.readBigUInt64LE(off + 8));
    const pFilesz = Number(buf.readBigUInt64LE(off + 32));
    const pAlign = Number(buf.readBigUInt64LE(off + 48));
    const segInBounds =
      Number.isSafeInteger(pOffset) &&
      Number.isSafeInteger(pFilesz) &&
      pOffset >= 0 &&
      pFilesz >= 0 &&
      pOffset + pFilesz <= buf.length;

    if (pType === 1) {
      loadSegmentCount++;
      if ((pFlags & 2) !== 0 && (pFlags & 1) !== 0) {
        hasRwxSegment = true;
      }
    }
    if (pType === 3) { // PT_INTERP
      hasInterp = true;
    }
    if (pType === 0x6474e551) { // PT_GNU_STACK
      hasNxStack = (pFlags & 1) === 0;
    }
    if (pType === 0x6474e552) { // PT_GNU_RELRO
      hasRelro = true;
    }
    if (pType === 0x6474e550) { // PT_GNU_EH_FRAME
      hasEhFramePhdr = true;
    }
    if (pType === 4 && segInBounds && scannedNoteBytes < maxPhdrScanBytes) { // PT_NOTE
      const noteAlign = pAlign === 8 ? 8 : 4;
      let pos = pOffset;
      const end = Math.min(pOffset + pFilesz, pOffset + (maxPhdrScanBytes - scannedNoteBytes));
      while (pos + 12 <= end) {
        const namesz = buf.readUInt32LE(pos);
        const descsz = buf.readUInt32LE(pos + 4);
        const nType = buf.readUInt32LE(pos + 8);
        const avail = end - pos;
        if (namesz > avail - 12) break;
        const descOff = alignUpChecked(12 + namesz, noteAlign);
        if (descOff > avail || descsz > avail - descOff) break;
        const step = alignUpChecked(descOff + descsz, noteAlign);
        if (step < 12 || step > avail) break;
        if (
          nType === 3 &&
          namesz === 4 &&
          buf.subarray(pos + 12, pos + 16).equals(Buffer.from("GNU\0"))
        ) {
          hasBuildIdNote = true;
        }
        pos += step;
        scannedNoteBytes += step;
      }
    }
    if (pType === 2 && segInBounds && scannedDynBytes < maxPhdrScanBytes) { // PT_DYNAMIC
      const dynEnd = Math.min(pOffset + pFilesz, pOffset + (maxPhdrScanBytes - scannedDynBytes));
      for (let dp = pOffset; dp + 16 <= dynEnd; dp += 16) {
        scannedDynBytes += 16;
        const dTag = buf.readBigInt64LE(dp);
        const dVal = buf.readBigUInt64LE(dp + 8);
        if (dTag === 0n) break;
        if (dTag === 24n) hasBindNow = true;                               // DT_BIND_NOW
        if (dTag === 30n && (dVal & 0x08n) !== 0n) hasBindNow = true;      // DT_FLAGS: DF_BIND_NOW
        if (dTag === 0x6ffffffbn) {
          if ((dVal & 0x01n) !== 0n) hasBindNow = true;                    // DT_FLAGS_1: DF_1_NOW
          if ((dVal & 0x08000000n) !== 0n) hasDf1Pie = true;               // DT_FLAGS_1: DF_1_PIE
        }
      }
    }
  }

  /* Distinguish PIE executables from plain shared libraries (`gcc -shared` has ET_DYN without DF_1_PIE/PT_INTERP). */
  const isPie = hdr.eType === 3 && (hasDf1Pie || hasInterp);

  let hasSymtab = false;
  let hasCommentSection = false;
  let hasEhFrameSection = false;
  let hasVsblobSectionName = false;
  let sectionNamesScanned = false;
  const hasSectionHeaders = hdr.eShnum > 0 || hdr.eShoff > 0;

  if (hdr.eShnum > 0 && hdr.eShstrndx > 0 && hdr.eShstrndx < hdr.eShnum) {
    const shStrOff = Number(buf.readBigUInt64LE(hdr.eShoff + hdr.eShstrndx * hdr.eShentsize + 24));
    const shStrSize = Number(buf.readBigUInt64LE(hdr.eShoff + hdr.eShstrndx * hdr.eShentsize + 32));
    if (
      Number.isSafeInteger(shStrOff) &&
      Number.isSafeInteger(shStrSize) &&
      shStrOff >= 0 &&
      shStrSize >= 0 &&
      shStrOff + shStrSize <= buf.length
    ) {
      sectionNamesScanned = true;
      const strTab = buf.subarray(shStrOff, shStrOff + shStrSize);
      for (let i = 0; i < hdr.eShnum; i++) {
        const soff = hdr.eShoff + i * hdr.eShentsize;
        const nameIdx = buf.readUInt32LE(soff);
        const shType = buf.readUInt32LE(soff + 4);
        if (shType === 2) hasSymtab = true;
        if (nameIdx < strTab.length) {
          /* Audited section names are at most 13 bytes; bound scan to 14 bytes to prevent O(N^2) stalls on NUL-free tables. */
          const scanLimit = Math.min(strTab.length, nameIdx + 14);
          let end = nameIdx;
          while (end < scanLimit && strTab[end] !== 0) end++;
          const name = end < scanLimit ? strTab.subarray(nameIdx, end).toString("ascii") : "";
          const shSize = buf.readBigUInt64LE(soff + 32);
          if (name === ".comment" && shSize > 0n) hasCommentSection = true;
          if (
            shSize > 0n &&
            (name === ".eh_frame" ||
              name === ".eh_frame_hdr" ||
              name === ".ARM.exidx" ||
              name === ".ARM.extab")
          ) {
            hasEhFrameSection = true;
          }
          if (name === ".vsblob") hasVsblobSectionName = true;
        }
      }
    }
  }

  /* Account-independent fixed leak needles keep hardeningScore 100% deterministic across users/hosts. */
  const buildPathNeedles = [
    "/.cargo/registry",
    "/.rustup/toolchains",
    "index.crates.io-",
    "crates/vs-",
    "rustlib/src/",
    "GCC: (",
  ];
  const leakedBuildPaths = buildPathNeedles.filter((m) =>
    buf.includes(Buffer.from(m, "utf8"))
  );
  const homeDir = os.homedir();
  const leakedHostPaths =
    homeDir && homeDir.length > 1 && homeDir !== "/b" && homeDir !== "/home/build" && buf.includes(Buffer.from(homeDir, "utf8"))
      ? [homeDir]
      : [];
  const leakedProtocolStrings = [
    "VSBLB001",
    "VS_NATIVE_ELF_V1",
    "VS_NATIVE_ELF_V2",
    "VS_NATIVE_CODE_V2",
    "VS_ELF_LOADER_V2",
    "MISSING_NATIVE_LEASE",
    "NATIVE_AEAD_OR_CODE_INTEGRITY_FAILED",
    "TracerPid:",
    "LD_PRELOAD",
  ].filter((m) => buf.includes(Buffer.from(m, "utf8")));

  /*
   * Tri-state unwind check:
   * - true:  PT_GNU_EH_FRAME or unwind section (.eh_frame/.eh_frame_hdr/.ARM.exidx) is present
   * - false: intact section table confirms no unwind section AND PT_GNU_EH_FRAME is absent
   * - null:  section headers were stripped and PT_GNU_EH_FRAME is absent (cannot statically prove
   *          zero residual unwind records inside PT_LOAD, so do not award the +5 points)
   */
  const hasUnwindTables =
    hasEhFramePhdr || hasEhFrameSection ? true : sectionNamesScanned ? false : null;
  let score = 0;
  if (isPie) score += 15;
  if (loadSegmentCount > 0 && hasNxStack && !hasRwxSegment) score += 15;
  if (hasRelro && hasBindNow) score += 15;
  if (!hasSymtab) score += 10;
  if (!hasCommentSection && !hasBuildIdNote) score += 10;
  if (leakedBuildPaths.length === 0) score += 10;
  if (leakedProtocolStrings.length === 0) score += 10;
  if (hasUnwindTables === false) score += 5;
  if (!hasSectionHeaders) score += 10;

  return {
    format: "elf64",
    isElf64: true,
    bytes: buf.length,
    loadSegmentCount,
    isPie,
    hasNxStack,
    hasRelro,
    hasBindNow,
    hasRwxSegment,
    hasSectionHeaders,
    sectionCount: hdr.eShnum,
    hasSymtab,
    hasCommentSection,
    hasBuildIdNote,
    hasEhFramePhdr,
    hasUnwindTables,
    hasVsblobSectionName,
    leakedBuildPaths,
    leakedHostPaths,
    leakedProtocolStrings,
    entropyBitsPerByte: computeBufferEntropy(buf),
    hardeningScore: score,
  };
}

const _sharedNativeHelpers = {
  MAX_PROTECTED_ELF_BYTES,
  MAX_AUDIT_ELF_BYTES,
  VS_BLOB_SIZE,
  VS_TRAILER_SIZE,
  resolveNativeHardening,
  generateBuildConfigHeader,
  computeExpectedGuardDigestHex,
  aeadSealChaCha20Poly1305,
  encodeObfBytesEx,
  readFileBounded,
  computeBufferEntropy,
  validateAssetId,
  validateSafeBinaryName,
};

const peNative = createPeNativeModule(_sharedNativeHelpers);
const macNative = createMacosNativeModule(_sharedNativeHelpers);

function inspectRunnableBinary(buf, opts = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    return { runnable: false, format: null, code: "UNSUPPORTED_BINARY", reason: "Buffer too small for ELF64/PE64/Mach-O64" };
  }
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return { format: "elf64", ...inspectRunnableElf64(buf, opts) };
  }
  if (buf[0] === 0x4d && buf[1] === 0x5a) {
    return { format: "pe64", ...peNative.inspectRunnablePe64(buf, opts) };
  }
  const magicLe = buf.readUInt32LE(0);
  if (magicLe === 0xfeedfacf) {
    return { format: "macho64", ...macNative.inspectRunnableMachO64(buf, opts) };
  }
  if (isFatMachOBuffer(buf)) {
    return {
      runnable: false,
      format: "macho-fat",
      code: "FAT_MACHO_UNSUPPORTED",
      reason: "Universal/Fat Mach-O binary detected; extract the host architecture slice with `lipo -thin` before native Mach-O sealing",
    };
  }
  return { runnable: false, format: null, code: "UNSUPPORTED_BINARY", reason: "Unrecognized binary magic (expected ELF64, PE32+, or Mach-O 64-bit)" };
}

function buildProtectedBinary(opts = {}) {
  const target = opts.targetPlatform || process.platform;
  if (target === "linux") {
    if (process.platform !== "linux") {
      throw vsError("LINUX_ONLY", "buildProtectedElf requires a Linux host toolchain");
    }
    const res = buildProtectedElf(opts);
    return { format: "elf64", binaryPath: res.elfPath, ...res };
  }
  if (target === "win32") {
    return peNative.buildProtectedPe(opts);
  }
  if (target === "darwin") {
    return macNative.buildProtectedMachO(opts);
  }
  throw vsError("UNSUPPORTED_PLATFORM", `Unsupported native binary target platform '${target}'`);
}

function protectBinary(opts = {}) {
  const target = opts.targetPlatform || process.platform;
  if (target === "linux") {
    if (process.platform !== "linux") {
      throw vsError("LINUX_ONLY", "protectElfBinary requires a Linux host toolchain");
    }
    const res = protectElfBinary({
      ...opts,
      inputElfPath: opts.inputPath || opts.inputElfPath,
      inputElfBytes: opts.inputBytes !== undefined ? opts.inputBytes : opts.inputElfBytes,
    });
    return { format: "elf64", binaryPath: res.elfPath, ...res };
  }
  if (target === "win32") {
    return peNative.protectPeBinary(opts);
  }
  if (target === "darwin") {
    return macNative.protectMachOBinary(opts);
  }
  throw vsError("UNSUPPORTED_PLATFORM", `Unsupported native binary target platform '${target}'`);
}

function auditProtectedBinary(binPathOrBuf) {
  const buf = Buffer.isBuffer(binPathOrBuf)
    ? binPathOrBuf
    : readFileBounded(binPathOrBuf, MAX_AUDIT_ELF_BYTES, 64);
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw vsError("UNSUPPORTED_BINARY", "Expected ELF64, PE32+ (.exe), or Mach-O 64-bit binary (>= 64 bytes)");
  }
  if (buf.length > MAX_AUDIT_ELF_BYTES) {
    throw vsError("AUDIT_BINARY_BOUNDS", `Binary exceeds maximum audit size (${MAX_AUDIT_ELF_BYTES} bytes)`);
  }
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return auditProtectedElf(buf);
  }
  if (buf[0] === 0x4d && buf[1] === 0x5a) {
    return peNative.auditProtectedPe(buf);
  }
  const magicLe = buf.readUInt32LE(0);
  if (magicLe === 0xfeedfacf) {
    return macNative.auditProtectedMachO(buf);
  }
  if (isFatMachOBuffer(buf)) {
    throw vsError("FAT_MACHO_UNSUPPORTED", "Universal/Fat Mach-O binary; pass a thin 64-bit Mach-O slice to auditProtectedBinary");
  }
  throw vsError("UNSUPPORTED_BINARY", "Expected ELF64, PE32+ (.exe), or Mach-O 64-bit binary");
}

module.exports = {
  NATIVE_HARDENING_PROFILES,
  resolveNativeHardening,
  isFatMachOBuffer,
  inspectRunnableElf64,
  inspectRunnablePe64: peNative.inspectRunnablePe64,
  inspectRunnableMachO64: macNative.inspectRunnableMachO64,
  inspectRunnableBinary,
  buildProtectedElf,
  buildProtectedPe: peNative.buildProtectedPe,
  buildProtectedMachO: macNative.buildProtectedMachO,
  buildProtectedBinary,
  protectElfBinary,
  protectPeBinary: peNative.protectPeBinary,
  protectMachOBinary: macNative.protectMachOBinary,
  protectBinary,
  issueNativeLease,
  auditProtectedElf,
  auditProtectedPe: peNative.auditProtectedPe,
  auditProtectedMachO: macNative.auditProtectedMachO,
  auditProtectedBinary,
};

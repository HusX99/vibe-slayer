"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { vsError } = require("../core/authority.js");
const {
  ensureVibeslayerFfi,
  getMacosCompilerConfig,
} = require("../../scripts/build-native.js");

const NATIVE_SRC_DIR = path.resolve(__dirname, "../../native_src");
const MAC_TEMPLATE_C = path.join(NATIVE_SRC_DIR, "vs_macos_native_template.c");
const MAC_LOADER_TEMPLATE_C = path.join(NATIVE_SRC_DIR, "vs_macos_loader_template.c");
const DEFAULT_KERNEL_C = path.join(NATIVE_SRC_DIR, "vs_protected_kernel.c");

const MH_MAGIC_64 = 0xfeedfacf;
const MH_EXECUTE = 2;
const MH_PIE = 0x00200000;
const MH_ALLOW_STACK_EXECUTION = 0x00020000;
const MH_NO_HEAP_EXECUTION = 0x01000000;

const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM64 = 0x0100000c;

const LC_SYMTAB = 0x02;
const LC_DYSYMTAB = 0x0b;
const LC_LOAD_DYLIB = 0x0c;
const LC_SEGMENT_64 = 0x19;
const LC_UUID = 0x1b;
const LC_CODE_SIGNATURE = 0x1d;
const LC_DYLD_INFO_ONLY = 0x80000022;
const LC_MAIN = 0x80000028;
const LC_DYLD_CHAINED_FIXUPS = 0x80000034;

const S_ZEROFILL = 0x01;
const VM_PROT_WRITE = 2;
const VM_PROT_EXECUTE = 4;
const FAT_MACHO_MAGICS = new Set([0xbebafeca, 0xcafebabe, 0xbfbafeca, 0xcafebabf]);

const KNOWN_FAT_CPUTYPES = new Set([
  0x01000007, // CPU_TYPE_X86_64
  0x0100000c, // CPU_TYPE_ARM64
  0x0200000c, // CPU_TYPE_ARM64_32
  0x00000007, // CPU_TYPE_X86
  0x0000000c, // CPU_TYPE_ARM
  0x00000012, // CPU_TYPE_POWERPC
  0x01000012, // CPU_TYPE_POWERPC64
]);

/*
 * Distinguish real Mach-O Universal/Fat containers from Java `.class` files (which also start with
 * big-endian `0xCAFEBABE`, followed by classfile major_version >= 45 in bytes 4..7).
 */
function isFatMachOBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 28) return false;
  const magicLe = buf.readUInt32LE(0);
  if (!FAT_MACHO_MAGICS.has(magicLe)) return false;
  const isBe = magicLe === 0xbebafeca || magicLe === 0xbfbafeca;
  const is64 = magicLe === 0xbfbafeca || magicLe === 0xcafebabf;
  const nfat = isBe ? buf.readUInt32BE(4) : buf.readUInt32LE(4);
  if (nfat < 1 || nfat > 20) return false;
  const entrySz = is64 ? 32 : 20;
  if (8 + nfat * entrySz > buf.length) return false;
  let validSlice = false;
  for (let i = 0; i < nfat; i++) {
    const o = 8 + i * entrySz;
    const cpu = isBe ? buf.readUInt32BE(o) : buf.readUInt32LE(o);
    if (!KNOWN_FAT_CPUTYPES.has(cpu)) return false;
    const sliceOff = is64
      ? Number(isBe ? buf.readBigUInt64BE(o + 8) : buf.readBigUInt64LE(o + 8))
      : (isBe ? buf.readUInt32BE(o + 8) : buf.readUInt32LE(o + 8));
    const sliceSz = is64
      ? Number(isBe ? buf.readBigUInt64BE(o + 16) : buf.readBigUInt64LE(o + 16))
      : (isBe ? buf.readUInt32BE(o + 12) : buf.readUInt32LE(o + 12));
    if (
      !Number.isSafeInteger(sliceOff) ||
      !Number.isSafeInteger(sliceSz) ||
      sliceOff < 8 + nfat * entrySz ||
      sliceSz === 0 ||
      sliceOff + sliceSz > buf.length
    ) {
      return false;
    }
    validSlice = true;
  }
  return validSlice;
}

function readFixedCString(buf, off, maxLen) {
  let end = maxLen;
  for (let i = 0; i < maxLen; i++) {
    if (buf[off + i] === 0) {
      end = i;
      break;
    }
  }
  return buf.subarray(off, off + end).toString("ascii");
}

function parseMachO64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 32) {
    throw vsError("NOT_MACHO64", "Buffer too small for Mach-O 64-bit header");
  }
  const magic = buf.readUInt32LE(0);
  if (isFatMachOBuffer(buf)) {
    throw vsError(
      "FAT_MACHO_UNSUPPORTED",
      "Universal/Fat Mach-O binary detected; extract the host architecture slice with `lipo -thin` first"
    );
  }
  if (magic !== MH_MAGIC_64) {
    throw vsError("NOT_MACHO64", `Expected MH_MAGIC_64 (0xfeedfacf), got 0x${magic.toString(16)}`);
  }
  const cputype = buf.readUInt32LE(4);
  const cpusubtype = buf.readUInt32LE(8);
  const filetype = buf.readUInt32LE(12);
  const ncmds = buf.readUInt32LE(16);
  const sizeofcmds = buf.readUInt32LE(20);
  const flags = buf.readUInt32LE(24);

  if (32 + sizeofcmds > buf.length) {
    throw vsError("MALFORMED_MACHO64", "Mach-O load commands exceed file bounds");
  }

  const segments = [];
  const sections = [];
  const dylibs = [];
  let symtab = null;
  let dysymtab = null;
  let chainedFixups = null;
  let dyldInfo = null;
  let hasCodeSignature = false;
  let hasUuid = false;
  let hasMain = false;
  let mainEntryOff = 0n;

  let pos = 32;
  const end = 32 + sizeofcmds;
  let secIndex1 = 0;
  for (let i = 0; i < ncmds; i++) {
    if (pos + 8 > end) {
      throw vsError("MALFORMED_MACHO64", "Mach-O load command table truncated before ncmds");
    }
    const cmd = buf.readUInt32LE(pos);
    const cmdsize = buf.readUInt32LE(pos + 4);
    if (cmdsize < 8 || pos + cmdsize > end) {
      throw vsError("MALFORMED_MACHO64", "Mach-O load command bounds overflow");
    }
    if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const segname = readFixedCString(buf, pos + 8, 16);
      const vmaddr = buf.readBigUInt64LE(pos + 24);
      const vmsize = buf.readBigUInt64LE(pos + 32);
      const fileoff = Number(buf.readBigUInt64LE(pos + 40));
      const filesize = Number(buf.readBigUInt64LE(pos + 48));
      const maxprot = buf.readUInt32LE(pos + 56);
      const initprot = buf.readUInt32LE(pos + 60);
      const nsects = buf.readUInt32LE(pos + 64);
      if (
        !Number.isSafeInteger(fileoff) ||
        !Number.isSafeInteger(filesize) ||
        fileoff < 0 ||
        filesize < 0 ||
        fileoff + filesize > buf.length
      ) {
        throw vsError("MALFORMED_MACHO64", `Mach-O segment '${segname}' exceeds file bounds`);
      }
      const maxPossibleSects = Math.floor((cmdsize - 72) / 80);
      if (nsects > maxPossibleSects) {
        throw vsError("MALFORMED_MACHO64", `Mach-O segment '${segname}' nsects (${nsects}) exceeds cmdsize`);
      }
      const seg = { segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects };
      segments.push(seg);

      for (let s = 0; s < nsects; s++) {
        secIndex1++;
        const so = pos + 72 + s * 80;
        const sectname = readFixedCString(buf, so, 16);
        const sSegname = readFixedCString(buf, so + 16, 16);
        const addr = buf.readBigUInt64LE(so + 32);
        const size = Number(buf.readBigUInt64LE(so + 40));
        const offset = buf.readUInt32LE(so + 48);
        const nreloc = buf.readUInt32LE(so + 60);
        const secFlags = buf.readUInt32LE(so + 64);
        if (!Number.isSafeInteger(size) || size < 0) {
          throw vsError("MALFORMED_MACHO64", `Mach-O section '${sectname}' size overflow`);
        }
        sections.push({
          index1: secIndex1,
          sectname,
          segname: sSegname,
          parentSegname: segname,
          addr,
          size,
          offset,
          nreloc,
          flags: secFlags,
        });
      }
    } else if (cmd === LC_SYMTAB && cmdsize >= 24) {
      symtab = {
        symoff: buf.readUInt32LE(pos + 8),
        nsyms: buf.readUInt32LE(pos + 12),
        stroff: buf.readUInt32LE(pos + 16),
        strsize: buf.readUInt32LE(pos + 20),
      };
    } else if (cmd === LC_DYSYMTAB && cmdsize >= 80) {
      dysymtab = {
        ilocalsym: buf.readUInt32LE(pos + 8),
        nlocalsym: buf.readUInt32LE(pos + 12),
        iextdefsym: buf.readUInt32LE(pos + 16),
        nextdefsym: buf.readUInt32LE(pos + 20),
        iundefsym: buf.readUInt32LE(pos + 24),
        nundefsym: buf.readUInt32LE(pos + 28),
      };
    } else if (cmd === LC_LOAD_DYLIB && cmdsize >= 24) {
      const nameOff = buf.readUInt32LE(pos + 8);
      if (nameOff >= 24 && nameOff < cmdsize && dylibs.length < 64) {
        let e = pos + nameOff;
        const lim = pos + cmdsize;
        while (e < lim && buf[e] !== 0) e++;
        dylibs.push(buf.subarray(pos + nameOff, e));
      }
    } else if (cmd === LC_DYLD_CHAINED_FIXUPS && cmdsize >= 16) {
      chainedFixups = {
        dataoff: buf.readUInt32LE(pos + 8),
        datasize: buf.readUInt32LE(pos + 12),
      };
    } else if (cmd === LC_DYLD_INFO_ONLY && cmdsize >= 48) {
      dyldInfo = {
        bindOff: buf.readUInt32LE(pos + 16),
        bindSize: buf.readUInt32LE(pos + 20),
        lazyBindOff: buf.readUInt32LE(pos + 32),
        lazyBindSize: buf.readUInt32LE(pos + 36),
      };
    } else if (cmd === LC_CODE_SIGNATURE && cmdsize >= 16) {
      const sigOff = buf.readUInt32LE(pos + 8);
      const sigSize = buf.readUInt32LE(pos + 12);
      if (sigOff > 0 && sigSize > 0 && sigOff + sigSize <= buf.length) {
        hasCodeSignature = true;
      }
    } else if (cmd === LC_UUID) {
      hasUuid = true;
    } else if (cmd === LC_MAIN) {
      if (cmdsize < 24) {
        throw vsError("MALFORMED_MACHO64", "LC_MAIN load command truncated");
      }
      hasMain = true;
      mainEntryOff = buf.readBigUInt64LE(pos + 8);
    }
    pos += cmdsize;
  }

  return {
    cputype,
    cpusubtype,
    filetype,
    ncmds,
    sizeofcmds,
    flags,
    segments,
    sections,
    dylibs,
    symtab,
    dysymtab,
    chainedFixups,
    dyldInfo,
    hasCodeSignature,
    hasUuid,
    hasMain,
    mainEntryOff,
  };
}

function hashMachO64Sections(buf, { excludeFileOff = -1, excludeLen = 0, computeRo = true } = {}) {
  const mo = parseMachO64(buf);
  const rxHash = crypto.createHash("sha256");
  const roHash = crypto.createHash("sha256");
  let rxCount = 0;
  let roCount = 0;

  const exclStart = excludeFileOff >= 0 && excludeLen > 0 ? excludeFileOff : -1;
  const exclEnd = exclStart >= 0 ? exclStart + excludeLen : -1;

  for (const s of mo.sections) {
    if (s.parentSegname !== "__TEXT" || s.size === 0 || (s.flags & 0xff) === S_ZEROFILL) continue;
    if (s.offset + s.size > buf.length) continue;

    const isRx =
      s.sectname === "__text" ||
      s.sectname === "__stubs" ||
      s.sectname === "__stub_helper" ||
      s.sectname === "__init_offsets";
    const isRo = s.sectname === "__const" || s.sectname === "__cstring";
    if (!isRx && !(computeRo && isRo)) continue;

    const hasher = isRx ? rxHash : roHash;
    const start = s.offset;
    const end = s.offset + s.size;
    let added = 0;

    if (exclStart >= 0 && exclStart < end && exclEnd > start) {
      if (exclStart > start) {
        hasher.update(buf.subarray(start, exclStart));
        added++;
      }
      if (exclEnd < end) {
        hasher.update(buf.subarray(exclEnd, end));
        added++;
      }
    } else {
      hasher.update(buf.subarray(start, end));
      added++;
    }
    if (isRx) rxCount += added;
    else roCount += added;
  }

  if (rxCount === 0) {
    throw vsError("MALFORMED_MACHO64", "Mach-O binary has zero hashable __TEXT,__text bytes");
  }
  const rxSha256Hex = rxHash.digest("hex");

  let roSha256Hex = "0".repeat(64);
  if (computeRo) {
    /* Fold canonical load-command integrity metadata + fixups (exact lockstep with vs_mac_measure_macho_segments). */
    const hasRestrict = mo.sections.some(
      (s) => s.parentSegname === "__RESTRICT" && s.sectname === "__restrict"
    );
    const lcMeta = Buffer.alloc(16);
    lcMeta.writeBigUInt64LE(mo.mainEntryOff, 0);
    lcMeta.writeUInt8(hasRestrict ? 1 : 0, 8);
    lcMeta.writeUInt32LE(mo.dylibs.length, 12);
    roHash.update(lcMeta);
    roCount++;

    const nulSep = Buffer.from([0]);
    for (const d of mo.dylibs) {
      roHash.update(d);
      roHash.update(nulSep);
      roCount += 2;
    }

    const linkedit = mo.segments.find((seg) => seg.segname === "__LINKEDIT");
    if (
      linkedit &&
      mo.chainedFixups &&
      mo.chainedFixups.datasize > 0 &&
      mo.chainedFixups.dataoff >= linkedit.fileoff &&
      mo.chainedFixups.dataoff + mo.chainedFixups.datasize <= linkedit.fileoff + linkedit.filesize &&
      mo.chainedFixups.dataoff + mo.chainedFixups.datasize <= buf.length
    ) {
      roHash.update(
        buf.subarray(mo.chainedFixups.dataoff, mo.chainedFixups.dataoff + mo.chainedFixups.datasize)
      );
      roCount++;
    } else if (linkedit && mo.dyldInfo) {
      if (
        mo.dyldInfo.bindSize > 0 &&
        mo.dyldInfo.bindOff >= linkedit.fileoff &&
        mo.dyldInfo.bindOff + mo.dyldInfo.bindSize <= linkedit.fileoff + linkedit.filesize &&
        mo.dyldInfo.bindOff + mo.dyldInfo.bindSize <= buf.length
      ) {
        roHash.update(buf.subarray(mo.dyldInfo.bindOff, mo.dyldInfo.bindOff + mo.dyldInfo.bindSize));
        roCount++;
      }
      if (
        mo.dyldInfo.lazyBindSize > 0 &&
        mo.dyldInfo.lazyBindOff >= linkedit.fileoff &&
        mo.dyldInfo.lazyBindOff + mo.dyldInfo.lazyBindSize <= linkedit.fileoff + linkedit.filesize &&
        mo.dyldInfo.lazyBindOff + mo.dyldInfo.lazyBindSize <= buf.length
      ) {
        roHash.update(
          buf.subarray(mo.dyldInfo.lazyBindOff, mo.dyldInfo.lazyBindOff + mo.dyldInfo.lazyBindSize)
        );
        roCount++;
      }
    }

    if (roCount === 0) {
      throw vsError("MALFORMED_MACHO64", "Mach-O binary has zero hashable __TEXT,__const bytes");
    }
    roSha256Hex = roHash.digest("hex");
  }
  return { rxSha256Hex, roSha256Hex, mo };
}

function findMachOTextSymbolDelta(mo, buf, symNames, targetTextSec = null) {
  const textSec =
    targetTextSec || mo.sections.find((s) => s.parentSegname === "__TEXT" && s.sectname === "__text");
  if (!textSec || !mo.symtab || mo.symtab.nsyms === 0) return -1;
  const { symoff, nsyms, stroff, strsize } = mo.symtab;
  if (symoff + nsyms * 16 > buf.length || stroff + strsize > buf.length) return -1;
  for (let i = 0; i < nsyms; i++) {
    const o = symoff + i * 16;
    const nStrx = buf.readUInt32LE(o);
    const nType = buf.readUInt8(o + 4);
    const nSect = buf.readUInt8(o + 5);
    const nValue = buf.readBigUInt64LE(o + 8);
    /* Must be a non-STAB N_SECT (0x0e) symbol strictly inside __TEXT,__text. */
    if ((nType & 0xe0) !== 0 || (nType & 0x0e) !== 0x0e || nSect !== textSec.index1) continue;
    if (nStrx < strsize) {
      let e = stroff + nStrx;
      const lim = stroff + strsize;
      while (e < lim && buf[e] !== 0) e++;
      const symName = buf.subarray(stroff + nStrx, e).toString("ascii");
      if (symNames.includes(symName)) {
        const delta = Number(nValue - textSec.addr);
        if (delta >= 0 && delta < textSec.size) {
          return delta;
        }
      }
    }
  }
  return -1;
}

function compilePicKernelMac(kernelSource, macCcCfg, tmpDir) {
  const srcPath = path.join(tmpDir, "vs_kernel.c");
  const objPath = path.join(tmpDir, "vs_kernel.o");
  fs.writeFileSync(srcPath, kernelSource, { mode: 0o600 });

  execFileSync(macCcCfg.cc, [...macCcCfg.kernelCflags, srcPath, "-o", objPath]);

  const obj = fs.readFileSync(objPath);
  const mo = parseMachO64(obj);
  const textSec = mo.sections.find((s) => s.segname === "__TEXT" && s.sectname === "__text");
  if (!textSec || textSec.size === 0 || textSec.offset + textSec.size > obj.length) {
    throw vsError("KERNEL_EMPTY", "Compiled Mach-O kernel produced no __TEXT,__text bytes");
  }
  if (textSec.nreloc > 0) {
    throw vsError("KERNEL_NOT_PIC", `Protected kernel Mach-O __text has ${textSec.nreloc} relocation(s); kernel must be self-contained PIC`);
  }
  /* Reject any non-empty data/const/literal/cstring sections that would be dropped when extracting __text. */
  for (const s of mo.sections) {
    if (s.index1 === textSec.index1 || s.size === 0) continue;
    if (
      s.sectname === "__const" ||
      s.sectname === "__cstring" ||
      s.sectname.startsWith("__literal") ||
      s.sectname === "__data" ||
      s.sectname === "__bss" ||
      s.sectname === "__common"
    ) {
      throw vsError(
        "KERNEL_NOT_PIC",
        `Protected kernel Mach-O emitted non-empty section '${s.segname},${s.sectname}' (${s.size} B); kernel must reside solely in __TEXT,__text`
      );
    }
  }
  if (textSec.size > 4096) {
    throw vsError("KERNEL_TOO_LARGE", `Protected kernel .text (${textSec.size} B) exceeds 4096-byte slot`);
  }

  const entryOffset = findMachOTextSymbolDelta(
    mo,
    obj,
    ["_vs_protected_kernel", "vs_protected_kernel"],
    textSec
  );
  if (entryOffset < 0) {
    throw vsError("KERNEL_ENTRY_MISSING", "Protected kernel must define `int vs_protected_kernel(const uint8_t *, size_t)`");
  }
  if (macCcCfg.arch === "arm64" && (entryOffset & 3) !== 0) {
    throw vsError("KERNEL_NOT_PIC", `ARM64 kernel entry offset (${entryOffset}) is not 4-byte aligned`);
  }

  return {
    codeBytes: Buffer.from(obj.subarray(textSec.offset, textSec.offset + textSec.size)),
    entryOffset,
  };
}

function inspectRunnableMachO64(buf, opts = {}) {
  const checkHostArch = opts.checkHostArch !== false;
  const checkSize = opts.checkSize !== false;
  const allowRelativeDylibs = opts.allowRelativeDylibs !== false;
  const maxBytes = opts.maxBytes !== undefined ? opts.maxBytes : 128 * 1024 * 1024;
  if (
    checkSize &&
    (!Number.isFinite(maxBytes) || maxBytes < 0 || !Buffer.isBuffer(buf) || buf.length < 64 || buf.length > maxBytes)
  ) {
    return {
      runnable: false,
      code: "TARGET_MACHO_BOUNDS",
      reason: `Target Mach-O size must be 64..${maxBytes} bytes`,
    };
  }
  let mo;
  try {
    mo = parseMachO64(buf);
  } catch (err) {
    return { runnable: false, code: err.code || "NOT_MACHO64", reason: err.message };
  }
  if (mo.filetype !== MH_EXECUTE || !mo.hasMain) {
    return {
      runnable: false,
      code: "NOT_RUNNABLE_MACHO64",
      reason: "Target Mach-O must be a runnable MH_EXECUTE binary with LC_MAIN",
    };
  }
  const textSeg = mo.segments.find(
    (seg) => seg.segname === "__TEXT" && (seg.initprot & VM_PROT_EXECUTE) !== 0 && seg.filesize > 0
  );
  const entryOff = Number(mo.mainEntryOff);
  if (
    !textSeg ||
    !Number.isSafeInteger(entryOff) ||
    entryOff < 0 ||
    entryOff < textSeg.fileoff ||
    entryOff >= textSeg.fileoff + textSeg.filesize
  ) {
    return {
      runnable: false,
      code: "NOT_RUNNABLE_MACHO64",
      reason: "Target Mach-O LC_MAIN entryoff does not lie inside a file-backed executable __TEXT segment",
    };
  }
  if (!allowRelativeDylibs) {
    const relDylib = mo.dylibs
      .map((b) => b.toString("utf8"))
      .find((d) => d.startsWith("@executable_path/") || d.startsWith("@loader_path/"));
    if (relDylib) {
      return {
        runnable: false,
        code: "RELATIVE_DYLIB_UNSUPPORTED",
        reason: `Target Mach-O references sibling relative dylib '${relDylib}' which cannot resolve from an isolated staging directory`,
      };
    }
  }
  if (checkHostArch) {
    const expected = process.arch === "x64" ? CPU_TYPE_X86_64 : CPU_TYPE_ARM64;
    if (mo.cputype !== expected) {
      return {
        runnable: false,
        code: "ARCH_MISMATCH_MACHO64",
        reason: `Target Mach-O cputype (0x${mo.cputype.toString(16)}) does not match host '${process.arch}'`,
      };
    }
  }
  return { runnable: true, mo };
}

function createMacosNativeModule(shared) {
  function signMacosBinary(filePath, { allowJit = false } = {}, tmpDir) {
    const args = ["--force", "--sign", "-", "--options", "runtime"];
    if (allowJit && tmpDir) {
      const entPath = path.join(tmpDir, "vs_entitlements.plist");
      fs.writeFileSync(
        entPath,
        [
          '<?xml version="1.0" encoding="UTF-8"?>',
          '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
          '<plist version="1.0"><dict>',
          "  <key>com.apple.security.cs.allow-jit</key><true/>",
          "</dict></plist>",
          "",
        ].join("\n"),
        { mode: 0o600 }
      );
      args.push("--entitlements", entPath);
    }
    args.push(filePath);
    execFileSync("codesign", args, { stdio: "pipe" });
  }

  function makeRestrictLinkerArgs(macCc, tmpDir) {
    if (!macCc.antiPreload) return [];
    const restrictPath = path.join(tmpDir, "vs_restrict.bin");
    fs.writeFileSync(restrictPath, Buffer.alloc(0), { mode: 0o600 });
    return ["-Xlinker", "-sectcreate", "-Xlinker", "__RESTRICT", "-Xlinker", "__restrict", "-Xlinker", restrictPath];
  }

  function buildProtectedMachO({
    authority,
    outDir,
    binaryName = "vs_protected_macho",
    assetId,
    plainPayload,
    hardening: hardeningInput,
    kernelSource,
    kernelCodeBytes,
  }) {
    if (process.platform !== "darwin") {
      throw vsError("MACOS_ONLY", "buildProtectedMachO requires macOS (clang + codesign)");
    }
    shared.validateSafeBinaryName(binaryName);
    shared.validateAssetId(assetId);
    const plain = Buffer.isBuffer(plainPayload) ? plainPayload : Buffer.from(plainPayload);
    if (plain.length === 0 || plain.length > 4096) {
      throw vsError("PAYLOAD_BOUNDS", "Native embedded payload must be 1..4096 bytes");
    }

    const hardening = shared.resolveNativeHardening(hardeningInput);
    fs.mkdirSync(outDir, { recursive: true });
    const outPath = path.join(outDir, binaryName);
    const macCc = getMacosCompilerConfig({
      stripMetadata: hardening.stripMetadata,
      stripUnwindTables: hardening.stripUnwindTables,
      antiPreload: hardening.antiPreload,
    });
    const ffi = ensureVibeslayerFfi({
      targetPlatform: "darwin",
      cargoTarget: macCc.arch === "x86_64" ? "x86_64-apple-darwin" : "aarch64-apple-darwin",
      noUnwind: hardening.stripUnwindTables,
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-mac-build-"));
    try {
      fs.chmodSync(tmpDir, 0o700);
      const buildCfg = shared.generateBuildConfigHeader(hardening);
      fs.writeFileSync(path.join(tmpDir, "vs_build_cfg.h"), buildCfg.headerText, { mode: 0o600 });

      const kernel = hardening.encryptText
        ? kernelCodeBytes
          ? { codeBytes: Buffer.from(kernelCodeBytes), entryOffset: 0 }
          : compilePicKernelMac(kernelSource || fs.readFileSync(DEFAULT_KERNEL_C, "utf8"), macCc, tmpDir)
        : { codeBytes: Buffer.alloc(0), entryOffset: 0 };

      if (hardening.encryptText && (kernel.codeBytes.length === 0 || kernel.codeBytes.length > 4096)) {
        throw vsError("KERNEL_BOUNDS", "Protected kernel code must be 1..4096 bytes");
      }

      const stagedPath = path.join(tmpDir, "vs_staged_macho");
      execFileSync(macCc.cc, [
        ...macCc.cflags,
        `-I${tmpDir}`,
        `-I${NATIVE_SRC_DIR}`,
        `-I${ffi.includeDir}`,
        MAC_TEMPLATE_C,
        ffi.staticLib,
        ...macCc.ldflags,
        ...makeRestrictLinkerArgs(macCc, tmpDir),
        ...macCc.sysLibs,
        "-o",
        stagedPath,
      ]);

      /* Resolve dead `vs_text_integrity_anchor` delta in __TEXT,__text BEFORE stripping symbols. */
      const preStripBuf = fs.readFileSync(stagedPath);
      const preStripMo = parseMachO64(preStripBuf);
      const anchorDelta = findMachOTextSymbolDelta(preStripMo, preStripBuf, [
        "_vs_text_integrity_anchor",
        "vs_text_integrity_anchor",
      ]);

      execFileSync("strip", [stagedPath]);

      const buf = fs.readFileSync(stagedPath);
      const mo = parseMachO64(buf);

      let blobFileOffset = -1;
      let matchCount = 0;
      let patchableTextFileOffset = -1;
      let patchableRodataFileOffset = -1;

      for (const s of mo.sections) {
        if (s.parentSegname !== "__TEXT" || s.size === 0 || s.offset + s.size > buf.length) continue;
        if (s.sectname === "__text" && patchableTextFileOffset < 0 && anchorDelta >= 0 && anchorDelta < s.size) {
          const safeDelta = anchorDelta + 4 < s.size ? anchorDelta + 4 : anchorDelta;
          patchableTextFileOffset = s.offset + safeDelta;
        }
        if (s.sectname === "__const") {
          const slice = buf.subarray(s.offset, s.offset + s.size);
          let searchFrom = 0;
          while (searchFrom + shared.VS_BLOB_SIZE <= slice.length) {
            const hit = slice.indexOf(buildCfg.blobMagic, searchFrom);
            if (hit < 0 || hit + shared.VS_BLOB_SIZE > slice.length) break;
            if (slice.subarray(hit + 160, hit + 176).equals(buildCfg.blobPlaceholderSentinel)) {
              blobFileOffset = s.offset + hit;
              matchCount++;
            }
            searchFrom = hit + 1;
          }
          const aIdx = slice.indexOf(buildCfg.rodataAnchor);
          if (aIdx >= 0 && patchableRodataFileOffset < 0) {
            patchableRodataFileOffset = s.offset + aIdx;
          }
        }
      }
      if (matchCount !== 1 || blobFileOffset < 0) {
        throw vsError("MISSING_MACHO_BLOB", `Expected unique ${shared.VS_BLOB_SIZE}-byte VS_SEALED_BLOB in __TEXT,__const (found ${matchCount})`);
      }

      const hashes = hashMachO64Sections(buf, {
        excludeFileOff: blobFileOffset,
        excludeLen: shared.VS_BLOB_SIZE,
        computeRo: hardening.bindRodata,
      });
      const guardDigestHex = shared.computeExpectedGuardDigestHex(hardening, buildCfg.tokens);

      const leaseRootKey = authority.deriveAssetKey("native", assetId, hashes.rxSha256Hex);
      const payloadInfoStr = `VS_NATIVE_ELF_V2|${assetId}|${hashes.rxSha256Hex}|${hashes.roSha256Hex}|${guardDigestHex}`;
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
        payloadSealed = shared.aeadSealChaCha20Poly1305(payloadKey, Buffer.from(payloadInfoStr, "utf8"), plain);
        codeSealed = hardening.encryptText
          ? shared.aeadSealChaCha20Poly1305(codeKey, Buffer.from(codeInfoStr, "utf8"), kernel.codeBytes)
          : { nonce: crypto.randomBytes(12), ciphertext: Buffer.alloc(0), tag: crypto.randomBytes(16) };
      } finally {
        payloadKey.fill(0);
        codeKey.fill(0);
        leaseRootKey.fill(0);
      }

      const blobBuf = crypto.randomBytes(shared.VS_BLOB_SIZE);
      buildCfg.blobMagic.copy(blobBuf, 0);
      blobBuf.writeUInt32LE(((hardening.policyFlags ^ buildCfg.metaMask32) >>> 0), 8);
      blobBuf.writeUInt32LE(((payloadSealed.ciphertext.length ^ buildCfg.metaMask32) >>> 0), 12);
      blobBuf.writeUInt32LE(((codeSealed.ciphertext.length ^ buildCfg.metaMask32) >>> 0), 16);
      blobBuf.writeUInt32LE(((kernel.entryOffset ^ buildCfg.metaMask32) >>> 0), 20);
      payloadSealed.nonce.copy(blobBuf, 24);
      payloadSealed.tag.copy(blobBuf, 36);
      codeSealed.nonce.copy(blobBuf, 52);
      codeSealed.tag.copy(blobBuf, 64);

      const encAssetId = shared.encodeObfBytesEx(
        assetSalt,
        buildCfg.assetKey,
        buildCfg.assetMul,
        buildCfg.assetAdd,
        hardening.obfuscateStrings
      );
      encAssetId.copy(blobBuf, 80);
      blobBuf.writeUInt8((assetSalt.length ^ buildCfg.metaMask8) & 0xff, 144);
      blobBuf.fill(0, 145, 160);
      payloadSealed.ciphertext.copy(blobBuf, 160);
      codeSealed.ciphertext.copy(blobBuf, 4256);

      blobBuf.copy(buf, blobFileOffset);

      /* Write patched Mach-O and re-sign (`codesign` updates only `__LINKEDIT`, leaving `__TEXT` bit-identical!). */
      const tmpOut = `${outPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      try {
        fs.writeFileSync(tmpOut, buf, { flag: "wx", mode: 0o755 });
        signMacosBinary(tmpOut, { allowJit: hardening.encryptText }, tmpDir);

        const signedBuf = fs.readFileSync(tmpOut);
        const postHashes = hashMachO64Sections(signedBuf, {
          excludeFileOff: blobFileOffset,
          excludeLen: shared.VS_BLOB_SIZE,
          computeRo: hardening.bindRodata,
        });
        if (postHashes.rxSha256Hex !== hashes.rxSha256Hex || postHashes.roSha256Hex !== hashes.roSha256Hex) {
          throw vsError("RX_MUTATED", "Unexpected Mach-O __TEXT mutation after codesign");
        }
        fs.renameSync(tmpOut, outPath);
        return {
          format: "macho64",
          elfPath: outPath,
          binaryPath: outPath,
          bytes: signedBuf.length,
          textSectionSha256Hex: hashes.rxSha256Hex,
          rodataSha256Hex: hashes.roSha256Hex,
          guardDigestHex,
          patchableTextFileOffset,
          patchableRodataFileOffset,
          blobFileOffset,
          encryptedCodeBytes: kernel.codeBytes.length,
          hardening,
        };
      } catch (err) {
        try {
          fs.unlinkSync(tmpOut);
        } catch {
          // ignore
        }
        throw err;
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  function protectMachOBinary({
    authority,
    inputPath,
    inputElfPath,
    inputBytes,
    inputElfBytes,
    outPath,
    outDir,
    binaryName,
    assetId,
    hardening: hardeningInput,
  }) {
    if (process.platform !== "darwin") {
      throw vsError("MACOS_ONLY", "protectMachOBinary requires macOS (clang + codesign)");
    }
    shared.validateAssetId(assetId);
    const srcPath = inputPath || inputElfPath;
    const srcBytes = inputBytes !== undefined ? inputBytes : inputElfBytes;
    let targetBuf;
    if (srcBytes !== undefined && srcBytes !== null) {
      const byteLen = srcBytes.byteLength ?? srcBytes.length;
      if (typeof byteLen !== "number" || byteLen < 64 || byteLen > shared.MAX_PROTECTED_ELF_BYTES) {
        throw vsError("TARGET_MACHO_BOUNDS", `Target Mach-O size must be 64..${shared.MAX_PROTECTED_ELF_BYTES} bytes`);
      }
      targetBuf = Buffer.isBuffer(srcBytes) ? Buffer.from(srcBytes) : Buffer.from(srcBytes);
    } else if (typeof srcPath === "string" && srcPath.length > 0) {
      targetBuf = shared.readFileBounded(srcPath, shared.MAX_PROTECTED_ELF_BYTES, 64);
    } else {
      throw vsError("MISSING_TARGET_MACHO", "Provide inputPath or inputBytes");
    }

    const targetCheck = inspectRunnableMachO64(targetBuf);
    if (!targetCheck.runnable) {
      throw vsError(targetCheck.code, targetCheck.reason);
    }

    let finalPath;
    if (typeof outPath === "string" && outPath.length > 0) {
      finalPath = path.resolve(outPath);
      fs.mkdirSync(path.dirname(finalPath), { recursive: true });
    } else if (typeof outDir === "string" && outDir.length > 0) {
      const safeName = binaryName || (srcPath ? `${path.basename(srcPath)}.sealed` : "vs_sealed_macho");
      shared.validateSafeBinaryName(safeName);
      fs.mkdirSync(outDir, { recursive: true });
      finalPath = path.join(outDir, safeName);
    } else {
      throw vsError("MISSING_OUTPUT_PATH", "Provide outPath or outDir");
    }

    if (typeof srcPath === "string" && srcPath.length > 0) {
      let sameFile = false;
      try {
        const stIn = fs.statSync(srcPath);
        const stOut = fs.statSync(finalPath);
        if (stIn.dev === stOut.dev && stIn.ino === stOut.ino && stIn.ino !== 0) {
          sameFile = true;
        }
      } catch {
        // Destination does not exist yet; compare canonical paths without blind case-folding.
      }
      if (!sameFile) {
        let realIn = path.resolve(srcPath);
        try {
          realIn = fs.realpathSync(realIn);
        } catch {
          // keep
        }
        let realOut = path.resolve(finalPath);
        try {
          realOut = fs.realpathSync(realOut);
        } catch {
          try {
            realOut = path.join(fs.realpathSync(path.dirname(realOut)), path.basename(realOut));
          } catch {
            // keep
          }
        }
        sameFile = realIn === realOut;
      }
      if (sameFile) {
        throw vsError("SAME_INPUT_OUTPUT_PATH", "Refusing to overwrite input Mach-O in place; choose a distinct output path");
      }
    }

    const hardening = shared.resolveNativeHardening(hardeningInput);
    const macCc = getMacosCompilerConfig({
      stripMetadata: hardening.stripMetadata,
      stripUnwindTables: hardening.stripUnwindTables,
      antiPreload: hardening.antiPreload,
    });
    const ffi = ensureVibeslayerFfi({
      targetPlatform: "darwin",
      cargoTarget: macCc.arch === "x86_64" ? "x86_64-apple-darwin" : "aarch64-apple-darwin",
      noUnwind: hardening.stripUnwindTables,
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-mac-seal-"));
    try {
      fs.chmodSync(tmpDir, 0o700);
      const buildCfg = shared.generateBuildConfigHeader(hardening);
      fs.writeFileSync(path.join(tmpDir, "vs_build_cfg.h"), buildCfg.headerText, { mode: 0o600 });

      /* Create exact-size placeholder section for `__DATA,<macPayloadSecName>` so patching needs zero relocation. */
      const payloadSecLen = targetBuf.length + shared.VS_TRAILER_SIZE;
      const placeholderPath = path.join(tmpDir, "vs_payload.bin");
      fs.writeFileSync(placeholderPath, Buffer.alloc(payloadSecLen), { mode: 0o600 });

      const stubPath = path.join(tmpDir, "vs_loader_stub");
      execFileSync(macCc.cc, [
        ...macCc.cflags,
        `-I${tmpDir}`,
        `-I${NATIVE_SRC_DIR}`,
        `-I${ffi.includeDir}`,
        MAC_LOADER_TEMPLATE_C,
        ffi.staticLib,
        ...macCc.ldflags,
        ...makeRestrictLinkerArgs(macCc, tmpDir),
        "-Xlinker",
        "-sectcreate",
        "-Xlinker",
        "__DATA",
        "-Xlinker",
        buildCfg.macPayloadSecName,
        "-Xlinker",
        placeholderPath,
        ...macCc.sysLibs,
        "-o",
        stubPath,
      ]);

      /* Resolve dead `vs_text_integrity_anchor` delta in __TEXT,__text BEFORE stripping symbols. */
      const preStripStub = fs.readFileSync(stubPath);
      const preStripMo = parseMachO64(preStripStub);
      const anchorDelta = findMachOTextSymbolDelta(preStripMo, preStripStub, [
        "_vs_text_integrity_anchor",
        "vs_text_integrity_anchor",
      ]);

      execFileSync("strip", [stubPath]);

      const stubBuf = fs.readFileSync(stubPath);
      const hashes = hashMachO64Sections(stubBuf, {
        excludeFileOff: -1,
        excludeLen: 0,
        computeRo: hardening.bindRodata,
      });
      const payloadSec = hashes.mo.sections.find(
        (s) => s.parentSegname === "__DATA" && s.sectname === buildCfg.macPayloadSecName
      );
      if (!payloadSec || payloadSec.size !== payloadSecLen || payloadSec.offset + payloadSec.size > stubBuf.length) {
        throw vsError("MISSING_MACHO_PAYLOAD_SEC", "Failed to locate embedded Mach-O payload section");
      }

      let patchableTextFileOffset = -1;
      let patchableRodataFileOffset = -1;
      for (const s of hashes.mo.sections) {
        if (s.parentSegname !== "__TEXT" || s.size === 0 || s.offset + s.size > stubBuf.length) continue;
        if (s.sectname === "__text" && patchableTextFileOffset < 0 && anchorDelta >= 0 && anchorDelta < s.size) {
          const safeDelta = anchorDelta + 4 < s.size ? anchorDelta + 4 : anchorDelta;
          patchableTextFileOffset = s.offset + safeDelta;
        }
        if (s.sectname === "__const" && patchableRodataFileOffset < 0) {
          const idx = stubBuf.subarray(s.offset, s.offset + s.size).indexOf(buildCfg.rodataAnchor);
          if (idx >= 0) patchableRodataFileOffset = s.offset + idx;
        }
      }

      const guardDigestHex = shared.computeExpectedGuardDigestHex(hardening, buildCfg.tokens);
      const leaseRootKey = authority.deriveAssetKey("native", assetId, hashes.rxSha256Hex);
      const infoStr = `VS_ELF_LOADER_V2|${assetId}|${hashes.rxSha256Hex}|${hashes.roSha256Hex}|${guardDigestHex}`;
      const assetSalt = Buffer.from(assetId, "utf8");
      const binKey = Buffer.from(
        crypto.hkdfSync("sha256", leaseRootKey, assetSalt, Buffer.from(infoStr, "utf8"), 32)
      );
      let sealed;
      try {
        sealed = shared.aeadSealChaCha20Poly1305(binKey, Buffer.from(infoStr, "utf8"), targetBuf);
      } finally {
        binKey.fill(0);
        leaseRootKey.fill(0);
      }

      const trailer = crypto.randomBytes(shared.VS_TRAILER_SIZE);
      buildCfg.blobMagic.copy(trailer, 0);
      trailer.writeUInt32LE(((hardening.policyFlags ^ buildCfg.metaMask32) >>> 0), 8);
      trailer.writeUInt32LE(0, 12);
      trailer.writeBigUInt64LE(BigInt(sealed.ciphertext.length) ^ buildCfg.metaMask64, 16);
      sealed.nonce.copy(trailer, 24);
      sealed.tag.copy(trailer, 36);
      const encAssetId = shared.encodeObfBytesEx(
        assetSalt,
        buildCfg.assetKey,
        buildCfg.assetMul,
        buildCfg.assetAdd,
        hardening.obfuscateStrings
      );
      encAssetId.copy(trailer, 52);
      trailer.writeUInt8((assetSalt.length ^ buildCfg.metaMask8) & 0xff, 116);
      trailer.fill(0, 117, 120);

      sealed.ciphertext.copy(stubBuf, payloadSec.offset);
      trailer.copy(stubBuf, payloadSec.offset + sealed.ciphertext.length);

      const tmpOut = `${finalPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      try {
        fs.writeFileSync(tmpOut, stubBuf, { flag: "wx", mode: 0o755 });
        signMacosBinary(tmpOut, { allowJit: false }, tmpDir);
        const signedBuf = fs.readFileSync(tmpOut);
        const postHashes = hashMachO64Sections(signedBuf, {
          excludeFileOff: -1,
          excludeLen: 0,
          computeRo: hardening.bindRodata,
        });
        if (postHashes.rxSha256Hex !== hashes.rxSha256Hex || postHashes.roSha256Hex !== hashes.roSha256Hex) {
          throw vsError("RX_MUTATED", "Unexpected Mach-O __TEXT mutation after codesign");
        }
        fs.renameSync(tmpOut, finalPath);
        return {
          format: "macho64",
          elfPath: finalPath,
          binaryPath: finalPath,
          bytes: signedBuf.length,
          targetBytes: targetBuf.length,
          stubBytes: signedBuf.length - payloadSecLen,
          textSectionSha256Hex: hashes.rxSha256Hex,
          rodataSha256Hex: hashes.roSha256Hex,
          guardDigestHex,
          patchableTextFileOffset,
          patchableRodataFileOffset,
          patchableCiphertextFileOffset: payloadSec.offset,
          payloadSectionFileOffset: payloadSec.offset,
          hardening,
        };
      } catch (err) {
        try {
          fs.unlinkSync(tmpOut);
        } catch {
          // ignore
        }
        throw err;
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  function auditProtectedMachO(machoPathOrBuf) {
    const buf = Buffer.isBuffer(machoPathOrBuf)
      ? machoPathOrBuf
      : shared.readFileBounded(machoPathOrBuf, shared.MAX_AUDIT_ELF_BYTES, 64);
    if (!Buffer.isBuffer(buf) || buf.length < 64 || buf.length > shared.MAX_AUDIT_ELF_BYTES) {
      throw vsError("AUDIT_MACHO_BOUNDS", `Mach-O size must be 64..${shared.MAX_AUDIT_ELF_BYTES} bytes`);
    }
    const mo = parseMachO64(buf);

    const isPie = (mo.flags & MH_PIE) !== 0;
    const hasNxStack = (mo.flags & MH_ALLOW_STACK_EXECUTION) === 0;
    const hasNoHeapExec = (mo.flags & MH_NO_HEAP_EXECUTION) !== 0;
    let hasRwxSegment = false;
    let hasRestrictSegment = false;
    let hasUnwindTables = false;

    for (const seg of mo.segments) {
      if ((seg.initprot & VM_PROT_WRITE) !== 0 && (seg.initprot & VM_PROT_EXECUTE) !== 0) {
        hasRwxSegment = true;
      }
    }
    for (const sec of mo.sections) {
      /* dyld requires BOTH __RESTRICT segment and __restrict section. */
      if (sec.parentSegname === "__RESTRICT" && sec.sectname === "__restrict") {
        hasRestrictSegment = true;
      }
      if ((sec.sectname === "__eh_frame" || sec.sectname === "__unwind_info") && sec.size > 0) {
        hasUnwindTables = true;
      }
    }

    let hasLocalSymbols = false;
    if (mo.symtab && mo.symtab.nsyms > 0) {
      const { symoff, nsyms, stroff, strsize } = mo.symtab;
      if (symoff + nsyms * 16 <= buf.length && stroff + strsize <= buf.length) {
        for (let i = 0; i < nsyms; i++) {
          const o = symoff + i * 16;
          const nStrx = buf.readUInt32LE(o);
          const nType = buf.readUInt8(o + 4);
          const isStab = (nType & 0xe0) !== 0;
          const isLocal = (nType & 0x01) === 0;
          if (!isStab && !isLocal) continue;
          if (nStrx >= strsize) {
            hasLocalSymbols = true;
            break;
          }
          /* Bounded O(1) prefix read: all Apple synthetic stripped markers are <= 10 bytes. */
          const start = stroff + nStrx;
          const lim = Math.min(stroff + strsize, start + 16);
          let e = start;
          while (e < lim && buf[e] !== 0) e++;
          const terminated = e < stroff + strsize && buf[e] === 0;
          const prefix = buf.subarray(start, e).toString("ascii");
          /* Ignore Apple `strip`/`ld-prime` synthetic placeholder markers (radr://5614542, <redacted>, empty). */
          if (
            (terminated && prefix.length === 0) ||
            (terminated && prefix === "<redacted>") ||
            prefix.startsWith("radr://") ||
            nType === 0x3c
          ) {
            continue;
          }
          hasLocalSymbols = true;
          break;
        }
      } else if (mo.dysymtab) {
        hasLocalSymbols = mo.dysymtab.nlocalsym > 0;
      }
    } else if (mo.dysymtab) {
      hasLocalSymbols = mo.dysymtab.nlocalsym > 0;
    }

    const buildPathNeedles = [
      "/.cargo/registry",
      "/.rustup/toolchains",
      "index.crates.io-",
      "crates/vs-",
      "rustlib/src/",
    ];
    const leakedBuildPaths = buildPathNeedles.filter((m) => buf.includes(Buffer.from(m, "utf8")));
    const leakedProtocolStrings = [
      "VSBLB001",
      "VSBLB002",
      "VS_NATIVE_ELF_V1",
      "VS_NATIVE_ELF_V2",
      "VS_NATIVE_CODE_V2",
      "VS_ELF_LOADER_V2",
      "DYLD_INSERT_LIBRARIES",
      "MallocStackLogging",
      "_vs_chacha20_poly1305_open_in_place",
    ].filter((m) => buf.includes(Buffer.from(m, "utf8")));

    let score = 0;
    if (isPie) score += 20;
    if (hasNxStack && !hasRwxSegment) score += 20;
    if (mo.hasCodeSignature) score += 15;
    if (hasRestrictSegment) score += 15;
    if (leakedBuildPaths.length === 0) score += 15;
    if (leakedProtocolStrings.length === 0) score += 10;
    if (hasNoHeapExec || !hasLocalSymbols) score += 5;

    return {
      format: "macho64",
      isMachO64: true,
      bytes: buf.length,
      sectionCount: mo.sections.length,
      isPie,
      hasNxStack,
      hasNoHeapExec,
      hasRwxSegment,
      hasRestrictSegment,
      hasCodeSignature: mo.hasCodeSignature,
      hasLocalSymbols,
      hasUnwindTables,
      leakedBuildPaths,
      leakedProtocolStrings,
      entropyBitsPerByte: shared.computeBufferEntropy(buf),
      hardeningScore: score,
    };
  }

  return {
    parseMachO64,
    inspectRunnableMachO64,
    buildProtectedMachO,
    protectMachOBinary,
    auditProtectedMachO,
  };
}

module.exports = {
  isFatMachOBuffer,
  parseMachO64,
  inspectRunnableMachO64,
  createMacosNativeModule,
};

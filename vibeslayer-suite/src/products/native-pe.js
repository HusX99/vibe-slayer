"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const { vsError } = require("../core/authority.js");
const {
  ensureVibeslayerFfi,
  getWindowsCompilerConfig,
  stripPeMetadata,
} = require("../../scripts/build-native.js");

const NATIVE_SRC_DIR = path.resolve(__dirname, "../../native_src");
const WIN_TEMPLATE_C = path.join(NATIVE_SRC_DIR, "vs_win_native_template.c");
const WIN_LOADER_TEMPLATE_C = path.join(NATIVE_SRC_DIR, "vs_win_loader_template.c");
const DEFAULT_KERNEL_C = path.join(NATIVE_SRC_DIR, "vs_protected_kernel.c");

const PE_MACHINE_AMD64 = 0x8664;
const PE_MACHINE_ARM64 = 0xaa64;
const PE_OPT_MAGIC_64 = 0x020b;

const IMAGE_SCN_MEM_DISCARDABLE = 0x02000000;
const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
const IMAGE_SCN_MEM_READ = 0x40000000;
const IMAGE_SCN_MEM_WRITE = 0x80000000;

const IMAGE_DLLCHAR_HIGH_ENTROPY_VA = 0x0020;
const IMAGE_DLLCHAR_DYNAMIC_BASE = 0x0040;
const IMAGE_DLLCHAR_NX_COMPAT = 0x0100;
const IMAGE_DLLCHAR_NO_SEH = 0x0400;
const IMAGE_DLLCHAR_GUARD_CF = 0x4000;
const IMAGE_FILE_DLL = 0x2000;

const IMAGE_REL_BASED_HIGHLOW = 3;
const IMAGE_REL_BASED_DIR64 = 10;

function parsePe64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 128 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    throw vsError("NOT_PE64", "Invalid DOS MZ magic");
  }
  const lfanew = buf.readUInt32LE(60);
  if (lfanew < 64 || lfanew + 24 > buf.length) {
    throw vsError("MALFORMED_PE64", "PE header offset exceeds file bounds");
  }
  if (buf[lfanew] !== 0x50 || buf[lfanew + 1] !== 0x45 || buf[lfanew + 2] !== 0 || buf[lfanew + 3] !== 0) {
    throw vsError("NOT_PE64", "Invalid PE\\0\\0 signature");
  }
  const machine = buf.readUInt16LE(lfanew + 4);
  const numberOfSections = buf.readUInt16LE(lfanew + 6);
  const timeDateStamp = buf.readUInt32LE(lfanew + 8);
  const pointerToSymbolTable = buf.readUInt32LE(lfanew + 12);
  const numberOfSymbols = buf.readUInt32LE(lfanew + 16);
  const sizeOfOptionalHeader = buf.readUInt16LE(lfanew + 20);
  const characteristics = buf.readUInt16LE(lfanew + 22);

  const optOff = lfanew + 24;
  if (sizeOfOptionalHeader < 112 || optOff + sizeOfOptionalHeader > buf.length) {
    throw vsError("MALFORMED_PE64", "PE optional header exceeds file bounds");
  }
  const optMagic = buf.readUInt16LE(optOff);
  if (optMagic !== PE_OPT_MAGIC_64) {
    throw vsError("NOT_PE64", `Expected PE32+ (0x020B), got 0x${optMagic.toString(16)}`);
  }

  const addressOfEntryPoint = buf.readUInt32LE(optOff + 16);
  const imageBase = buf.readBigUInt64LE(optOff + 24);
  const sizeOfImage = buf.readUInt32LE(optOff + 56);
  const sizeOfHeaders = buf.readUInt32LE(optOff + 60);
  const subsystem = buf.readUInt16LE(optOff + 68);
  const dllCharacteristics = buf.readUInt16LE(optOff + 70);
  const numberOfRvaAndSizes = Math.min(buf.readUInt32LE(optOff + 108), 16);

  const dataDirs = [];
  for (let i = 0; i < numberOfRvaAndSizes; i++) {
    const dOff = optOff + 112 + i * 8;
    if (dOff + 8 > optOff + sizeOfOptionalHeader) break;
    dataDirs.push({
      rva: buf.readUInt32LE(dOff),
      size: buf.readUInt32LE(dOff + 4),
    });
  }

  const secOff = optOff + sizeOfOptionalHeader;
  if (numberOfSections === 0 || numberOfSections > 128 || secOff + numberOfSections * 40 > buf.length) {
    throw vsError("MALFORMED_PE64", "PE section table exceeds file bounds");
  }

  const sections = [];
  for (let i = 0; i < numberOfSections; i++) {
    const o = secOff + i * 40;
    const rawName = Buffer.from(buf.subarray(o, o + 8));
    let nameEnd = 8;
    for (let k = 0; k < 8; k++) {
      if (buf[o + k] === 0) {
        nameEnd = k;
        break;
      }
    }
    const name = buf.subarray(o, o + nameEnd).toString("ascii");
    const virtualSize = buf.readUInt32LE(o + 8);
    const virtualAddress = buf.readUInt32LE(o + 12);
    const sizeOfRawData = buf.readUInt32LE(o + 16);
    const pointerToRawData = buf.readUInt32LE(o + 20);
    const secChars = buf.readUInt32LE(o + 36);
    sections.push({
      index: i,
      name,
      rawName,
      virtualSize,
      virtualAddress,
      sizeOfRawData,
      pointerToRawData,
      characteristics: secChars,
    });
  }

  return {
    lfanew,
    machine,
    numberOfSections,
    timeDateStamp,
    pointerToSymbolTable,
    numberOfSymbols,
    characteristics,
    addressOfEntryPoint,
    imageBase,
    sizeOfImage,
    sizeOfHeaders,
    subsystem,
    dllCharacteristics,
    dataDirs,
    sections,
  };
}

function peRvaToFileOffset(pe, rva, bufLen) {
  for (const s of pe.sections) {
    const rawLen = s.sizeOfRawData;
    if (rawLen === 0 || s.pointerToRawData + rawLen > bufLen) continue;
    if (rva >= s.virtualAddress && rva < s.virtualAddress + rawLen) {
      return s.pointerToRawData + (rva - s.virtualAddress);
    }
  }
  return -1;
}

function collectPeExcludedRvas(pe, buf, excludeRva = -1, excludeLen = 0) {
  const spans = [];
  const add = (start, end) => {
    if (end > start && start >= 0 && end <= pe.sizeOfImage) {
      spans.push({ start, end });
    }
  };

  if (excludeRva >= 0 && excludeLen > 0) {
    add(excludeRva, excludeRva + excludeLen);
  }

  /* Match vs_win_measure_pe_segments: exclude IAT (12) and DELAY_IMPORT (13). */
  for (const idx of [12, 13]) {
    const dir = pe.dataDirs[idx];
    if (dir && dir.rva > 0 && dir.size > 0) {
      add(dir.rva, dir.rva + dir.size);
    }
  }

  /* Walk DataDirectory[1] (IMPORT) to exclude each FirstThunk IAT array (descriptors & DLL names stay hashed!). */
  const impDir = pe.dataDirs[1];
  if (impDir && impDir.rva > 0 && impDir.size >= 20) {
    const impOff = peRvaToFileOffset(pe, impDir.rva, buf.length);
    if (impOff >= 0 && impOff + impDir.size <= buf.length) {
      for (let off = 0; off + 20 <= impDir.size; off += 20) {
        const origFt = buf.readUInt32LE(impOff + off);
        const nameRva = buf.readUInt32LE(impOff + off + 12);
        const ftRva = buf.readUInt32LE(impOff + off + 16);
        if (origFt === 0 && nameRva === 0 && ftRva === 0) break;
        if (ftRva === 0 || ftRva >= pe.sizeOfImage) continue;
        const walkRva = origFt > 0 && origFt < pe.sizeOfImage ? origFt : ftRva;
        const walkOff = peRvaToFileOffset(pe, walkRva, buf.length);
        if (walkOff < 0) continue;
        let count = 0;
        while (count < 4096 && walkRva + count * 8 + 8 <= pe.sizeOfImage && walkOff + count * 8 + 8 <= buf.length) {
          if (buf.readBigUInt64LE(walkOff + count * 8) === 0n) break;
          count++;
        }
        const iatBytes = (count + 1) * 8;
        if (iatBytes <= pe.sizeOfImage - ftRva) {
          add(ftRva, ftRva + iatBytes);
        }
      }
    }
  }

  /* Exclude loader-populated CFG/XFG/SecurityCookie target slots from DataDirectory[10] (LOAD_CONFIG). */
  const lcDir = pe.dataDirs[10];
  if (lcDir && lcDir.rva > 0 && lcDir.size >= 4) {
    const lcOff = peRvaToFileOffset(pe, lcDir.rva, buf.length);
    if (lcOff >= 0 && lcOff + 4 <= buf.length) {
      const lcStructSz = buf.readUInt32LE(lcOff);
      if (lcStructSz >= 4 && lcStructSz <= pe.sizeOfImage - lcDir.rva && lcOff + lcStructSz <= buf.length) {
        /* Exact lockstep with vs_win_guards.h IMAGE_LOAD_CONFIG_DIRECTORY64 loader-patched pointer slots. */
        for (const fo of [0x58, 0x70, 0x78, 0xd8, 0xe8, 0x118, 0x120, 0x128, 0x130, 0x138]) {
          if (fo + 8 <= lcStructSz) {
            const va = buf.readBigUInt64LE(lcOff + fo);
            if (va > pe.imageBase) {
              const rva64 = va - pe.imageBase;
              if (rva64 + 8n <= BigInt(pe.sizeOfImage)) {
                const slotRva = Number(rva64);
                add(slotRva, slotRva + 8);
              }
            }
          }
        }
      }
    }
  }

  /* Exclude every ASLR base relocation slot from DataDirectory[5] (.reloc). */
  const relDir = pe.dataDirs[5];
  if (relDir && relDir.rva > 0 && relDir.size >= 8) {
    const relOff = peRvaToFileOffset(pe, relDir.rva, buf.length);
    if (relOff >= 0 && relOff + relDir.size <= buf.length) {
      let pos = 0;
      while (pos + 8 <= relDir.size) {
        const pageRva = buf.readUInt32LE(relOff + pos);
        const blkSz = buf.readUInt32LE(relOff + pos + 4);
        if (blkSz < 8 || blkSz > relDir.size - pos) break;
        const entries = Math.floor((blkSz - 8) / 2);
        for (let e = 0; e < entries; e++) {
          const raw = buf.readUInt16LE(relOff + pos + 8 + e * 2);
          const rtype = raw >>> 12;
          const roff = raw & 0x0fff;
          const width = rtype === IMAGE_REL_BASED_DIR64 ? 8 : rtype === IMAGE_REL_BASED_HIGHLOW ? 4 : 0;
          if (width > 0) {
            add(pageRva + roff, pageRva + roff + width);
          }
        }
        pos += blkSz;
      }
    }
  }

  if (spans.length <= 1) return spans;
  spans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  const merged = [spans[0]];
  for (let i = 1; i < spans.length; i++) {
    const last = merged[merged.length - 1];
    if (spans[i].start <= last.end) {
      if (spans[i].end > last.end) last.end = spans[i].end;
    } else {
      merged.push(spans[i]);
    }
  }
  return merged;
}

function serializePeHeaderMeta(pe) {
  const hdrMeta = Buffer.alloc(24 + 128 + pe.numberOfSections * 24);
  hdrMeta.writeUInt16LE(pe.machine, 0);
  hdrMeta.writeUInt16LE(pe.numberOfSections, 2);
  hdrMeta.writeUInt16LE(pe.characteristics, 4);
  hdrMeta.writeUInt16LE(pe.subsystem, 6);
  hdrMeta.writeUInt16LE(pe.dllCharacteristics, 8);
  hdrMeta.writeUInt16LE(0, 10);
  hdrMeta.writeUInt32LE(pe.addressOfEntryPoint, 12);
  hdrMeta.writeUInt32LE(pe.sizeOfImage, 16);
  hdrMeta.writeUInt32LE(pe.sizeOfHeaders, 20);
  const dirCap = Math.min(pe.dataDirs.length, 16);
  for (let d = 0; d < dirCap; d++) {
    hdrMeta.writeUInt32LE(pe.dataDirs[d].rva, 24 + d * 8);
    hdrMeta.writeUInt32LE(pe.dataDirs[d].size, 24 + d * 8 + 4);
  }
  for (let i = 0; i < pe.sections.length; i++) {
    const s = pe.sections[i];
    const base = 152 + i * 24;
    s.rawName.copy(hdrMeta, base, 0, 8);
    hdrMeta.writeUInt32LE(s.virtualSize, base + 8);
    hdrMeta.writeUInt32LE(s.virtualAddress, base + 12);
    hdrMeta.writeUInt32LE(s.sizeOfRawData, base + 16);
    hdrMeta.writeUInt32LE(s.characteristics, base + 20);
  }
  return hdrMeta;
}

function hashPe64Sections(peBuf, { excludeRva = -1, excludeLen = 0, computeRo = true } = {}) {
  const pe = parsePe64(peBuf);
  for (const s of pe.sections) {
    const ch = s.characteristics;
    if ((ch & IMAGE_SCN_MEM_EXECUTE) !== 0 && ((ch & IMAGE_SCN_MEM_WRITE) !== 0 || (ch & IMAGE_SCN_MEM_DISCARDABLE) !== 0)) {
      throw vsError("UNSAFE_PE_SECTION", `PE64 executable section '${s.name}' has forbidden WRITE or DISCARDABLE flags`);
    }
  }

  const excl = collectPeExcludedRvas(pe, peBuf, excludeRva, excludeLen);

  const rxHash = crypto.createHash("sha256");
  const roHash = crypto.createHash("sha256");
  let rxCount = 0;
  let roCount = 0;

  /* Hash canonical immutable PE header metadata + raw .reloc table first (matches vs_win_measure_pe_segments). */
  rxHash.update(serializePeHeaderMeta(pe));
  const relDir = pe.dataDirs[5];
  if (relDir && relDir.rva > 0 && relDir.size > 0 && relDir.rva < pe.sizeOfImage && relDir.size <= pe.sizeOfImage - relDir.rva) {
    const relOff = peRvaToFileOffset(pe, relDir.rva, peBuf.length);
    if (relOff >= 0 && relOff + relDir.size <= peBuf.length) {
      rxHash.update(peBuf.subarray(relOff, relOff + relDir.size));
    }
  }

  const updateExcluding = (hasher, sec, secLen) => {
    let cur = sec.virtualAddress;
    const limit = sec.virtualAddress + secLen;
    let slices = 0;
    for (const ex of excl) {
      if (ex.end <= cur) continue;
      if (ex.start >= limit) break;
      if (ex.start > cur) {
        const fStart = sec.pointerToRawData + (cur - sec.virtualAddress);
        const fLen = ex.start - cur;
        hasher.update(peBuf.subarray(fStart, fStart + fLen));
        slices++;
      }
      if (ex.end > cur) cur = ex.end;
    }
    if (cur < limit) {
      const fStart = sec.pointerToRawData + (cur - sec.virtualAddress);
      const fLen = limit - cur;
      hasher.update(peBuf.subarray(fStart, fStart + fLen));
      slices++;
    }
    return slices;
  };

  for (const s of pe.sections) {
    const ch = s.characteristics;
    if ((ch & IMAGE_SCN_MEM_DISCARDABLE) !== 0) continue;
    const len = s.virtualSize > 0 && s.virtualSize < s.sizeOfRawData ? s.virtualSize : s.sizeOfRawData;
    if (
      len === 0 ||
      s.virtualAddress >= pe.sizeOfImage ||
      len > pe.sizeOfImage - s.virtualAddress ||
      s.pointerToRawData + len > peBuf.length
    ) {
      continue;
    }

    const isExec = (ch & IMAGE_SCN_MEM_EXECUTE) !== 0 && (ch & IMAGE_SCN_MEM_WRITE) === 0;
    const isRo =
      (ch & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) === IMAGE_SCN_MEM_READ;

    if (isExec) {
      rxCount += updateExcluding(rxHash, s, len);
    } else if (computeRo && isRo) {
      roCount += updateExcluding(roHash, s, len);
    }
  }

  if (rxCount === 0) {
    throw vsError("MALFORMED_PE64", "PE64 binary has zero hashable RX sections");
  }
  const rxSha256Hex = rxHash.digest("hex");
  const roSha256Hex = computeRo
    ? (() => {
        if (roCount === 0) throw vsError("MALFORMED_PE64", "PE64 binary has zero hashable RO sections");
        return roHash.digest("hex");
      })()
    : "0".repeat(64);
  return { rxSha256Hex, roSha256Hex, pe, excl };
}

function findPatchablePeOffsets(pe, peBuf, excl, rodataAnchor, textAnchorC1) {
  let patchableTextFileOffset = -1;
  let patchableRodataFileOffset = -1;
  const textAnchorBuf = typeof textAnchorC1 === "number" ? (() => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(textAnchorC1 >>> 0, 0);
    return b;
  })() : null;

  for (const s of pe.sections) {
    const ch = s.characteristics;
    if ((ch & IMAGE_SCN_MEM_DISCARDABLE) !== 0) continue;
    const len = s.virtualSize > 0 && s.virtualSize < s.sizeOfRawData ? s.virtualSize : s.sizeOfRawData;
    if (len === 0 || s.pointerToRawData + len > peBuf.length) continue;

    const isExec = (ch & IMAGE_SCN_MEM_EXECUTE) !== 0 && (ch & IMAGE_SCN_MEM_WRITE) === 0;
    const isRo =
      (ch & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) === IMAGE_SCN_MEM_READ;

    if (isExec && patchableTextFileOffset < 0 && textAnchorBuf) {
      /* Locate the dead `vs_text_integrity_anchor` immediate constant inside `.text` (never live CRT startup!). */
      const slice = peBuf.subarray(s.pointerToRawData, s.pointerToRawData + len);
      let from = 0;
      while (from + 4 <= slice.length) {
        const hit = slice.indexOf(textAnchorBuf, from);
        if (hit < 0) break;
        const rva = s.virtualAddress + hit;
        if (!excl.some((e) => rva < e.end && rva + 4 > e.start)) {
          patchableTextFileOffset = s.pointerToRawData + hit;
          break;
        }
        from = hit + 1;
      }
    }
    if (isRo && patchableRodataFileOffset < 0 && rodataAnchor) {
      const idx = peBuf.subarray(s.pointerToRawData, s.pointerToRawData + len).indexOf(rodataAnchor);
      if (idx >= 0) {
        patchableRodataFileOffset = s.pointerToRawData + idx;
      }
    }
  }
  return { patchableTextFileOffset, patchableRodataFileOffset };
}

/*
 * Compile a relocation-free PIC C kernel to COFF `.obj` and extract `.text` bytes + entry offset
 * strictly in JS, rejecting any external relocations (`KERNEL_NOT_PIC`) or extra code sections.
 */
function execCompiler(cmd, args) {
  const res = spawnSync(cmd, args, { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    const out = (res.stdout || "").trim();
    const se = (res.stderr || "").trim();
    const detail = [out, se].filter(Boolean).join("\n");
    const err = new Error(`Command failed (exit ${res.status}): ${cmd} ${args.join(" ")}${detail ? `\n${detail}` : ""}`);
    err.status = res.status;
    err.stdout = res.stdout;
    err.stderr = res.stderr;
    throw err;
  }
  if (res.stderr) process.stderr.write(res.stderr);
}

function compilePicKernelWin(kernelSource, winCcCfg, tmpDir) {
  const srcPath = path.join(tmpDir, "vs_kernel.c");
  const objPath = path.join(tmpDir, "vs_kernel.obj");
  fs.writeFileSync(srcPath, kernelSource, { mode: 0o600 });

  execCompiler(winCcCfg.cc, [...winCcCfg.kernelCflags, srcPath, "-o", objPath]);

  const obj = fs.readFileSync(objPath);
  if (obj.length < 20) throw vsError("MALFORMED_COFF", "COFF kernel object truncated");
  const numSections = obj.readUInt16LE(2);
  const symTabOff = obj.readUInt32LE(8);
  const numSymbols = obj.readUInt32LE(12);
  const optHdrSz = obj.readUInt16LE(16);
  const secBase = 20 + optHdrSz;
  if (secBase + numSections * 40 > obj.length) {
    throw vsError("MALFORMED_COFF", "COFF section headers out of bounds");
  }

  const textSecs = [];
  for (let i = 0; i < numSections; i++) {
    const o = secBase + i * 40;
    let end = 8;
    for (let k = 0; k < 8; k++) {
      if (obj[o + k] === 0) {
        end = k;
        break;
      }
    }
    const name = obj.subarray(o, o + end).toString("ascii");
    const size = obj.readUInt32LE(o + 16);
    const rawOff = obj.readUInt32LE(o + 20);
    const numRelocs = obj.readUInt16LE(o + 32);
    const ch = obj.readUInt32LE(o + 36);
    if (name === ".text" || name.startsWith(".text$")) {
      if (numRelocs > 0) {
        throw vsError("KERNEL_NOT_PIC", `Protected kernel COFF '${name}' has ${numRelocs} external relocation(s); kernel must be self-contained PIC`);
      }
      if (size > 0 && rawOff + size <= obj.length) {
        textSecs.push({ index1: i + 1, name, size, rawOff });
      }
    } else if (size > 0 && (name === ".rdata" || name.startsWith(".rdata$") || name === ".data" || name === ".bss")) {
      if ((ch & IMAGE_SCN_MEM_DISCARDABLE) === 0) {
        throw vsError("KERNEL_NOT_PIC", `Protected kernel COFF emitted non-empty section '${name}' (${size} B); kernel must reside solely in .text`);
      }
    }
  }
  if (textSecs.length === 0) {
    throw vsError("KERNEL_EMPTY", "Compiled Windows kernel produced no executable .text bytes");
  }
  if (textSecs.length > 1) {
    throw vsError("KERNEL_NOT_PIC", `Protected kernel COFF emitted ${textSecs.length} separate code sections; must compile into a single .text section`);
  }
  const textSec = textSecs[0];
  if (textSec.size > 4096) {
    throw vsError("KERNEL_TOO_LARGE", `Protected kernel .text (${textSec.size} B) exceeds 4096-byte slot`);
  }

  let entryOffset = 0;
  let foundEntry = false;
  if (symTabOff > 0 && numSymbols > 0 && symTabOff + numSymbols * 18 <= obj.length) {
    const strTabOff = symTabOff + numSymbols * 18;
    const strTabLen = strTabOff + 4 <= obj.length ? obj.readUInt32LE(strTabOff) : 0;
    for (let s = 0; s < numSymbols; s++) {
      const o = symTabOff + s * 18;
      const zeroCheck = obj.readUInt32LE(o);
      let symName = "";
      if (zeroCheck === 0) {
        const strOff = obj.readUInt32LE(o + 4);
        if (strOff >= 4 && strOff < strTabLen && strTabOff + strOff < obj.length) {
          let e = strTabOff + strOff;
          const limit = Math.min(obj.length, strTabOff + strTabLen);
          while (e < limit && obj[e] !== 0) e++;
          symName = obj.subarray(strTabOff + strOff, e).toString("ascii");
        }
      } else {
        let e = 8;
        for (let k = 0; k < 8; k++) {
          if (obj[o + k] === 0) {
            e = k;
            break;
          }
        }
        symName = obj.subarray(o, o + e).toString("ascii");
      }
      const value = obj.readUInt32LE(o + 8);
      const secNum = obj.readInt16LE(o + 12);
      const auxCount = obj[o + 17];
      if ((symName === "vs_protected_kernel" || symName === "_vs_protected_kernel") && secNum === textSec.index1) {
        entryOffset = value;
        foundEntry = true;
        break;
      }
      s += auxCount;
    }
  }
  if (!foundEntry || entryOffset >= textSec.size) {
    throw vsError("KERNEL_ENTRY_MISSING", "Protected kernel must define `int vs_protected_kernel(const uint8_t *, size_t)`");
  }

  let codeBytes = Buffer.from(obj.subarray(textSec.rawOff, textSec.rawOff + textSec.size));
  /* Ensure 16-byte CFG target alignment for SetProcessValidCallTargets under Windows /GUARD:CF. */
  const pad = (16 - (entryOffset % 16)) % 16;
  if (pad > 0) {
    if (codeBytes.length + pad > 4096) {
      throw vsError("KERNEL_TOO_LARGE", `Protected kernel padded .text (${codeBytes.length + pad} B) exceeds 4096-byte slot`);
    }
    codeBytes = Buffer.concat([Buffer.alloc(pad, 0x90), codeBytes]);
    entryOffset += pad;
  }
  return { codeBytes, entryOffset };
}

function inspectRunnablePe64(peBuf, opts = {}) {
  const checkHostArch = opts.checkHostArch !== false;
  const checkSize = opts.checkSize !== false;
  const maxBytes = opts.maxBytes !== undefined ? opts.maxBytes : 128 * 1024 * 1024;
  if (
    checkSize &&
    (!Number.isFinite(maxBytes) || maxBytes < 0 || !Buffer.isBuffer(peBuf) || peBuf.length < 128 || peBuf.length > maxBytes)
  ) {
    return {
      runnable: false,
      code: "TARGET_PE_BOUNDS",
      reason: `Target PE64 size must be 128..${maxBytes} bytes`,
    };
  }
  let pe;
  try {
    pe = parsePe64(peBuf);
  } catch (err) {
    return { runnable: false, code: err.code || "NOT_PE64", reason: err.message };
  }
  if ((pe.characteristics & 0x0002) === 0 || (pe.characteristics & IMAGE_FILE_DLL) !== 0 || pe.addressOfEntryPoint === 0) {
    return {
      runnable: false,
      code: "NOT_RUNNABLE_PE64",
      reason: "Target PE64 must be a runnable executable image (IMAGE_FILE_EXECUTABLE_IMAGE set, not a DLL, non-zero AddressOfEntryPoint)",
    };
  }
  if (pe.subsystem !== 2 && pe.subsystem !== 3) {
    return {
      runnable: false,
      code: "NOT_RUNNABLE_PE64",
      reason: `Target PE64 subsystem (${pe.subsystem}) is not a runnable Windows GUI (2) or CUI (3) executable`,
    };
  }
  let entryInFile = false;
  for (const s of pe.sections) {
    if ((s.characteristics & IMAGE_SCN_MEM_EXECUTE) === 0) continue;
    if (s.pointerToRawData + s.sizeOfRawData > peBuf.length) continue;
    if (pe.addressOfEntryPoint >= s.virtualAddress && pe.addressOfEntryPoint < s.virtualAddress + s.sizeOfRawData) {
      entryInFile = true;
      break;
    }
  }
  if (!entryInFile) {
    return {
      runnable: false,
      code: "NOT_RUNNABLE_PE64",
      reason: "Target PE64 AddressOfEntryPoint does not lie inside a file-backed executable section",
    };
  }
  if (opts.expectedMachine !== undefined) {
    if (pe.machine !== opts.expectedMachine) {
      return {
        runnable: false,
        code: "ARCH_MISMATCH_PE64",
        reason: `Target PE64 Machine (0x${pe.machine.toString(16)}) does not match expected target machine 0x${opts.expectedMachine.toString(16)}`,
      };
    }
  } else if (checkHostArch) {
    const expected = process.arch === "arm64" ? PE_MACHINE_ARM64 : PE_MACHINE_AMD64;
    if (pe.machine !== expected) {
      return {
        runnable: false,
        code: "ARCH_MISMATCH_PE64",
        reason: `Target PE64 Machine (0x${pe.machine.toString(16)}) does not match host architecture '${process.arch}'`,
      };
    }
  }
  return { runnable: true, pe };
}

function createPeNativeModule(shared) {
  function buildProtectedPe({
    authority,
    outDir,
    binaryName = "vs_protected_pe.exe",
    assetId,
    plainPayload,
    hardening: hardeningInput,
    kernelSource,
    kernelCodeBytes,
  }) {
    shared.validateSafeBinaryName(binaryName);
    shared.validateAssetId(assetId);
    const plain = Buffer.isBuffer(plainPayload) ? plainPayload : Buffer.from(plainPayload);
    if (plain.length === 0 || plain.length > 4096) {
      throw vsError("PAYLOAD_BOUNDS", "Native embedded payload must be 1..4096 bytes");
    }

    const hardening = shared.resolveNativeHardening(hardeningInput);
    fs.mkdirSync(outDir, { recursive: true });
    const pePath = path.join(outDir, binaryName);
    const winCc = getWindowsCompilerConfig({
      stripMetadata: hardening.stripMetadata,
      stripUnwindTables: hardening.stripUnwindTables,
    });
    const ffi = ensureVibeslayerFfi({
      targetPlatform: "win32",
      cargoTarget: winCc.cargoTarget,
      noUnwind: hardening.stripUnwindTables,
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-win-build-"));
    try {
      const buildCfg = shared.generateBuildConfigHeader(hardening);
      fs.writeFileSync(path.join(tmpDir, "vs_build_cfg.h"), buildCfg.headerText, { mode: 0o600 });

      const kernel = hardening.encryptText
        ? kernelCodeBytes
          ? { codeBytes: Buffer.from(kernelCodeBytes), entryOffset: 0 }
          : compilePicKernelWin(kernelSource || fs.readFileSync(DEFAULT_KERNEL_C, "utf8"), winCc, tmpDir)
        : { codeBytes: Buffer.alloc(0), entryOffset: 0 };

      if (hardening.encryptText && (kernel.codeBytes.length === 0 || kernel.codeBytes.length > 4096)) {
        throw vsError("KERNEL_BOUNDS", "Protected kernel code must be 1..4096 bytes");
      }

      const stagedPath = path.join(tmpDir, "vs_staged.exe");
      execCompiler(winCc.cc, [
        ...winCc.cflags,
        `-I${tmpDir}`,
        `-I${NATIVE_SRC_DIR}`,
        `-I${ffi.includeDir}`,
        WIN_TEMPLATE_C,
        ffi.staticLib,
        ...winCc.ldflags,
        ...winCc.sysLibs,
        "-o",
        stagedPath,
      ]);

      if (winCc.strip) {
        execFileSync(winCc.strip, ["-s", stagedPath]);
      }
      if (hardening.stripMetadata) {
        stripPeMetadata(stagedPath);
      }

      const peBuf = fs.readFileSync(stagedPath);
      const pe = parsePe64(peBuf);

      /* Locate VS_SEALED_BLOB inside `.rdata` by unique 24-byte (magic[8] + placeholder sentinel[16] at +160). */
      let blobFileOffset = -1;
      let blobRva = -1;
      let matchCount = 0;
      for (const s of pe.sections) {
        const ch = s.characteristics;
        const isRo =
          (ch & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) === IMAGE_SCN_MEM_READ;
        if (!isRo || s.sizeOfRawData < shared.VS_BLOB_SIZE || s.pointerToRawData + s.sizeOfRawData > peBuf.length) {
          continue;
        }
        const slice = peBuf.subarray(s.pointerToRawData, s.pointerToRawData + s.sizeOfRawData);
        let searchFrom = 0;
        while (searchFrom + shared.VS_BLOB_SIZE <= slice.length) {
          const hit = slice.indexOf(buildCfg.blobMagic, searchFrom);
          if (hit < 0 || hit + shared.VS_BLOB_SIZE > slice.length) break;
          if (slice.subarray(hit + 160, hit + 176).equals(buildCfg.blobPlaceholderSentinel)) {
            blobFileOffset = s.pointerToRawData + hit;
            blobRva = s.virtualAddress + hit;
            matchCount++;
          }
          searchFrom = hit + 1;
        }
      }
      if (matchCount !== 1 || blobFileOffset < 0) {
        throw vsError("MISSING_PE_BLOB", `Expected unique ${shared.VS_BLOB_SIZE}-byte VS_SEALED_BLOB in PE .rdata (found ${matchCount})`);
      }

      const hashes = hashPe64Sections(peBuf, {
        excludeRva: blobRva,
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

      blobBuf.copy(peBuf, blobFileOffset);

      const postHashes = hashPe64Sections(peBuf, {
        excludeRva: blobRva,
        excludeLen: shared.VS_BLOB_SIZE,
        computeRo: hardening.bindRodata,
      });
      if (postHashes.rxSha256Hex !== hashes.rxSha256Hex || postHashes.roSha256Hex !== hashes.roSha256Hex) {
        throw vsError("RX_MUTATED", "Unexpected PE section change during sealed blob patching");
      }

      const patchOffsets = findPatchablePeOffsets(hashes.pe, peBuf, hashes.excl, buildCfg.rodataAnchor, buildCfg.textAnchorC1);

      const tmpOut = `${pePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      try {
        fs.writeFileSync(tmpOut, peBuf, { flag: "wx", mode: 0o755 });
        fs.renameSync(tmpOut, pePath);
      } catch (err) {
        try {
          fs.unlinkSync(tmpOut);
        } catch {
          // ignore cleanup error
        }
        throw err;
      }

      return {
        format: "pe64",
        elfPath: pePath,
        binaryPath: pePath,
        bytes: peBuf.length,
        textSectionSha256Hex: hashes.rxSha256Hex,
        rodataSha256Hex: hashes.roSha256Hex,
        guardDigestHex,
        patchableTextFileOffset: patchOffsets.patchableTextFileOffset,
        patchableRodataFileOffset: patchOffsets.patchableRodataFileOffset,
        blobFileOffset,
        encryptedCodeBytes: kernel.codeBytes.length,
        hardening,
      };
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  function protectPeBinary({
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
    shared.validateAssetId(assetId);
    const srcPath = inputPath || inputElfPath;
    const srcBytes = inputBytes !== undefined ? inputBytes : inputElfBytes;
    let targetBuf;
    if (srcBytes !== undefined && srcBytes !== null) {
      const byteLen = srcBytes.byteLength ?? srcBytes.length;
      if (typeof byteLen !== "number" || byteLen < 128 || byteLen > shared.MAX_PROTECTED_ELF_BYTES) {
        throw vsError("TARGET_PE_BOUNDS", `Target PE64 size must be 128..${shared.MAX_PROTECTED_ELF_BYTES} bytes`);
      }
      targetBuf = Buffer.isBuffer(srcBytes) ? Buffer.from(srcBytes) : Buffer.from(srcBytes);
    } else if (typeof srcPath === "string" && srcPath.length > 0) {
      targetBuf = shared.readFileBounded(srcPath, shared.MAX_PROTECTED_ELF_BYTES, 128);
    } else {
      throw vsError("MISSING_TARGET_PE", "Provide inputPath or inputBytes");
    }

    const targetCheck = inspectRunnablePe64(targetBuf, {
      checkHostArch: false,
      expectedMachine: PE_MACHINE_AMD64,
    });
    if (!targetCheck.runnable) {
      throw vsError(targetCheck.code, targetCheck.reason);
    }

    let finalPath;
    if (typeof outPath === "string" && outPath.length > 0) {
      finalPath = path.resolve(outPath);
      fs.mkdirSync(path.dirname(finalPath), { recursive: true });
    } else if (typeof outDir === "string" && outDir.length > 0) {
      const safeName =
        binaryName ||
        (srcPath ? `${path.basename(srcPath).replace(/\.exe$/i, "")}.sealed.exe` : "vs_sealed_pe.exe");
      shared.validateSafeBinaryName(safeName);
      fs.mkdirSync(outDir, { recursive: true });
      finalPath = path.join(outDir, safeName);
    } else {
      throw vsError("MISSING_OUTPUT_PATH", "Provide outPath or outDir");
    }

    if (typeof srcPath === "string" && srcPath.length > 0) {
      let samePath = false;
      try {
        const stIn = fs.statSync(srcPath);
        const stOut = fs.statSync(finalPath);
        if (stIn.dev === stOut.dev && stIn.ino === stOut.ino && stIn.ino !== 0) {
          samePath = true;
        }
      } catch {
        // Destination does not exist yet; compare canonical paths without blind case-folding on case-sensitive volumes.
      }
      if (!samePath) {
        let realIn = path.resolve(srcPath);
        try {
          realIn = fs.realpathSync(realIn);
        } catch {
          // keep resolved
        }
        let realOut = path.resolve(finalPath);
        try {
          realOut = fs.realpathSync(realOut);
        } catch {
          try {
            realOut = path.join(fs.realpathSync(path.dirname(realOut)), path.basename(realOut));
          } catch {
            // keep resolved
          }
        }
        samePath = realIn === realOut;
      }
      if (samePath) {
        throw vsError("SAME_INPUT_OUTPUT_PATH", "Refusing to overwrite input PE in place; choose a distinct output path");
      }
    }

    const hardening = shared.resolveNativeHardening(hardeningInput);
    const winCc = getWindowsCompilerConfig({
      stripMetadata: hardening.stripMetadata,
      stripUnwindTables: hardening.stripUnwindTables,
    });
    const ffi = ensureVibeslayerFfi({
      targetPlatform: "win32",
      cargoTarget: winCc.cargoTarget,
      noUnwind: hardening.stripUnwindTables,
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-win-seal-"));
    try {
      const buildCfg = shared.generateBuildConfigHeader(hardening);
      fs.writeFileSync(path.join(tmpDir, "vs_build_cfg.h"), buildCfg.headerText, { mode: 0o600 });

      const stubPath = path.join(tmpDir, "vs_loader_stub.exe");
      execCompiler(winCc.cc, [
        ...winCc.cflags,
        `-I${tmpDir}`,
        `-I${NATIVE_SRC_DIR}`,
        `-I${ffi.includeDir}`,
        WIN_LOADER_TEMPLATE_C,
        ffi.staticLib,
        ...winCc.ldflags,
        ...winCc.sysLibs,
        "-o",
        stubPath,
      ]);

      if (winCc.strip) {
        execFileSync(winCc.strip, ["-s", stubPath]);
      }
      if (hardening.stripMetadata) {
        stripPeMetadata(stubPath);
      }

      const stubBuf = fs.readFileSync(stubPath);
      const hashes = hashPe64Sections(stubBuf, {
        excludeRva: -1,
        excludeLen: 0,
        computeRo: hardening.bindRodata,
      });
      const guardDigestHex = shared.computeExpectedGuardDigestHex(hardening, buildCfg.tokens);

      const leaseRootKey = authority.deriveAssetKey("native", assetId, hashes.rxSha256Hex);
      const infoStr = `VS_ELF_LOADER_V2|${assetId}|${hashes.rxSha256Hex}|${hashes.roSha256Hex}|${guardDigestHex}`;
      const assetSalt = Buffer.from(assetId, "utf8");
      const peKey = Buffer.from(
        crypto.hkdfSync("sha256", leaseRootKey, assetSalt, Buffer.from(infoStr, "utf8"), 32)
      );
      let sealed;
      try {
        sealed = shared.aeadSealChaCha20Poly1305(peKey, Buffer.from(infoStr, "utf8"), targetBuf);
      } finally {
        peKey.fill(0);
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

      const finalBuf = Buffer.concat([stubBuf, sealed.ciphertext, trailer]);
      const patchOffsets = findPatchablePeOffsets(hashes.pe, stubBuf, hashes.excl, buildCfg.rodataAnchor, buildCfg.textAnchorC1);

      const tmpOut = `${finalPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
      try {
        fs.writeFileSync(tmpOut, finalBuf, { flag: "wx", mode: 0o755 });
        fs.renameSync(tmpOut, finalPath);
      } catch (err) {
        try {
          fs.unlinkSync(tmpOut);
        } catch {
          // ignore
        }
        throw err;
      }

      return {
        format: "pe64",
        elfPath: finalPath,
        binaryPath: finalPath,
        bytes: finalBuf.length,
        targetBytes: targetBuf.length,
        stubBytes: stubBuf.length,
        textSectionSha256Hex: hashes.rxSha256Hex,
        rodataSha256Hex: hashes.roSha256Hex,
        guardDigestHex,
        patchableTextFileOffset: patchOffsets.patchableTextFileOffset,
        patchableRodataFileOffset: patchOffsets.patchableRodataFileOffset,
        patchableCiphertextFileOffset: stubBuf.length,
        hardening,
      };
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  function auditProtectedPe(pePathOrBuf) {
    const buf = Buffer.isBuffer(pePathOrBuf)
      ? pePathOrBuf
      : shared.readFileBounded(pePathOrBuf, shared.MAX_AUDIT_ELF_BYTES, 128);
    if (!Buffer.isBuffer(buf) || buf.length < 128 || buf.length > shared.MAX_AUDIT_ELF_BYTES) {
      throw vsError("AUDIT_PE_BOUNDS", `PE64 size must be 128..${shared.MAX_AUDIT_ELF_BYTES} bytes`);
    }
    const pe = parsePe64(buf);

    /* Collect imported DLL names from DataDirectory[1] so non-OS runtime DLLs (e.g. libssp-0.dll) are caught deterministically. */
    const importedDlls = [];
    const impDir = pe.dataDirs[1];
    if (impDir && impDir.rva > 0 && impDir.size >= 20) {
      const impOff = peRvaToFileOffset(pe, impDir.rva, buf.length);
      if (impOff >= 0 && impOff + impDir.size <= buf.length) {
        for (let off = 0; off + 20 <= impDir.size; off += 20) {
          const origFt = buf.readUInt32LE(impOff + off);
          const nameRva = buf.readUInt32LE(impOff + off + 12);
          const ftRva = buf.readUInt32LE(impOff + off + 16);
          if (origFt === 0 && nameRva === 0 && ftRva === 0) break;
          if (nameRva === 0) continue;
          const nOff = peRvaToFileOffset(pe, nameRva, buf.length);
          if (nOff >= 0 && nOff < buf.length) {
            let end = nOff;
            const limit = Math.min(buf.length, nOff + 256);
            while (end < limit && buf[end] !== 0) end++;
            importedDlls.push(buf.subarray(nOff, end).toString("ascii"));
          }
        }
      }
    }
    const leakedRuntimeDlls = importedDlls.filter((d) =>
      /^(libssp|libgcc|libwinpthread|libstdc\+\+)/i.test(d)
    );

    const hasAslr = (pe.dllCharacteristics & IMAGE_DLLCHAR_DYNAMIC_BASE) !== 0;
    const hasHighEntropyVa = (pe.dllCharacteristics & IMAGE_DLLCHAR_HIGH_ENTROPY_VA) !== 0;
    const hasNxCompat = (pe.dllCharacteristics & IMAGE_DLLCHAR_NX_COMPAT) !== 0;
    const hasGuardCf = (pe.dllCharacteristics & IMAGE_DLLCHAR_GUARD_CF) !== 0;
    const hasNoSeh = (pe.dllCharacteristics & IMAGE_DLLCHAR_NO_SEH) !== 0;

    let hasRwxSection = false;
    let hasUnwindTables = false;
    for (const s of pe.sections) {
      if ((s.characteristics & IMAGE_SCN_MEM_WRITE) !== 0 && (s.characteristics & IMAGE_SCN_MEM_EXECUTE) !== 0) {
        hasRwxSection = true;
      }
      if (s.name === ".pdata" && s.sizeOfRawData > 0) {
        hasUnwindTables = true;
      }
    }

    const hasRichHeader = pe.lfanew > 0x40 && buf.subarray(0x40, pe.lfanew).includes(Buffer.from("Rich", "ascii"));
    const debugDir = pe.dataDirs[6];
    const hasDebugDir = Boolean(debugDir && debugDir.rva > 0 && debugDir.size > 0);
    const hasCoffSymbols = pe.pointerToSymbolTable > 0 || pe.numberOfSymbols > 0;

    const buildPathNeedles = [
      "/.cargo/registry",
      "\\.cargo\\registry",
      "/.rustup/toolchains",
      "\\.rustup\\toolchains",
      "index.crates.io-",
      "crates/vs-",
      "crates\\vs-",
      "rustlib/src/",
      "rustlib\\src\\",
      "GCC: (",
      ".pdb",
    ];
    const leakedBuildPaths = buildPathNeedles.filter((m) => buf.includes(Buffer.from(m, "utf8")));
    const leakedProtocolStrings = [
      "VSBLB001",
      "VSBLB002",
      "VS_NATIVE_ELF_V1",
      "VS_NATIVE_ELF_V2",
      "VS_NATIVE_CODE_V2",
      "VS_ELF_LOADER_V2",
      "NtQueryInformationProcess",
      "SetProcessMitigationPolicy",
      "SetProcessValidCallTargets",
      "COR_ENABLE_PROFILING",
    ].filter((m) => buf.includes(Buffer.from(m, "utf8")));

    let score = 0;
    if (hasAslr) score += 15;
    if (hasHighEntropyVa) score += 10;
    if (hasNxCompat && !hasRwxSection) score += 20;
    if (!hasCoffSymbols) score += 10;
    if (!hasDebugDir && !hasRichHeader) score += 15;
    if (leakedBuildPaths.length === 0) score += 15;
    if (leakedProtocolStrings.length === 0 && leakedRuntimeDlls.length === 0) score += 10;
    if (hasGuardCf || hasNoSeh) score += 5;

    return {
      format: "pe64",
      isPe64: true,
      bytes: buf.length,
      sectionCount: pe.numberOfSections,
      isPie: hasAslr,
      hasAslr,
      hasHighEntropyVa,
      hasNxStack: hasNxCompat,
      hasNxCompat,
      hasGuardCf,
      hasRwxSegment: hasRwxSection,
      hasRwxSection,
      hasRichHeader,
      hasDebugDir,
      hasSymtab: hasCoffSymbols,
      hasCoffSymbols,
      hasUnwindTables,
      importedDlls,
      leakedRuntimeDlls,
      leakedBuildPaths,
      leakedProtocolStrings,
      entropyBitsPerByte: shared.computeBufferEntropy(buf),
      hardeningScore: score,
    };
  }

  return {
    parsePe64,
    inspectRunnablePe64,
    buildProtectedPe,
    protectPeBinary,
    auditProtectedPe,
  };
}

module.exports = {
  parsePe64,
  inspectRunnablePe64,
  createPeNativeModule,
};

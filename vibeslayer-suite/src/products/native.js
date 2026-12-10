"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { vsError } = require("../core/authority.js");
const { ensureVibeslayerFfi, getLinuxCompilerFlags } = require("../../scripts/build-native.js");

const TEMPLATE_C = path.resolve(__dirname, "../../native_src/vs_native_template.c");

function parseElf64Layout(elfBuf) {
  if (!Buffer.isBuffer(elfBuf) || elfBuf.length < 64 || elfBuf.subarray(0, 4).toString("hex") !== "7f454c46") {
    throw vsError("NOT_ELF64", "Invalid ELF magic");
  }
  if (elfBuf[4] !== 2 || elfBuf[5] !== 1) {
    throw vsError("NOT_ELF64", "Expected 64-bit little-endian ELF");
  }
  const ePhoff = Number(elfBuf.readBigUInt64LE(32));
  const eShoff = Number(elfBuf.readBigUInt64LE(40));
  const ePhentsize = elfBuf.readUInt16LE(54);
  const ePhnum = elfBuf.readUInt16LE(56);
  const eShentsize = elfBuf.readUInt16LE(58);
  const eShnum = elfBuf.readUInt16LE(60);
  const eShstrndx = elfBuf.readUInt16LE(62);

  if (
    ePhentsize < 56 ||
    eShentsize < 64 ||
    eShnum === 0 ||
    eShstrndx >= eShnum ||
    !Number.isSafeInteger(ePhoff) ||
    !Number.isSafeInteger(eShoff) ||
    ePhoff + ePhnum * ePhentsize > elfBuf.length ||
    eShoff + eShnum * eShentsize > elfBuf.length
  ) {
    throw vsError("MALFORMED_ELF64", "ELF64 header table offsets exceed file bounds");
  }

  // Hash all PT_LOAD (p_type=1) executable (PF_X=1) segments exactly as compute_live_rx_sha256 does in RAM!
  const sha = crypto.createHash("sha256");
  let rxFound = false;
  for (let i = 0; i < ePhnum; i++) {
    const off = ePhoff + i * ePhentsize;
    const pType = elfBuf.readUInt32LE(off);
    const pFlags = elfBuf.readUInt32LE(off + 4);
    const pOffset = Number(elfBuf.readBigUInt64LE(off + 8));
    const pFilesz = Number(elfBuf.readBigUInt64LE(off + 32));
    if (pType === 1 && (pFlags & 1) !== 0) {
      if (!Number.isSafeInteger(pOffset) || !Number.isSafeInteger(pFilesz) || pOffset + pFilesz > elfBuf.length) {
        throw vsError("MALFORMED_ELF64", "Executable PT_LOAD segment exceeds file bounds");
      }
      sha.update(elfBuf.subarray(pOffset, pOffset + pFilesz));
      rxFound = true;
    }
  }
  if (!rxFound) throw vsError("NO_RX_SEGMENT", "No executable PT_LOAD segment found");

  const shStrOff = Number(elfBuf.readBigUInt64LE(eShoff + eShstrndx * eShentsize + 24));
  const shStrSize = Number(elfBuf.readBigUInt64LE(eShoff + eShstrndx * eShentsize + 32));
  if (!Number.isSafeInteger(shStrOff) || !Number.isSafeInteger(shStrSize) || shStrOff + shStrSize > elfBuf.length) {
    throw vsError("MALFORMED_ELF64", "Section string table exceeds file bounds");
  }
  const strTab = elfBuf.subarray(shStrOff, shStrOff + shStrSize);

  let vsblobOffset = -1;
  let vsblobSize = 0;
  let textOffset = -1;
  let textAddr = 0;
  let textSize = 0;
  let symtabOffset = -1;
  let symtabSize = 0;
  let symtabEntSize = 24;
  let symStrOffset = -1;
  let symStrSize = 0;

  for (let i = 0; i < eShnum; i++) {
    const soff = eShoff + i * eShentsize;
    const nameIdx = elfBuf.readUInt32LE(soff);
    if (nameIdx >= strTab.length) continue;
    let end = nameIdx;
    while (end < strTab.length && strTab[end] !== 0) end++;
    const name = strTab.subarray(nameIdx, end).toString("ascii");
    const shType = elfBuf.readUInt32LE(soff + 4);
    const shAddr = Number(elfBuf.readBigUInt64LE(soff + 16));
    const fileOff = Number(elfBuf.readBigUInt64LE(soff + 24));
    const size = Number(elfBuf.readBigUInt64LE(soff + 32));
    const shLink = elfBuf.readUInt32LE(soff + 40);
    const shEntSize = Number(elfBuf.readBigUInt64LE(soff + 56));
    if (name === ".vsblob") {
      vsblobOffset = fileOff;
      vsblobSize = size;
    }
    if (name === ".text") {
      textOffset = fileOff;
      textAddr = shAddr;
      textSize = size;
    }
    if (shType === 2 && name === ".symtab" && shLink < eShnum) {
      symtabOffset = fileOff;
      symtabSize = size;
      symtabEntSize = shEntSize >= 24 ? shEntSize : 24;
      const strSoff = eShoff + shLink * eShentsize;
      symStrOffset = Number(elfBuf.readBigUInt64LE(strSoff + 24));
      symStrSize = Number(elfBuf.readBigUInt64LE(strSoff + 32));
    }
  }
  if (vsblobOffset < 0 || textOffset < 0 || vsblobOffset + vsblobSize > elfBuf.length || textOffset + textSize > elfBuf.length) {
    throw vsError("MISSING_ELF_SECTIONS", "Expected in-bounds .vsblob and .text sections");
  }

  let patchableTextFileOffset = textOffset + Math.floor(textSize / 2);
  if (
    symtabOffset >= 0 &&
    symtabOffset + symtabSize <= elfBuf.length &&
    symStrOffset >= 0 &&
    symStrOffset + symStrSize <= elfBuf.length
  ) {
    const symStr = elfBuf.subarray(symStrOffset, symStrOffset + symStrSize);
    for (let pos = 0; pos + symtabEntSize <= symtabSize; pos += symtabEntSize) {
      const off = symtabOffset + pos;
      const stName = elfBuf.readUInt32LE(off);
      const stValue = Number(elfBuf.readBigUInt64LE(off + 8));
      const stSize = Number(elfBuf.readBigUInt64LE(off + 16));
      if (stName < symStr.length && stValue >= textAddr && stValue < textAddr + textSize) {
        let sEnd = stName;
        while (sEnd < symStr.length && symStr[sEnd] !== 0) sEnd++;
        if (symStr.subarray(stName, sEnd).toString("ascii") === "vs_hot_kernel_compute" && stSize > 8) {
          patchableTextFileOffset = textOffset + (stValue - textAddr) + 8;
          break;
        }
      }
    }
  }

  return {
    rxSha256Hex: sha.digest("hex"),
    vsblobOffset,
    textOffset,
    textSize,
    patchableTextFileOffset,
  };
}

function buildProtectedElf({ authority, outDir, binaryName = "vs_protected_elf", assetId, plainPayload }) {
  if (
    typeof binaryName !== "string" ||
    !/^[a-zA-Z0-9._-]+$/.test(binaryName) ||
    binaryName === "." ||
    binaryName === ".."
  ) {
    throw vsError("INVALID_BINARY_NAME", "binaryName must be a safe basename without path separators");
  }
  if (
    typeof assetId !== "string" ||
    assetId.length === 0 ||
    Buffer.byteLength(assetId, "utf8") > 63 ||
    assetId.includes("|") ||
    assetId.includes("\0")
  ) {
    throw vsError("INVALID_ASSET_ID", "Native assetId must be 1..63 UTF-8 bytes without '|' or NUL");
  }
  const plain = Buffer.isBuffer(plainPayload) ? plainPayload : Buffer.from(plainPayload);
  if (plain.length === 0 || plain.length > 4096) {
    throw vsError("PAYLOAD_BOUNDS", "Native embedded payload must be 1..4096 bytes");
  }
  fs.mkdirSync(outDir, { recursive: true });
  const elfPath = path.join(outDir, binaryName);

  const { cetCflags, hardeningLdflags } = getLinuxCompilerFlags();
  const ffi = ensureVibeslayerFfi();
  execFileSync("gcc", [
    "-O2", "-fno-inline", "-fPIE", "-pie",
    "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
    ...cetCflags,
    ...ffi.gcFlags,
    ...hardeningLdflags,
    "-Wall", "-Wextra",
    `-I${ffi.includeDir}`,
    TEMPLATE_C,
    ffi.staticLib,
    ...ffi.sysLibs,
    "-o", elfPath,
  ]);

  const elfBuf = fs.readFileSync(elfPath);
  const layout = parseElf64Layout(elfBuf);

  const leaseRootKey = authority.deriveAssetKey("native", assetId, layout.rxSha256Hex);
  const infoStr = `VS_NATIVE_ELF_V1|${assetId}|${layout.rxSha256Hex}`;
  const contentKey = Buffer.from(
    crypto.hkdfSync("sha256", leaseRootKey, Buffer.from(assetId, "utf8"), Buffer.from(infoStr, "utf8"), 32)
  );
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("chacha20-poly1305", contentKey, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(infoStr, "utf8"), { plaintextLength: plain.length });
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  contentKey.fill(0);
  leaseRootKey.fill(0);

  // Patch `.vsblob` in-place (CSPRNG-padded 4096B ciphertext slot so section entropy is ~7.95 bits/byte!)
  const blobBuf = Buffer.alloc(8 + 4 + 12 + 16 + 64 + 4096);
  crypto.randomBytes(4096).copy(blobBuf, 104);
  blobBuf.write("VSBLB001", 0, "ascii");
  blobBuf.writeUInt32LE(ct.length, 8);
  nonce.copy(blobBuf, 12);
  tag.copy(blobBuf, 24);
  const assetIdBuf = Buffer.from(assetId, "utf8");
  assetIdBuf.copy(blobBuf, 40, 0, Math.min(63, assetIdBuf.length));
  ct.copy(blobBuf, 104);
  blobBuf.copy(elfBuf, layout.vsblobOffset);

  fs.writeFileSync(elfPath, elfBuf, { mode: 0o755 });
  const postLayout = parseElf64Layout(fs.readFileSync(elfPath));
  if (postLayout.rxSha256Hex !== layout.rxSha256Hex) {
    throw vsError("RX_MUTATED", "Unexpected RX segment change during .vsblob sealing");
  }
  execFileSync("strip", ["-s", elfPath]);

  return {
    elfPath,
    bytes: elfBuf.length,
    textSectionSha256Hex: layout.rxSha256Hex,
    patchableTextFileOffset: layout.patchableTextFileOffset,
  };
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

module.exports = {
  buildProtectedElf,
  issueNativeLease,
};

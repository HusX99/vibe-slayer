// Zero-dependency pure WebCrypto browser entrypoint for `vibeslayer-policy-kit` `client-sealed` envelopes.
// Uses only standard Web APIs (Uint8Array, TextEncoder, atob, BigInt, SubtleCrypto) — zero Node builtins or Buffer.

const SEALED_KEY_EXCHANGE_V1 = "ecdh-p256-hkdf-sha256-v1";
const SEALED_HKDF_INFO_PREFIX_STR = "VS_PK_SEALED_V1|";
const SEALED_HKDF_MAX_INFO_BYTES = 1024;
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = P256_P - 3n;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

const UTF8_ENC = new TextEncoder();
const B64U_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function policyError(code, status, message) {
  const err = new Error(`${code}: ${message}`);
  err.code = code;
  err.status = status;
  return err;
}

function bytesToHex(bytes, start, end) {
  let out = "";
  for (let i = start; i < end; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function isValidP256UncompressedPointBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 65 || bytes[0] !== 0x04) return false;
  const x = BigInt(`0x${bytesToHex(bytes, 1, 33)}`);
  const y = BigInt(`0x${bytesToHex(bytes, 33, 65)}`);
  if (x >= P256_P || y >= P256_P) return false;
  const lhs = (y * y) % P256_P;
  const x2 = (x * x) % P256_P;
  const x3 = (x2 * x) % P256_P;
  const ax = (P256_A * x) % P256_P;
  const rhs = (x3 + ax + P256_B) % P256_P;
  return lhs === rhs;
}

function bytesToBase64Url(bytes) {
  let out = "";
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    out += B64U_CHARS[b0 >> 2];
    out += B64U_CHARS[((b0 & 3) << 4) | (b1 >> 4)];
    if (has1) out += B64U_CHARS[((b1 & 15) << 2) | (b2 >> 6)];
    if (has2) out += B64U_CHARS[b2 & 63];
  }
  return out;
}

function decodeCanonicalBase64UrlBytes(raw, expectedBytes, code, fieldLabel) {
  if (typeof raw !== "string") {
    throw policyError(code, 400, `${fieldLabel} must be a canonical base64url string`);
  }
  if (raw.length % 4 === 1 || !/^[A-Za-z0-9_-]*$/.test(raw)) {
    throw policyError(code, 400, `${fieldLabel} contains invalid base64url characters`);
  }
  const std = raw.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (std.length % 4)) % 4;
  let bin;
  try {
    bin = globalThis.atob(std + "=".repeat(pad));
  } catch {
    throw policyError(code, 400, `${fieldLabel} contains invalid base64url encoding`);
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  if (bytesToBase64Url(bytes) !== raw) {
    throw policyError(code, 400, `${fieldLabel} must use canonical base64url encoding`);
  }
  if (expectedBytes !== null && bytes.byteLength !== expectedBytes) {
    throw policyError(code, 400, `${fieldLabel} must decode to exactly ${expectedBytes} bytes`);
  }
  return bytes;
}

function parseP256PubKeyBytes(rawB64, code = "INVALID_SEALED_ENVELOPE", fieldLabel = "serverPubKeyB64") {
  if (typeof rawB64 !== "string") {
    throw policyError(code, 400, `${fieldLabel} must be a canonical base64/base64url-encoded 65-byte P-256 public key`);
  }
  let bytes;
  if (/^[A-Za-z0-9_-]{87}$/.test(rawB64)) {
    bytes = decodeCanonicalBase64UrlBytes(rawB64, 65, code, fieldLabel);
  } else if (/^[A-Za-z0-9+/]{87}=?$/.test(rawB64)) {
    const asUrl = rawB64.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    bytes = decodeCanonicalBase64UrlBytes(asUrl, 65, code, fieldLabel);
  } else {
    throw policyError(code, 400, `${fieldLabel} must be a canonical base64/base64url-encoded 65-byte P-256 public key`);
  }
  if (!isValidP256UncompressedPointBytes(bytes)) {
    throw policyError(code, 400, `${fieldLabel} must be a valid uncompressed NIST P-256 point`);
  }
  return bytes;
}

function buildClientSealedHkdfInfoBytes(aad, clientPubBytes, serverPubBytes) {
  const prefixBytes = UTF8_ENC.encode(SEALED_HKDF_INFO_PREFIX_STR);
  const aadBytes = UTF8_ENC.encode(String(aad || ""));
  const totalLen = prefixBytes.byteLength + 4 + aadBytes.byteLength + 65 + 65;
  if (totalLen > SEALED_HKDF_MAX_INFO_BYTES) {
    throw policyError(
      "INVALID_SEALED_ENVELOPE",
      400,
      `client-sealed HKDF info (${totalLen} bytes) exceeds interoperable ${SEALED_HKDF_MAX_INFO_BYTES}-byte limit`
    );
  }
  const out = new Uint8Array(totalLen);
  let off = 0;
  out.set(prefixBytes, off);
  off += prefixBytes.byteLength;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(off, aadBytes.byteLength, false);
  off += 4;
  out.set(aadBytes, off);
  off += aadBytes.byteLength;
  out.set(clientPubBytes, off);
  off += 65;
  out.set(serverPubBytes, off);
  return out;
}

function validateSealedEnvelopeBytes(envelope, expectedAad) {
  if (!envelope || typeof envelope !== "object") {
    throw policyError("INVALID_SEALED_ENVELOPE", 400, "Malformed client-sealed response envelope");
  }
  if (envelope.keyExchange !== SEALED_KEY_EXCHANGE_V1) {
    throw policyError("UNSUPPORTED_KEY_EXCHANGE", 400, "Unsupported client-sealed keyExchange algorithm");
  }
  if (typeof envelope.aad !== "string" || envelope.aad.length === 0) {
    throw policyError("INVALID_SEALED_ENVELOPE", 400, "Missing AAD in client-sealed envelope");
  }
  if (expectedAad !== undefined && envelope.aad !== expectedAad) {
    throw policyError("AAD_MISMATCH", 400, "Client-sealed envelope AAD does not match expected value");
  }
  const serverPubBytes = parseP256PubKeyBytes(envelope.serverPubKeyB64, "INVALID_SEALED_ENVELOPE", "serverPubKeyB64");
  const saltBytes = decodeCanonicalBase64UrlBytes(envelope.hkdfSalt, 32, "INVALID_SEALED_ENVELOPE", "hkdfSalt");
  const ivBytes = decodeCanonicalBase64UrlBytes(envelope.iv, 12, "INVALID_SEALED_ENVELOPE", "iv");
  const tagBytes = decodeCanonicalBase64UrlBytes(envelope.tag, 16, "INVALID_SEALED_ENVELOPE", "tag");
  const ctBytes = decodeCanonicalBase64UrlBytes(envelope.ciphertext, null, "INVALID_SEALED_ENVELOPE", "ciphertext");
  return { serverPubBytes, saltBytes, ivBytes, tagBytes, ctBytes };
}

/**
 * Unseal a `client-sealed` wire envelope using WebCrypto (`SubtleCrypto`) in browsers or Node 20+.
 * Uses zero Node builtins and zero `Buffer`; returns decrypted `Uint8Array`.
 */
export async function unsealClientSealedEnvelopeWebCrypto(
  envelope,
  clientKeyPair,
  expectedAad,
  subtleImpl = globalThis.crypto?.subtle
) {
  if (!subtleImpl || typeof subtleImpl.deriveBits !== "function" || typeof subtleImpl.decrypt !== "function") {
    throw policyError("WEBCRYPTO_UNAVAILABLE", 500, "WebCrypto SubtleCrypto API is unavailable");
  }
  const { serverPubBytes, saltBytes, ivBytes, tagBytes, ctBytes } = validateSealedEnvelopeBytes(envelope, expectedAad);
  if (!clientKeyPair || !clientKeyPair.privateKey || !clientKeyPair.publicKey) {
    throw policyError("INVALID_CLIENT_ECDH", 400, "Expected a WebCrypto ECDH P-256 CryptoKeyPair");
  }
  let clientPubBytes;
  try {
    clientPubBytes = new Uint8Array(await subtleImpl.exportKey("raw", clientKeyPair.publicKey));
  } catch {
    throw policyError("INVALID_CLIENT_ECDH", 400, "Failed to export raw public key from clientKeyPair.publicKey");
  }
  if (!isValidP256UncompressedPointBytes(clientPubBytes)) {
    throw policyError("INVALID_CLIENT_ECDH", 400, "clientKeyPair.publicKey must be an uncompressed NIST P-256 point");
  }
  // Enforce interoperable <= 1024-byte HKDF info limit before crypto work
  const infoBytes = buildClientSealedHkdfInfoBytes(envelope.aad, clientPubBytes, serverPubBytes);
  let sharedBytes;
  try {
    const serverKey = await subtleImpl.importKey(
      "raw",
      serverPubBytes,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    const sharedBits = await subtleImpl.deriveBits(
      { name: "ECDH", public: serverKey },
      clientKeyPair.privateKey,
      256
    );
    sharedBytes = new Uint8Array(sharedBits);
    const hkdfKey = await subtleImpl.importKey("raw", sharedBytes, "HKDF", false, ["deriveKey"]);
    const aesKey = await subtleImpl.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: infoBytes },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const combinedCt = new Uint8Array(ctBytes.byteLength + tagBytes.byteLength);
    combinedCt.set(ctBytes, 0);
    combinedCt.set(tagBytes, ctBytes.byteLength);
    const plainAb = await subtleImpl.decrypt(
      { name: "AES-GCM", iv: ivBytes, additionalData: UTF8_ENC.encode(envelope.aad), tagLength: 128 },
      aesKey,
      combinedCt
    );
    return new Uint8Array(plainAb);
  } finally {
    if (sharedBytes) sharedBytes.fill(0);
    infoBytes.fill(0);
  }
}

export { SEALED_KEY_EXCHANGE_V1, SEALED_HKDF_MAX_INFO_BYTES };

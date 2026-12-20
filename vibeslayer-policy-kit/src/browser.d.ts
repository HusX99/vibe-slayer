export interface ClientSealedEnvelope {
  ok?: boolean;
  mode?: "client-sealed";
  keyExchange: "ecdh-p256-hkdf-sha256-v1";
  /** Percent-encoded AAD (`v=...;act=...;jti=...;org=...`). */
  aad: string;
  /** Canonical base64url 65-byte uncompressed server ephemeral P-256 public key. */
  serverPubKeyB64: string;
  /** Canonical base64url 32-byte random HKDF salt. */
  hkdfSalt: string;
  /** Canonical base64url 12-byte AES-256-GCM IV. */
  iv: string;
  /** Canonical base64url 16-byte AES-256-GCM auth tag. */
  tag: string;
  /** Canonical base64url AES-256-GCM ciphertext. */
  ciphertext: string;
}

export interface WebCryptoKeyLike {
  readonly type: string;
  readonly extractable: boolean;
  readonly algorithm: unknown;
  readonly usages: readonly string[];
}

export interface WebCryptoKeyPairLike {
  readonly publicKey: WebCryptoKeyLike;
  readonly privateKey: WebCryptoKeyLike;
}

export interface SubtleCryptoLike {
  exportKey(format: "raw", key: WebCryptoKeyLike): Promise<ArrayBuffer>;
  importKey(
    format: "raw",
    keyData: ArrayBufferView | ArrayBuffer,
    algorithm: unknown,
    extractable: boolean,
    keyUsages: readonly string[]
  ): Promise<WebCryptoKeyLike>;
  deriveBits(algorithm: unknown, baseKey: WebCryptoKeyLike, length: number): Promise<ArrayBuffer>;
  deriveKey(
    algorithm: unknown,
    baseKey: WebCryptoKeyLike,
    derivedKeyType: unknown,
    extractable: boolean,
    keyUsages: readonly string[]
  ): Promise<WebCryptoKeyLike>;
  decrypt(
    algorithm: unknown,
    key: WebCryptoKeyLike,
    data: ArrayBufferView | ArrayBuffer
  ): Promise<ArrayBuffer>;
}

export declare const SEALED_KEY_EXCHANGE_V1: "ecdh-p256-hkdf-sha256-v1";
export declare const SEALED_HKDF_MAX_INFO_BYTES: 1024;

/**
 * Unseal a `client-sealed` wire envelope using WebCrypto (`SubtleCrypto`) in browsers or Node 20+.
 * Uses zero Node builtins and zero `Buffer`; returns decrypted `Uint8Array`.
 */
export declare function unsealClientSealedEnvelopeWebCrypto(
  envelope: ClientSealedEnvelope,
  clientKeyPair: WebCryptoKeyPairLike,
  expectedAad?: string,
  subtleImpl?: SubtleCryptoLike
): Promise<Uint8Array>;

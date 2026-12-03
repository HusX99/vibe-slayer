"use strict";

const { unsealVspkClient } = require("./web-client.js");

const UTF8_DEC = new TextDecoder("utf-8");

async function unsealToGpuBuffersClient({
  vspkBytes,
  grant,
  session,
  expectedOrigin,
  authorityPublicKeySpkiB64,
}) {
  const plain = await unsealVspkClient({
    vspkBytes,
    grant,
    session,
    expectedProduct: "spatial-3d",
    expectedOrigin,
    authorityPublicKeySpkiB64,
  });
  try {
    if (
      plain.byteLength < 16 ||
      plain[0] !== 0x56 || // 'V'
      plain[1] !== 0x53 || // 'S'
      plain[2] !== 0x33 || // '3'
      plain[3] !== 0x44    // 'D'
    ) {
      throw new Error("BAD_VS3D");
    }
    const dv = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
    const descLen = dv.getUint32(4, true);
    const posByteLen = dv.getUint32(8, true);
    const binByteLen = dv.getUint32(12, true);
    const posStart = 16 + descLen;
    const binStart = posStart + posByteLen;
    if ((posByteLen & 1) !== 0 || binStart + binByteLen > plain.byteLength) {
      throw new Error("TRUNCATED_VS3D");
    }

    const desc = JSON.parse(UTF8_DEC.decode(plain.subarray(16, posStart)));
    const alignedPosBytes = plain.slice(posStart, binStart);
    const positionsInt16 = new Int16Array(
      alignedPosBytes.buffer,
      alignedPosBytes.byteOffset,
      posByteLen / 2
    );

    return {
      vertexCount: desc.vertexCount,
      indexCount: desc.indexCount,
      boundsMin: desc.boundsMin,
      boundsMax: desc.boundsMax,
      positionsInt16,
      gpuStreamBytes: plain.slice(binStart, binStart + binByteLen),
    };
  } finally {
    plain.fill(0);
  }
}

module.exports = { unsealToGpuBuffersClient };

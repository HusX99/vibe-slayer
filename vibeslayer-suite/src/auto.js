"use strict";

const {
  WORKSPACE_ROOT,
  NATIVE_BIN,
  ensureNativeBinary,
  sealVspk3V2File,
  unsealVspk3V2File,
  sealVspk3V2Buffer,
  unsealVspk3V2Buffer,
  shannonEntropy,
} = require("./auto/vspk3.js");
const {
  scanSecretsInBuffer,
  scanTarget,
} = require("./auto/scanner.js");
const { protectTarget } = require("./auto/protect.js");
const { testProtectedTarget } = require("./auto/verify.js");
const {
  spawnProtectedAsync,
  unsealTarget,
  watermarkModel,
  traceLeakedPositions,
} = require("./auto/runtime.js");
const { runBeginnerDemo } = require("./auto/demo.js");

module.exports = {
  WORKSPACE_ROOT,
  NATIVE_BIN,
  ensureNativeBinary,
  sealVspk3V2File,
  unsealVspk3V2File,
  sealVspk3V2Buffer,
  unsealVspk3V2Buffer,
  scanSecretsInBuffer,
  scanTarget,
  protectTarget,
  testProtectedTarget,
  verifyTarget: testProtectedTarget,
  spawnProtectedAsync,
  unsealTarget,
  watermarkModel,
  traceLeakedPositions,
  runBeginnerDemo,
  runDemo: runBeginnerDemo,
  shannonEntropy,
};

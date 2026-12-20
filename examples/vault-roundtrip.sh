#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Minimal end-to-end VSPK3 v2 STREAM vault roundtrip using `vibe-slayer`.
set -euo pipefail

BIN="${VIBESLAYER_BIN:-vibe-slayer}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

printf 'sensitive-ai-model-weights-sample\n' > "${WORK}/weights.bin"

"$BIN" keygen -o "${WORK}/vault.key"
"$BIN" vault seal "${WORK}/weights.bin" -o "${WORK}/weights.vsp3" \
  --key-file "${WORK}/vault.key" --asset-id "example-v1"
"$BIN" vault inspect "${WORK}/weights.vsp3" \
  --key-file "${WORK}/vault.key" --asset-id "example-v1"
"$BIN" vault unseal "${WORK}/weights.vsp3" -o "${WORK}/weights.restored" \
  --key-file "${WORK}/vault.key" --asset-id "example-v1"

cmp -s "${WORK}/weights.bin" "${WORK}/weights.restored"
echo "vault-roundtrip example OK"

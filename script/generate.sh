#!/usr/bin/env bash
#
# Regenerates pb/ from pb/schema.proto using protoc and protoc-gen-go.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

BIN_DIR="${ROOT}/build/bin"
mkdir -p "${BIN_DIR}"
if ! command -v protoc-gen-go >/dev/null 2>&1; then
    GOBIN="${BIN_DIR}" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.5
fi

PATH="${BIN_DIR}:${PATH}" go generate ./pb

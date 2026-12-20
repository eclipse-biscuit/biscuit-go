#!/usr/bin/env bash
#
# Static checks that must pass before a change is merged. Every check runs even
# if an earlier one fails so that a single run reports everything.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

failed=0

check() {
    local name="$1"
    shift
    echo "==> ${name}"
    if ! "$@"; then
        echo "FAIL: ${name}" >&2
        failed=1
    fi
}

verify_gofmt() {
    local unformatted
    unformatted=$(gofmt -s -l . | grep -v '^build/') || true
    if [ -n "${unformatted}" ]; then
        echo "files are not gofmt'd, run 'gofmt -s -w' on:" >&2
        echo "${unformatted}" >&2
        return 1
    fi
}

verify_vet() {
    # structtag is disabled because participle grammar tags are not key:"value"
    # pairs, see parser/grammar.go.
    go vet -structtag=false ./...
}

verify_gomod() {
    # Prints the changes `go mod tidy` would make and fails if there are any.
    go mod tidy -diff
}

verify_protobuf() {
    if ! command -v protoc >/dev/null 2>&1; then
        echo "protoc not found on PATH; install protobuf-compiler to verify pb/schema.pb.go" >&2
        return 1
    fi

    local bin_dir="${ROOT}/build/bin"
    mkdir -p "${bin_dir}"
    if [ ! -x "${bin_dir}/protoc-gen-go" ]; then
        GOBIN="${bin_dir}" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.5
    fi

    local tmpdir
    tmpdir=$(mktemp -d)

    local status=0
    PATH="${bin_dir}:${PATH}" protoc \
        --proto_path="${ROOT}/pb" \
        --go_out="${tmpdir}" \
        --go_opt=paths=source_relative \
        --go_opt=Mschema.proto=github.com/eclipse-biscuit/biscuit-go/v2/pb \
        schema.proto || status=$?

    # Ignore only the protoc version comment line so different distro protoc
    # patch versions do not cause false diffs while protoc-gen-go is pinned.
    if [ "${status}" -eq 0 ] && ! diff -u -I '^// 	protoc ' "${ROOT}/pb/schema.pb.go" "${tmpdir}/schema.pb.go"; then
        echo "pb/schema.pb.go is out of sync with pb/schema.proto; run 'make generate'" >&2
        status=1
    fi

    rm -rf "${tmpdir}"
    return "${status}"
}

check "gofmt" verify_gofmt
check "go vet" verify_vet
check "go mod tidy" verify_gomod
check "protobuf" verify_protobuf

exit "${failed}"

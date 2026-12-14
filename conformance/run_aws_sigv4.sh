#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AWS_C_AUTH_DIR="${AWS_C_AUTH_DIR:-}"
TMP_DIR=""

cleanup() {
    if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

if [[ -z "$AWS_C_AUTH_DIR" ]]; then
    TMP_DIR="$(mktemp -d)"
    AWS_C_AUTH_DIR="$TMP_DIR/aws-c-auth"
    echo "==> Cloning official awslabs/aws-c-auth SigV4 test suite..."
    git clone --depth 1 --filter=blob:none --sparse \
        https://github.com/awslabs/aws-c-auth.git "$AWS_C_AUTH_DIR"
    git -C "$AWS_C_AUTH_DIR" sparse-checkout set tests/aws-signing-test-suite/v4
fi

SUITE_DIR="$AWS_C_AUTH_DIR/tests/aws-signing-test-suite/v4"
if [[ ! -d "$SUITE_DIR" ]]; then
    echo "error: expected SigV4 test suite directory at $SUITE_DIR" >&2
    exit 1
fi

echo "==> Running official AWS SigV4 conformance suite (38 vectors x header + query)..."
cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p cloud-auth-sigv4 --example aws_sigv4_conformance -- "$SUITE_DIR"

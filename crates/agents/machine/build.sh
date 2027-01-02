#!/bin/bash
# Builds agents-box (and, with `tests`, the wall tests) for the sandbox machine, on a laptop of any
# kind. Nothing of ours but the finished program goes to that machine. It stops when the program
# needs a newer glibc than the one Oracle Linux 9 has (2.34).
#   crates/agents/machine/build.sh [tests]   ->  target/sandbox-machine/
set -euo pipefail
cd "$(dirname "$0")/../../.."
out="$PWD/target/sandbox-machine"
mkdir -p "$out"
docker run --rm -e WHAT="${1:-}" \
  -v "$PWD/Cargo.toml:/src/Cargo.toml:ro" -v "$PWD/Cargo.lock:/src/Cargo.lock:ro" -v "$PWD/crates:/src/crates:ro" \
  -v modlix-agents-cargo:/usr/local/cargo/registry -v modlix-agents-target:/target -v "$out:/out" \
  -w /src rust:1.94-slim-bookworm bash -euc '
    export CARGO_TARGET_DIR=/target T=x86_64-unknown-linux-gnu
    dpkg --add-architecture amd64
    apt-get update -qq && apt-get install -y -qq pkg-config libssl-dev libssl-dev:amd64 >/dev/null
    if [ "$(uname -m)" != x86_64 ]; then
      apt-get install -y -qq gcc-x86-64-linux-gnu g++-x86-64-linux-gnu libc6-dev-amd64-cross >/dev/null
      export PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_PATH_x86_64_unknown_linux_gnu=/usr/lib/x86_64-linux-gnu/pkgconfig
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc CXX_x86_64_unknown_linux_gnu=x86_64-linux-gnu-g++
      rustup target add $T 2>/dev/null
    fi
    cargo build --release --locked -p agents --bin agents-box --target $T
    cp /target/$T/release/agents-box /out/
    if [ "$WHAT" = tests ]; then
      cargo test --release --locked -p agents --lib --no-run --target $T --message-format=json \
        | grep -o "\"executable\":\"[^\"]*\"" | tail -1 | cut -d\" -f4 | xargs -I{} cp {} /out/wall-tests
    fi
    for f in /out/*; do
      need=$(grep -ao "GLIBC_2\.[0-9]*" "$f" | sort -uV | tail -1)
      [ "${need#GLIBC_2.}" -le 34 ] || { echo "$f needs $need"; exit 1; }
    done'
ls -lh "$out"

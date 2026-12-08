#!/bin/sh
# 在 alpine:3.22（原生 aarch64 + musl）里跑 kTLS 的单元测试。
#
# kTLS 是内核侧能力：容器共享 host 内核，GitHub 的 arm runner 内核带 tls ULP 时
# 两个用例会真跑一遍（握手 → 装密钥 → 双向收发）；内核没有 ULP 时用例会打印
# "this kernel has no TLS ULP" 并跳过，不会把构建判红。
#
# 与 build-in-alpine.sh 用同一套依赖与 RUSTFLAGS，target 目录复用上一次构建的
# 缓存，所以增量很快。
set -eu

apk add --no-cache build-base g++ cmake ninja perl clang clang-dev llvm-dev \
	pkgconf git curl bash linux-headers

export LIBCLANG_PATH=/usr/lib

curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"

mkdir -p /opt/slib
cp /usr/lib/libstdc++.a /opt/slib/ 2>/dev/null || true

export RUSTFLAGS="-C target-feature=-crt-static -L/opt/slib"
echo "--- ktls tests ---"
cargo test --release -p concord-tls --lib -- tests::ktls --nocapture --test-threads=1

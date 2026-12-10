#!/bin/sh
# 在 alpine:3.22（原生 aarch64 + musl）里编译 concord。
# 由 .github/workflows/build-concord-musl.yml 通过 docker run 挂载 /src 后执行：
#   docker run --rm -v "$PWD/src:/src" -w /src alpine:3.22 sh /src/.github/ci/build-in-alpine.sh
#
# 之所以单独成文件：内联在 YAML 的 sh -c 单引号里时，注释中出现反引号或单引号
# 会提前闭合引号，导致后面的命令根本没进容器（踩过一次，报
#   ls: cannot access /opt/slib: No such file or directory ）。
set -eu

# build-base=musl-gcc；cmake/ninja/perl 是 BoringSSL 与 AWS-LC 的构建依赖；
# clang 是 aws-lc-rs 的默认 C 编译器；clang-dev 提供 libclang.so，boring 的
# bindgen 0.72 硬性要求，缺了会 panic: Unable to find libclang。
# go 只被 crates/tsnet(Tailscale) 需要，缺了会自动跳过。
apk add --no-cache build-base g++ cmake ninja perl clang clang-dev llvm-dev \
	pkgconf git curl bash linux-headers

# Alpine 把 libclang.so.* 放在 /usr/lib，bindgen 不会自己去找
export LIBCLANG_PATH=/usr/lib
ls -l /usr/lib/libclang.so* || true

curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustc -vV

echo "--- prepare static libstdc++ ---"
# musl 静态目标不提供 dlopen，而 boring-sys 的构建脚本要用 bindgen 去 dlopen
# libclang.so，静态链接下 clang-sys 会报 Dynamic loading not supported。
# 所以关掉 crt-static，产物就是动态 musl，OpenWrt 自带的
# /lib/ld-musl-aarch64.so.1 可以直接加载。
#
# 但 BoringSSL 带 C++，动态链接会额外要 libstdc++.so.6，ZWRT 固件没有。
# 注意 -C link-arg=-static-libstdc++ 是无效的：GCC 只对 g++ 自己自动追加的
# 那一次 -lstdc++ 应用该开关；cargo 是把 -lstdc++ 显式写进链接行、且位置在
# link-arg 之前，ld 仍按默认 -Bdynamic 选 .so（第 4 次构建实测 NEEDED 里照样
# 有 libstdc++.so.6，就是这个原因）。
#
# 可行做法是「搜索路径优先」：造一个只装 .a 的目录放在 -L 最前面，ld 先看到
# libstdc++.a 就不会再回系统目录找 .so。
# 但不要把 libgcc_eh.a 改名成 libgcc_s.a 塞进来：rustc 给每个 crate（含
# build script）都加 -lgcc_s，静态版里 unwind-dw2-btree 依赖
# __aarch64_swp8_acq_rel（libatomic 内建），一旦被选中就是全场
# undefined reference 链接失败。libgcc_s.so.1 只有 ~100KB，随包发更省事。
mkdir -p /opt/slib
cp /usr/lib/libstdc++.a /opt/slib/
ls -l /opt/slib

export RUSTFLAGS="-C target-feature=-crt-static -L/opt/slib"
echo "--- building (jemalloc low-RSS variant = concord-cc) ---"
# --features jemalloc: musl malloc 的 free 页面永远留在堆里，RSS 不回落；
# jemalloc 版本带 narenas/dirty_decay 低驻留默认（见 bins/desktop/src/main.rs 的
# _rjem_malloc_conf），并且让 concord_platform::release_free_memory() 在 musl
# 上真正生效（arena.4096.purge）。热路径靠 tcache/arena 内 bin，不额外拷贝。
# aarch64 在 jemalloc configure 里默认 LG_PAGE=16（64 KiB 页），OpenWrt 内核是
# 4 KiB 页；pages_boot 会失败并让第一次分配返回 NULL，进程直接 abort 启动。
# 必须显式钉成 12（4 KiB），否则 concord-cc 在板子上起不来。
export JEMALLOC_SYS_WITH_LG_PAGE=12
cargo build --release --locked -p concord-desktop --features jemalloc

echo "--- stage runtime libs ---"
# 兜底：无论静态化有没有成功，都把 musl 版运行库放到产物旁边一起发。
# 万一 NEEDED 仍含 libstdc++/libgcc_s，路由器上放到 /etc/prism/core/lib
# 并用 LD_LIBRARY_PATH 指过去即可启动。
cp -L /usr/lib/libstdc++.so.6 /src/target/release/libstdc++.so.6
cp -L /usr/lib/libgcc_s.so.1 /src/target/release/libgcc_s.so.1
ls -l /src/target/release/concord \
	/src/target/release/libstdc++.so.6 \
	/src/target/release/libgcc_s.so.1

fn main() {
    println!("cargo:rerun-if-changed=c/zx_sec_shim.c");
    println!("cargo:rerun-if-changed=c/zx279133_sec.h");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
        || std::env::var_os("ZXSEC_SKIP_C_BUILD").is_some()
    {
        return;
    }

    // The bridge now keeps a pthread mutex/condvar per lane and per device.
    println!("cargo:rustc-link-lib=pthread");

    cc::Build::new()
        .file("c/zx_sec_shim.c")
        .include("c")
        // O_CLOEXEC is not visible under strict -std=c11 on glibc (musl defines it anyway).
        .define("_GNU_SOURCE", None)
        .flag_if_supported("-std=c11")
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra")
        .flag_if_supported("-Werror")
        .compile("zx279133_sec_shim");
}

#![forbid(unsafe_code)]
//! Linker settings for the Debian 13 executable.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
    {
        // Debian's loader supports RELR. Encode relative relocations compactly
        // while keeping the position-independent executable and unwind metadata.
        println!("cargo::rustc-link-arg-bin=barbican=-Wl,-z,pack-relative-relocs");
    }
}

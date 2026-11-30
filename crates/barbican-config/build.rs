//! Require the system PCRE2 that pcre2-sys probes, avoiding its older bundled fallback.
#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-env-changed=PCRE2_SYS_STATIC");
    let selection = std::env::var("PCRE2_SYS_STATIC").unwrap_or_default();
    let musl = std::env::var("TARGET").is_ok_and(|target| target.contains("musl"));
    assert!(
        selection != "1" && (!musl || selection == "0"),
        "use PCRE2_SYS_STATIC=0 and pkg-config to select system PCRE2"
    );
    pkg_config::Config::new()
        .atleast_version("10.49")
        .cargo_metadata(false)
        .probe("libpcre2-8")
        .expect("install PCRE2 >= 10.49 and expose libpcre2-8 through pkg-config");
}

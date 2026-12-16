#![forbid(unsafe_code)]

use std::env;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUSTC");

    let (major, minor) = rustc_minor_version().unwrap_or((1, 75));

    // `cargo:rustc-check-cfg` was stabilized in Rust 1.80.
    if (major, minor) >= (1, 80) {
        println!("cargo:rustc-check-cfg=cfg(isa_audit_x86_avx512)");
        println!("cargo:rustc-check-cfg=cfg(isa_audit_x86_ext)");
    }

    // AVX-512, VAES, VPCLMULQDQ, GFNI, and AVX-VNNI runtime detection stabilized in Rust 1.89+.
    if (major, minor) >= (1, 89) {
        println!("cargo:rustc-cfg=isa_audit_x86_avx512");
    }

    // Newer x86-64 extensions (sha512, avxvnniint8, avxifma, avxneconvert) in Rust 1.94+.
    if (major, minor) >= (1, 94) {
        println!("cargo:rustc-cfg=isa_audit_x86_ext");
    }
}

fn rustc_minor_version() -> Option<(u32, u32)> {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(rustc).arg("--version").output().ok()?;
    let stdout = String::from_utf8(output.stdout).ok()?;
    // Expected format: "rustc 1.98.1 (hash date)"
    let version = stdout.split_whitespace().nth(1)?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.split('-').next()?.parse::<u32>().ok()?;
    Some((major, minor))
}

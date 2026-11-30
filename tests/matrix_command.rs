use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_matrix_{tag}_{pid}_{id}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run isa-audit binary")
}

fn write_file(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, data).expect("write test file");
    p
}

/// Builds a valid little-endian ELF64 binary (`e_machine`: 62=x86-64, 183=AArch64, 243=RISC-V 64)
/// with named function / IFUNC symbols in `.text`.
fn make_elf64_with_syms(
    e_machine: u16,
    text: &[u8],
    symbols: &[(&str, u64, u64, bool)],
) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut buf = vec![0u8; 64];
    let text_off = buf.len() as u64;
    buf.extend_from_slice(text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for (name, _, _, _) in symbols {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]);
    for (idx, (_, rel_off, size, is_ifunc)) in symbols.iter().enumerate() {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_offs[idx].to_le_bytes());
        let st_type = if *is_ifunc { 10u8 } else { 2u8 };
        sym[4] = (1 << 4) | st_type;
        sym[6..8].copy_from_slice(&1u16.to_le_bytes());
        sym[8..16].copy_from_slice(&(text_vaddr + *rel_off).to_le_bytes());
        sym[16..24].copy_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&sym);
    }
    let symtab_size = (buf.len() as u64) - symtab_off;

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let shoff = buf.len() as u64;

    let push_shdr = |out: &mut Vec<u8>,
                     sh_name: u32,
                     sh_type: u32,
                     sh_flags: u64,
                     sh_addr: u64,
                     sh_offset: u64,
                     sh_size: u64,
                     sh_link: u32,
                     sh_entsize: u64| {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
        sh[16..24].copy_from_slice(&sh_addr.to_le_bytes());
        sh[24..32].copy_from_slice(&sh_offset.to_le_bytes());
        sh[32..40].copy_from_slice(&sh_size.to_le_bytes());
        sh[40..44].copy_from_slice(&sh_link.to_le_bytes());
        sh[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
        out.extend_from_slice(&sh);
    };

    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(
        &mut buf,
        1,
        1,
        0x6,
        text_vaddr,
        text_off,
        text.len() as u64,
        0,
        0,
    );
    push_shdr(
        &mut buf,
        7,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len() as u64,
        0,
        0,
    );
    push_shdr(&mut buf, 17, 3, 0, 0, strtab_off, strtab.len() as u64, 0, 0);
    push_shdr(&mut buf, 25, 2, 0, 0, symtab_off, symtab_size, 3, 24);

    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

#[test]
fn matrix_x86_64_aarch64_and_riscv64_all_formats_and_themes() {
    let dir = temp_dir("three_arches");

    // 1. x86-64 with AVX2 (4B) + FMA3 (5B) + ret -> min profile x86-64-v3
    let x86_p = write_file(
        &dir,
        "x86_v3.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
            &[("hot_kernel", 0, 10, false)],
        ),
    );
    // 2. AArch64 with ARM SVE + ret -> min profile neoverse-v1
    let arm_p = write_file(
        &dir,
        "arm_v1.elf",
        &make_elf64_with_syms(
            183,
            &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6],
            &[("sve_loop", 0, 8, false)],
        ),
    );
    // 3. RISC-V 64 with Zba (sh1add) + Zbb (rev8) + ret -> min profile rva22u64
    let rv_rva22_p = write_file(
        &dir,
        "rv_rva22.elf",
        &make_elf64_with_syms(
            243,
            &[0xB3, 0x20, 0x31, 0x20, 0x93, 0x50, 0x81, 0x6B, 0x82, 0x80],
            &[("rv_bitmanip", 0, 10, false)],
        ),
    );
    // 4. RISC-V 64 with Zbc (clmul, outside all built-in RVA profiles) -> min profile "none"
    let rv_none_p = write_file(
        &dir,
        "rv_zbc.elf",
        &make_elf64_with_syms(
            243,
            &[0xB3, 0x10, 0x31, 0x0A, 0x82, 0x80],
            &[("rv_clmul", 0, 6, false)],
        ),
    );

    // x86-64 text format
    let out = run_cli(&["matrix", x86_p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(txt.contains("minimum profile : x86-64-v3"));
    assert!(txt.contains("x86-64-v2") && txt.contains("FAIL") && txt.contains("avx2 (1)"));
    assert!(txt.contains("fma3 (1)"));
    assert!(txt.contains("x86-64-v3") && txt.contains("PASS"));

    // x86-64 JSON format
    let out = run_cli(&["matrix", x86_p.to_str().unwrap(), "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let js = String::from_utf8_lossy(&out.stdout);
    assert!(js.contains("\"mode\": \"matrix\""));
    assert!(js.contains("\"minimum_profile\": \"x86-64-v3\""));
    assert!(js.contains("\"id\": \"avx-no-fma\", \"custom\": false, \"compatible\": false"));
    assert!(js.contains("\"id\": \"x86-64-v3\", \"custom\": false, \"compatible\": true"));

    // x86-64 Markdown format
    let out = run_cli(&["matrix", x86_p.to_str().unwrap(), "--format", "markdown"]);
    assert_eq!(out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&out.stdout);
    assert!(md.contains("Minimum built-in profile: `x86-64-v3`"));
    assert!(md.contains("| `x86-64-v2` | built-in | **FAIL** |"));
    assert!(md.contains("| `x86-64-v3` | built-in | **PASS** |"));

    // x86-64 HTML format with --theme dark, light, auto + --out
    let html_dark_p = dir.join("dark.html");
    let out = run_cli(&[
        "matrix",
        x86_p.to_str().unwrap(),
        "--format",
        "html",
        "--theme",
        "dark",
        "--out",
        html_dark_p.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let html_dark = fs::read_to_string(&html_dark_p).expect("read dark html");
    assert!(html_dark.contains("<!DOCTYPE html>"));
    assert!(!html_dark.contains("<script"));
    assert!(html_dark.contains("theme: dark"));
    assert!(html_dark.contains("x86-64-v3"));

    let out = run_cli(&[
        "matrix",
        x86_p.to_str().unwrap(),
        "--format",
        "html",
        "--theme",
        "light",
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("theme: light"));

    // AArch64 subset via --profiles with CLI aliases (graviton2, graviton3, graviton4)
    let out = run_cli(&[
        "matrix",
        arm_p.to_str().unwrap(),
        "--profiles",
        "graviton2,graviton3,graviton4",
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let arm_js = String::from_utf8_lossy(&out.stdout);
    assert!(arm_js.contains("\"minimum_profile\": \"neoverse-v1\""));
    assert!(arm_js.contains("\"id\": \"armv8.2-a\", \"custom\": false, \"compatible\": false"));
    assert!(arm_js.contains("\"arm-sve\": 1"));
    assert!(arm_js.contains("\"id\": \"neoverse-v1\", \"custom\": false, \"compatible\": true"));
    assert!(arm_js.contains("\"id\": \"neoverse-v2\", \"custom\": false, \"compatible\": true"));

    // RISC-V 64 RVA22U64
    let out = run_cli(&["matrix", rv_rva22_p.to_str().unwrap(), "-f", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let rv_js = String::from_utf8_lossy(&out.stdout);
    assert!(rv_js.contains("\"minimum_profile\": \"rva22u64\""));
    assert!(rv_js.contains("\"id\": \"rva20u64\", \"custom\": false, \"compatible\": false"));
    assert!(rv_js.contains("\"id\": \"rva22u64\", \"custom\": false, \"compatible\": true"));

    // RISC-V 64 unsupported Zbc -> minimum_profile = "none"
    let out = run_cli(&["matrix", rv_none_p.to_str().unwrap(), "-f", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let rv_none_js = String::from_utf8_lossy(&out.stdout);
    assert!(rv_none_js.contains("\"minimum_profile\": \"none\""));
    assert!(rv_none_js.contains("\"rv-zbc\": 1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn matrix_respects_custom_config_profiles_allow_symbol_and_ignore_ifunc() {
    let dir = temp_dir("exemptions_custom");

    // Function 0..5: dispatch_avx2 (STT_GNU_IFUNC) -> AVX2 (vpaddd ymm0, ymm0, ymm1; ret)
    // Function 5..11: kernel_fma (STT_FUNC) -> FMA3 (vfmadd213ps; ret)
    let code = &[
        0xC5, 0xFD, 0xFE, 0xC1, 0xC3, // dispatch_avx2 (5 bytes)
        0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3, // kernel_fma (6 bytes)
    ];
    let elf_p = write_file(
        &dir,
        "mixed_dispatch.elf",
        &make_elf64_with_syms(
            62,
            code,
            &[("dispatch_avx2", 0, 5, true), ("kernel_fma", 5, 6, false)],
        ),
    );
    let cfg_p = write_file(
        &dir,
        "isa-audit.toml",
        br#"
[profiles.v3-no-fma]
extends = "x86-64-v3"
forbid = ["fma3"]
description = "x86-64-v3 without FMA3"

[profiles.v2-plus-fma]
extends = "x86-64-v2"
allow = ["avx2", "fma3"]
description = "v2 plus AVX2 and FMA3"
"#,
    );

    // 1. Without exemptions: v3-no-fma FAILs on fma3, v2-plus-fma PASSes!
    let out = run_cli(&[
        "matrix",
        elf_p.to_str().unwrap(),
        "-c",
        cfg_p.to_str().unwrap(),
        "-f",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let js = String::from_utf8_lossy(&out.stdout);
    assert!(js.contains("\"minimum_profile\": \"x86-64-v3\""));
    assert!(js.contains("\"id\": \"v3-no-fma\", \"custom\": true, \"compatible\": false"));
    assert!(js.contains("\"id\": \"v2-plus-fma\", \"custom\": true, \"compatible\": true"));

    // 2. With --ignore-ifunc: avx2 is exempted, only fma3 remains blocking v2 & v3-no-fma
    let out = run_cli(&[
        "matrix",
        elf_p.to_str().unwrap(),
        "-c",
        cfg_p.to_str().unwrap(),
        "--ignore-ifunc",
        "--profiles",
        "x86-64-v2,v3-no-fma",
        "-f",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let js_ifunc = String::from_utf8_lossy(&out.stdout);
    assert!(js_ifunc.contains("\"suppressed_instructions\": 1"));
    assert!(!js_ifunc.contains("\"avx2\""));
    assert!(js_ifunc.contains("\"fma3\": 1"));

    // 3. With --ignore-ifunc AND --allow-symbol kernel_fma=fma3:
    //    BOTH extensions exempted -> minimum_profile flips from x86-64-v3 to x86-64-v1 and v3-no-fma flips FAIL -> PASS!
    let out = run_cli(&[
        "matrix",
        elf_p.to_str().unwrap(),
        "-c",
        cfg_p.to_str().unwrap(),
        "--ignore-ifunc",
        "--allow-symbol",
        "kernel_fma=fma3",
        "--profiles",
        "x86-64-v1,v3-no-fma",
        "-f",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let js_pass = String::from_utf8_lossy(&out.stdout);
    assert!(js_pass.contains("\"minimum_profile\": \"x86-64-v1\""));
    assert!(js_pass.contains("\"suppressed_instructions\": 2"));
    assert!(js_pass.contains("\"id\": \"x86-64-v1\", \"custom\": false, \"compatible\": true"));
    assert!(js_pass.contains("\"id\": \"v3-no-fma\", \"custom\": true, \"compatible\": true"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn matrix_recursive_directory_and_cli_error_guards() {
    let dir = temp_dir("dir_and_errors");
    let sub = dir.join("dist");

    write_file(
        &sub,
        "a_base.elf",
        &make_elf64_with_syms(62, &[0x90, 0xC3], &[("main", 0, 2, false)]),
    );
    write_file(
        &sub,
        "b_avx2.elf",
        &make_elf64_with_syms(62, &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3], &[("vec", 0, 5, false)]),
    );
    write_file(
        &sub,
        "ignored.debug",
        &make_elf64_with_syms(62, &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3], &[("dbg", 0, 5, false)]),
    );
    write_file(
        &sub,
        "arm/app_arm.elf",
        &make_elf64_with_syms(
            183,
            &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6],
            &[("sve", 0, 8, false)],
        ),
    );
    write_file(&sub, "README.txt", b"not a binary\n");

    // Recursive multi-arch directory matrix in Markdown, HTML, and Text
    for fmt in ["text", "markdown", "html", "json"] {
        let out = run_cli(&[
            "matrix",
            "-r",
            sub.to_str().unwrap(),
            "--exclude",
            "*.debug",
            "--format",
            fmt,
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "matrix -r --format {fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("a_base.elf"));
        assert!(s.contains("b_avx2.elf"));
        assert!(s.contains("app_arm.elf"));
        assert!(!s.contains("ignored.debug"));
        if fmt == "html" {
            assert!(s.contains("Compatibility Grid (x86-64)"));
            assert!(s.contains("Compatibility Grid (aarch64)"));
            assert!(!s.contains("<script"));
        }
    }

    // Error guards (all must exit 2):
    // 1. Unsupported format for matrix (sarif/junit)
    let out = run_cli(&[
        "matrix",
        sub.join("a_base.elf").to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(out.status.code(), Some(2));

    // 2. Invalid --theme
    let out = run_cli(&[
        "matrix",
        sub.join("a_base.elf").to_str().unwrap(),
        "--theme",
        "neon",
    ]);
    assert_eq!(out.status.code(), Some(2));

    // 3. --profiles with no profile matching binary architecture
    let out = run_cli(&[
        "matrix",
        sub.join("a_base.elf").to_str().unwrap(),
        "--profiles",
        "graviton3,rva22u64",
    ]);
    assert_eq!(out.status.code(), Some(2));

    // 4. Help output works
    let out = run_cli(&["matrix", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("--profiles"));

    let _ = fs::remove_dir_all(&dir);
}

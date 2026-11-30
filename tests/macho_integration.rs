use std::fs;
use std::process::Command;

use isa_audit::archive::ARCHIVE_MAGIC;
use isa_audit::macho::{CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, MH_MAGIC_64};

const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
const N_SECT_EXT: u8 = 0x0F; // N_SECT (0x0E) | N_EXT (0x01)

/// Builds a synthetic little-endian 64-bit Mach-O binary with a non-exec `__cstring` section
/// (ordinal 1) and an executable `__TEXT,__text` section (ordinal 2), plus `LC_SYMTAB` symbols.
fn build_macho64(cputype: u32, text: &[u8], symbols: &[(&str, u64)]) -> Vec<u8> {
    let cstring = b"isa-audit-macho-cstring\0";
    let text_vmaddr: u64 = 0x1_0000_2000;
    let cstr_vmaddr: u64 = 0x1_0000_1000;

    let seg_cmd_size: u32 = 72 + 2 * 80; // segment_command_64 + 2 section_64
    let sym_cmd_size: u32 = 24;
    let sizeofcmds: u32 = seg_cmd_size + sym_cmd_size;
    let cstr_off: u32 = (32 + sizeofcmds + 15) & !15;

    let mut buf = vec![0u8; cstr_off as usize];
    buf.extend_from_slice(cstring);
    while buf.len() % 16 != 0 {
        buf.push(0);
    }
    let text_off = buf.len() as u32;
    buf.extend_from_slice(text);
    while buf.len() % 8 != 0 {
        buf.push(0);
    }

    let mut strtab = vec![0u8];
    let mut sym_strx = Vec::new();
    for &(name, _) in symbols {
        sym_strx.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    let stab_strx = strtab.len() as u32;
    strtab.extend_from_slice(b"debug_stab_ignored\0");

    let symoff = buf.len() as u32;
    // Include one N_STAB entry and one __cstring symbol to verify filtering.
    let mut nsyms = 0u32;
    {
        let mut stab = [0u8; 16];
        stab[0..4].copy_from_slice(&stab_strx.to_le_bytes());
        stab[4] = 0x24; // N_FUN stab (N_STAB bit set)
        stab[5] = 2;
        stab[8..16].copy_from_slice(&text_vmaddr.to_le_bytes());
        buf.extend_from_slice(&stab);
        nsyms += 1;

        let mut data_sym = [0u8; 16];
        data_sym[0..4].copy_from_slice(&stab_strx.to_le_bytes());
        data_sym[4] = N_SECT_EXT;
        data_sym[5] = 1; // __cstring (non-exec ordinal 1)
        data_sym[8..16].copy_from_slice(&cstr_vmaddr.to_le_bytes());
        buf.extend_from_slice(&data_sym);
        nsyms += 1;
    }
    for (i, &(_, rel_off)) in symbols.iter().enumerate() {
        let mut nlist = [0u8; 16];
        nlist[0..4].copy_from_slice(&sym_strx[i].to_le_bytes());
        nlist[4] = N_SECT_EXT;
        nlist[5] = 2; // __text is 1-based ordinal 2
        nlist[8..16].copy_from_slice(&(text_vmaddr + rel_off).to_le_bytes());
        buf.extend_from_slice(&nlist);
        nsyms += 1;
    }

    let stroff = buf.len() as u32;
    buf.extend_from_slice(&strtab);

    // mach_header_64
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[8..12].copy_from_slice(&0u32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    // LC_SEGMENT_64 (__TEXT) with 2 sections: __cstring (non-exec) and __text (exec)
    let seg = 32;
    buf[seg..seg + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[seg + 4..seg + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
    buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
    buf[seg + 24..seg + 32].copy_from_slice(&cstr_vmaddr.to_le_bytes());
    buf[seg + 32..seg + 40].copy_from_slice(&(0x2000u64 + text.len() as u64).to_le_bytes());
    buf[seg + 40..seg + 48].copy_from_slice(&(u64::from(cstr_off)).to_le_bytes());
    buf[seg + 48..seg + 56]
        .copy_from_slice(&((text_off - cstr_off) as u64 + text.len() as u64).to_le_bytes());
    buf[seg + 56..seg + 60].copy_from_slice(&7u32.to_le_bytes());
    buf[seg + 60..seg + 64].copy_from_slice(&5u32.to_le_bytes()); // R | X
    buf[seg + 64..seg + 68].copy_from_slice(&2u32.to_le_bytes()); // nsects = 2

    // Section 1: __TEXT,__cstring (non-executable)
    let s1 = seg + 72;
    buf[s1..s1 + 9].copy_from_slice(b"__cstring");
    buf[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
    buf[s1 + 32..s1 + 40].copy_from_slice(&cstr_vmaddr.to_le_bytes());
    buf[s1 + 40..s1 + 48].copy_from_slice(&(cstring.len() as u64).to_le_bytes());
    buf[s1 + 48..s1 + 52].copy_from_slice(&cstr_off.to_le_bytes());
    buf[s1 + 64..s1 + 68].copy_from_slice(&2u32.to_le_bytes()); // S_CSTRING_LITERALS

    // Section 2: __TEXT,__text (executable)
    let s2 = s1 + 80;
    buf[s2..s2 + 6].copy_from_slice(b"__text");
    buf[s2 + 16..s2 + 22].copy_from_slice(b"__TEXT");
    buf[s2 + 32..s2 + 40].copy_from_slice(&text_vmaddr.to_le_bytes());
    buf[s2 + 40..s2 + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[s2 + 48..s2 + 52].copy_from_slice(&text_off.to_le_bytes());
    buf[s2 + 64..s2 + 68]
        .copy_from_slice(&(S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS).to_le_bytes());

    // LC_SYMTAB
    let sym = seg + seg_cmd_size as usize;
    buf[sym..sym + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
    buf[sym + 4..sym + 8].copy_from_slice(&sym_cmd_size.to_le_bytes());
    buf[sym + 8..sym + 12].copy_from_slice(&symoff.to_le_bytes());
    buf[sym + 12..sym + 16].copy_from_slice(&nsyms.to_le_bytes());
    buf[sym + 16..sym + 20].copy_from_slice(&stroff.to_le_bytes());
    buf[sym + 20..sym + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());

    buf
}

fn build_fat_binary(slices: &[(u32, &[u8])], fat64: bool) -> Vec<u8> {
    let entry_size = if fat64 { 32 } else { 20 };
    let header_end = 8 + slices.len() * entry_size;
    let mut out = vec![0u8; header_end];
    let magic = if fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    out[0..4].copy_from_slice(&magic.to_be_bytes());
    out[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());

    for (i, &(cputype, payload)) in slices.iter().enumerate() {
        while out.len() % 16 != 0 {
            out.push(0);
        }
        let off = out.len() as u64;
        out.extend_from_slice(payload);
        let base = 8 + i * entry_size;
        out[base..base + 4].copy_from_slice(&cputype.to_be_bytes());
        out[base + 4..base + 8].copy_from_slice(&0u32.to_be_bytes());
        if fat64 {
            out[base + 8..base + 16].copy_from_slice(&off.to_be_bytes());
            out[base + 16..base + 24].copy_from_slice(&(payload.len() as u64).to_be_bytes());
            out[base + 24..base + 28].copy_from_slice(&4u32.to_be_bytes());
        } else {
            out[base + 8..base + 12].copy_from_slice(&(off as u32).to_be_bytes());
            out[base + 12..base + 16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            out[base + 16..base + 20].copy_from_slice(&4u32.to_be_bytes());
        }
    }
    out
}

fn build_bsd_archive_with_macho(member_name: &str, member_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::from(*ARCHIVE_MAGIC);
    let mut hdr = [b' '; 60];
    let mut name_padded = member_name.as_bytes().to_vec();
    while name_padded.len() % 4 != 0 || !name_padded.ends_with(&[0]) {
        name_padded.push(0);
    }
    let tag = format!("#1/{}", name_padded.len());
    hdr[..tag.len()].copy_from_slice(tag.as_bytes());
    hdr[16] = b'0';
    hdr[28] = b'0';
    hdr[34] = b'0';
    hdr[40..46].copy_from_slice(b"100644");
    let total_sz = (name_padded.len() + member_bytes.len()).to_string();
    hdr[48..48 + total_sz.len()].copy_from_slice(total_sz.as_bytes());
    hdr[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&name_padded);
    out.extend_from_slice(member_bytes);
    if (name_padded.len() + member_bytes.len()) % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn build_java_class_stub(major_version: u16) -> Vec<u8> {
    let mut class = vec![0u8; 256];
    class[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    class[4..6].copy_from_slice(&0u16.to_be_bytes());
    class[6..8].copy_from_slice(&major_version.to_be_bytes());
    class[8..10].copy_from_slice(&12u16.to_be_bytes());
    class[10] = 7; // CONSTANT_Class
    class
}

#[test]
fn cli_macho64_x86_and_arm64_scan_check_allow_symbol_and_diff() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_macho_cli_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create macho temp dir");

    // 1. x86-64 Mach-O with baseline + AVX2 + AVX-512F symbols
    let mut x86_code = Vec::new();
    x86_code.extend_from_slice(&[0x90, 0xC3]); // 0..2: _base_fn
    let avx2_off = x86_code.len() as u64;
    x86_code.extend_from_slice(&[0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B, 0xC3]); // vpermq (AVX2) + ret
    let avx512_off = x86_code.len() as u64;
    x86_code.extend_from_slice(&[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1, 0xC3]); // vaddps zmm0 (AVX-512F) + ret

    let x86_base = dir.join("app_x86_base.macho");
    let x86_avx512 = dir.join("app_x86_avx512.macho");
    fs::write(
        &x86_base,
        build_macho64(CPU_TYPE_X86_64, &[0x90, 0xC3], &[("_base_fn", 0)]),
    )
    .unwrap();
    fs::write(
        &x86_avx512,
        build_macho64(
            CPU_TYPE_X86_64,
            &x86_code,
            &[
                ("_base_fn", 0),
                ("_avx2_kernel", avx2_off),
                ("_avx512_kernel", avx512_off),
            ],
        ),
    )
    .unwrap();

    // Scan x86-64 Mach-O with --by-symbol
    let scan_x86 = Command::new(bin)
        .args([
            "scan",
            x86_avx512.to_str().unwrap(),
            "--by-symbol",
            "--format=json",
        ])
        .output()
        .expect("scan x86 macho");
    assert_eq!(scan_x86.status.code(), Some(0));
    let j = String::from_utf8_lossy(&scan_x86.stdout);
    assert!(j.contains("\"arch\": \"x86-64\""));
    assert!(j.contains("\"min_profile\": \"x86-64-v4\""));
    assert!(j.contains("\"__TEXT,__text\""));
    assert!(j.contains("\"_avx2_kernel\""));
    assert!(j.contains("\"_avx512_kernel\""));

    // Check against x86-64-v3 fails on _avx512_kernel, passes when allowlisted
    let chk_fail = Command::new(bin)
        .args([
            "check",
            x86_avx512.to_str().unwrap(),
            "--target=x86-64-v3",
            "--format=json",
        ])
        .output()
        .expect("check x86 macho fail");
    assert_eq!(chk_fail.status.code(), Some(1));
    let cf = String::from_utf8_lossy(&chk_fail.stdout);
    assert!(cf.contains("\"symbol\": \"_avx512_kernel\""));
    assert!(cf.contains("\"feature\": \"avx512f\""));

    let chk_allow = Command::new(bin)
        .args([
            "check",
            x86_avx512.to_str().unwrap(),
            "--target=x86-64-v3",
            "--allow-symbol=*_avx512*=avx512f",
            "--format=json",
        ])
        .output()
        .expect("check x86 macho allow-symbol");
    assert_eq!(chk_allow.status.code(), Some(0));
    let ca = String::from_utf8_lossy(&chk_allow.stdout);
    assert!(ca.contains("\"passed\": true"));
    assert!(ca.contains("\"suppressed_violations\": 1"));

    // Diff baseline vs AVX2+AVX512 Mach-O with --by-symbol and --ignore
    let diff_reg = Command::new(bin)
        .args([
            "diff",
            x86_base.to_str().unwrap(),
            x86_avx512.to_str().unwrap(),
            "--by-symbol",
            "--fail-on-regression",
            "--format=json",
        ])
        .output()
        .expect("diff x86 macho");
    assert_eq!(diff_reg.status.code(), Some(1));
    let dr = String::from_utf8_lossy(&diff_reg.stdout);
    assert!(dr.contains("\"_avx2_kernel\""));
    assert!(dr.contains("\"_avx512_kernel\""));

    // 2. AArch64 Mach-O with BTI, AES, DotProd, and SVE
    let mut arm_code = Vec::new();
    let bti_off = 0u64;
    arm_code.extend_from_slice(&0xD503_241Fu32.to_le_bytes()); // bti c (ARM-BTI)
    arm_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // ret
    let aes_off = arm_code.len() as u64;
    arm_code.extend_from_slice(&0x4E28_4820u32.to_le_bytes()); // aese v0.16b, v1.16b (ARM-AES)
    arm_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // ret
    let dot_off = arm_code.len() as u64;
    arm_code.extend_from_slice(&0x4E82_9420u32.to_le_bytes()); // sdot v0.4s, v1.16b, v2.16b (ARM-DOTPROD)
    arm_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // ret
    let sve_off = arm_code.len() as u64;
    arm_code.extend_from_slice(&0x0420_0020u32.to_le_bytes()); // add z0.b, z1.b, z0.b (ARM-SVE)
    arm_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // ret

    let arm_path = dir.join("app_arm64.macho");
    fs::write(
        &arm_path,
        build_macho64(
            CPU_TYPE_ARM64,
            &arm_code,
            &[
                ("_bti_entry", bti_off),
                ("_aes_block", aes_off),
                ("_dot_kernel", dot_off),
                ("_sve_kernel", sve_off),
            ],
        ),
    )
    .unwrap();

    let scan_arm = Command::new(bin)
        .args([
            "scan",
            arm_path.to_str().unwrap(),
            "--by-symbol",
            "--format=json",
        ])
        .output()
        .expect("scan arm64 macho");
    assert_eq!(scan_arm.status.code(), Some(0));
    let aj = String::from_utf8_lossy(&scan_arm.stdout);
    assert!(aj.contains("\"arch\": \"aarch64\""));
    assert!(aj.contains("\"min_profile\": \"neoverse-v2\""));
    assert!(aj.contains("\"_bti_entry\""));
    assert!(aj.contains("\"_aes_block\""));
    assert!(aj.contains("\"_dot_kernel\""));
    assert!(aj.contains("\"_sve_kernel\""));

    // Graviton3 (Neoverse V1) allows AES/DOTPROD/SVE but forbids ARM-BTI -> exit 1
    let chk_g3 = Command::new(bin)
        .args([
            "check",
            arm_path.to_str().unwrap(),
            "--target=graviton3",
            "--format=json",
        ])
        .output()
        .expect("check arm64 graviton3");
    assert_eq!(chk_g3.status.code(), Some(1));
    let cg3 = String::from_utf8_lossy(&chk_g3.stdout);
    assert!(cg3.contains("\"feature\": \"arm-bti\""));
    assert!(cg3.contains("\"symbol\": \"_bti_entry\""));

    // Graviton4 (Neoverse V2) permits all 4 extensions -> exit 0
    let chk_g4 = Command::new(bin)
        .args(["check", arm_path.to_str().unwrap(), "--target=graviton4"])
        .output()
        .expect("check arm64 graviton4");
    assert_eq!(chk_g4.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_universal_fat_binary_arch_filter_diff_walk_and_java_class_rejection() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_fat_cli_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create fat temp dir");

    // Build Universal/Fat v1 (baseline x86-64 + ARMv8.0-A arm64) and v2 (AVX2 x86-64 + ARM-SVE arm64)
    let x86_v1 = build_macho64(CPU_TYPE_X86_64, &[0x90, 0xC3], &[("_work", 0)]);
    let arm_v1 = build_macho64(
        CPU_TYPE_ARM64,
        &0xD65F_03C0u32.to_le_bytes(),
        &[("_work", 0)],
    );
    let x86_v2 = build_macho64(
        CPU_TYPE_X86_64,
        &[0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B, 0xC3], // vpermq (AVX2) + ret
        &[("_work_avx2", 0)],
    );
    let arm_v2 = build_macho64(
        CPU_TYPE_ARM64,
        &[
            0x20, 0x00, 0x20, 0x04, // SVE add
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ],
        &[("_work_sve", 0)],
    );

    let fat_v1 = dir.join("universal_v1.bin");
    let fat_v2 = dir.join("universal_v2.bin");
    let fat64_path = dir.join("universal64.bin");
    let macho_ar_path = dir.join("libmacho.a");
    let java8_path = dir.join("MainJava8.class");
    let java21_path = dir.join("MainJava21.class");

    fs::write(
        &fat_v1,
        build_fat_binary(
            &[(CPU_TYPE_X86_64, &x86_v1), (CPU_TYPE_ARM64, &arm_v1)],
            false,
        ),
    )
    .unwrap();
    fs::write(
        &fat_v2,
        build_fat_binary(
            &[(CPU_TYPE_X86_64, &x86_v2), (CPU_TYPE_ARM64, &arm_v2)],
            false,
        ),
    )
    .unwrap();
    fs::write(
        &fat64_path,
        build_fat_binary(
            &[(CPU_TYPE_X86_64, &x86_v2), (CPU_TYPE_ARM64, &arm_v2)],
            true,
        ),
    )
    .unwrap();
    fs::write(
        &macho_ar_path,
        build_bsd_archive_with_macho("kernel.o", &x86_v2),
    )
    .unwrap();
    fs::write(&java8_path, build_java_class_stub(52)).unwrap();
    fs::write(&java21_path, build_java_class_stub(65)).unwrap();

    // 1. Scan Universal/Fat binary across all 5 formats -> reports both (x86_64) and (arm64) slices
    for fmt in ["text", "json", "sarif", "markdown", "github"] {
        let out = Command::new(bin)
            .args([
                "scan",
                fat_v2.to_str().unwrap(),
                "--by-symbol",
                &format!("--format={fmt}"),
            ])
            .output()
            .expect("scan fat binary");
        assert_eq!(
            out.status.code(),
            Some(0),
            "scan fat format={fmt} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" | "json" | "markdown" => {
                assert!(
                    s.contains("(x86_64)"),
                    "format={fmt} missing (x86_64) slice"
                );
                assert!(s.contains("(arm64)"), "format={fmt} missing (arm64) slice");
            }
            "sarif" => {
                assert!(s.contains("\"version\": \"2.1.0\""));
                assert!(s.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
            }
            "github" => {
                assert!(s.contains("::notice title=isa-audit/scan::Scanned 2 file(s)"));
            }
            _ => unreachable!(),
        }
    }

    // Verify SARIF and GitHub diff annotations report both Universal/Fat slices on regression
    for fmt in ["sarif", "github"] {
        let out = Command::new(bin)
            .args([
                "diff",
                fat_v1.to_str().unwrap(),
                fat_v2.to_str().unwrap(),
                "--by-symbol",
                "--fail-on-regression",
                &format!("--format={fmt}"),
            ])
            .output()
            .expect("diff fat sarif/github");
        assert_eq!(out.status.code(), Some(1));
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("avx2"), "diff format={fmt} missing avx2");
        assert!(s.contains("arm-sve"), "diff format={fmt} missing arm-sve");
        assert!(
            s.contains("(x86_64)") || s.contains("%28x86_64%29"),
            "diff format={fmt} missing x86_64 slice"
        );
        assert!(
            s.contains("(arm64)") || s.contains("%28arm64%29"),
            "diff format={fmt} missing arm64 slice"
        );
    }

    // 2. Check Universal/Fat with --arch selects exact slice cleanly
    let chk_x86_pass = Command::new(bin)
        .args([
            "check",
            fat_v2.to_str().unwrap(),
            "--arch=x86-64",
            "--target=x86-64-v3",
            "--format=json",
        ])
        .output()
        .expect("check fat x86-64 pass");
    assert_eq!(chk_x86_pass.status.code(), Some(0));
    let cxp = String::from_utf8_lossy(&chk_x86_pass.stdout);
    assert!(cxp.contains("(x86_64)"));
    assert!(cxp.contains("\"passed\": true"));

    let chk_x86_fail = Command::new(bin)
        .args([
            "check",
            fat_v2.to_str().unwrap(),
            "--arch=x86-64",
            "--target=x86-64-v2",
        ])
        .output()
        .expect("check fat x86-64 fail");
    assert_eq!(chk_x86_fail.status.code(), Some(1));

    let chk_arm_pass = Command::new(bin)
        .args([
            "check",
            fat64_path.to_str().unwrap(),
            "--arch=arm64",
            "--target=graviton3",
            "--format=json",
        ])
        .output()
        .expect("check fat64 arm64 pass");
    assert_eq!(chk_arm_pass.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&chk_arm_pass.stdout).contains("(arm64)"));

    // Checking multi-slice Fat against single-arch profile without --arch fails exit 2 with hint
    let chk_no_arch = Command::new(bin)
        .args(["check", fat_v2.to_str().unwrap(), "--target=x86-64-v3"])
        .output()
        .expect("check fat without --arch");
    assert_eq!(chk_no_arch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&chk_no_arch.stderr).contains("--arch"));

    // 3. Diff Universal/Fat binaries (both single-slice with --arch and multi-slice without --arch)
    let diff_single = Command::new(bin)
        .args([
            "diff",
            fat_v1.to_str().unwrap(),
            fat_v2.to_str().unwrap(),
            "--arch=x86-64",
            "--by-symbol",
            "--fail-on-regression",
            "--format=json",
        ])
        .output()
        .expect("diff fat --arch x86-64");
    assert_eq!(diff_single.status.code(), Some(1));
    let ds = String::from_utf8_lossy(&diff_single.stdout);
    assert!(ds.contains("\"avx2\""));
    assert!(ds.contains("\"_work_avx2\""));

    let diff_multi = Command::new(bin)
        .args([
            "diff",
            fat_v1.to_str().unwrap(),
            fat_v2.to_str().unwrap(),
            "--by-symbol",
            "--fail-on-regression",
            "--format=json",
        ])
        .output()
        .expect("diff fat multi-slice");
    assert_eq!(diff_multi.status.code(), Some(1));
    let dm = String::from_utf8_lossy(&diff_multi.stdout);
    assert!(dm.contains("\"(x86_64)\""));
    assert!(dm.contains("\"(arm64)\""));
    assert!(dm.contains("\"_work_avx2\""));
    assert!(dm.contains("\"_work_sve\""));

    // 4. Bench on Universal/Fat binary works both unfiltered and with --arch
    let bench_fat = Command::new(bin)
        .args([
            "bench",
            fat_v2.to_str().unwrap(),
            "--iterations=2",
            "--format=json",
        ])
        .output()
        .expect("bench fat");
    assert_eq!(bench_fat.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&bench_fat.stdout).contains("\"mode\": \"bench\""));

    // 5. Recursive walk discovers Fat32, Fat64, and Mach-O .a archive while SKIPPING Java .class files!
    let walk_scan = Command::new(bin)
        .args(["scan", "-r", dir.to_str().unwrap(), "--format=json"])
        .output()
        .expect("recursive walk with fat and java class files");
    assert_eq!(
        walk_scan.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&walk_scan.stderr)
    );
    let wj = String::from_utf8_lossy(&walk_scan.stdout);
    // 3 Fat binaries (2 slices each = 6 reports) + 1 libmacho.a (1 report) = 7 reports; 2 Java .class skipped!
    assert!(
        wj.contains("\"files_scanned\": 7"),
        "unexpected walk JSON:\n{wj}"
    );
    assert!(
        wj.contains("\"skipped_non_elf\": 2"),
        "Java .class files must be skipped:\n{wj}"
    );
    assert!(!wj.contains("MainJava8.class"));
    assert!(!wj.contains("MainJava21.class"));
    assert!(wj.contains("libmacho.a"));

    let _ = fs::remove_dir_all(&dir);
}

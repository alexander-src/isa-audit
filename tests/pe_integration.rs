use std::fs;
use std::process::Command;

use isa_audit::pe::{
    DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    PE32_MAGIC, PE32_PLUS_MAGIC, PE_SIGNATURE,
};

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;

/// Builds a synthetic Windows PE32+ (or PE32 when `opt_magic == PE32_MAGIC`) image with `.text`,
/// optional `.edata` (including an optional forwarder entry), and optional COFF symbol table.
fn build_pe_image(
    machine: u16,
    opt_magic: u16,
    text_code: &[u8],
    exports: &[(&str, u32)],
    forwarder: Option<(&str, &str)>,
    coff_syms: &[(&str, u32, u8)],
) -> Vec<u8> {
    let image_base: u64 = 0x1_8000_0000;
    let text_rva: u32 = 0x1000;
    let edata_rva: u32 = 0x2000;
    let total_exports = exports.len() + usize::from(forwarder.is_some());
    let has_exports = total_exports > 0;
    let num_sections: u16 = if has_exports { 2 } else { 1 };
    let opt_size: u16 = 240;
    let pe_off: u32 = 0x80;
    let headers_end = pe_off as usize + 4 + 20 + opt_size as usize + num_sections as usize * 40;
    let text_file_off = ((headers_end + 0x1FF) & !0x1FF) as u32;
    let text_raw_size = ((text_code.len() + 0x1FF) & !0x1FF).max(0x200) as u32;

    let mut edata = Vec::new();
    if has_exports {
        let n = total_exports as u32;
        let funcs_rva = edata_rva + 40;
        let names_rva = funcs_rva + n * 4;
        let ords_rva = names_rva + n * 4;
        let strings_start_rva = ords_rva + n * 2;

        // Pre-build string pool (export names + optional forwarder target string)
        let mut str_blob = Vec::new();
        let mut name_rvas = Vec::with_capacity(total_exports);
        for &(name, _) in exports {
            name_rvas.push(strings_start_rva + str_blob.len() as u32);
            str_blob.extend_from_slice(name.as_bytes());
            str_blob.push(0);
        }
        let mut forwarder_target_rva = None;
        if let Some((fwd_name, fwd_target)) = forwarder {
            name_rvas.push(strings_start_rva + str_blob.len() as u32);
            str_blob.extend_from_slice(fwd_name.as_bytes());
            str_blob.push(0);
            forwarder_target_rva = Some(strings_start_rva + str_blob.len() as u32);
            str_blob.extend_from_slice(fwd_target.as_bytes());
            str_blob.push(0);
        }

        edata.resize(40, 0);
        edata[16..20].copy_from_slice(&1u32.to_le_bytes());
        edata[20..24].copy_from_slice(&n.to_le_bytes());
        edata[24..28].copy_from_slice(&n.to_le_bytes());
        edata[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
        edata[32..36].copy_from_slice(&names_rva.to_le_bytes());
        edata[36..40].copy_from_slice(&ords_rva.to_le_bytes());

        for &(_, fn_off) in exports {
            edata.extend_from_slice(&(text_rva + fn_off).to_le_bytes());
        }
        if let Some(fwd_rva) = forwarder_target_rva {
            edata.extend_from_slice(&fwd_rva.to_le_bytes());
        }
        for rva in name_rvas {
            edata.extend_from_slice(&rva.to_le_bytes());
        }
        for i in 0..total_exports {
            edata.extend_from_slice(&(i as u16).to_le_bytes());
        }
        edata.extend_from_slice(&str_blob);
    }

    let edata_file_off = text_file_off + text_raw_size;
    let edata_raw_size = if has_exports {
        ((edata.len() + 0x1FF) & !0x1FF).max(0x200) as u32
    } else {
        0
    };

    let mut buf = vec![0u8; (edata_file_off + edata_raw_size) as usize];
    buf[0..2].copy_from_slice(DOS_MAGIC);
    buf[60..64].copy_from_slice(&pe_off.to_le_bytes());

    let p = pe_off as usize;
    buf[p..p + 4].copy_from_slice(PE_SIGNATURE);
    let coff = p + 4;
    buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&opt_magic.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&text_rva.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    if has_exports {
        buf[opt + 112..opt + 116].copy_from_slice(&edata_rva.to_le_bytes());
        buf[opt + 116..opt + 120].copy_from_slice(&(edata.len() as u32).to_le_bytes());
    }

    let sec1 = opt + opt_size as usize;
    buf[sec1..sec1 + 5].copy_from_slice(b".text");
    buf[sec1 + 8..sec1 + 12].copy_from_slice(&(text_code.len() as u32).to_le_bytes());
    buf[sec1 + 12..sec1 + 16].copy_from_slice(&text_rva.to_le_bytes());
    buf[sec1 + 16..sec1 + 20].copy_from_slice(&text_raw_size.to_le_bytes());
    buf[sec1 + 20..sec1 + 24].copy_from_slice(&text_file_off.to_le_bytes());
    buf[sec1 + 36..sec1 + 40]
        .copy_from_slice(&(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE).to_le_bytes());

    if has_exports {
        let sec2 = sec1 + 40;
        buf[sec2..sec2 + 6].copy_from_slice(b".edata");
        buf[sec2 + 8..sec2 + 12].copy_from_slice(&(edata.len() as u32).to_le_bytes());
        buf[sec2 + 12..sec2 + 16].copy_from_slice(&edata_rva.to_le_bytes());
        buf[sec2 + 16..sec2 + 20].copy_from_slice(&edata_raw_size.to_le_bytes());
        buf[sec2 + 20..sec2 + 24].copy_from_slice(&edata_file_off.to_le_bytes());
        buf[sec2 + 36..sec2 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
    }

    buf[text_file_off as usize..text_file_off as usize + text_code.len()]
        .copy_from_slice(text_code);
    if has_exports {
        buf[edata_file_off as usize..edata_file_off as usize + edata.len()].copy_from_slice(&edata);
    }

    if !coff_syms.is_empty() {
        let sym_off = buf.len() as u32;
        let mut strtab = vec![0u8; 4];
        let mut recs = Vec::new();
        for &(name, val, class) in coff_syms {
            let mut rec = [0u8; 18];
            if name.len() <= 8 {
                rec[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                let off = strtab.len() as u32;
                rec[4..8].copy_from_slice(&off.to_le_bytes());
                strtab.extend_from_slice(name.as_bytes());
                strtab.push(0);
            }
            rec[8..12].copy_from_slice(&val.to_le_bytes());
            rec[12..14].copy_from_slice(&1i16.to_le_bytes());
            rec[14..16].copy_from_slice(&0x20u16.to_le_bytes());
            rec[16] = class;
            recs.extend_from_slice(&rec);
        }
        let st_len = strtab.len() as u32;
        strtab[0..4].copy_from_slice(&st_len.to_le_bytes());
        buf.extend_from_slice(&recs);
        buf.extend_from_slice(&strtab);
        buf[coff + 8..coff + 12].copy_from_slice(&sym_off.to_le_bytes());
        buf[coff + 12..coff + 16].copy_from_slice(&(coff_syms.len() as u32).to_le_bytes());
    }

    buf
}

// x86-64 sequences
const X86_AVX2_VPERMQ: &[u8] = &[0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B, 0xC3]; // vpermq ymm0,ymm1,0x1b; ret (7B)
const X86_AVX512F_VADDPS: &[u8] = &[0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2, 0xC3]; // vaddps zmm0,zmm1,zmm2; ret (7B)
const X86_FMA3_VFMADD: &[u8] = &[0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3]; // vfmadd213ps xmm0,xmm1,xmm2; ret (6B)

// AArch64 sequences
const ARM_AES_RET: &[u8] = &[0x20, 0x48, 0x28, 0x4E, 0xC0, 0x03, 0x5F, 0xD6]; // aese v0.16b, v1.16b; ret (8B)
const ARM_DOTPROD_RET: &[u8] = &[0x20, 0x94, 0x82, 0x4E, 0xC0, 0x03, 0x5F, 0xD6]; // sdot v0.4s, v1.16b, v2.16b; ret (8B)
const ARM_SVE_ADD_RET: &[u8] = &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6]; // add z0.d, z1.d, z2.d; ret (8B)

#[test]
fn cli_pe32plus_x86_64_exe_and_dll_exports_coff_allow_symbol_diff_and_html() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("isa_audit_pe_x86_{pid}"));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let exe_v1 = root.join("app_v1.exe");
    let dll_v2 = root.join("native_v2.dll");

    // v1 .exe: AVX2 export + a forwarder entry pointing into .edata (must be ignored safely)
    fs::write(
        &exe_v1,
        build_pe_image(
            IMAGE_FILE_MACHINE_AMD64,
            PE32_PLUS_MAGIC,
            X86_AVX2_VPERMQ,
            &[("avx2_compute", 0)],
            Some(("forwarded_alloc", "NTDLL.RtlAllocateHeap")),
            &[],
        ),
    )
    .unwrap();

    // v2 .dll: AVX2 export (0), AVX-512F export (7), FMA3 COFF-only long symbol (14)
    let mut v2_code = Vec::new();
    v2_code.extend_from_slice(X86_AVX2_VPERMQ);
    v2_code.extend_from_slice(X86_AVX512F_VADDPS);
    v2_code.extend_from_slice(X86_FMA3_VFMADD);
    fs::write(
        &dll_v2,
        build_pe_image(
            IMAGE_FILE_MACHINE_AMD64,
            PE32_PLUS_MAGIC,
            &v2_code,
            &[("avx2_compute", 0), ("avx512_dispatch", 7)],
            Some(("forwarded_alloc", "NTDLL.RtlAllocateHeap")),
            &[("internal_fma3_helper_kernel", 14, IMAGE_SYM_CLASS_STATIC)],
        ),
    )
    .unwrap();

    // 1. scan --by-symbol across all 6 formats
    for fmt in ["text", "json", "sarif", "markdown", "github", "html"] {
        let out = Command::new(bin)
            .args([
                "scan",
                dll_v2.to_str().unwrap(),
                "--by-symbol",
                "--format",
                fmt,
            ])
            .output()
            .expect("scan PE32+ dll");
        assert_eq!(out.status.code(), Some(0), "scan --format {fmt} failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" => {
                assert!(stdout.contains("arch          : x86-64"));
                assert!(stdout.contains("min-profile   : x86-64-v4"));
                assert!(stdout.contains("avx512_dispatch"));
                assert!(stdout.contains("avx2_compute"));
                assert!(stdout.contains("internal_fma3_helper_kernel"));
                assert!(!stdout.contains("forwarded_alloc"));
            }
            "json" => {
                assert!(stdout.contains("\"arch\": \"x86-64\""));
                assert!(stdout.contains("\"min_profile\": \"x86-64-v4\""));
                assert!(stdout.contains("\"avx512f\": 1"));
                assert!(stdout.contains("\"avx2\": 1"));
                assert!(stdout.contains("\"fma3\": 1"));
            }
            "html" => {
                assert!(stdout.starts_with("<!DOCTYPE html>"));
                assert!(stdout.contains("avx512_dispatch"));
                assert!(stdout.contains("internal_fma3_helper_kernel"));
            }
            "sarif" => assert!(stdout.contains("\"version\": \"2.1.0\"")),
            "markdown" => assert!(stdout.contains("`x86-64-v4`")),
            "github" => assert!(stdout.contains("::notice")),
            _ => unreachable!(),
        }
    }

    // 2. check --target x86-64-v3 fails on avx512_dispatch at ImageBase + 0x1007
    let check_fail = Command::new(bin)
        .args(["check", dll_v2.to_str().unwrap(), "--target", "x86-64-v3"])
        .output()
        .expect("check PE32+ fail");
    assert_eq!(check_fail.status.code(), Some(1));
    let cf_out = String::from_utf8_lossy(&check_fail.stdout);
    assert!(cf_out.contains("AVX-512F"));
    assert!(cf_out.contains("avx512_dispatch+0x0"));
    assert!(cf_out.contains("0x000180001007"));

    // 3. --allow-symbol exempts the runtime-dispatched AVX-512 export -> exit 0
    let check_allow = Command::new(bin)
        .args([
            "check",
            dll_v2.to_str().unwrap(),
            "--target",
            "x86-64-v3",
            "--allow-symbol",
            "avx512_dispatch=avx512f",
        ])
        .output()
        .expect("check PE32+ allow-symbol");
    assert_eq!(check_allow.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&check_allow.stdout).contains("suppressed: 1"));

    // 4. diff v1 .exe vs v2 .dll with --by-symbol and --format html -> exit 1
    let diff_html = Command::new(bin)
        .args([
            "diff",
            exe_v1.to_str().unwrap(),
            dll_v2.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "html",
            "--fail-on-regression",
        ])
        .output()
        .expect("diff PE32+ html");
    assert_eq!(diff_html.status.code(), Some(1));
    let dh = String::from_utf8_lossy(&diff_html.stdout);
    assert!(dh.starts_with("<!DOCTYPE html>"));
    assert!(dh.contains("REGRESSED"));
    assert!(dh.contains("+ AVX-512F"));
    assert!(dh.contains("+ FMA3"));
    assert!(dh.contains("avx512_dispatch"));
    assert!(dh.contains("internal_fma3_helper_kernel"));

    // 5. bench on PE32+ reports trimmed executable bytes (20 bytes, not padded 512)
    let bench = Command::new(bin)
        .args([
            "bench",
            dll_v2.to_str().unwrap(),
            "--iterations",
            "3",
            "--format",
            "json",
        ])
        .output()
        .expect("bench PE32+");
    assert_eq!(bench.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&bench.stdout).contains("\"executable_bytes\": 20"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_pe32plus_arm64_dll_and_recursive_walk_skipping_non_pe_mz_stubs() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("isa_audit_pe_arm64_{pid}"));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("x86")).unwrap();
    fs::create_dir_all(root.join("arm64")).unwrap();
    fs::create_dir_all(root.join("junk")).unwrap();

    // ARM64 PE32+ DLL with AES, DOTPROD, and SVE across 3 named exports
    let mut arm_code = Vec::new();
    arm_code.extend_from_slice(ARM_AES_RET);
    arm_code.extend_from_slice(ARM_DOTPROD_RET);
    arm_code.extend_from_slice(ARM_SVE_ADD_RET);
    let arm_dll = root.join("arm64/arm_kern.dll");
    fs::write(
        &arm_dll,
        build_pe_image(
            IMAGE_FILE_MACHINE_ARM64,
            PE32_PLUS_MAGIC,
            &arm_code,
            &[("aes_block", 0), ("dot_gemm", 8), ("sve_reduce", 16)],
            None,
            &[],
        ),
    )
    .unwrap();

    // Also add an x86-64 PE32+ .exe into x86/
    let x86_exe = root.join("x86/app.exe");
    fs::write(
        &x86_exe,
        build_pe_image(
            IMAGE_FILE_MACHINE_AMD64,
            PE32_PLUS_MAGIC,
            X86_AVX2_VPERMQ,
            &[("main_avx2", 0)],
            None,
            &[],
        ),
    )
    .unwrap();

    // Non-PE MZ files + 32-bit PE32 DLL that `-r` must cleanly skip
    let dos_stub = root.join("junk/dos_stub.exe");
    let mut stub_bytes = vec![0u8; 128];
    stub_bytes[0..2].copy_from_slice(b"MZ");
    stub_bytes[60..64].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    fs::write(&dos_stub, &stub_bytes).unwrap();

    let text_mz = root.join("junk/notes_mz.txt");
    fs::write(&text_mz, "MZ plain text file starting with MZ bytes\n").unwrap();

    let legacy32 = root.join("junk/legacy32.dll");
    fs::write(
        &legacy32,
        build_pe_image(
            IMAGE_FILE_MACHINE_I386,
            PE32_MAGIC,
            &[0x90, 0xC3],
            &[],
            None,
            &[],
        ),
    )
    .unwrap();

    // 1. ARM64 PE32+ scan --by-symbol --format json
    let arm_scan = Command::new(bin)
        .args([
            "scan",
            arm_dll.to_str().unwrap(),
            "--by-symbol",
            "--format",
            "json",
        ])
        .output()
        .expect("scan ARM64 PE32+");
    assert_eq!(arm_scan.status.code(), Some(0));
    let as_out = String::from_utf8_lossy(&arm_scan.stdout);
    assert!(as_out.contains("\"arch\": \"aarch64\""));
    assert!(as_out.contains("\"min_profile\": \"neoverse-v1\""));
    assert!(as_out.contains("\"arm-aes\": 1"));
    assert!(as_out.contains("\"arm-dotprod\": 1"));
    assert!(as_out.contains("\"arm-sve\": 1"));
    assert!(as_out.contains("\"symbol\": \"aes_block\""));
    assert!(as_out.contains("\"symbol\": \"dot_gemm\""));
    assert!(as_out.contains("\"symbol\": \"sve_reduce\""));

    // 2. ARM64 PE32+ policy check: passes graviton3, fails graviton2 on SVE, passes with --allow-symbol
    let g3_ok = Command::new(bin)
        .args(["check", arm_dll.to_str().unwrap(), "--target", "graviton3"])
        .output()
        .expect("check ARM64 graviton3");
    assert_eq!(g3_ok.status.code(), Some(0));

    let g2_fail = Command::new(bin)
        .args(["check", arm_dll.to_str().unwrap(), "--target", "graviton2"])
        .output()
        .expect("check ARM64 graviton2");
    assert_eq!(g2_fail.status.code(), Some(1));
    let g2_out = String::from_utf8_lossy(&g2_fail.stdout);
    assert!(g2_out.contains("ARM-SVE"));
    assert!(g2_out.contains("sve_reduce"));

    let g2_allow = Command::new(bin)
        .args([
            "check",
            arm_dll.to_str().unwrap(),
            "--target",
            "graviton2",
            "--allow-symbol",
            "sve_reduce=arm-sve",
        ])
        .output()
        .expect("check ARM64 graviton2 allow-symbol");
    assert_eq!(g2_allow.status.code(), Some(0));

    // 3. Recursive directory walk discovers both PE32+ binaries and skips all 3 non-PE32+ MZ files
    let walk_scan = Command::new(bin)
        .args(["scan", "-r", root.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("recursive walk PE32+");
    assert_eq!(walk_scan.status.code(), Some(0));
    let ws_out = String::from_utf8_lossy(&walk_scan.stdout);
    assert!(ws_out.contains("\"files_scanned\": 2"));
    assert!(ws_out.contains("\"skipped_non_elf\": 3"));
    assert!(ws_out.contains("arm_kern.dll"));
    assert!(ws_out.contains("app.exe"));
    assert!(!ws_out.contains("dos_stub.exe"));
    assert!(!ws_out.contains("legacy32.dll"));

    // 4. Explicit non-PE MZ stub and 32-bit PE32 file return informative exit-2 errors
    let stub_err = Command::new(bin)
        .args(["scan", dos_stub.to_str().unwrap()])
        .output()
        .expect("scan dos stub");
    assert_eq!(stub_err.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stub_err.stderr).contains("missing 'PE\\0\\0' signature"));

    let pe32_err = Command::new(bin)
        .args(["scan", legacy32.to_str().unwrap()])
        .output()
        .expect("scan pe32");
    assert_eq!(pe32_err.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&pe32_err.stderr).contains("32-bit PE32"));

    let _ = fs::remove_dir_all(&root);
}

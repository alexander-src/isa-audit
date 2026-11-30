use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use isa_audit::analyzer::AuditReport;
use isa_audit::archive::ARCHIVE_MAGIC;
use isa_audit::isa::{IsaFeature, TargetArch};
use isa_audit::pe::IMAGE_FILE_MACHINE_AMD64;
use isa_audit::report::{render_batch_csv, render_csv};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_csv_mem_{tag}_{pid}_{id}"));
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

fn make_elf64(e_machine: u16, text: &[u8]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut buf = vec![0u8; 64];
    let text_off = buf.len() as u64;
    buf.extend_from_slice(text);
    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0";
    buf.extend_from_slice(shstrtab);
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
                     sh_size: u64| {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
        sh[16..24].copy_from_slice(&sh_addr.to_le_bytes());
        sh[24..32].copy_from_slice(&sh_offset.to_le_bytes());
        sh[32..40].copy_from_slice(&sh_size.to_le_bytes());
        out.extend_from_slice(&sh);
    };
    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0);
    push_shdr(&mut buf, 1, 1, 0x6, text_vaddr, text_off, text.len() as u64);
    push_shdr(&mut buf, 7, 3, 0, 0, shstrtab_off, shstrtab.len() as u64);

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
    buf[60..62].copy_from_slice(&3u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

fn make_coff64_obj(machine: u16, code: &[u8]) -> Vec<u8> {
    let text_off: u32 = 20 + 40;
    let mut buf = vec![0u8; 20 + 40];
    buf[0..2].copy_from_slice(&machine.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[20..25].copy_from_slice(b".text");
    buf[20 + 16..20 + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
    buf[20 + 20..20 + 24].copy_from_slice(&text_off.to_le_bytes());
    buf[20 + 36..20 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    buf.extend_from_slice(code);
    buf
}

fn push_ar_raw(out: &mut Vec<u8>, raw_name: &str, payload: &[u8]) {
    let mut hdr = [b' '; 60];
    let nb = raw_name.as_bytes();
    assert!(nb.len() <= 16);
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[16] = b'0';
    hdr[28] = b'0';
    hdr[34] = b'0';
    hdr[40..46].copy_from_slice(b"100644");
    let sz = payload.len().to_string();
    hdr[48..48 + sz.len()].copy_from_slice(sz.as_bytes());
    hdr[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(b'\n');
    }
}

/// Builds a GNU `ar` archive using a `//` extended filename table for long/nested names.
fn make_gnu_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = ARCHIVE_MAGIC.to_vec();
    let mut long_names = Vec::new();
    let mut raw_names = Vec::with_capacity(members.len());

    for &(name, _) in members {
        if name.len() <= 15 && !name.contains('/') && !name.contains('\\') {
            raw_names.push(format!("{name}/"));
        } else {
            let off = long_names.len();
            long_names.extend_from_slice(name.as_bytes());
            long_names.extend_from_slice(b"/\n");
            raw_names.push(format!("/{off}"));
        }
    }

    if !long_names.is_empty() {
        push_ar_raw(&mut out, "//", &long_names);
    }
    for (raw_name, &(_, payload)) in raw_names.iter().zip(members.iter()) {
        push_ar_raw(&mut out, raw_name, payload);
    }
    out
}

/// Strict zero-dependency RFC 4180 CSV parser validating syntax and returning rows of fields.
fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, String> {
    let bytes = input.as_bytes();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let mut row: Vec<String> = Vec::new();
        loop {
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut field = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            field.push('"');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        field.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("unclosed quoted CSV field".to_string());
                }
                row.push(field);
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    continue;
                }
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'\n' && bytes[i] != b'\r'
                {
                    if bytes[i] == b'"' {
                        return Err("unescaped quote inside unquoted CSV field".to_string());
                    }
                    i += 1;
                }
                row.push(input[start..i].to_string());
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    continue;
                }
            }

            if i < bytes.len() {
                if bytes[i] == b'\r' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\n' {
                        i += 1;
                    }
                } else if bytes[i] == b'\n' {
                    i += 1;
                } else {
                    return Err(format!(
                        "unexpected trailing byte {} after CSV field",
                        bytes[i]
                    ));
                }
            }
            break;
        }
        rows.push(row);
    }

    Ok(rows)
}

#[test]
fn scan_and_check_csv_single_and_batch_schema_and_values() {
    let dir = temp_dir("scan_check_csv");

    // x86-64: AVX (vaddps) + FMA3 (vfmadd213ps) + baseline ret
    let x86_avx_fma = make_elf64(
        62,
        &[
            0xC5, 0xF0, 0x58, 0xC2, // vaddps (AVX)
            0xC4, 0xE2, 0x75, 0xA8, 0xC2, // vfmadd213ps (FMA3)
            0xC3, // ret (baseline)
        ],
    );
    // x86-64 baseline only
    let x86_base = make_elf64(62, &[0x90, 0xC3]);
    // AArch64: ARM-LSE (cas) + ret
    let mut arm_code = Vec::new();
    arm_code.extend_from_slice(&0xC8A0_7C41u32.to_le_bytes());
    arm_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
    let arm_elf = make_elf64(183, &arm_code);
    // RISC-V 64: RV-Zba (sh2add) + c.ret
    let mut rv_code = Vec::new();
    rv_code.extend_from_slice(&0x20C5_C533u32.to_le_bytes());
    rv_code.extend_from_slice(&0x8082u16.to_le_bytes());
    let rv_elf = make_elf64(243, &rv_code);

    // NTFS-safe filename containing comma and '=' to exercise CLI CSV quoting
    let comma_elf = write_file(&dir, "mixed/lib,v1=demo.elf", &x86_avx_fma);
    let _arm_path = write_file(&dir, "mixed/arm_lse.elf", &arm_elf);
    let _rv_path = write_file(&dir, "mixed/rv_zba.elf", &rv_elf);
    let coff_obj = make_coff64_obj(IMAGE_FILE_MACHINE_AMD64, &[0xC5, 0xF0, 0x58, 0xC2, 0xC3]);
    let _obj_path = write_file(&dir, "mixed/unit.obj", &coff_obj);
    let ar_bytes = make_gnu_archive(&[("base.o", &x86_base)]);
    let _ar_path = write_file(&dir, "mixed/libbase.a", &ar_bytes);

    let expected_header = vec![
        "path",
        "arch",
        "container",
        "profile",
        "status",
        "min_profile",
        "total_insns",
        "non_baseline_insns",
        "features",
        "violation_count",
    ];

    // 1. Single-file scan --format csv
    let scan_single = run_cli(&["scan", comma_elf.to_str().unwrap(), "--format", "csv"]);
    assert_eq!(scan_single.status.code(), Some(0));
    let csv = String::from_utf8_lossy(&scan_single.stdout);
    let rows = parse_rfc4180_csv(&csv).expect("single scan CSV must be valid RFC 4180");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], expected_header);
    assert_eq!(rows[1][0], comma_elf.to_string_lossy());
    assert_eq!(rows[1][1], "x86-64");
    assert_eq!(rows[1][2], "elf64");
    assert_eq!(rows[1][3], "");
    assert_eq!(rows[1][4], "SCAN");
    assert_eq!(rows[1][5], "x86-64-v3");
    assert_eq!(rows[1][6], "3");
    assert_eq!(rows[1][7], "2");
    assert_eq!(rows[1][8], "avx;fma3");
    assert_eq!(rows[1][9], "0");

    // 2. Single-file check --format csv (PASS and FAIL)
    let check_pass = run_cli(&[
        "check",
        comma_elf.to_str().unwrap(),
        "--target",
        "x86-64-v3",
        "--format",
        "csv",
    ]);
    assert_eq!(check_pass.status.code(), Some(0));
    let pass_rows =
        parse_rfc4180_csv(&String::from_utf8_lossy(&check_pass.stdout)).expect("valid pass CSV");
    assert_eq!(pass_rows.len(), 2);
    assert_eq!(pass_rows[1][3], "x86-64-v3");
    assert_eq!(pass_rows[1][4], "PASS");
    assert_eq!(pass_rows[1][9], "0");

    let check_fail = run_cli(&[
        "check",
        comma_elf.to_str().unwrap(),
        "--target",
        "avx-no-fma",
        "--format",
        "csv",
    ]);
    assert_eq!(check_fail.status.code(), Some(1));
    let fail_rows =
        parse_rfc4180_csv(&String::from_utf8_lossy(&check_fail.stdout)).expect("valid fail CSV");
    assert_eq!(fail_rows.len(), 2);
    assert_eq!(fail_rows[1][3], "avx-no-fma");
    assert_eq!(fail_rows[1][4], "FAIL");
    assert_eq!(fail_rows[1][9], "1");

    // 3. Recursive batch scan -r --format csv across mixed arches and containers
    let mixed_dir = dir.join("mixed");
    let batch_csv_out = dir.join("batch.csv");
    let batch_scan = run_cli(&[
        "scan",
        "-r",
        mixed_dir.to_str().unwrap(),
        "--format",
        "csv",
        "--out",
        batch_csv_out.to_str().unwrap(),
    ]);
    assert_eq!(
        batch_scan.status.code(),
        Some(0),
        "batch scan csv failed: {}",
        String::from_utf8_lossy(&batch_scan.stderr)
    );
    assert!(batch_scan.stdout.is_empty());
    let raw_batch = fs::read_to_string(&batch_csv_out).expect("read batch.csv");
    let batch_rows = parse_rfc4180_csv(&raw_batch).expect("batch scan CSV must be valid RFC 4180");
    assert_eq!(batch_rows[0], expected_header);
    assert_eq!(batch_rows.len(), 6); // header + 5 targets
    for row in &batch_rows {
        assert_eq!(row.len(), 10);
    }

    let find_row = |needle: &str| {
        batch_rows[1..]
            .iter()
            .find(|r| r[0].contains(needle))
            .unwrap_or_else(|| panic!("missing row for '{needle}' in:\n{raw_batch}"))
    };
    assert_eq!(find_row("lib,v1=demo.elf")[2], "elf64");
    assert_eq!(find_row("arm_lse.elf")[1], "aarch64");
    assert_eq!(find_row("arm_lse.elf")[8], "arm-lse");
    assert_eq!(find_row("rv_zba.elf")[1], "riscv64");
    assert_eq!(find_row("rv_zba.elf")[8], "rv-zba");
    assert_eq!(find_row("unit.obj")[2], "coff64");
    assert_eq!(find_row("libbase.a")[2], "archive");
    assert_eq!(find_row("libbase.a")[8], "");

    // 4. Recursive batch check -r --format csv
    let check_dir = dir.join("x86_batch");
    write_file(&check_dir, "pass.elf", &x86_base);
    write_file(&check_dir, "fail.elf", &x86_avx_fma);
    let batch_check = run_cli(&[
        "check",
        "-r",
        check_dir.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--format",
        "csv",
    ]);
    assert_eq!(batch_check.status.code(), Some(1));
    let bc_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&batch_check.stdout))
        .expect("batch check CSV must be valid RFC 4180");
    assert_eq!(bc_rows.len(), 3);
    let pass_r = bc_rows[1..]
        .iter()
        .find(|r| r[0].ends_with("pass.elf"))
        .unwrap();
    let fail_r = bc_rows[1..]
        .iter()
        .find(|r| r[0].ends_with("fail.elf"))
        .unwrap();
    assert_eq!(pass_r[4], "PASS");
    assert_eq!(pass_r[9], "0");
    assert_eq!(fail_r[4], "FAIL");
    assert_eq!(fail_r[9], "2");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn csv_hostile_paths_quoting_and_formula_chars_roundtrip_strict_rfc4180() {
    let hostile_paths = [
        "dir,with,commas/app\"quoted\".elf",
        "line1\nline2\r\nline3.elf",
        "=CMD|'/C calc'!A0,report\"1\".elf",
        "+1+1/@SUM(A1:B2)-2.elf",
    ];
    let reports: Vec<AuditReport> = hostile_paths
        .iter()
        .map(|&p| AuditReport {
            path: p.to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: Some("prod,\"v3\"".to_string()),
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 16,
            total_instructions: 4,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Baseline, 2), (IsaFeature::Fma3, 2)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 2,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        })
        .collect();

    let single_csv = render_csv(&reports[0]);
    let single_rows = parse_rfc4180_csv(&single_csv).expect("single hostile CSV valid");
    assert_eq!(single_rows.len(), 2);
    assert_eq!(single_rows[1].len(), 10);
    assert_eq!(single_rows[1][0], hostile_paths[0]);
    assert_eq!(single_rows[1][3], "prod,\"v3\"");

    let batch_csv = render_batch_csv(&reports);
    let batch_rows = parse_rfc4180_csv(&batch_csv).expect("batch hostile CSV valid");
    assert_eq!(batch_rows.len(), 1 + hostile_paths.len());
    for (row, &expected_path) in batch_rows[1..].iter().zip(hostile_paths.iter()) {
        assert_eq!(row.len(), 10);
        assert_eq!(row[0], expected_path);
        assert_eq!(row[3], "prod,\"v3\"");
        assert_eq!(row[4], "FAIL");
        assert_eq!(row[7], "2");
        assert_eq!(row[8], "fma3");
        assert_eq!(row[9], "2");
    }
}

#[test]
fn archive_member_filter_unix_a_and_windows_coff_lib_across_scan_check_matrix() {
    let dir = temp_dir("member_filter");

    // Machine-code snippets for x86-64 tiers:
    let base_code = [0x90u8, 0xC3]; // x86-64-v1
    let avx_code = [0xC5u8, 0xF0, 0x58, 0xC2, 0xC3]; // avx-no-fma
    let fma3_code = [0xC4u8, 0xE2, 0x75, 0xA8, 0xC2, 0xC3]; // x86-64-v3
    let avx512f_code = [0x62u8, 0xF1, 0x7C, 0x48, 0x58, 0xC2, 0xC3]; // vaddps zmm0,zmm0,zmm2 (x86-64-v4)

    // 1. Unix `.a` static archive with flat and nested member paths
    let o_base = make_elf64(62, &base_code);
    let o_avx = make_elf64(62, &avx_code);
    let o_fma3 = make_elf64(62, &fma3_code);
    let o_avx512 = make_elf64(62, &avx512f_code);
    let unix_a = write_file(
        &dir,
        "libvendor.a",
        &make_gnu_archive(&[
            ("core_base.o", &o_base),
            ("core_avx.o", &o_avx),
            ("vendor/dispatch_fma3.o", &o_fma3),
            ("tests/avx512_bench.o", &o_avx512),
        ]),
    );

    // Unfiltered: all 4 members scanned -> min_profile x86-64-v4
    let full = run_cli(&["scan", unix_a.to_str().unwrap(), "--format", "json"]);
    assert_eq!(full.status.code(), Some(0));
    let full_j = String::from_utf8_lossy(&full.stdout);
    assert!(full_j.contains("\"min_profile\": \"x86-64-v4\""));
    assert!(full_j.contains("\"core_base.o\""));
    assert!(full_j.contains("\"tests/avx512_bench.o\""));

    // --member "core_*.o": only 2 members -> avx-no-fma
    let only_core = run_cli(&[
        "scan",
        unix_a.to_str().unwrap(),
        "--member",
        "core_*.o",
        "--format",
        "json",
    ]);
    assert_eq!(only_core.status.code(), Some(0));
    let core_j = String::from_utf8_lossy(&only_core.stdout);
    assert!(core_j.contains("\"min_profile\": \"avx-no-fma\""));
    assert!(core_j.contains("\"core_base.o\""));
    assert!(core_j.contains("\"core_avx.o\""));
    assert!(!core_j.contains("dispatch_fma3.o"));
    assert!(!core_j.contains("avx512_bench.o"));

    // --member + --exclude-member precedence: exclude beats include
    let excl_wins = run_cli(&[
        "scan",
        unix_a.to_str().unwrap(),
        "--member",
        "core_*.o",
        "--exclude-member",
        "*_avx.o",
        "--format",
        "json",
    ]);
    assert_eq!(excl_wins.status.code(), Some(0));
    let excl_j = String::from_utf8_lossy(&excl_wins.stdout);
    assert!(excl_j.contains("\"min_profile\": \"x86-64-v1\""));
    assert!(excl_j.contains("\"core_base.o\""));
    assert!(!excl_j.contains("core_avx.o"));

    // Path glob matching nested archive member ("vendor/*.o")
    let nested_only = run_cli(&[
        "scan",
        unix_a.to_str().unwrap(),
        "--member",
        "vendor/*.o",
        "--format",
        "json",
    ]);
    assert_eq!(nested_only.status.code(), Some(0));
    let nested_j = String::from_utf8_lossy(&nested_only.stdout);
    assert!(nested_j.contains("\"min_profile\": \"x86-64-v3\""));
    assert!(nested_j.contains("\"vendor/dispatch_fma3.o\""));
    assert!(!nested_j.contains("core_base.o"));

    // check --target x86-64-v3 fails unfiltered, passes when tests/* is excluded
    let check_unfiltered = run_cli(&["check", unix_a.to_str().unwrap(), "--target", "x86-64-v3"]);
    assert_eq!(check_unfiltered.status.code(), Some(1));
    let check_filtered = run_cli(&[
        "check",
        unix_a.to_str().unwrap(),
        "--target",
        "x86-64-v3",
        "--exclude-member",
        "tests/*",
        "--format",
        "csv",
    ]);
    assert_eq!(check_filtered.status.code(), Some(0));
    let cf_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&check_filtered.stdout))
        .expect("filtered check CSV valid");
    assert_eq!(cf_rows[1][2], "archive");
    assert_eq!(cf_rows[1][4], "PASS");
    assert_eq!(cf_rows[1][5], "x86-64-v3");

    // matrix --format csv respects --exclude-member
    let mat_full = run_cli(&["matrix", unix_a.to_str().unwrap(), "--format", "csv"]);
    assert_eq!(mat_full.status.code(), Some(0));
    let mat_full_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&mat_full.stdout)).unwrap();
    assert_eq!(mat_full_rows[1][2], "x86-64-v4");

    let mat_filt = run_cli(&[
        "matrix",
        unix_a.to_str().unwrap(),
        "--exclude-member",
        "*avx512*",
        "--format",
        "csv",
    ]);
    assert_eq!(mat_filt.status.code(), Some(0));
    let mat_filt_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&mat_filt.stdout)).unwrap();
    assert_eq!(mat_filt_rows[1][2], "x86-64-v3");

    // 2. Windows COFF64 `.lib` static archive with backslash member paths
    let c_base = make_coff64_obj(IMAGE_FILE_MACHINE_AMD64, &base_code);
    let c_fma3 = make_coff64_obj(IMAGE_FILE_MACHINE_AMD64, &fma3_code);
    let c_avx512 = make_coff64_obj(IMAGE_FILE_MACHINE_AMD64, &avx512f_code);
    let win_lib = write_file(
        &dir,
        "native.lib",
        &make_gnu_archive(&[
            (r"build\Release\core_base.obj", &c_base),
            (r"build\Release\simd_fma3.obj", &c_fma3),
            (r"build\Release\opt_avx512.obj", &c_avx512),
        ]),
    );

    // Basename glob matches Windows backslash member path
    let lib_base = run_cli(&[
        "scan",
        win_lib.to_str().unwrap(),
        "--member",
        "*_base.obj",
        "--format",
        "json",
    ]);
    assert_eq!(lib_base.status.code(), Some(0));
    let lib_base_j = String::from_utf8_lossy(&lib_base.stdout);
    assert!(lib_base_j.contains("\"min_profile\": \"x86-64-v1\""));
    assert!(lib_base_j.contains("core_base.obj"));
    assert!(!lib_base_j.contains("simd_fma3.obj"));

    // Forward-slash path glob matches backslash Windows `.lib` member paths in matrix & check
    let lib_check = run_cli(&[
        "check",
        win_lib.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--exclude-member",
        "*_fma3.obj",
        "--exclude-member",
        "*_avx512.obj",
    ]);
    assert_eq!(lib_check.status.code(), Some(0));

    let lib_mat = run_cli(&[
        "matrix",
        win_lib.to_str().unwrap(),
        "--exclude-member",
        "build/Release/opt_*",
        "--format",
        "csv",
    ]);
    assert_eq!(lib_mat.status.code(), Some(0));
    let lib_mat_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&lib_mat.stdout)).unwrap();
    assert_eq!(lib_mat_rows[1][2], "x86-64-v3");

    // 3. Recursive directory with standalone ELF + archive: member filter applies only to archive
    let combo_dir = dir.join("combo");
    write_file(&combo_dir, "app.elf", &o_avx);
    write_file(
        &combo_dir,
        "libcombo.a",
        &make_gnu_archive(&[("keep.o", &o_base), ("skip_v4.o", &o_avx512)]),
    );
    let combo_check = run_cli(&[
        "check",
        "-r",
        combo_dir.to_str().unwrap(),
        "--target",
        "avx-no-fma",
        "--exclude-member",
        "skip_*",
        "--format",
        "csv",
    ]);
    assert_eq!(combo_check.status.code(), Some(0));
    let combo_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&combo_check.stdout)).unwrap();
    assert_eq!(combo_rows.len(), 3);
    assert!(combo_rows[1..].iter().all(|r| r[4] == "PASS"));

    // 4. Empty glob validation errors (exit 2)
    for bad in [
        vec!["scan", unix_a.to_str().unwrap(), "--member", ""],
        vec![
            "check",
            unix_a.to_str().unwrap(),
            "--target",
            "x86-64-v3",
            "--exclude-member",
            "   ",
        ],
        vec!["matrix", unix_a.to_str().unwrap(), "--member", ""],
        vec!["matrix", unix_a.to_str().unwrap(), "--exclude-member", ""],
    ] {
        let out = run_cli(&bad);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

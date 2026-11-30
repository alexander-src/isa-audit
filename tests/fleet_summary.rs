use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use isa_audit::archive::ARCHIVE_MAGIC;
use isa_audit::pe::IMAGE_FILE_MACHINE_AMD64;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_summary_{tag}_{pid}_{id}"));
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

fn make_ar(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = ARCHIVE_MAGIC.to_vec();
    let mut hdr = [b' '; 60];
    let raw = format!("{name}/");
    let nb = raw.as_bytes();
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
    out
}

fn validate_rfc8259_json(src: &str) -> Result<(), String> {
    let bytes = src.as_bytes();
    let mut pos = 0usize;

    fn skip_ws(b: &[u8], p: &mut usize) {
        while *p < b.len() && matches!(b[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
    }

    fn parse_str(b: &[u8], p: &mut usize) -> Result<(), String> {
        if b.get(*p) != Some(&b'"') {
            return Err(format!("expected '\"' at {}", *p));
        }
        *p += 1;
        while *p < b.len() {
            match b[*p] {
                b'"' => {
                    *p += 1;
                    return Ok(());
                }
                b'\\' => {
                    *p += 1;
                    match b.get(*p).copied() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *p += 1,
                        Some(b'u') => {
                            *p += 1;
                            for _ in 0..4 {
                                match b.get(*p).copied() {
                                    Some(c) if c.is_ascii_hexdigit() => *p += 1,
                                    _ => return Err(format!("invalid \\u escape at {}", *p)),
                                }
                            }
                        }
                        _ => return Err(format!("invalid escape at {}", *p)),
                    }
                }
                c if c < 0x20 => return Err(format!("unescaped control byte 0x{c:02x}")),
                _ => *p += 1,
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_num(b: &[u8], p: &mut usize) -> Result<(), String> {
        if b.get(*p) == Some(&b'-') {
            *p += 1;
        }
        match b.get(*p).copied() {
            Some(b'0') => *p += 1,
            Some(b'1'..=b'9') => {
                *p += 1;
                while matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                    *p += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at {}", *p)),
        }
        if b.get(*p) == Some(&b'.') {
            *p += 1;
            if !matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at {}", *p));
            }
            while matches!(b.get(*p).copied(), Some(b'0'..=b'9')) {
                *p += 1;
            }
        }
        Ok(())
    }

    fn parse_val(b: &[u8], p: &mut usize) -> Result<(), String> {
        skip_ws(b, p);
        match b.get(*p).copied() {
            Some(b'"') => parse_str(b, p),
            Some(b'-' | b'0'..=b'9') => parse_num(b, p),
            Some(b'{') => {
                *p += 1;
                skip_ws(b, p);
                if b.get(*p) == Some(&b'}') {
                    *p += 1;
                    return Ok(());
                }
                loop {
                    skip_ws(b, p);
                    parse_str(b, p)?;
                    skip_ws(b, p);
                    if b.get(*p) != Some(&b':') {
                        return Err(format!("expected ':' at {}", *p));
                    }
                    *p += 1;
                    parse_val(b, p)?;
                    skip_ws(b, p);
                    match b.get(*p).copied() {
                        Some(b',') => *p += 1,
                        Some(b'}') => {
                            *p += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or '}}' at {}", *p)),
                    }
                }
            }
            Some(b'[') => {
                *p += 1;
                skip_ws(b, p);
                if b.get(*p) == Some(&b']') {
                    *p += 1;
                    return Ok(());
                }
                loop {
                    parse_val(b, p)?;
                    skip_ws(b, p);
                    match b.get(*p).copied() {
                        Some(b',') => *p += 1,
                        Some(b']') => {
                            *p += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or ']' at {}", *p)),
                    }
                }
            }
            Some(b't') if b[*p..].starts_with(b"true") => {
                *p += 4;
                Ok(())
            }
            Some(b'f') if b[*p..].starts_with(b"false") => {
                *p += 5;
                Ok(())
            }
            Some(b'n') if b[*p..].starts_with(b"null") => {
                *p += 4;
                Ok(())
            }
            _ => Err(format!("unexpected token at {}", *p)),
        }
    }

    parse_val(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing JSON bytes at {pos}"));
    }
    Ok(())
}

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
                    return Err("unclosed CSV quote".to_string());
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
                        return Err("unescaped quote inside unquoted field".to_string());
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
                    return Err(format!("unexpected trailing byte {}", bytes[i]));
                }
            }
            break;
        }
        rows.push(row);
    }

    Ok(rows)
}

#[test]
fn scan_summary_multi_arch_directory_text_json_markdown_csv_and_top() {
    let dir = temp_dir("multi_arch");
    let fleet = dir.join("fleet");

    // 1. x86_v3_a.elf: AVX + FMA3 + ret -> x86-64-v3 (elf64)
    let x86_a = make_elf64(
        62,
        &[
            0xC5, 0xF0, 0x58, 0xC2, // vaddps (AVX)
            0xC4, 0xE2, 0x75, 0xA8, 0xC2, // vfmadd213ps (FMA3)
            0xC3,
        ],
    );
    // 2. x86_v3_b.a: AVX + AVX2 + FMA3 + ret -> x86-64-v3 (archive)
    let x86_b_obj = make_elf64(
        62,
        &[
            0xC5, 0xF0, 0x58, 0xC2, // vaddps (AVX)
            0xC5, 0xF5, 0xFE, 0xC2, // vpaddd ymm (AVX2)
            0xC4, 0xE2, 0x75, 0xA8, 0xC2, // vfmadd213ps (FMA3)
            0xC3,
        ],
    );
    // 3. arm_lse.elf: ARM-LSE + ret -> armv8.1-a (elf64)
    let mut arm_code = Vec::new();
    arm_code.extend_from_slice(&0xC8A0_7C41u32.to_le_bytes());
    arm_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
    let arm_elf = make_elf64(183, &arm_code);
    // 4. rv_zba.elf: RV-Zba + c.ret -> rva22u64 (elf64)
    let mut rv_code = Vec::new();
    rv_code.extend_from_slice(&0x20C5_C533u32.to_le_bytes());
    rv_code.extend_from_slice(&0x8082u16.to_le_bytes());
    let rv_elf = make_elf64(243, &rv_code);
    // 5. win_avx.obj: AVX + ret -> avx-no-fma (coff64)
    let win_obj = make_coff64_obj(IMAGE_FILE_MACHINE_AMD64, &[0xC5, 0xF0, 0x58, 0xC2, 0xC3]);

    write_file(&fleet, "x86_v3_a.elf", &x86_a);
    write_file(&fleet, "x86_v3_b.a", &make_ar("kern.o", &x86_b_obj));
    write_file(&fleet, "arm_lse.elf", &arm_elf);
    write_file(&fleet, "rv_zba.elf", &rv_elf);
    write_file(&fleet, "win_avx.obj", &win_obj);
    write_file(&fleet, "notes.txt", b"not a binary\n");

    // Text output
    let text_out = run_cli(&["scan", "-r", fleet.to_str().unwrap(), "--summary"]);
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("binaries scanned : 5 (1 skipped non-binary)"));
    assert!(text.contains("By Architecture:"));
    assert!(text.contains("x86-64"));
    assert!(text.contains("aarch64"));
    assert!(text.contains("riscv64"));
    assert!(text.contains("By Container:"));
    assert!(text.contains("elf64"));
    assert!(text.contains("archive"));
    assert!(text.contains("coff64"));
    assert!(text.contains("Minimum Profile Histogram:"));
    let p_v3 = text.find("x86-64-v3").expect("x86-64-v3 present");
    let p_arm = text.find("armv8.1-a").expect("armv8.1-a present");
    let p_avx = text.find("avx-no-fma").expect("avx-no-fma present");
    let p_rv = text.find("rva22u64").expect("rva22u64 present");
    assert!(p_v3 < p_arm && p_arm < p_avx && p_avx < p_rv);
    assert!(text.contains("40.0%"));
    assert!(text.contains("Non-Baseline ISA Feature Frequency (showing 5 of 5):"));

    // JSON output (full)
    let json_out = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--format",
        "json",
    ]);
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    validate_rfc8259_json(&json).expect("summary JSON must be valid RFC 8259");
    assert!(json.contains("\"mode\": \"summary\""));
    assert!(json.contains("\"command\": \"scan\""));
    assert!(json.contains("\"total_binaries\": 5"));
    assert!(json.contains("\"skipped_non_binary\": 1"));
    assert!(json.contains("\"x86-64\": 3"));
    assert!(json.contains("\"aarch64\": 1"));
    assert!(json.contains("\"riscv64\": 1"));
    assert!(json.contains("\"archive\": 1"));
    assert!(json.contains("\"coff64\": 1"));
    assert!(json.contains("\"elf64\": 3"));
    assert!(json.contains("\"truncated_features\": 0"));

    // Markdown output
    let md_out = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--format",
        "markdown",
    ]);
    assert_eq!(md_out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("### isa-audit Fleet Summary"));
    assert!(md.contains("#### By Architecture"));
    assert!(md.contains("#### By Container"));
    assert!(md.contains("| `x86-64-v3` | 2 | 40.0% |"));
    assert!(md.contains("| AVX | 3 | 3 |"));

    // CSV output (full)
    let csv_out = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--format",
        "csv",
    ]);
    assert_eq!(csv_out.status.code(), Some(0));
    let csv = String::from_utf8_lossy(&csv_out.stdout);
    let rows = parse_rfc4180_csv(&csv).expect("summary CSV must be valid RFC 4180");
    assert_eq!(rows[0], vec!["section", "key", "count", "instructions"]);
    for row in &rows {
        assert_eq!(row.len(), 4);
    }
    assert!(rows.iter().any(|r| r == &["arch", "x86-64", "3", "0"]));
    assert!(rows.iter().any(|r| r == &["container", "coff64", "1", "0"]));
    assert!(rows
        .iter()
        .any(|r| r == &["profile", "x86-64-v3", "2", "0"]));
    assert!(rows.iter().any(|r| r == &["feature", "avx", "3", "3"]));

    // --top 2 bounds feature frequency across text, json, markdown, and csv
    let top_text = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--top",
        "2",
    ]);
    assert_eq!(top_text.status.code(), Some(0));
    let tt = String::from_utf8_lossy(&top_text.stdout);
    assert!(tt.contains("showing 2 of 5"));
    assert!(tt.contains("... and 3 more features"));

    let top_md = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--top",
        "2",
        "--format",
        "markdown",
    ]);
    assert_eq!(top_md.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&top_md.stdout).contains("_... and 3 more features_"));

    let top_json_out = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--top",
        "2",
        "--format",
        "json",
    ]);
    assert_eq!(top_json_out.status.code(), Some(0));
    let tj = String::from_utf8_lossy(&top_json_out.stdout);
    validate_rfc8259_json(&tj).expect("top summary JSON valid");
    assert!(tj.contains("\"truncated_features\": 3"));
    assert!(tj.contains("\"feature\": \"avx\""));
    assert!(tj.contains("\"feature\": \"fma3\""));
    assert!(!tj.contains("\"feature\": \"rv-zba\""));

    let top_csv_out = run_cli(&[
        "scan",
        "-r",
        fleet.to_str().unwrap(),
        "--summary",
        "--top",
        "2",
        "--format",
        "csv",
    ]);
    assert_eq!(top_csv_out.status.code(), Some(0));
    let top_csv_rows = parse_rfc4180_csv(&String::from_utf8_lossy(&top_csv_out.stdout)).unwrap();
    let feat_rows: Vec<&Vec<String>> = top_csv_rows.iter().filter(|r| r[0] == "feature").collect();
    assert_eq!(feat_rows.len(), 2);
    assert_eq!(feat_rows[0][1], "avx");
    assert_eq!(feat_rows[1][1], "fma3");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_summary_single_and_batch_preserves_exit_codes_and_guards_formats() {
    let dir = temp_dir("check_summary");
    let x86_dir = dir.join("bins");

    let base = make_elf64(62, &[0x90, 0xC3]);
    let avx_fma = make_elf64(
        62,
        &[0xC5, 0xF0, 0x58, 0xC2, 0xC4, 0xE2, 0x75, 0xA8, 0xC2, 0xC3],
    );

    let pass_elf = write_file(&x86_dir, "ok.elf", &base);
    let fail_elf = write_file(&x86_dir, "bad_a.elf", &avx_fma);
    write_file(&x86_dir, "bad_b.elf", &avx_fma);

    // 1. Single-file scan --summary and check --summary (PASS exits 0, FAIL exits 1)
    let single_scan = run_cli(&[
        "scan",
        fail_elf.to_str().unwrap(),
        "--summary",
        "--format",
        "json",
    ]);
    assert_eq!(single_scan.status.code(), Some(0));
    let sj = String::from_utf8_lossy(&single_scan.stdout);
    validate_rfc8259_json(&sj).expect("single summary JSON valid");
    assert!(sj.contains("\"total_binaries\": 1"));

    let single_pass = run_cli(&[
        "check",
        pass_elf.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--summary",
        "--format",
        "json",
    ]);
    assert_eq!(single_pass.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&single_pass.stdout).contains("\"passed\": true"));

    let single_pass_quiet = run_cli(&[
        "check",
        pass_elf.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--summary",
        "--quiet",
    ]);
    assert_eq!(single_pass_quiet.status.code(), Some(0));
    assert!(single_pass_quiet.stdout.is_empty());

    let single_fail_quiet = run_cli(&[
        "check",
        fail_elf.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--summary",
        "--quiet",
    ]);
    assert_eq!(single_fail_quiet.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&single_fail_quiet.stdout).contains("policy status    : FAIL"));

    // 2. Recursive batch check --summary preserves exit code 1 across all 4 formats
    for fmt in ["text", "json", "markdown", "csv"] {
        let out = run_cli(&[
            "check",
            "-r",
            x86_dir.to_str().unwrap(),
            "--target",
            "x86-64-v2",
            "--summary",
            "--format",
            fmt,
        ]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "check --summary --format {fmt} must exit 1"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" => {
                assert!(stdout.contains("binaries scanned : 3 (1 passed, 2 failed"));
                assert!(stdout.contains("policy status    : FAIL (violations: 4)"));
            }
            "json" => {
                validate_rfc8259_json(&stdout).expect("check summary JSON valid");
                assert!(stdout.contains("\"command\": \"check\""));
                assert!(stdout.contains("\"passed\": false"));
                assert!(stdout.contains("\"passed_binaries\": 1"));
                assert!(stdout.contains("\"failed_binaries\": 2"));
                assert!(stdout.contains("\"total_violations\": 4"));
            }
            "markdown" => {
                assert!(stdout.contains("- Policy status: **FAIL** (violations: 4)"));
            }
            "csv" => {
                let rows = parse_rfc4180_csv(&stdout).expect("check summary CSV valid");
                assert!(rows
                    .iter()
                    .any(|r| r == &["totals", "passed_binaries", "1", "0"]));
                assert!(rows
                    .iter()
                    .any(|r| r == &["totals", "failed_binaries", "2", "0"]));
                assert!(rows
                    .iter()
                    .any(|r| r == &["totals", "violations", "4", "0"]));
            }
            _ => unreachable!(),
        }
    }

    // 3. Unsupported --summary formats and inline values exit 2
    for bad in [
        vec![
            "scan",
            pass_elf.to_str().unwrap(),
            "--summary",
            "--format",
            "sarif",
        ],
        vec![
            "scan",
            pass_elf.to_str().unwrap(),
            "--summary",
            "--format",
            "github",
        ],
        vec![
            "scan",
            pass_elf.to_str().unwrap(),
            "--summary",
            "--format",
            "html",
        ],
        vec![
            "scan",
            pass_elf.to_str().unwrap(),
            "--summary",
            "--format",
            "junit",
        ],
        vec![
            "check",
            pass_elf.to_str().unwrap(),
            "--target",
            "x86-64-v2",
            "--summary",
            "--format",
            "sarif",
        ],
        vec!["scan", pass_elf.to_str().unwrap(), "--summary=true"],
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

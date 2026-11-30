use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_bdiff_{tag}_{pid}_{id}"));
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
        return Err(format!("trailing JSON content at byte {pos}"));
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
fn e2e_scan_to_baseline_diff_covers_identical_upgrade_downgrade_same_tier_and_formats() {
    let dir = temp_dir("e2e");
    let old_dir = dir.join("build-v1");
    let new_dir = dir.join("build-v2");

    // Instruction fixtures:
    // x86-64-v2: popcnt eax, ecx (f3 0f b8 c1) + ret
    let v2 = make_elf64(62, &[0xF3, 0x0F, 0xB8, 0xC1, 0xC3]);
    // x86-64-v3: popcnt + vfmadd213ps (c4 e2 75 a8 c2) + ret
    let v3 = make_elf64(
        62,
        &[0xF3, 0x0F, 0xB8, 0xC1, 0xC4, 0xE2, 0x75, 0xA8, 0xC2, 0xC3],
    );
    // avx-no-fma: vaddps (c5 f0 58 c2) + ret
    let avx_only = make_elf64(62, &[0xC5, 0xF0, 0x58, 0xC2, 0xC3]);
    // avx-no-fma (same tier, extra extension): vaddps + aesenc (66 0f 38 dc c1) + ret
    let avx_aes = make_elf64(
        62,
        &[0xC5, 0xF0, 0x58, 0xC2, 0x66, 0x0F, 0x38, 0xDC, 0xC1, 0xC3],
    );
    // AArch64 armv8.1-a: cas (c8a07c41) + ret
    let mut arm_bytes = Vec::new();
    arm_bytes.extend_from_slice(&0xC8A0_7C41u32.to_le_bytes());
    arm_bytes.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
    let arm_v81 = make_elf64(183, &arm_bytes);
    // RISC-V 64 rva22u64: sh2add (20c5c533) + c.ret
    let mut rv_bytes = Vec::new();
    rv_bytes.extend_from_slice(&0x20C5_C533u32.to_le_bytes());
    rv_bytes.extend_from_slice(&0x8082u16.to_le_bytes());
    let rv_rva22 = make_elf64(243, &rv_bytes);

    write_file(&old_dir, "same.elf", &v2);
    write_file(&old_dir, "upgraded.elf", &v2);
    write_file(&old_dir, "downgraded.elf", &v3);
    write_file(&old_dir, "same_tier.elf", &avx_only);
    write_file(&old_dir, "removed.elf", &arm_v81);

    write_file(&new_dir, "same.elf", &v2);
    write_file(&new_dir, "upgraded.elf", &v3);
    write_file(&new_dir, "downgraded.elf", &v2);
    write_file(&new_dir, "same_tier.elf", &avx_aes);
    // Comma inside NTFS-safe filename exercises strict RFC 4180 CSV quoting
    write_file(&new_dir, "added,new.elf", &rv_rva22);

    // 1. Produce real batch JSON reports using `isa-audit scan -r --format json`
    let old_json = dir.join("old.json");
    let new_json = dir.join("new.json");
    assert_eq!(
        run_cli(&[
            "scan",
            "-r",
            old_dir.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            old_json.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&[
            "scan",
            "-r",
            new_dir.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            new_json.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    // 2. Identical reports -> 0 regressions, exit 0 even with --fail-on-regression
    let ident = run_cli(&[
        "baseline-diff",
        old_json.to_str().unwrap(),
        old_json.to_str().unwrap(),
        "--fail-on-regression",
        "--format",
        "json",
    ]);
    assert_eq!(ident.status.code(), Some(0));
    let ident_s = String::from_utf8_lossy(&ident.stdout);
    validate_rfc8259_json(&ident_s).expect("identical JSON valid");
    assert!(ident_s.contains("\"has_regression\": false"));
    assert!(ident_s.contains("\"unchanged\": 5"));
    assert!(ident_s.contains("\"regressions\": 0"));

    // 3. Single-file pure downgrade (v3 -> v2) -> improvement, exit 0 with --fail-on-regression
    let single_v3_json = dir.join("single_v3.json");
    let single_v2_json = dir.join("single_v2.json");
    assert_eq!(
        run_cli(&[
            "scan",
            old_dir.join("downgraded.elf").to_str().unwrap(),
            "--format",
            "json",
            "--out",
            single_v3_json.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&[
            "scan",
            new_dir.join("downgraded.elf").to_str().unwrap(),
            "--format",
            "json",
            "--out",
            single_v2_json.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );
    let down = run_cli(&[
        "baseline-diff",
        single_v3_json.to_str().unwrap(),
        single_v2_json.to_str().unwrap(),
        "--match-by",
        "basename",
        "--fail-on-regression",
        "--format",
        "json",
    ]);
    assert_eq!(down.status.code(), Some(0));
    let down_s = String::from_utf8_lossy(&down.stdout);
    validate_rfc8259_json(&down_s).expect("downgrade JSON valid");
    assert!(down_s.contains("\"level_direction\": \"downgraded\""));
    assert!(down_s.contains("\"downgraded\": 1"));
    assert!(down_s.contains("\"regressions\": 0"));

    // 4. Single-file same-tier extension addition (avx-no-fma: avx -> avx + aes):
    //    exit 0 by default, exit 1 with --strict-extensions --fail-on-regression
    let single_avx_json = dir.join("single_avx.json");
    let single_avx_aes_json = dir.join("single_avx_aes.json");
    assert_eq!(
        run_cli(&[
            "scan",
            old_dir.join("same_tier.elf").to_str().unwrap(),
            "--format",
            "json",
            "--out",
            single_avx_json.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&[
            "scan",
            new_dir.join("same_tier.elf").to_str().unwrap(),
            "--format",
            "json",
            "--out",
            single_avx_aes_json.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    let same_tier_default = run_cli(&[
        "baseline-diff",
        single_avx_json.to_str().unwrap(),
        single_avx_aes_json.to_str().unwrap(),
        "--match-by",
        "basename",
        "--fail-on-regression",
    ]);
    assert_eq!(same_tier_default.status.code(), Some(0));

    let same_tier_strict = run_cli(&[
        "baseline-diff",
        single_avx_json.to_str().unwrap(),
        single_avx_aes_json.to_str().unwrap(),
        "--match-by",
        "basename",
        "--strict-extensions",
        "--fail-on-regression",
        "--format",
        "json",
    ]);
    assert_eq!(same_tier_strict.status.code(), Some(1));
    let strict_s = String::from_utf8_lossy(&same_tier_strict.stdout);
    validate_rfc8259_json(&strict_s).expect("strict JSON valid");
    assert!(strict_s.contains("\"added_extensions\": [\"aes\"]"));
    assert!(strict_s.contains("\"regression\": true"));
    assert!(strict_s.contains("\"regressions\": 1"));

    // 5. Full batch comparison with --match-by basename across all 4 formats (text, json, md, csv)
    for fmt in ["text", "json", "md", "csv"] {
        let out = run_cli(&[
            "baseline-diff",
            old_json.to_str().unwrap(),
            new_json.to_str().unwrap(),
            "--match-by",
            "basename",
            "--fail-on-regression",
            "--format",
            fmt,
        ]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "baseline-diff --format {fmt} must exit 1 on upgraded.elf regression"
        );
        let s = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" => {
                assert!(s.contains("5 old, 5 new (3 changed, 1 unchanged, 1 added, 1 removed)"));
                assert!(
                    s.contains("1 upgraded, 1 downgraded, 2 added extension(s), 1 regression(s)")
                );
                assert!(s.contains("upgraded.elf"));
                assert!(s.contains("added,new.elf"));
                assert!(s.contains("removed.elf"));
            }
            "json" => {
                validate_rfc8259_json(&s).expect("batch baseline-diff JSON valid");
                assert!(s.contains("\"mode\": \"baseline-diff\""));
                assert!(s.contains("\"match_by\": \"basename\""));
                assert!(s.contains("\"has_regression\": true"));
                assert!(s.contains("\"upgraded\": 1"));
                assert!(s.contains("\"downgraded\": 1"));
                assert!(s.contains("\"extensions_added_count\": 2"));
                assert!(s.contains("\"regressions\": 1"));
            }
            "md" => {
                assert!(s.contains("### isa-audit Baseline Diff"));
                assert!(s.contains("#### Changed Binaries"));
                assert!(s.contains("#### Added Binaries"));
                assert!(s.contains("#### Removed Binaries"));
                assert!(s.contains("`upgraded.elf`"));
                assert!(s.contains("**YES**"));
            }
            "csv" => {
                let rows =
                    parse_rfc4180_csv(&s).expect("baseline-diff CSV must be strict RFC 4180");
                assert_eq!(
                    rows[0],
                    vec![
                        "key",
                        "status",
                        "arch",
                        "old_level",
                        "new_level",
                        "level_direction",
                        "added_extensions",
                        "removed_extensions",
                        "regression",
                        "path",
                    ]
                );
                // 3 changed + 1 added + 1 removed = 5 data rows
                assert_eq!(rows.len(), 6);
                for row in &rows {
                    assert_eq!(row.len(), 10);
                }
                let up_row = rows.iter().find(|r| r[0] == "upgraded.elf").unwrap();
                assert_eq!(up_row[1], "changed");
                assert_eq!(up_row[3], "x86-64-v2");
                assert_eq!(up_row[4], "x86-64-v3");
                assert_eq!(up_row[5], "upgraded");
                assert_eq!(up_row[6], "fma3");
                assert_eq!(up_row[8], "true");

                let added_row = rows.iter().find(|r| r[0] == "added,new.elf").unwrap();
                assert_eq!(added_row[1], "added");
                assert_eq!(added_row[2], "riscv64");
                assert_eq!(added_row[4], "rva22u64");
                assert_eq!(added_row[6], "rv-zba");
                assert_eq!(added_row[8], "false");
            }
            _ => unreachable!(),
        }
    }

    // 6. Default --match-by path treats differing build-v1/ vs build-v2/ paths as added/removed (0 regressions)
    let by_path = run_cli(&[
        "baseline-diff",
        old_json.to_str().unwrap(),
        new_json.to_str().unwrap(),
        "--fail-on-regression",
        "--format",
        "json",
    ]);
    assert_eq!(by_path.status.code(), Some(0));
    let by_path_s = String::from_utf8_lossy(&by_path.stdout);
    validate_rfc8259_json(&by_path_s).expect("by-path JSON valid");
    assert!(by_path_s.contains("\"added\": 5"));
    assert!(by_path_s.contains("\"removed\": 5"));
    assert!(by_path_s.contains("\"changed\": 0"));

    // 7. Reading NEW report from stdin ('-') works identically
    let new_bytes = fs::read(&new_json).expect("read new.json");
    let mut child = Command::new(bin())
        .args([
            "baseline-diff",
            old_json.to_str().unwrap(),
            "-",
            "--match-by",
            "basename",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn baseline-diff stdin");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&new_bytes)
        .expect("write stdin");
    let stdin_out = child.wait_with_output().expect("wait baseline-diff stdin");
    assert_eq!(stdin_out.status.code(), Some(0));
    let stdin_json = String::from_utf8_lossy(&stdin_out.stdout);
    validate_rfc8259_json(&stdin_json).expect("stdin JSON valid");
    assert!(stdin_json.contains("\"new_source\": \"<stdin>\""));
    assert!(stdin_json.contains("\"regressions\": 1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn baseline_diff_rejects_malformed_json_duplicate_basenames_and_bad_flags() {
    let dir = temp_dir("errors");
    let malformed = write_file(&dir, "bad.json", b"{not valid json");
    let non_snapshot = write_file(
        &dir,
        "summary.json",
        br#"{"tool":"isa-audit","mode":"summary","total_binaries":1}"#,
    );
    let dup_batch = write_file(
        &dir,
        "dup.json",
        br#"{
          "tool": "isa-audit",
          "mode": "batch",
          "reports": [
            {"path": "bin/helper", "arch": "x86-64", "features": {"x86-64-base": 2}},
            {"path": "lib/helper", "arch": "x86-64", "features": {"x86-64-base": 2}}
          ]
        }"#,
    );
    let valid_single = write_file(
        &dir,
        "ok.json",
        br#"{"tool":"isa-audit","path":"app.elf","arch":"x86-64","features":{"x86-64-base":2}}"#,
    );

    for bad_args in [
        vec![
            "baseline-diff",
            malformed.to_str().unwrap(),
            valid_single.to_str().unwrap(),
        ],
        vec![
            "baseline-diff",
            non_snapshot.to_str().unwrap(),
            valid_single.to_str().unwrap(),
        ],
        vec![
            "baseline-diff",
            "/nonexistent/old.json",
            valid_single.to_str().unwrap(),
        ],
        vec!["baseline-diff", "-", "-"],
        vec![
            "baseline-diff",
            dup_batch.to_str().unwrap(),
            valid_single.to_str().unwrap(),
            "--match-by",
            "basename",
        ],
        vec![
            "baseline-diff",
            valid_single.to_str().unwrap(),
            valid_single.to_str().unwrap(),
            "--format",
            "sarif",
        ],
        vec![
            "baseline-diff",
            valid_single.to_str().unwrap(),
            valid_single.to_str().unwrap(),
            "--match-by",
            "unknown",
        ],
    ] {
        let out = run_cli(&bad_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.stderr.is_empty(),
            "expected crisp error message on stderr for {bad_args:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

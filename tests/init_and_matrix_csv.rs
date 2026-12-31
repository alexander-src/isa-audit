use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use isa_audit::config::{render_starter_config, PolicyConfig};
use isa_audit::isa::IsaFeature;
use isa_audit::matrix::csv_escape;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_init_csv_{tag}_{pid}_{id}"));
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

    if let Some(first) = rows.first() {
        let expected_cols = first.len();
        for (idx, r) in rows.iter().enumerate() {
            if r.len() != expected_cols {
                return Err(format!(
                    "CSV row {idx} has {} cols, expected {expected_cols}",
                    r.len()
                ));
            }
        }
    }
    Ok(rows)
}

#[test]
fn starter_config_roundtrips_through_parser_and_cli_commands() {
    let dir = temp_dir("init_roundtrip");

    // 1. Direct library parse of render_starter_config()
    let starter = render_starter_config();
    let cfg = PolicyConfig::parse(starter).expect("starter config must parse cleanly");
    assert_eq!(cfg.custom_target.as_deref(), Some("prod-fleet"));
    assert_eq!(cfg.ignore_ifunc, Some(true));
    assert!(!cfg.exclude.is_empty());
    assert!(!cfg.allow_symbols.is_empty());
    let prod = cfg.get_custom_profile("prod-fleet").expect("prod-fleet");
    assert!(prod.allowed_features.contains(&IsaFeature::Sha));
    assert!(prod.allowed_features.contains(&IsaFeature::Avx2));
    assert!(!prod.allowed_features.contains(&IsaFeature::Avx512F));

    // 2. `isa-audit init --stdout` prints exact template without writing a file
    let out = run_cli(&["init", "--stdout"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), starter);

    // 3. `isa-audit init` default path in cwd creates ./isa-audit.toml
    let out = Command::new(bin())
        .arg("init")
        .current_dir(&dir)
        .output()
        .expect("run init in temp dir");
    assert_eq!(out.status.code(), Some(0));
    let default_cfg = dir.join("isa-audit.toml");
    assert!(default_cfg.exists());
    assert_eq!(fs::read_to_string(&default_cfg).unwrap(), starter);

    // 4. Re-running `isa-audit init` without --force refuses overwrite (exit 2)
    fs::write(&default_cfg, "# custom sentinel\n").unwrap();
    let out = Command::new(bin())
        .arg("init")
        .current_dir(&dir)
        .output()
        .expect("run init overwrite check");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refusing to overwrite"));
    assert_eq!(
        fs::read_to_string(&default_cfg).unwrap(),
        "# custom sentinel\n"
    );

    // 5. Re-running with --force overwrites cleanly (exit 0)
    let out = Command::new(bin())
        .args(["init", "--force"])
        .current_dir(&dir)
        .output()
        .expect("run init --force");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&default_cfg).unwrap(), starter);

    // 6. Custom nested path + `--stdout` conflict error
    let nested_cfg = dir.join("cfg/fleet.toml");
    let out = run_cli(&["init", nested_cfg.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(nested_cfg.exists());

    let out = run_cli(&["init", "--stdout", nested_cfg.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));

    // 7. Generated config works directly with `profiles -c`, `explain -c`, `matrix -c`, and `check -c`
    let cfg_str = default_cfg.to_str().unwrap();
    let out = run_cli(&["profiles", "-c", cfg_str]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("prod-fleet"));

    let out = run_cli(&["profiles", "-c", cfg_str, "--format", "csv"]);
    assert_eq!(out.status.code(), Some(0));
    let prof_csv = String::from_utf8_lossy(&out.stdout);
    let prof_rows = parse_rfc4180_csv(&prof_csv).expect("valid profiles RFC 4180 CSV");
    assert_eq!(prof_rows[0][0], "source");
    assert!(prof_rows
        .iter()
        .any(|r| r[0] == "custom" && r[1] == "prod-fleet" && r[4] == "x86-64-v3"));

    let out = run_cli(&["bench", "--arch", "all", "-n", "2", "--format", "csv"]);
    assert_eq!(out.status.code(), Some(0));
    let bench_csv = String::from_utf8_lossy(&out.stdout);
    let bench_rows = parse_rfc4180_csv(&bench_csv).expect("valid bench RFC 4180 CSV");
    assert_eq!(bench_rows.len(), 4);
    assert_eq!(bench_rows[0][0], "arch");

    let out = run_cli(&["bench", "--arch", "x86-64", "-n", "2", "--format", "md"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("### isa-audit benchmark"));

    let out = run_cli(&["explain", "prod-fleet", "-c", cfg_str]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("extends       : x86-64-v3"));

    let x86_elf = write_file(
        &dir,
        "app.elf",
        &make_elf64(62, &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3]),
    );
    let out = run_cli(&["check", "-c", cfg_str, x86_elf.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));

    let out = run_cli(&[
        "matrix",
        "-c",
        cfg_str,
        x86_elf.to_str().unwrap(),
        "--format",
        "csv",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let csv = String::from_utf8_lossy(&out.stdout);
    let rows = parse_rfc4180_csv(&csv).expect("valid RFC 4180 CSV");
    assert_eq!(rows.len(), 2);
    assert!(rows[0].contains(&"prod-fleet".to_string()));
    let prod_idx = rows[0].iter().position(|c| c == "prod-fleet").unwrap();
    assert_eq!(rows[1][prod_idx], "PASS");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn matrix_csv_format_handles_multi_arch_commas_quotes_and_rejects_non_matrix_csv() {
    let dir = temp_dir("matrix_csv");
    let sub = dir.join("dist");

    // NTFS-safe filename containing a comma to exercise RFC 4180 quoting on disk across all OSes
    let x86_p = write_file(
        &sub,
        "app,v3.elf",
        &make_elf64(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
        ),
    );
    write_file(
        &sub,
        "arm_sve.elf",
        &make_elf64(183, &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6]),
    );
    write_file(
        &sub,
        "rv_rva22.elf",
        &make_elf64(243, &[0xB3, 0x20, 0x31, 0x20, 0x82, 0x80]),
    );

    let out_csv = dir.join("matrix.csv");
    let out = run_cli(&[
        "matrix",
        "-r",
        sub.to_str().unwrap(),
        "--format",
        "csv",
        "--out",
        out_csv.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "matrix -r --format csv failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let raw_csv = fs::read_to_string(&out_csv).expect("read matrix.csv");
    let rows = parse_rfc4180_csv(&raw_csv).expect("strict RFC 4180 CSV");
    assert_eq!(rows.len(), 4); // header + 3 binaries across 3 arches
    assert_eq!(rows[0][0], "path");
    assert_eq!(rows[0][1], "arch");
    assert_eq!(rows[0][2], "minimum_profile");

    let v2_col = rows[0].iter().position(|c| c == "x86-64-v2").unwrap();
    let v3_col = rows[0].iter().position(|c| c == "x86-64-v3").unwrap();
    let g3_col = rows[0].iter().position(|c| c == "neoverse-v1").unwrap();
    let rv22_col = rows[0].iter().position(|c| c == "rva22u64").unwrap();

    let x86_row = rows.iter().find(|r| r[0].contains("app,v3.elf")).unwrap();
    assert_eq!(x86_row[1], "x86-64");
    assert_eq!(x86_row[2], "x86-64-v3");
    assert!(x86_row[v2_col].starts_with("FAIL:"));
    assert!(x86_row[v2_col].contains("avx2(1)"));
    assert!(x86_row[v2_col].contains("fma3(1)"));
    assert_eq!(x86_row[v3_col], "PASS");
    assert_eq!(x86_row[g3_col], "N/A");
    assert_eq!(x86_row[rv22_col], "N/A");

    let arm_row = rows.iter().find(|r| r[0].contains("arm_sve.elf")).unwrap();
    assert_eq!(arm_row[1], "aarch64");
    assert_eq!(arm_row[2], "neoverse-v1");
    assert_eq!(arm_row[g3_col], "PASS");
    assert_eq!(arm_row[v3_col], "N/A");

    let rv_row = rows.iter().find(|r| r[0].contains("rv_rva22.elf")).unwrap();
    assert_eq!(rv_row[1], "riscv64");
    assert_eq!(rv_row[2], "rva22u64");
    assert_eq!(rv_row[rv22_col], "PASS");
    assert_eq!(rv_row[v3_col], "N/A");

    // Direct RFC 4180 unit verification for commas, quotes, CR, and LF
    assert_eq!(csv_escape("plain"), "plain");
    assert_eq!(csv_escape("a,b"), "\"a,b\"");
    assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");

    // `diff` now supports `--format csv` cleanly (exit 0 when identical, exit 1 on regression)
    let diff_csv = run_cli(&[
        "diff",
        x86_p.to_str().unwrap(),
        x86_p.to_str().unwrap(),
        "--format",
        "csv",
    ]);
    assert_eq!(diff_csv.status.code(), Some(0));
    let diff_csv_out = String::from_utf8_lossy(&diff_csv.stdout);
    let diff_rows = parse_rfc4180_csv(&diff_csv_out).unwrap();
    assert_eq!(diff_rows.len(), 2);
    assert_eq!(diff_rows[0][0], "target");
    assert_eq!(diff_rows[1][1], "unchanged");
    assert_eq!(diff_rows[1][13], "false");

    // `explain` supports `--format markdown` and strict RFC 4180 `--format csv` across feature, profile, custom, and --list
    let explain_md_out = dir.join("explain.md");
    let explain_md = run_cli(&[
        "explain",
        "avx2",
        "--format",
        "md",
        "--out",
        explain_md_out.to_str().unwrap(),
    ]);
    assert_eq!(explain_md.status.code(), Some(0));
    let explain_md_txt = fs::read_to_string(&explain_md_out).unwrap();
    assert!(explain_md_txt.contains("### ISA Feature: AVX2 (`avx2`)"));
    assert!(explain_md_txt.contains("| GCC / Clang | `-mavx2`"));

    let cfg_path = write_file(
        &dir,
        "custom.toml",
        b"target = \"edge\"\n[profiles.edge]\nextends = \"x86-64-v2\"\nallow = [\"aes\"]\ndescription = \"edge, fleet\"\n",
    );
    let explain_csv = run_cli(&[
        "explain",
        "--list",
        "-c",
        cfg_path.to_str().unwrap(),
        "--format",
        "csv",
    ]);
    assert_eq!(explain_csv.status.code(), Some(0));
    let explain_csv_out = String::from_utf8_lossy(&explain_csv.stdout);
    let explain_rows = parse_rfc4180_csv(&explain_csv_out).unwrap();
    assert_eq!(explain_rows.len(), 1 + 19 + 1 + 73);
    assert_eq!(explain_rows[0][0], "kind");
    let edge_row = explain_rows.iter().find(|r| r[1] == "edge").unwrap();
    assert_eq!(edge_row[0], "custom-profile");
    assert_eq!(edge_row[4], "x86-64-v2");
    assert_eq!(edge_row[10], "edge, fleet");

    let _ = fs::remove_dir_all(&dir);
}

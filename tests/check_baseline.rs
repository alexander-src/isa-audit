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
    let dir = std::env::temp_dir().join(format!("isa_audit_chkbase_{tag}_{pid}_{id}"));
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
fn symbol_granular_baseline_suppresses_existing_and_fails_on_new_symbol_or_feature() {
    let dir = temp_dir("sym_granular");

    // Baseline binary: legacy_fn has AVX2 (4B) + ret (1B); clean_fn has nop + ret (2B).
    let base_bin = write_file(
        &dir,
        "v1/app.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3, 0x90, 0xC3],
            &[("legacy_fn", 0, 5, false), ("clean_fn", 5, 2, false)],
        ),
    );
    let baseline_json = dir.join("baseline.json");

    let scan = run_cli(&[
        "scan",
        base_bin.to_str().unwrap(),
        "--by-symbol",
        "--format",
        "json",
        "--out",
        baseline_json.to_str().unwrap(),
    ]);
    assert_eq!(scan.status.code(), Some(0));

    // 1. Without baseline, check --target x86-64-v2 fails (exit 1).
    let unbaselined = run_cli(&["check", base_bin.to_str().unwrap(), "--target", "x86-64-v2"]);
    assert_eq!(unbaselined.status.code(), Some(1));

    // 2. With baseline, pre-existing AVX2 in legacy_fn is suppressed (exit 0).
    let ok = run_cli(&[
        "check",
        base_bin.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        baseline_json.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(ok_stdout.contains("\"total_violations\": 0"), "{ok_stdout}");
    assert!(
        ok_stdout.contains("\"suppressed_violations\": 1"),
        "{ok_stdout}"
    );

    // 3. New AVX2 inside a different symbol (clean_fn) must FAIL exit 1.
    let new_sym_bin = write_file(
        &dir,
        "v2/app.elf",
        &make_elf64_with_syms(
            62,
            &[
                0xC5, 0xFD, 0xFE, 0xC1, 0xC3, // legacy_fn: AVX2 + ret
                0xC5, 0xFD, 0xFE, 0xC1, 0xC3, // clean_fn: newly added AVX2 + ret
            ],
            &[("legacy_fn", 0, 5, false), ("clean_fn", 5, 5, false)],
        ),
    );
    let fail_new_sym = run_cli(&[
        "check",
        new_sym_bin.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        baseline_json.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(fail_new_sym.status.code(), Some(1));
    let fail_stdout = String::from_utf8_lossy(&fail_new_sym.stdout);
    assert!(
        fail_stdout.contains("\"total_violations\": 1"),
        "{fail_stdout}"
    );
    assert!(
        fail_stdout.contains("\"suppressed_violations\": 1"),
        "{fail_stdout}"
    );
    assert!(fail_stdout.contains("\"clean_fn\""), "{fail_stdout}");

    // 4. New feature (FMA3) inside the SAME baseline symbol (legacy_fn) must FAIL exit 1.
    let new_feat_bin = write_file(
        &dir,
        "v3/app.elf",
        &make_elf64_with_syms(
            62,
            &[
                0xC5, 0xFD, 0xFE, 0xC1, // AVX2 (baselined)
                0xC4, 0xE2, 0x71, 0xA8, 0xC2, // FMA3 (NOT in baseline)
                0xC3, // ret
            ],
            &[("legacy_fn", 0, 10, false)],
        ),
    );
    let fail_new_feat = run_cli(&[
        "check",
        new_feat_bin.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        baseline_json.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(fail_new_feat.status.code(), Some(1));
    let fail_feat_stdout = String::from_utf8_lossy(&fail_new_feat.stdout);
    assert!(
        fail_feat_stdout.contains("\"total_violations\": 1"),
        "{fail_feat_stdout}"
    );
    assert!(
        fail_feat_stdout.contains("\"suppressed_violations\": 1"),
        "{fail_feat_stdout}"
    );
    assert!(fail_feat_stdout.contains("\"fma3\""), "{fail_feat_stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_level_baseline_and_batch_new_binary_rejection() {
    let dir = temp_dir("bin_and_batch");

    // Plain scan (no --by-symbol) creates a binary-level baseline.
    let v1_app = write_file(
        &dir,
        "old_dist/app.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3],
            &[("old_fn", 0, 5, false)],
        ),
    );
    let plain_baseline = dir.join("plain_baseline.json");
    let scan = run_cli(&[
        "scan",
        v1_app.to_str().unwrap(),
        "--format",
        "json",
        "--out",
        plain_baseline.to_str().unwrap(),
    ]);
    assert_eq!(scan.status.code(), Some(0));

    // Binary-level baseline suppresses AVX2 even in a renamed function, but rejects new FMA3.
    let renamed_fn_bin = write_file(
        &dir,
        "new_dist/app.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3],
            &[("renamed_fn", 0, 5, false)],
        ),
    );
    let pass_bin_level = run_cli(&[
        "check",
        renamed_fn_bin.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        plain_baseline.to_str().unwrap(),
    ]);
    assert_eq!(pass_bin_level.status.code(), Some(0));

    let fma_bin = write_file(
        &dir,
        "fma_dist/app.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
            &[("renamed_fn", 0, 10, false)],
        ),
    );
    let fail_bin_level = run_cli(&[
        "check",
        fma_bin.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        plain_baseline.to_str().unwrap(),
    ]);
    assert_eq!(fail_bin_level.status.code(), Some(1));

    // Batch baseline across directories: matches existing file by basename, rejects brand-new binary.
    let _ = write_file(
        &dir,
        "old_dist/clean.elf",
        &make_elf64_with_syms(62, &[0x90, 0xC3], &[("ok", 0, 2, false)]),
    );
    let batch_baseline = dir.join("batch_baseline.json");
    let batch_scan = run_cli(&[
        "scan",
        "-r",
        dir.join("old_dist").to_str().unwrap(),
        "--by-symbol",
        "--format",
        "json",
        "--out",
        batch_baseline.to_str().unwrap(),
    ]);
    assert_eq!(batch_scan.status.code(), Some(0));

    let _ = write_file(
        &dir,
        "cand_ok/app.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3],
            &[("old_fn", 0, 5, false)],
        ),
    );
    let _ = write_file(
        &dir,
        "cand_ok/clean.elf",
        &make_elf64_with_syms(62, &[0x90, 0xC3], &[("ok", 0, 2, false)]),
    );
    let batch_ok = run_cli(&[
        "check",
        "-r",
        dir.join("cand_ok").to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        batch_baseline.to_str().unwrap(),
    ]);
    assert_eq!(
        batch_ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&batch_ok.stderr)
    );

    // Adding a newly compiled binary with AVX2 fails because it is absent from the baseline.
    let _ = write_file(
        &dir,
        "cand_ok/brand_new.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3],
            &[("old_fn", 0, 5, false)],
        ),
    );
    let batch_fail = run_cli(&[
        "check",
        "-r",
        dir.join("cand_ok").to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        batch_baseline.to_str().unwrap(),
    ]);
    assert_eq!(batch_fail.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_baseline_key_and_cli_error_cases() {
    let dir = temp_dir("cfg_and_errs");

    let app = write_file(
        &dir,
        "app.elf",
        &make_elf64_with_syms(
            62,
            &[0xC5, 0xFD, 0xFE, 0xC1, 0xC3],
            &[("legacy_fn", 0, 5, false)],
        ),
    );
    let cfg_baseline = dir.join("cfg/baselines/app.json");
    fs::create_dir_all(cfg_baseline.parent().unwrap()).unwrap();
    let scan = run_cli(&[
        "scan",
        app.to_str().unwrap(),
        "--by-symbol",
        "--format",
        "json",
        "--out",
        cfg_baseline.to_str().unwrap(),
    ]);
    assert_eq!(scan.status.code(), Some(0));

    let cfg_path = write_file(
        &dir,
        "cfg/isa-audit.toml",
        b"target = \"x86-64-v2\"\nbaseline = \"baselines/app.json\"\n",
    );

    // Config baseline resolves relative to cfg/isa-audit.toml.
    let ok = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        app.to_str().unwrap(),
    ]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // scan --baseline is rejected with exit code 2.
    let scan_reject = run_cli(&[
        "scan",
        app.to_str().unwrap(),
        "--baseline",
        cfg_baseline.to_str().unwrap(),
    ]);
    assert_eq!(scan_reject.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&scan_reject.stderr).contains("--baseline is only supported"));

    // Missing baseline file fails cleanly with exit code 2.
    let missing = run_cli(&[
        "check",
        app.to_str().unwrap(),
        "--target",
        "x86-64-v2",
        "--baseline",
        dir.join("does-not-exist.json").to_str().unwrap(),
    ]);
    assert_eq!(missing.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

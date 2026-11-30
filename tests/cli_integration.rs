use std::fs;
use std::process::Command;

/// Minimal valid x86-64 ELF64 binary with the supplied `.text` instruction bytes.
fn build_minimal_elf(text: &[u8]) -> Vec<u8> {
    let text_vaddr: u64 = 0x401000;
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

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&3u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

#[test]
fn cli_exits_0_on_pass_1_on_policy_violation_and_2_on_error() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let fixture = std::env::temp_dir().join(format!("isa_audit_cli_{}.elf", std::process::id()));
    fs::write(&fixture, build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]))
        .expect("write ELF fixture");

    // 1. AVX fixture passes avx-no-fma (exit code 0)
    let pass = Command::new(bin)
        .args([
            "check",
            fixture.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "json",
        ])
        .output()
        .expect("run isa-audit pass check");
    assert_eq!(
        pass.status.code(),
        Some(0),
        "expected pass; stdout:\n{}",
        String::from_utf8_lossy(&pass.stdout)
    );
    let stdout = String::from_utf8_lossy(&pass.stdout);
    assert!(stdout.contains("\"passed\": true"));
    assert!(stdout.contains("\"min_profile\": \"avx-no-fma\""));

    // 2. AVX fixture fails x86-64-v2 policy (exit code 1) and emits SARIF 2.1.0
    let fail = Command::new(bin)
        .args([
            "check",
            fixture.to_str().unwrap(),
            "--target",
            "x86-64-v2",
            "--format",
            "sarif",
        ])
        .output()
        .expect("run isa-audit fail check");
    assert_eq!(fail.status.code(), Some(1));
    let sarif = String::from_utf8_lossy(&fail.stdout);
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("isa-audit/forbidden-avx"));

    // 3. Nonexistent path exits with code 2
    let err = Command::new(bin)
        .args(["scan", "/nonexistent/path/to/elf"])
        .output()
        .expect("run isa-audit error case");
    assert_eq!(err.status.code(), Some(2));

    let _ = fs::remove_file(&fixture);
}

#[test]
fn cli_diff_detects_isa_lowering_and_regressions() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let avx_only = std::env::temp_dir().join(format!("isa_audit_diff_avx_{pid}.elf"));
    let avx_fma = std::env::temp_dir().join(format!("isa_audit_diff_fma_{pid}.elf"));

    // vaddps xmm0, xmm1, xmm2; ret
    fs::write(
        &avx_only,
        build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .expect("write avx fixture");
    // vfmadd213ps xmm0, xmm1, xmm2; vaddps xmm0, xmm1, xmm2; ret
    fs::write(
        &avx_fma,
        build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .expect("write fma fixture");

    // 1. Removing FMA3 (lowering pass): passes --fail-on-regression
    let lowered = Command::new(bin)
        .args([
            "diff",
            avx_fma.to_str().unwrap(),
            avx_only.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on-regression",
        ])
        .output()
        .expect("run isa-audit diff lowering");
    assert_eq!(lowered.status.code(), Some(0));
    let out = String::from_utf8_lossy(&lowered.stdout);
    assert!(out.contains("\"regressed\": false"));
    assert!(out.contains("\"removed_features\": [\"fma3\"]"));
    assert!(out.contains("\"before_min_profile\": \"x86-64-v3\""));
    assert!(out.contains("\"after_min_profile\": \"avx-no-fma\""));

    // 2. Adding FMA3 (regression): fails --fail-on-regression with exit code 1
    let regressed = Command::new(bin)
        .args([
            "diff",
            avx_only.to_str().unwrap(),
            avx_fma.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on-regression",
        ])
        .output()
        .expect("run isa-audit diff regression");
    assert_eq!(regressed.status.code(), Some(1));
    let reg_out = String::from_utf8_lossy(&regressed.stdout);
    assert!(reg_out.contains("\"regressed\": true"));
    assert!(reg_out.contains("\"added_features\": [\"fma3\"]"));

    // 3. Text diff format, SARIF diff format, and unsupported format rejection
    let text = Command::new(bin)
        .args([
            "diff",
            avx_only.to_str().unwrap(),
            avx_fma.to_str().unwrap(),
        ])
        .output()
        .expect("run isa-audit diff text");
    assert_eq!(text.status.code(), Some(0));
    let text_out = String::from_utf8_lossy(&text.stdout);
    assert!(text_out.contains("avx-no-fma -> x86-64-v3"));
    assert!(text_out.contains("ADDED"));

    let diff_sarif = Command::new(bin)
        .args([
            "diff",
            avx_only.to_str().unwrap(),
            avx_fma.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on-regression",
        ])
        .output()
        .expect("run isa-audit diff sarif regression");
    assert_eq!(diff_sarif.status.code(), Some(1));
    let diff_sarif_out = String::from_utf8_lossy(&diff_sarif.stdout);
    assert!(diff_sarif_out.contains("\"version\": \"2.1.0\""));
    assert!(diff_sarif_out.contains("\"id\": \"isa-audit/added-fma3\""));
    assert!(diff_sarif_out.contains("\"ruleIndex\": 0"));

    let clean_diff_sarif = Command::new(bin)
        .args([
            "diff",
            avx_fma.to_str().unwrap(),
            avx_only.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on-regression",
        ])
        .output()
        .expect("run isa-audit diff sarif lowering");
    assert_eq!(clean_diff_sarif.status.code(), Some(0));
    let clean_sarif_out = String::from_utf8_lossy(&clean_diff_sarif.stdout);
    assert!(clean_sarif_out.contains("\"rules\": []"));
    assert!(clean_sarif_out.contains("\"results\": []"));

    let bad_fmt = Command::new(bin)
        .args([
            "diff",
            avx_only.to_str().unwrap(),
            avx_fma.to_str().unwrap(),
            "--format",
            "xml",
        ])
        .output()
        .expect("run isa-audit diff bad format");
    assert_eq!(bad_fmt.status.code(), Some(2));

    let _ = fs::remove_file(&avx_only);
    let _ = fs::remove_file(&avx_fma);
}

#[test]
fn cli_markdown_format_and_out_flag_work_for_scan_check_and_diff() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let avx_only = std::env::temp_dir().join(format!("isa_audit_md_avx_{pid}.elf"));
    let avx_fma = std::env::temp_dir().join(format!("isa_audit_md_fma_{pid}.elf"));
    let check_md = std::env::temp_dir().join(format!("isa_audit_check_{pid}.md"));
    let diff_md = std::env::temp_dir().join(format!("isa_audit_diff_{pid}.md"));

    fs::write(
        &avx_only,
        build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .expect("write avx fixture");
    fs::write(
        &avx_fma,
        build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .expect("write fma fixture");

    // 1. scan --format md prints Markdown table to stdout.
    let scan = Command::new(bin)
        .args(["scan", avx_only.to_str().unwrap(), "--format", "md"])
        .output()
        .expect("run isa-audit scan md");
    assert_eq!(scan.status.code(), Some(0));
    let scan_out = String::from_utf8_lossy(&scan.stdout);
    assert!(scan_out.contains("### isa-audit:"));
    assert!(scan_out.contains("| Feature | Count | Status |"));
    assert!(scan_out.contains("| AVX | 1 | ok |"));

    // 2. check --format markdown --out <file> writes Markdown report and exits 1 on policy fail.
    let check = Command::new(bin)
        .args([
            "check",
            avx_only.to_str().unwrap(),
            "--target",
            "x86-64-v2",
            "--format",
            "markdown",
            "--out",
            check_md.to_str().unwrap(),
        ])
        .output()
        .expect("run isa-audit check md --out");
    assert_eq!(check.status.code(), Some(1));
    assert!(
        check.stdout.is_empty(),
        "stdout should stay empty when --out is set"
    );
    let check_content = fs::read_to_string(&check_md).expect("read check md");
    assert!(check_content.contains("**FAIL**"));
    assert!(check_content.contains("| AVX | 1 | FORBIDDEN |"));
    assert!(check_content.contains("`0x000000401000`"));

    // 3. diff --format markdown --out <file> --fail-on-regression writes Markdown diff table and exits 1.
    let diff = Command::new(bin)
        .args([
            "diff",
            avx_only.to_str().unwrap(),
            avx_fma.to_str().unwrap(),
            "--format",
            "markdown",
            "--out",
            diff_md.to_str().unwrap(),
            "--fail-on-regression",
        ])
        .output()
        .expect("run isa-audit diff md --out");
    assert_eq!(diff.status.code(), Some(1));
    assert!(diff.stdout.is_empty());
    let diff_content = fs::read_to_string(&diff_md).expect("read diff md");
    assert!(diff_content.contains("### isa-audit diff"));
    assert!(diff_content.contains("`avx-no-fma` -> `x86-64-v3`"));
    assert!(diff_content.contains("| FMA3 | 0 | 1 | +1 | ADDED |"));

    let _ = fs::remove_file(&avx_only);
    let _ = fs::remove_file(&avx_fma);
    let _ = fs::remove_file(&check_md);
    let _ = fs::remove_file(&diff_md);
}

#[test]
fn cli_json_reports_sections_and_truncation_and_sarif_encodes_uri_and_rules() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa audit sarif {pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir with spaces");
    let fixture = dir.join("multi fma.elf");

    // Three FMA3 instructions followed by ret
    let code = [
        0xc4, 0xe2, 0x71, 0xa8, 0xc2, // vfmadd213ps xmm0, xmm1, xmm2
        0xc4, 0xe2, 0x71, 0xa8, 0xc2, // vfmadd213ps xmm0, xmm1, xmm2
        0xc4, 0xe2, 0x71, 0xa8, 0xc2, // vfmadd213ps xmm0, xmm1, xmm2
        0xc3, // ret
    ];
    fs::write(&fixture, build_minimal_elf(&code)).expect("write multi-fma ELF");

    // 1. JSON capped by --max-findings 1 sets violations_truncated: true and includes sections_scanned
    let capped = Command::new(bin)
        .args([
            "check",
            fixture.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--max-findings",
            "1",
            "--format",
            "json",
        ])
        .output()
        .expect("run isa-audit check capped json");
    assert_eq!(capped.status.code(), Some(1));
    let capped_out = String::from_utf8_lossy(&capped.stdout);
    assert!(capped_out.contains("\"total_violations\": 3"));
    assert!(capped_out.contains("\"violations_truncated\": true"));
    assert!(capped_out.contains("\"sections_scanned\": ["));
    assert!(capped_out.contains("\"name\": \".text\""));
    assert!(capped_out.contains("\"vaddr\": \"0x401000\""));

    // 2. JSON uncapped sets violations_truncated: false
    let full = Command::new(bin)
        .args([
            "check",
            fixture.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--max-findings",
            "10",
            "--format",
            "json",
        ])
        .output()
        .expect("run isa-audit check full json");
    assert_eq!(full.status.code(), Some(1));
    let full_out = String::from_utf8_lossy(&full.stdout);
    assert!(full_out.contains("\"violations_truncated\": false"));

    // 3. SARIF output populates driver.rules, ruleIndex, and percent-encodes spaces in uri
    let sarif = Command::new(bin)
        .args([
            "check",
            fixture.to_str().unwrap(),
            "--target",
            "avx-no-fma",
            "--format",
            "sarif",
        ])
        .output()
        .expect("run isa-audit check sarif");
    assert_eq!(sarif.status.code(), Some(1));
    let sarif_out = String::from_utf8_lossy(&sarif.stdout);
    assert!(sarif_out.contains("\"rules\": ["));
    assert!(sarif_out.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(sarif_out.contains("\"id\": \"isa-audit/forbidden-fma3\""));
    assert!(sarif_out.contains("\"ruleIndex\": 0"));
    assert!(sarif_out.contains("multi%20fma.elf"));
    assert!(
        !sarif_out.contains("multi fma.elf\""),
        "raw space must not appear in SARIF artifactLocation.uri"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_supports_eq_flags_and_end_of_options_sentinel() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_eq_dash_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let dash_name = "-dash-binary.elf";
    let dash_path = dir.join(dash_name);
    let out_json = dir.join("out.json");
    // vfmadd213ps xmm0, xmm1, xmm2; vaddps ymm0, ymm1, ymm2; ret
    let code = [0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc5, 0xf4, 0x58, 0xc2, 0xc3];
    fs::write(&dash_path, build_minimal_elf(&code)).expect("write dash-prefixed ELF");

    // check with --flag=value and `--` before dash-prefixed path
    let check = Command::new(bin)
        .current_dir(&dir)
        .args([
            "check",
            "--target=x86-64-v3",
            "--format=json",
            "--section=.text",
            "--max-findings=10",
            "--top=5",
            &format!("--out={}", out_json.to_str().unwrap()),
            "--",
            dash_name,
        ])
        .output()
        .expect("run check with = flags and --");
    assert_eq!(
        check.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let written = fs::read_to_string(&out_json).expect("read --out= json");
    assert!(written.contains("\"passed\": true"));
    assert!(written.contains("\"name\": \".text\""));

    // bench with --iterations=2 and `--`
    let bench = Command::new(bin)
        .current_dir(&dir)
        .args(["bench", "--iterations=2", "--", dash_name])
        .output()
        .expect("run bench with --iterations=2 and --");
    assert_eq!(bench.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&bench.stdout).contains("iterations       : 2"));

    // diff with --flag=value and `--` before two dash-prefixed paths
    let diff = Command::new(bin)
        .current_dir(&dir)
        .args([
            "diff",
            "--format=json",
            "--section=.text",
            "--",
            dash_name,
            dash_name,
        ])
        .output()
        .expect("run diff with = flags and --");
    assert_eq!(diff.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&diff.stdout).contains("\"regressed\": false"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_allow_exceptions_and_forbid_precedence() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let fixture = std::env::temp_dir().join(format!("isa_audit_allow_{pid}.elf"));

    // aesenc xmm0, xmm1 (AES); vaddps ymm0, ymm1, ymm2 (AVX); vfmadd213ps xmm0, xmm1, xmm2 (FMA3); ret
    let code = [
        0x66, 0x0f, 0x38, 0xdc, 0xc1, // aesenc -> AES
        0xc5, 0xf4, 0x58, 0xc2, // vaddps -> AVX
        0xc4, 0xe2, 0x71, 0xa8, 0xc2, // vfmadd213ps -> FMA3
        0xc3, // ret
    ];
    fs::write(&fixture, build_minimal_elf(&code)).expect("write fixture");
    let fpath = fixture.to_str().unwrap();

    // 1. --target=x86-64-v2 with --allow=aes,avx,fma3 passes (exit 0)
    let allowed = Command::new(bin)
        .args([
            "check",
            fpath,
            "--target=x86-64-v2",
            "--allow=aes,avx,fma3",
            "--format=json",
        ])
        .output()
        .expect("run check with --allow");
    assert_eq!(allowed.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&allowed.stdout).contains("\"passed\": true"));

    // 2. --forbid takes precedence over --allow regardless of flag order
    for args in [
        vec![
            "check",
            fpath,
            "--target=x86-64-v2",
            "--allow=aes,avx,fma3",
            "--forbid=fma3",
            "--format=json",
        ],
        vec![
            "check",
            fpath,
            "--forbid=fma3",
            "--allow=aes,avx,fma3",
            "--target=x86-64-v2",
            "--format=json",
        ],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("run check precedence");
        assert_eq!(out.status.code(), Some(1));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("\"total_violations\": 1"));
        assert!(txt.contains("\"feature\": \"fma3\""));
    }

    // 3. --allow alone without --target or --forbid errors (exit 2)
    let no_policy = Command::new(bin)
        .args(["check", fpath, "--allow=avx"])
        .output()
        .expect("run check --allow without target");
    assert_eq!(no_policy.status.code(), Some(2));

    // 4. --allow on scan errors (exit 2)
    let scan_allow = Command::new(bin)
        .args(["scan", fpath, "--allow=avx"])
        .output()
        .expect("run scan --allow");
    assert_eq!(scan_allow.status.code(), Some(2));

    let _ = fs::remove_file(&fixture);
}

#[test]
fn cli_rejects_unmatched_section_filter_with_available_sections() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let fixture = std::env::temp_dir().join(format!("isa_audit_sec_{pid}.elf"));
    fs::write(&fixture, build_minimal_elf(&[0x90, 0xc3])).expect("write fixture");
    let fpath = fixture.to_str().unwrap();

    // Unmatched --section in scan, check, and diff must exit 2 and list available sections
    for args in [
        vec!["scan", fpath, "--section=.nonexistent"],
        vec!["check", fpath, "--target=x86-64-v1", "--section=.missing"],
        vec!["diff", fpath, fpath, "--section=.missing"],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("run unmatched --section");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for unmatched --section in {:?}",
            args
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not found") && stderr.contains(".text"),
            "stderr should name missing section and list '.text': {stderr}"
        );
    }

    // Matched --section=.text succeeds cleanly
    let ok = Command::new(bin)
        .args(["check", fpath, "--target=x86-64-v1", "--section=.text"])
        .output()
        .expect("run matched --section=.text");
    assert_eq!(ok.status.code(), Some(0));

    let _ = fs::remove_file(&fixture);
}

#[test]
fn cli_profiles_subcommand_and_per_subcommand_help() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");

    // 1. profiles text output
    let p_text = Command::new(bin)
        .arg("profiles")
        .output()
        .expect("run isa-audit profiles");
    assert_eq!(p_text.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&p_text.stdout);
    for expected in [
        "x86-64-v1",
        "x86-64",
        "x86-64-v2",
        "avx-no-fma",
        "x86-64-v3",
        "x86-64-v4",
        "icelake",
        "zen4",
        "sapphirerapids",
        "gfni",
        "avx512vnni",
        "avx512bf16",
        "avx512fp16",
        "avxvnni",
        "rdrand",
    ] {
        assert!(txt.contains(expected), "profiles text missing '{expected}'");
    }

    // 2. profiles JSON output
    let p_json = Command::new(bin)
        .args(["profiles", "--format=json"])
        .output()
        .expect("run isa-audit profiles --format=json");
    assert_eq!(p_json.status.code(), Some(0));
    let jtxt = String::from_utf8_lossy(&p_json.stdout);
    assert!(jtxt.contains("\"profiles\": ["));
    assert!(jtxt.contains("\"id\": \"x86-64-v1\""));
    assert!(jtxt.contains("\"aliases\": [\"x86-64\", \"v1\", \"baseline\"]"));
    assert!(jtxt.contains("\"id\": \"x86-64-v4\""));
    assert!(jtxt.contains("\"id\": \"icelake\""));
    assert!(jtxt.contains("\"id\": \"zen4\""));
    assert!(jtxt.contains("\"id\": \"sapphirerapids\""));
    assert!(jtxt.contains("\"extra_extensions\": ["));

    // 3. profiles rejects unsupported format
    let p_bad = Command::new(bin)
        .args(["profiles", "--format=sarif"])
        .output()
        .expect("run isa-audit profiles --format=sarif");
    assert_eq!(p_bad.status.code(), Some(2));

    // 4. Per-subcommand --help and -h exit 0
    for sub in ["scan", "check", "diff", "bench", "profiles"] {
        for flag in ["--help", "-h"] {
            let out = Command::new(bin)
                .args([sub, flag])
                .output()
                .expect("run subcommand help");
            assert_eq!(
                out.status.code(),
                Some(0),
                "{sub} {flag} should exit 0, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains(&format!("isa-audit {sub}")),
                "{sub} {flag} output missing usage header:\n{stdout}"
            );
        }
    }

    let help_check = Command::new(bin)
        .args(["help", "check"])
        .output()
        .expect("run isa-audit help check");
    assert_eq!(help_check.status.code(), Some(0));
    let hc_out = String::from_utf8_lossy(&help_check.stdout);
    assert!(hc_out.contains("--allow") && hc_out.contains("PRECEDENCE:"));
}

fn build_elf_with_symbols(text: &[u8], symbols: &[(&str, u64, u64)]) -> Vec<u8> {
    let text_vaddr: u64 = 0x401000;
    let mut buf = vec![0u8; 64];

    let text_off = buf.len() as u64;
    buf.extend_from_slice(text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for &(name, _, _) in symbols {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for (idx, &(_, rel_off, size)) in symbols.iter().enumerate() {
        let mut ent = [0u8; 24];
        ent[0..4].copy_from_slice(&name_offs[idx].to_le_bytes());
        ent[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        ent[6..8].copy_from_slice(&1u16.to_le_bytes());
        ent[8..16].copy_from_slice(&(text_vaddr + rel_off).to_le_bytes());
        ent[16..24].copy_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&ent);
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

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

#[test]
fn cli_by_symbol_ranks_symbols_and_respects_top_in_text_json_and_markdown() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let fixture = std::env::temp_dir().join(format!("isa_audit_bysym_{pid}.elf"));

    // baseline_fn @ 0 (len 2): nop; ret
    // avx_fn      @ 2 (len 5): vaddps ymm0, ymm1, ymm2; ret
    // fma_fn      @ 7 (len 11): vfmadd213ps xmm0, xmm1, xmm2 x2; ret
    let code = [
        0x90, 0xc3, // baseline_fn
        0xc5, 0xf4, 0x58, 0xc2, 0xc3, // avx_fn
        0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3, // fma_fn
    ];
    let elf = build_elf_with_symbols(
        &code,
        &[("baseline_fn", 0, 2), ("avx_fn", 2, 5), ("fma_fn", 7, 11)],
    );
    fs::write(&fixture, elf).expect("write symbol fixture");
    let fpath = fixture.to_str().unwrap();

    // 1. Default scan JSON omits by_symbol
    let plain = Command::new(bin)
        .args(["scan", fpath, "--format=json"])
        .output()
        .expect("run plain scan json");
    assert_eq!(plain.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("\"by_symbol\""));

    // 2. scan --by-symbol --format=json includes ranked by_symbol (fma_fn before avx_fn, no baseline_fn)
    let json = Command::new(bin)
        .args(["scan", fpath, "--by-symbol", "--format=json"])
        .output()
        .expect("run by-symbol scan json");
    assert_eq!(json.status.code(), Some(0));
    let jtxt = String::from_utf8_lossy(&json.stdout);
    assert!(jtxt.contains("\"by_symbol\": ["));
    let pos_fma = jtxt.find("\"symbol\": \"fma_fn\"").expect("fma_fn in json");
    let pos_avx = jtxt.find("\"symbol\": \"avx_fn\"").expect("avx_fn in json");
    assert!(
        pos_fma < pos_avx,
        "higher ISA tier symbol fma_fn must rank before avx_fn"
    );
    assert!(!jtxt.contains("\"symbol\": \"baseline_fn\""));

    // 3. scan --by-symbol --top=1 text output shows only top symbol
    let text = Command::new(bin)
        .args(["scan", fpath, "--by-symbol", "--top=1"])
        .output()
        .expect("run by-symbol scan text");
    assert_eq!(text.status.code(), Some(0));
    let ttxt = String::from_utf8_lossy(&text.stdout);
    assert!(ttxt.contains("Non-Baseline ISA Features by Symbol (showing 1 of 2):"));
    assert!(ttxt.contains("fma_fn"));
    assert!(!ttxt.contains("avx_fn"));
    assert!(ttxt.contains("1 additional symbol(s) omitted"));

    // 4. check --by-symbol --format=markdown works cleanly
    let md = Command::new(bin)
        .args([
            "check",
            fpath,
            "--target=x86-64-v3",
            "--by-symbol",
            "--format=markdown",
        ])
        .output()
        .expect("run by-symbol check markdown");
    assert_eq!(md.status.code(), Some(0));
    let mtxt = String::from_utf8_lossy(&md.stdout);
    assert!(mtxt.contains("#### Non-Baseline ISA Features by Symbol (showing 2 of 2)"));
    assert!(mtxt.contains("| `fma_fn` | `x86-64-v3` | 2 | FMA3 (2) |"));
    assert!(mtxt.contains("| `avx_fn` | `avx-no-fma` | 1 | AVX (1) |"));

    let _ = fs::remove_file(&fixture);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn cli_self_scan_verifies_linux_x86_64_binary_is_baseline() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let out = Command::new(bin)
        .args(["check", bin, "--target", "x86-64-v1", "--format", "json"])
        .output()
        .expect("run self scan");
    assert_eq!(
        out.status.code(),
        Some(0),
        "self binary must comply with x86-64-v1; stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

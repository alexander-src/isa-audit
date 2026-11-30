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
        "zen5",
        "turin",
        "sapphirerapids",
        "cmpxchg16b",
        "fsgsbase",
        "avx512cd",
        "avx512vbmi2",
        "avxifma",
        "avxvnniint8",
        "avxneconvert",
        "sha512",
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
    assert!(jtxt.contains("\"id\": \"zen5\""));
    assert!(jtxt.contains("\"id\": \"sapphirerapids\""));
    assert!(jtxt.contains("\"extra_extensions\": ["));

    // 3. profiles rejects unsupported format
    let p_bad = Command::new(bin)
        .args(["profiles", "--format=sarif"])
        .output()
        .expect("run isa-audit profiles --format=sarif");
    assert_eq!(p_bad.status.code(), Some(2));

    // 4. Per-subcommand --help and -h exit 0
    for sub in ["scan", "check", "diff", "bench", "profiles", "completions"] {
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

    let help_comp = Command::new(bin)
        .args(["help", "completions"])
        .output()
        .expect("run isa-audit help completions");
    assert_eq!(help_comp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help_comp.stdout).contains("<bash|zsh|fish|powershell>"));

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

fn build_ar_with_member(member_name: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::from(*b"!<arch>\n");
    let mut hdr = [b' '; 60];
    let name_slash = format!("{member_name}/");
    assert!(name_slash.len() <= 16);
    hdr[..name_slash.len()].copy_from_slice(name_slash.as_bytes());
    hdr[16..17].copy_from_slice(b"0");
    hdr[28..29].copy_from_slice(b"0");
    hdr[34..35].copy_from_slice(b"0");
    hdr[40..46].copy_from_slice(b"100644");
    let size_s = payload.len().to_string();
    hdr[48..48 + size_s.len()].copy_from_slice(size_s.as_bytes());
    hdr[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn build_unsupported_ppc64_elf_stub() -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&21u16.to_le_bytes()); // EM_PPC64 (unsupported)
    buf
}

#[test]
fn cli_recursive_directory_scan_and_check_across_all_five_formats() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("isa_audit_dir_cli_{pid}"));
    let _ = fs::remove_dir_all(&root);
    let nested = root.join("nested");
    let empty_dir = root.join("empty_only");
    fs::create_dir_all(&nested).expect("create nested dir");
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    let avx_elf = build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]);
    let fma_elf = build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3]);
    let base_elf = build_minimal_elf(&[0x90, 0xc3]);

    let top_elf = root.join("a_avx.elf");
    let top_ar = root.join("b_fma.a");
    let notes_txt = root.join("notes.txt");
    let ppc64_elf = root.join("ppc64.elf");
    let deep_elf = nested.join("c_base.elf");

    fs::write(&top_elf, &avx_elf).unwrap();
    fs::write(&top_ar, build_ar_with_member("fma.o", &fma_elf)).unwrap();
    fs::write(&notes_txt, b"not an elf binary\n").unwrap();
    fs::write(&ppc64_elf, build_unsupported_ppc64_elf_stub()).unwrap();
    fs::write(&deep_elf, &base_elf).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&root, nested.join("loop_back")).expect("create dir symlink loop");
        symlink(&top_elf, root.join("alias.elf")).expect("create file symlink");
    }

    // 1. Non-recursive directory scan inspects only top-level auditable files (2 scanned, 2 skipped)
    let flat_scan = Command::new(bin)
        .args(["scan", root.to_str().unwrap(), "--format=json"])
        .output()
        .expect("run flat dir scan");
    assert_eq!(flat_scan.status.code(), Some(0));
    let flat_json = String::from_utf8_lossy(&flat_scan.stdout);
    assert!(flat_json.contains("\"mode\": \"batch\""));
    assert!(flat_json.contains("\"files_scanned\": 2"));
    assert!(flat_json.contains("\"skipped_non_elf\": 2"));

    // 2. Recursive check fails avx-no-fma across all 5 formats and skips symlink loop safely
    for fmt in ["text", "json", "markdown", "sarif", "github"] {
        let out = Command::new(bin)
            .args([
                "check",
                "-r",
                root.to_str().unwrap(),
                "--target=avx-no-fma",
                &format!("--format={fmt}"),
            ])
            .output()
            .expect("run recursive check");
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for recursive check format={fmt}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" => {
                assert!(
                    stdout.contains("files scanned : 3 (2 passed, 1 failed, 2 skipped non-ELF)")
                );
                assert!(stdout.contains("policy-status : FAIL"));
            }
            "json" => {
                assert!(stdout.contains("\"mode\": \"batch\""));
                assert!(stdout.contains("\"passed\": false"));
                assert!(stdout.contains("\"files_scanned\": 3"));
                assert!(stdout.contains("\"files_passed\": 2"));
                assert!(stdout.contains("\"files_failed\": 1"));
                assert!(stdout.contains("\"skipped_non_elf\": 2"));
            }
            "markdown" => {
                assert!(stdout.contains("### isa-audit Batch Report"));
                assert!(stdout.contains("FAIL"));
            }
            "sarif" => {
                assert!(stdout.contains("\"version\": \"2.1.0\""));
                assert!(stdout.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
                assert!(stdout.contains("\"id\": \"isa-audit/forbidden-fma3\""));
                assert_eq!(stdout.matches("\"runs\": [").count(), 1);
            }
            "github" => {
                assert!(stdout.contains("::error file="));
                assert!(stdout.contains("title=isa-audit/fma3::"));
            }
            _ => unreachable!(),
        }
    }

    // 3. Recursive check passes x86-64-v3 (exit 0)
    let pass_rec = Command::new(bin)
        .args([
            "check",
            "--recursive",
            root.to_str().unwrap(),
            "--target=x86-64-v3",
            "--format=github",
        ])
        .output()
        .expect("run passing recursive check");
    assert_eq!(pass_rec.status.code(), Some(0));
    let pass_gh = String::from_utf8_lossy(&pass_rec.stdout);
    assert!(pass_gh.contains("::notice title=isa-audit/pass::PASS: scanned 3 file(s)"));

    // 4. Multiple explicit positional file arguments trigger batch mode
    let multi = Command::new(bin)
        .args([
            "check",
            top_elf.to_str().unwrap(),
            deep_elf.to_str().unwrap(),
            "--target=avx-no-fma",
            "--format=json",
        ])
        .output()
        .expect("run multi-file check");
    assert_eq!(multi.status.code(), Some(0));
    let multi_json = String::from_utf8_lossy(&multi.stdout);
    assert!(multi_json.contains("\"mode\": \"batch\""));
    assert!(multi_json.contains("\"files_scanned\": 2"));
    assert!(multi_json.contains("\"passed\": true"));

    // 5. Single explicit non-directory file without -r preserves single-file JSON schema
    let single = Command::new(bin)
        .args(["scan", top_elf.to_str().unwrap(), "--format=json"])
        .output()
        .expect("run single-file scan");
    assert_eq!(single.status.code(), Some(0));
    let single_json = String::from_utf8_lossy(&single.stdout);
    assert!(!single_json.contains("\"mode\": \"batch\""));
    assert!(single_json.contains("\"sections_scanned\": ["));

    // 6. Single explicit invalid file still returns strict exit code 2
    let bad_explicit = Command::new(bin)
        .args(["scan", notes_txt.to_str().unwrap()])
        .output()
        .expect("run invalid explicit file");
    assert_eq!(bad_explicit.status.code(), Some(2));

    // 7. Empty directory returns exit code 2 cleanly
    let empty_scan = Command::new(bin)
        .args(["scan", "-r", empty_dir.to_str().unwrap()])
        .output()
        .expect("run empty dir scan");
    assert_eq!(empty_scan.status.code(), Some(2));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_quiet_flag_github_format_and_profiles_markdown() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let avx_path = std::env::temp_dir().join(format!("isa_audit_q_avx_{pid}.elf"));
    let fma_path = std::env::temp_dir().join(format!("isa_audit_q_fma_{pid}.elf"));

    fs::write(
        &avx_path,
        build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .unwrap();
    fs::write(
        &fma_path,
        build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .unwrap();

    // 1. -q suppresses stdout on exit 0 for scan, check, and diff
    let q_scan = Command::new(bin)
        .args(["scan", "-q", avx_path.to_str().unwrap()])
        .output()
        .expect("run quiet scan");
    assert_eq!(q_scan.status.code(), Some(0));
    assert!(q_scan.stdout.is_empty());

    let q_check_pass = Command::new(bin)
        .args([
            "check",
            "--quiet",
            avx_path.to_str().unwrap(),
            "--target=avx-no-fma",
        ])
        .output()
        .expect("run quiet passing check");
    assert_eq!(q_check_pass.status.code(), Some(0));
    assert!(q_check_pass.stdout.is_empty());

    // -q still outputs violations on check exit 1
    let q_check_fail = Command::new(bin)
        .args([
            "check",
            "-q",
            fma_path.to_str().unwrap(),
            "--target=avx-no-fma",
            "--format=github",
        ])
        .output()
        .expect("run quiet failing check");
    assert_eq!(q_check_fail.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&q_check_fail.stdout).contains("::error file="));

    // diff -q suppresses stdout on exit 0 and outputs regression on exit 1
    let q_diff_ok = Command::new(bin)
        .args([
            "diff",
            "-q",
            fma_path.to_str().unwrap(),
            avx_path.to_str().unwrap(),
            "--fail-on-regression",
        ])
        .output()
        .expect("run quiet diff ok");
    assert_eq!(q_diff_ok.status.code(), Some(0));
    assert!(q_diff_ok.stdout.is_empty());

    let q_diff_reg = Command::new(bin)
        .args([
            "diff",
            "--quiet",
            avx_path.to_str().unwrap(),
            fma_path.to_str().unwrap(),
            "--format=github",
            "--fail-on-regression",
        ])
        .output()
        .expect("run quiet diff regression");
    assert_eq!(q_diff_reg.status.code(), Some(1));
    let gh_diff_out = String::from_utf8_lossy(&q_diff_reg.stdout);
    assert!(gh_diff_out.contains("::error file="));
    assert!(gh_diff_out.contains("title=isa-audit/fma3::"));

    // 2. Single-file scan and check --format=github
    let gh_scan = Command::new(bin)
        .args(["scan", avx_path.to_str().unwrap(), "--format=github"])
        .output()
        .expect("run github scan");
    assert_eq!(gh_scan.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&gh_scan.stdout).contains("::notice file="));

    // 3. profiles --format=markdown and --format=md
    for fmt in ["markdown", "md"] {
        let out = Command::new(bin)
            .args(["profiles", &format!("--format={fmt}")])
            .output()
            .expect("run profiles markdown");
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("### isa-audit Target Profiles"));
        assert!(txt.contains("| `x86-64-v1` |"));
        assert!(txt.contains("| `sapphirerapids` |"));
    }

    let _ = fs::remove_file(&avx_path);
    let _ = fs::remove_file(&fma_path);
}

/// Zero-dependency strict RFC 8259 JSON syntax validator.
struct JsonValidator<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonValidator<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string(),
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
            None => Err(format!("unexpected EOF at {}", self.pos)),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected literal at {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<(), String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            if b == b'"' {
                return Ok(());
            }
            if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x} at {}", self.pos));
            }
            if b == b'\\' {
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(format!("unterminated escape at {}", self.pos));
                };
                self.pos += 1;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        for _ in 0..4 {
                            let Some(&h) = self.bytes.get(self.pos) else {
                                return Err(format!("truncated \\u escape at {}", self.pos));
                            };
                            if !h.is_ascii_hexdigit() {
                                return Err(format!("invalid hex digit at {}", self.pos));
                            }
                            self.pos += 1;
                        }
                    }
                    other => {
                        return Err(format!(
                            "invalid escape '\\{}' at {}",
                            other as char, self.pos
                        ));
                    }
                }
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected fraction digit at {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected exponent digit at {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn parse_array(&mut self) -> Result<(), String> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<(), String> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

fn validate_rfc8259_json(src: &str) -> Result<(), String> {
    let mut v = JsonValidator::new(src);
    v.parse_value()?;
    v.skip_ws();
    if v.pos != v.bytes.len() {
        return Err(format!("trailing bytes starting at {}", v.pos));
    }
    Ok(())
}

#[test]
fn cli_completions_bench_json_and_strict_rfc8259_validation() {
    // Sanity-check validator rejects malformed JSON
    assert!(validate_rfc8259_json("{\"a\": 1,}").is_err());
    assert!(validate_rfc8259_json("[01]").is_err());
    assert!(validate_rfc8259_json("{\"a\": \"bad\nctrl\"}").is_err());
    assert!(validate_rfc8259_json("{} trailing").is_err());

    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_comp_bench_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let avx_path = dir.join("avx.elf");
    let fma_path = dir.join("fma.elf");
    let comp_out = dir.join("isa-audit.bash");
    let bench_out = dir.join("bench.json");

    fs::write(
        &avx_path,
        build_minimal_elf(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .unwrap();
    fs::write(
        &fma_path,
        build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
    )
    .unwrap();

    // 1. Completions for bash, zsh, fish (stdout and --out) + invalid shell exit 2
    for (shell, marker) in [
        ("bash", "_isa_audit_completions"),
        ("zsh", "#compdef isa-audit"),
        ("fish", "complete -c isa-audit"),
    ] {
        let out = Command::new(bin)
            .args(["completions", shell])
            .output()
            .expect("run completions");
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains(marker), "{shell} missing marker {marker}");
        assert!(txt.contains("sapphirerapids"));
        assert!(txt.contains("avx512fp16"));
    }

    let comp_file = Command::new(bin)
        .args([
            "completions",
            "bash",
            &format!("--out={}", comp_out.to_str().unwrap()),
        ])
        .output()
        .expect("run completions --out");
    assert_eq!(comp_file.status.code(), Some(0));
    assert!(comp_file.stdout.is_empty());
    assert!(fs::read_to_string(&comp_out)
        .unwrap()
        .contains("_isa_audit_completions"));

    let bad_shell = Command::new(bin)
        .args(["completions", "csh"])
        .output()
        .expect("run invalid shell");
    assert_eq!(bad_shell.status.code(), Some(2));

    // 2. bench --format=json --iterations=2 --section=.text (stdout and --out) + missing section exit 2
    let bench_json = Command::new(bin)
        .args([
            "bench",
            fma_path.to_str().unwrap(),
            "--format=json",
            "--iterations=2",
            "--section=.text",
        ])
        .output()
        .expect("run bench json");
    assert_eq!(bench_json.status.code(), Some(0));
    let bj = String::from_utf8_lossy(&bench_json.stdout);
    validate_rfc8259_json(&bj).expect("bench JSON must be valid RFC 8259");
    assert!(bj.contains("\"mode\": \"bench\""));
    assert!(bj.contains("\"section_filter\": \".text\""));
    assert!(bj.contains("\"iterations\": 2"));
    assert!(bj.contains("\"instructions_per_pass\": 3"));

    let bench_to_file = Command::new(bin)
        .args([
            "bench",
            fma_path.to_str().unwrap(),
            "--format=json",
            "--iterations=2",
            &format!("--out={}", bench_out.to_str().unwrap()),
        ])
        .output()
        .expect("run bench json --out");
    assert_eq!(bench_to_file.status.code(), Some(0));
    assert!(bench_to_file.stdout.is_empty());
    let written_bj = fs::read_to_string(&bench_out).unwrap();
    validate_rfc8259_json(&written_bj).expect("bench --out JSON must be valid RFC 8259");
    assert!(written_bj.contains("\"section_filter\": null"));

    let bench_missing_sec = Command::new(bin)
        .args([
            "bench",
            fma_path.to_str().unwrap(),
            "--section=.does_not_exist",
            "--iterations=1",
        ])
        .output()
        .expect("run bench missing section");
    assert_eq!(bench_missing_sec.status.code(), Some(2));

    // 3. Strict RFC 8259 validation across all JSON and SARIF subcommands
    let commands: &[(&str, Vec<&str>, i32)] = &[
        (
            "scan json",
            vec![
                "scan",
                fma_path.to_str().unwrap(),
                "--by-symbol",
                "--format=json",
            ],
            0,
        ),
        (
            "check json fail",
            vec![
                "check",
                fma_path.to_str().unwrap(),
                "--target=avx-no-fma",
                "--format=json",
            ],
            1,
        ),
        (
            "check sarif fail",
            vec![
                "check",
                fma_path.to_str().unwrap(),
                "--target=avx-no-fma",
                "--format=sarif",
            ],
            1,
        ),
        (
            "check sarif pass",
            vec![
                "check",
                avx_path.to_str().unwrap(),
                "--target=avx-no-fma",
                "--format=sarif",
            ],
            0,
        ),
        (
            "batch json",
            vec![
                "check",
                "-r",
                dir.to_str().unwrap(),
                "--target=avx-no-fma",
                "--format=json",
            ],
            1,
        ),
        (
            "batch sarif",
            vec![
                "check",
                "-r",
                dir.to_str().unwrap(),
                "--target=avx-no-fma",
                "--format=sarif",
            ],
            1,
        ),
        (
            "diff json",
            vec![
                "diff",
                avx_path.to_str().unwrap(),
                fma_path.to_str().unwrap(),
                "--format=json",
            ],
            0,
        ),
        (
            "diff sarif",
            vec![
                "diff",
                avx_path.to_str().unwrap(),
                fma_path.to_str().unwrap(),
                "--format=sarif",
            ],
            0,
        ),
        ("profiles json", vec!["profiles", "--format=json"], 0),
    ];

    for (label, args, expected_code) in commands {
        let out = Command::new(bin)
            .args(args)
            .output()
            .expect("run JSON/SARIF CLI command");
        assert_eq!(
            out.status.code(),
            Some(*expected_code),
            "{label} wrong exit code; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        validate_rfc8259_json(&stdout).unwrap_or_else(|e| {
            panic!("{label} produced invalid RFC 8259 JSON ({e}):\n{stdout}");
        });
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_batch_by_symbol_renders_in_text_markdown_and_json() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_batch_sym_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create batch sym temp dir");

    let elf_a = build_elf_with_symbols(&[0xc5, 0xf4, 0x58, 0xc2, 0xc3], &[("avx_sym", 0, 5)]);
    let elf_b = build_elf_with_symbols(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3], &[("fma_sym", 0, 6)]);
    fs::write(dir.join("a.elf"), elf_a).unwrap();
    fs::write(dir.join("b.elf"), elf_b).unwrap();

    // Text batch --by-symbol ranks fma_sym ahead of avx_sym
    let txt = Command::new(bin)
        .args(["scan", "-r", dir.to_str().unwrap(), "--by-symbol"])
        .output()
        .expect("run batch by-symbol text");
    assert_eq!(txt.status.code(), Some(0));
    let t = String::from_utf8_lossy(&txt.stdout);
    assert!(t.contains("Non-Baseline ISA Features by Symbol (showing 2 of 2):"));
    assert!(t.find("fma_sym").unwrap() < t.find("avx_sym").unwrap());

    // Markdown batch --by-symbol respects --top=1
    let md = Command::new(bin)
        .args([
            "scan",
            "-r",
            dir.to_str().unwrap(),
            "--by-symbol",
            "--top=1",
            "--format=markdown",
        ])
        .output()
        .expect("run batch by-symbol markdown");
    assert_eq!(md.status.code(), Some(0));
    let m = String::from_utf8_lossy(&md.stdout);
    assert!(m.contains("#### Non-Baseline ISA Features by Symbol (showing 1 of 2)"));
    assert!(m.contains("| `fma_sym` | `x86-64-v3` | 1 | FMA3 (1) |"));
    assert!(!m.contains("avx_sym"));
    assert!(m.contains("1 additional symbol(s) omitted"));

    // JSON batch --by-symbol is valid RFC 8259
    let json = Command::new(bin)
        .args([
            "scan",
            "-r",
            dir.to_str().unwrap(),
            "--by-symbol",
            "--format=json",
        ])
        .output()
        .expect("run batch by-symbol json");
    assert_eq!(json.status.code(), Some(0));
    let j = String::from_utf8_lossy(&json.stdout);
    validate_rfc8259_json(&j).expect("batch by-symbol JSON valid");
    assert!(j.contains("\"symbol\": \"fma_sym\""));
    assert!(j.contains("\"symbol\": \"avx_sym\""));

    let _ = fs::remove_dir_all(&dir);
}

fn build_elf_with_ifunc_flags(text: &[u8], symbols: &[(&str, u64, u64, bool)]) -> Vec<u8> {
    let basic: Vec<(&str, u64, u64)> = symbols.iter().map(|&(n, o, s, _)| (n, o, s)).collect();
    let mut elf = build_elf_with_symbols(text, &basic);
    let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
    let symtab_sh = shoff + 4 * 64;
    let symtab_off =
        u64::from_le_bytes(elf[symtab_sh + 24..symtab_sh + 32].try_into().unwrap()) as usize;
    for (idx, &(_, _, _, is_ifunc)) in symbols.iter().enumerate() {
        if is_ifunc {
            let ent = symtab_off + (idx + 1) * 24;
            elf[ent + 4] = (1 << 4) | 10; // STB_GLOBAL | STT_GNU_IFUNC
        }
    }
    elf
}

#[test]
fn cli_allow_symbol_and_ignore_ifunc_enforce_scoped_suppression() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_allow_sym_cli_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create allow-symbol temp dir");

    // 1. Binary with foo_avx2 (AVX2 + FMA3) and bar_scalar (AVX2)
    let mut mixed_code = Vec::new();
    // 0..11: foo_avx2 -> vpermq (AVX2, 6B) + vfmadd213ps (FMA3, 5B)
    mixed_code.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]);
    mixed_code.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]);
    // 11..17: bar_scalar -> vpermq (AVX2, 6B)
    mixed_code.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]);
    let mixed_path = dir.join("mixed.elf");
    fs::write(
        &mixed_path,
        build_elf_with_symbols(&mixed_code, &[("foo_avx2", 0, 11), ("bar_scalar", 11, 6)]),
    )
    .unwrap();

    // Scoped rule '*_avx2=avx,avx2' suppresses AVX2 in foo_avx2 (1 suppressed),
    // but FMA3 in foo_avx2 and AVX2 in bar_scalar MUST still fail (2 violations).
    let partial = Command::new(bin)
        .args([
            "check",
            mixed_path.to_str().unwrap(),
            "--target=x86-64-v2",
            "--allow-symbol",
            "*_avx2=avx,avx2",
            "--format=json",
        ])
        .output()
        .expect("run partial allow-symbol check");
    assert_eq!(partial.status.code(), Some(1));
    let pj = String::from_utf8_lossy(&partial.stdout);
    validate_rfc8259_json(&pj).expect("partial allow-symbol JSON valid");
    assert!(pj.contains("\"passed\": false"));
    assert!(pj.contains("\"total_violations\": 2"));
    assert!(pj.contains("\"suppressed_violations\": 1"));
    assert!(pj.contains("\"feature\": \"fma3\""));
    assert!(pj.contains("\"symbol\": \"bar_scalar\""));

    // 2. Binary with foo_avx2 (AVX2 only) + bar_scalar (baseline ret)
    let mut clean_dispatch = Vec::new();
    // 0..6: foo_avx2 -> vpermq (AVX2, 6B)
    clean_dispatch.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]);
    // 6..7: bar_scalar -> ret (baseline, 1B)
    clean_dispatch.push(0xc3);
    let dispatch_path = dir.join("dispatch_ok.elf");
    fs::write(
        &dispatch_path,
        build_elf_with_symbols(&clean_dispatch, &[("foo_avx2", 0, 6), ("bar_scalar", 6, 1)]),
    )
    .unwrap();

    // Passes across text, json, markdown, and sarif with suppressed=1
    let pass_txt = Command::new(bin)
        .args([
            "check",
            dispatch_path.to_str().unwrap(),
            "--target=x86-64-v2",
            "--allow-symbol=*_avx2=avx,avx2",
        ])
        .output()
        .expect("run passing allow-symbol text");
    assert_eq!(pass_txt.status.code(), Some(0));
    let pt = String::from_utf8_lossy(&pass_txt.stdout);
    assert!(pt.contains("policy-status : PASS"));
    assert!(pt.contains("suppressed: 1"));

    let pass_md = Command::new(bin)
        .args([
            "check",
            dispatch_path.to_str().unwrap(),
            "--target=x86-64-v2",
            "--allow-symbol=*_avx2=avx,avx2",
            "--format=markdown",
        ])
        .output()
        .expect("run passing allow-symbol markdown");
    assert_eq!(pass_md.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&pass_md.stdout).contains("suppressed: 1"));

    let pass_sarif = Command::new(bin)
        .args([
            "check",
            dispatch_path.to_str().unwrap(),
            "--target=x86-64-v2",
            "--allow-symbol=*_avx2=avx,avx2",
            "--format=sarif",
        ])
        .output()
        .expect("run passing allow-symbol sarif");
    assert_eq!(pass_sarif.status.code(), Some(0));
    let ps = String::from_utf8_lossy(&pass_sarif.stdout);
    validate_rfc8259_json(&ps).expect("allow-symbol SARIF valid");
    assert!(ps.contains("\"results\": []"));

    // 3. --ignore-ifunc suppresses STT_GNU_IFUNC violations while flagging regular STT_FUNC
    let mut ifunc_code = Vec::new();
    // 0..5: resolver_ifunc (STT_GNU_IFUNC) -> vfmadd213ps (FMA3, 5B)
    ifunc_code.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]);
    // 5..6: plain_fn (STT_FUNC) -> ret (1B)
    ifunc_code.push(0xc3);
    let ifunc_path = dir.join("ifunc_only.elf");
    fs::write(
        &ifunc_path,
        build_elf_with_ifunc_flags(
            &ifunc_code,
            &[("resolver_ifunc", 0, 5, true), ("plain_fn", 5, 1, false)],
        ),
    )
    .unwrap();

    let without_ignore = Command::new(bin)
        .args(["check", ifunc_path.to_str().unwrap(), "--target=x86-64-v2"])
        .output()
        .expect("run check without --ignore-ifunc");
    assert_eq!(without_ignore.status.code(), Some(1));

    let with_ignore = Command::new(bin)
        .args([
            "check",
            ifunc_path.to_str().unwrap(),
            "--target=x86-64-v2",
            "--ignore-ifunc",
            "--format=json",
        ])
        .output()
        .expect("run check with --ignore-ifunc");
    assert_eq!(with_ignore.status.code(), Some(0));
    let wi = String::from_utf8_lossy(&with_ignore.stdout);
    validate_rfc8259_json(&wi).expect("ignore-ifunc JSON valid");
    assert!(wi.contains("\"passed\": true"));
    assert!(wi.contains("\"total_violations\": 0"));
    assert!(wi.contains("\"suppressed_violations\": 1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_file_overrides_exclude_and_fail_fast_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_cfg_batch_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    let tests_dir = dir.join("tests");
    let vendor_dir = dir.join("third_party").join("vendor");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::create_dir_all(&vendor_dir).unwrap();

    // main_app.elf: aesenc (AES, 5B) in regular fn + vpermq (AVX2, 6B) in hot_avx2 + vfmadd213ps (FMA3, 5B) in ifunc_disp
    let mut main_code = Vec::new();
    main_code.extend_from_slice(&[0x66, 0x0f, 0x38, 0xdc, 0xc1]); // aesenc (0..5)
    main_code.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]); // vpermq (5..11)
    main_code.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]); // vfmadd213ps (11..16)
    fs::write(
        dir.join("main_app.elf"),
        build_elf_with_ifunc_flags(
            &main_code,
            &[
                ("crypto_fn", 0, 5, false),
                ("hot_avx2", 5, 6, false),
                ("ifunc_disp", 11, 5, true),
            ],
        ),
    )
    .unwrap();

    // Excluded failing binaries: *.debug, tests/*, **/vendor/**
    let fma_elf = build_minimal_elf(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3]);
    fs::write(dir.join("symbols.debug"), &fma_elf).unwrap();
    fs::write(tests_dir.join("unit_fma.elf"), &fma_elf).unwrap();
    fs::write(vendor_dir.join("libbad.elf"), &fma_elf).unwrap();

    let cfg_path = dir.join("isa-audit.toml");
    fs::write(
        &cfg_path,
        r#"
# Policy for release verification
target = "x86-64-v2"
allow = ["aes"]
forbid = ["avx512f"]
section = ".text"
max_findings = 10
exclude = ["*.debug", "tests/*"]
ignore_ifunc = true

[allow_symbols]
"*_avx2" = ["avx", "avx2"]
"#,
    )
    .unwrap();

    // 1. Config + CLI --exclude extends config exclude list so only main_app.elf is audited and passes!
    let pass = Command::new(bin)
        .args([
            "check",
            "-r",
            dir.to_str().unwrap(),
            "-c",
            cfg_path.to_str().unwrap(),
            "--exclude=**/vendor/**",
            "--format=json",
        ])
        .output()
        .expect("run config-driven recursive check");
    assert_eq!(
        pass.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pass.stderr)
    );
    let pj = String::from_utf8_lossy(&pass.stdout);
    validate_rfc8259_json(&pj).expect("config batch JSON valid");
    assert!(pj.contains("\"passed\": true"));
    assert!(pj.contains("\"files_scanned\": 1"));
    assert!(pj.contains("\"total_violations\": 0"));
    assert!(pj.contains("\"suppressed_violations\": 2"));

    // 2. CLI --forbid overrides config allow = ["aes"] -> must fail on crypto_fn's aesenc!
    let cli_override = Command::new(bin)
        .args([
            "check",
            dir.join("main_app.elf").to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--forbid=aes",
            "--format=json",
        ])
        .output()
        .expect("run config with CLI --forbid override");
    assert_eq!(cli_override.status.code(), Some(1));
    let cj = String::from_utf8_lossy(&cli_override.stdout);
    validate_rfc8259_json(&cj).expect("override JSON valid");
    assert!(cj.contains("\"passed\": false"));
    assert!(cj.contains("\"total_violations\": 1"));
    assert!(cj.contains("\"feature\": \"aes\""));

    // 3. Invalid TOML config exits 2 with exact 1-based line number on stderr
    let bad_cfg = dir.join("bad.toml");
    fs::write(&bad_cfg, "target = \"x86-64-v2\"\nnot_a_key = 42\n").unwrap();
    let bad_out = Command::new(bin)
        .args([
            "check",
            dir.join("main_app.elf").to_str().unwrap(),
            "-c",
            bad_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run invalid config");
    assert_eq!(bad_out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(err.contains("line 2:"), "stderr was: {err}");

    // 4. --fail-fast stops batch check right after the first failing target file
    let ff_dir = dir.join("failfast_suite");
    fs::create_dir_all(&ff_dir).unwrap();
    fs::write(ff_dir.join("01_bad.elf"), &fma_elf).unwrap();
    fs::write(ff_dir.join("02_bad.elf"), &fma_elf).unwrap();
    fs::write(ff_dir.join("03_bad.elf"), &fma_elf).unwrap();

    let full_batch = Command::new(bin)
        .args([
            "check",
            "-r",
            ff_dir.to_str().unwrap(),
            "--target=x86-64-v2",
            "--format=json",
        ])
        .output()
        .expect("run full batch check");
    assert_eq!(full_batch.status.code(), Some(1));
    let full_j = String::from_utf8_lossy(&full_batch.stdout);
    validate_rfc8259_json(&full_j).expect("full batch JSON valid");
    assert!(full_j.contains("\"files_scanned\": 3"));
    assert!(full_j.contains("\"files_failed\": 3"));

    let fast_batch = Command::new(bin)
        .args([
            "check",
            "-r",
            ff_dir.to_str().unwrap(),
            "--target=x86-64-v2",
            "--fail-fast",
            "--format=json",
        ])
        .output()
        .expect("run fail-fast batch check");
    assert_eq!(fast_batch.status.code(), Some(1));
    let fast_j = String::from_utf8_lossy(&fast_batch.stdout);
    validate_rfc8259_json(&fast_j).expect("fail-fast batch JSON valid");
    assert!(fast_j.contains("\"files_scanned\": 1"));
    assert!(fast_j.contains("\"files_failed\": 1"));
    assert!(fast_j.contains("01_bad.elf"));
    assert!(!fast_j.contains("02_bad.elf"));

    let _ = fs::remove_dir_all(&dir);
}

fn build_aarch64_elf_with_symbols(text: &[u8], symbols: &[(&str, u64, u64)]) -> Vec<u8> {
    let mut elf = build_elf_with_symbols(text, symbols);
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf
}

#[test]
fn cli_aarch64_elf64_scan_check_diff_arch_mismatch_and_mixed_batch() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_aarch64_cli_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create aarch64 cli temp dir");

    // 1. AArch64 baseline binary: nop + ret
    let arm_base_bytes = [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
    let arm_base_path = dir.join("arm_base.elf");
    fs::write(
        &arm_base_path,
        build_aarch64_elf_with_symbols(&arm_base_bytes, &[("base_fn", 0, 8)]),
    )
    .unwrap();

    // 2. AArch64 Neoverse-V1 binary: ldadd (LSE) in atomic_fn + sve add (SVE) in vec_fn + ret
    let mut arm_v1_code = Vec::new();
    arm_v1_code.extend_from_slice(&[0x41, 0x00, 0x20, 0xb8]); // ldadd w0, w1, [x2]
    arm_v1_code.extend_from_slice(&[0x20, 0x00, 0xa2, 0x04]); // add z0.s, z1.s, z2.s (SVE)
    arm_v1_code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // ret
    let arm_v1_path = dir.join("arm_v1.elf");
    fs::write(
        &arm_v1_path,
        build_aarch64_elf_with_symbols(&arm_v1_code, &[("atomic_fn", 0, 4), ("vec_fn", 4, 8)]),
    )
    .unwrap();

    // 3. AArch64 SVE2 binary: sve2 addp + ret
    let arm_sve2_code = [0x20, 0xa0, 0x91, 0x44, 0xc0, 0x03, 0x5f, 0xd6];
    let arm_sve2_path = dir.join("arm_sve2.elf");
    fs::write(
        &arm_sve2_path,
        build_aarch64_elf_with_symbols(&arm_sve2_code, &[("sve2_fn", 0, 8)]),
    )
    .unwrap();

    // Scan AArch64 binary in text, json, markdown with --by-symbol
    let scan_json = Command::new(bin)
        .args([
            "scan",
            arm_v1_path.to_str().unwrap(),
            "--by-symbol",
            "--format=json",
        ])
        .output()
        .expect("run aarch64 scan json");
    assert_eq!(scan_json.status.code(), Some(0));
    let sj = String::from_utf8_lossy(&scan_json.stdout);
    validate_rfc8259_json(&sj).expect("aarch64 scan JSON valid");
    assert!(sj.contains("\"arch\": \"aarch64\""));
    assert!(sj.contains("\"min_profile\": \"neoverse-v1\""));
    assert!(sj.contains("\"arm-lse\": 1"));
    assert!(sj.contains("\"arm-sve\": 1"));
    assert!(sj.contains("\"symbol\": \"vec_fn\""));
    assert!(sj.contains("\"symbol\": \"atomic_fn\""));

    let scan_txt = Command::new(bin)
        .args(["scan", arm_v1_path.to_str().unwrap()])
        .output()
        .expect("run aarch64 scan text");
    assert_eq!(scan_txt.status.code(), Some(0));
    let st = String::from_utf8_lossy(&scan_txt.stdout);
    assert!(st.contains("arch          : aarch64"));
    assert!(st.contains("min-profile   : neoverse-v1"));

    // Check against armv8.0-a fails on LSE + SVE (exit 1)
    let fail_v80 = Command::new(bin)
        .args([
            "check",
            arm_v1_path.to_str().unwrap(),
            "--target=armv8.0-a",
            "--format=sarif",
        ])
        .output()
        .expect("run aarch64 check armv8.0-a");
    assert_eq!(fail_v80.status.code(), Some(1));
    let sarif = String::from_utf8_lossy(&fail_v80.stdout);
    validate_rfc8259_json(&sarif).expect("aarch64 SARIF valid");
    assert!(sarif.contains("\"id\": \"isa-audit/forbidden-arm-lse\""));
    assert!(sarif.contains("\"id\": \"isa-audit/forbidden-arm-sve\""));

    // Check against neoverse-v1 (and graviton3 alias) passes (exit 0)
    for target in ["neoverse-v1", "graviton3"] {
        let pass_v1 = Command::new(bin)
            .args(["check", arm_v1_path.to_str().unwrap(), "--target", target])
            .output()
            .expect("run aarch64 check neoverse-v1");
        assert_eq!(
            pass_v1.status.code(),
            Some(0),
            "target {target} stderr: {}",
            String::from_utf8_lossy(&pass_v1.stderr)
        );
    }

    // Arch-mismatch guard: AArch64 binary with x86-64 target -> exit 2!
    let mismatch1 = Command::new(bin)
        .args(["check", arm_v1_path.to_str().unwrap(), "--target=x86-64-v3"])
        .output()
        .expect("run arch mismatch aarch64 vs x86-64-v3");
    assert_eq!(mismatch1.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch1.stderr).contains("architecture mismatch"));

    // Arch-mismatch guard: AArch64 binary with --forbid avx2 -> exit 2!
    let mismatch2 = Command::new(bin)
        .args(["check", arm_v1_path.to_str().unwrap(), "--forbid=avx2"])
        .output()
        .expect("run arch mismatch aarch64 vs --forbid avx2");
    assert_eq!(mismatch2.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch2.stderr).contains("architecture mismatch"));

    // Arch-mismatch guard: x86-64 binary with --target neoverse-v2 (empty forbidden set!) -> exit 2!
    let x86_path = dir.join("x86_ok.elf");
    fs::write(&x86_path, build_minimal_elf(&[0x90, 0xc3])).unwrap();
    let mismatch3 = Command::new(bin)
        .args(["check", x86_path.to_str().unwrap(), "--target=neoverse-v2"])
        .output()
        .expect("run arch mismatch x86-64 vs neoverse-v2");
    assert_eq!(mismatch3.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch3.stderr).contains("architecture mismatch"));

    // Diff between arm_base and arm_sve2 detects arm-sve2 regression (exit 1)
    let diff = Command::new(bin)
        .args([
            "diff",
            arm_base_path.to_str().unwrap(),
            arm_sve2_path.to_str().unwrap(),
            "--fail-on-regression",
            "--format=json",
        ])
        .output()
        .expect("run aarch64 diff");
    assert_eq!(diff.status.code(), Some(1));
    let dj = String::from_utf8_lossy(&diff.stdout);
    validate_rfc8259_json(&dj).expect("aarch64 diff JSON valid");
    assert!(dj.contains("\"before_min_profile\": \"armv8.0-a\""));
    assert!(dj.contains("\"after_min_profile\": \"neoverse-v2\""));
    assert!(dj.contains("\"arm-sve2\""));

    // Recursive scan of a mixed x86-64 + AArch64 directory audits both architectures cleanly
    let mixed_dir = dir.join("mixed");
    fs::create_dir_all(&mixed_dir).unwrap();
    fs::write(
        mixed_dir.join("a_x86.elf"),
        build_minimal_elf(&[0x90, 0xc3]),
    )
    .unwrap();
    fs::write(
        mixed_dir.join("b_arm.elf"),
        build_aarch64_elf_with_symbols(&arm_v1_code, &[("vec_fn", 0, 12)]),
    )
    .unwrap();
    let mixed_scan = Command::new(bin)
        .args(["scan", "-r", mixed_dir.to_str().unwrap(), "--format=json"])
        .output()
        .expect("run mixed-arch recursive scan");
    assert_eq!(mixed_scan.status.code(), Some(0));
    let mj = String::from_utf8_lossy(&mixed_scan.stdout);
    validate_rfc8259_json(&mj).expect("mixed-arch batch JSON valid");
    assert!(mj.contains("\"arch\": \"mixed\""));
    assert!(mj.contains("\"files_scanned\": 2"));
    assert!(mj.contains("\"arch\": \"x86-64\""));
    assert!(mj.contains("\"arch\": \"aarch64\""));

    // `profiles` lists both x86-64 and aarch64 profiles cleanly across text, json, and markdown
    let prof_json = Command::new(bin)
        .args(["profiles", "--format=json"])
        .output()
        .expect("run profiles json");
    assert_eq!(prof_json.status.code(), Some(0));
    let pfj = String::from_utf8_lossy(&prof_json.stdout);
    validate_rfc8259_json(&pfj).expect("profiles JSON valid");
    assert!(pfj.contains("\"arch\": \"x86-64\""));
    assert!(pfj.contains("\"arch\": \"aarch64\""));
    assert!(pfj.contains("\"id\": \"neoverse-v2\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_ignore_and_by_symbol_across_x86_and_aarch64_all_formats() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_diff_sym_ign_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create diff sym/ignore temp dir");

    // x86-64 before: crc32 eax, ecx (SSE4.2, 5B) + ret (1B) in old_sse_fn
    let x86_before = build_elf_with_symbols(
        &[0xf2, 0x0f, 0x38, 0xf0, 0xc1, 0xc3],
        &[("old_sse_fn", 0, 6)],
    );
    // x86-64 after:
    //   0..7:   vec_avx2 -> vpermq (AVX2, 6B) + ret (1B)
    //   7..20:  hot_avx512 -> 2x vaddps zmm0, zmm1, zmm2 (EVEX 6B each) + ret (1B)
    //   20..27: helper_avx512 -> 1x vaddps zmm0, zmm1, zmm2 (6B) + ret (1B)
    let mut x86_after_code = Vec::new();
    x86_after_code.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b, 0xc3]);
    x86_after_code.extend_from_slice(&[0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2]);
    x86_after_code.extend_from_slice(&[0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2, 0xc3]);
    x86_after_code.extend_from_slice(&[0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2, 0xc3]);
    let x86_after = build_elf_with_symbols(
        &x86_after_code,
        &[
            ("vec_avx2", 0, 7),
            ("hot_avx512", 7, 13),
            ("helper_avx512", 20, 7),
        ],
    );

    let xb_path = dir.join("x86_before.elf");
    let xa_path = dir.join("x86_after.elf");
    fs::write(&xb_path, x86_before).unwrap();
    fs::write(&xa_path, x86_after).unwrap();

    // 1. Partial --ignore=avx2 with --by-symbol across all 5 formats: avx512f still regresses (exit 1)
    for fmt in ["text", "json", "markdown", "sarif", "github"] {
        let out = Command::new(bin)
            .args([
                "diff",
                xb_path.to_str().unwrap(),
                xa_path.to_str().unwrap(),
                "--ignore=avx2",
                "--by-symbol",
                "--fail-on-regression",
                "--format",
                fmt,
            ])
            .output()
            .expect("run diff --ignore --by-symbol");
        assert_eq!(
            out.status.code(),
            Some(1),
            "format {fmt} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" => {
                assert!(s.contains("ignored       : AVX2"));
                assert!(s.contains("IGNORED"));
                assert!(s.contains("Added ISA Features by Symbol:"));
                assert!(s.contains("hot_avx512 (2), helper_avx512 (1)"));
                assert!(s.contains("Removed ISA Features by Symbol:"));
                assert!(s.contains("old_sse_fn (1)"));
            }
            "json" => {
                validate_rfc8259_json(&s).expect("diff --by-symbol JSON valid");
                assert!(s.contains("\"arch\": \"x86-64\""));
                assert!(s.contains("\"regressed\": true"));
                assert!(s.contains("\"added_features\": [\"avx512f\"]"));
                assert!(s.contains("\"ignored_features\": [\"avx2\"]"));
                assert!(s.contains("\"removed_features\": [\"sse4.2\"]"));
                assert!(s.contains("\"added_by_symbol\":"));
                assert!(s.contains("\"symbol\": \"hot_avx512\""));
                assert!(s.contains("\"symbol\": \"helper_avx512\""));
                assert!(s.contains("\"removed_by_symbol\":"));
                assert!(s.contains("\"symbol\": \"old_sse_fn\""));
            }
            "markdown" => {
                assert!(s.contains("- Ignored features: AVX2"));
                assert!(s.contains("| AVX2 | 0 | 1 | +1 | IGNORED |"));
                assert!(s.contains("#### Added ISA Features by Symbol"));
                assert!(s.contains("| AVX-512F | `hot_avx512` | 2 |"));
                assert!(s.contains("#### Removed ISA Features by Symbol"));
                assert!(s.contains("| SSE4.2 | `old_sse_fn` | 1 |"));
            }
            "sarif" => {
                validate_rfc8259_json(&s).expect("diff --by-symbol SARIF valid");
                assert!(s.contains("\"id\": \"isa-audit/added-avx512f\""));
                assert!(!s.contains("isa-audit/added-avx2"));
                assert!(s.contains("hot_avx512 (2)"));
            }
            "github" => {
                assert!(s.contains("title=isa-audit/avx512f"));
                assert!(s.contains("hot_avx512 (2)"));
                assert!(!s.contains("title=isa-audit/avx2"));
            }
            _ => unreachable!(),
        }
    }

    // 2. Ignoring both avx2 and avx512f clears the regression (exit 0)
    let ignored_all = Command::new(bin)
        .args([
            "diff",
            xb_path.to_str().unwrap(),
            xa_path.to_str().unwrap(),
            "--ignore=avx2",
            "--ignore=avx512f",
            "--fail-on-regression",
            "--format=sarif",
        ])
        .output()
        .expect("run diff fully ignored");
    assert_eq!(ignored_all.status.code(), Some(0));
    let isarif = String::from_utf8_lossy(&ignored_all.stdout);
    validate_rfc8259_json(&isarif).expect("clean ignored SARIF valid");
    assert!(isarif.contains("\"results\": []"));

    // 3. AArch64 diff --by-symbol + --ignore=arm-lse attributes arm-sve and arm-crc32
    let arm_before = build_aarch64_elf_with_symbols(
        &[0x20, 0x40, 0xc2, 0x1a, 0xc0, 0x03, 0x5f, 0xd6], // crc32b + ret
        &[("old_crc", 0, 8)],
    );
    let mut arm_after_code = Vec::new();
    arm_after_code.extend_from_slice(&[0x41, 0x00, 0x20, 0xb8, 0xc0, 0x03, 0x5f, 0xd6]); // ldadd + ret
    arm_after_code.extend_from_slice(&[0x20, 0x00, 0xa2, 0x04, 0xc0, 0x03, 0x5f, 0xd6]); // sve add + ret
    let arm_after =
        build_aarch64_elf_with_symbols(&arm_after_code, &[("lock_fn", 0, 8), ("sve_kernel", 8, 8)]);
    let ab_path = dir.join("arm_before.elf");
    let aa_path = dir.join("arm_after.elf");
    fs::write(&ab_path, arm_before).unwrap();
    fs::write(&aa_path, arm_after).unwrap();

    let arm_diff = Command::new(bin)
        .args([
            "diff",
            ab_path.to_str().unwrap(),
            aa_path.to_str().unwrap(),
            "--ignore=arm-lse",
            "--by-symbol",
            "--fail-on-regression",
            "--format=json",
        ])
        .output()
        .expect("run aarch64 diff --by-symbol");
    assert_eq!(arm_diff.status.code(), Some(1));
    let aj = String::from_utf8_lossy(&arm_diff.stdout);
    validate_rfc8259_json(&aj).expect("aarch64 diff JSON valid");
    assert!(aj.contains("\"arch\": \"aarch64\""));
    assert!(aj.contains("\"added_features\": [\"arm-sve\"]"));
    assert!(aj.contains("\"ignored_features\": [\"arm-lse\"]"));
    assert!(aj.contains("\"removed_features\": [\"arm-crc32\"]"));
    assert!(aj.contains("\"symbol\": \"sve_kernel\""));
    assert!(aj.contains("\"symbol\": \"old_crc\""));

    // 4. Architecture mismatch guards on diff (exit 2)
    let mismatch_bin = Command::new(bin)
        .args(["diff", xb_path.to_str().unwrap(), aa_path.to_str().unwrap()])
        .output()
        .expect("run cross-arch diff");
    assert_eq!(mismatch_bin.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch_bin.stderr).contains("architecture mismatch"));

    let mismatch_ign = Command::new(bin)
        .args([
            "diff",
            ab_path.to_str().unwrap(),
            aa_path.to_str().unwrap(),
            "--ignore=avx2",
        ])
        .output()
        .expect("run cross-arch --ignore diff");
    assert_eq!(mismatch_ign.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch_ign.stderr).contains("architecture mismatch"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_recursive_directories_across_all_five_formats_and_errors() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("isa_audit_dir_diff_{pid}"));
    let _ = fs::remove_dir_all(&root);
    let dir_a = root.join("before");
    let dir_b = root.join("after");
    fs::create_dir_all(dir_a.join("nested")).unwrap();
    fs::create_dir_all(dir_b.join("nested")).unwrap();
    fs::create_dir_all(dir_a.join("arm")).unwrap();
    fs::create_dir_all(dir_b.join("arm")).unwrap();

    let x86_base = build_elf_with_symbols(&[0x90, 0xc3], &[("base_fn", 0, 2)]);
    let x86_fma = build_elf_with_symbols(
        &[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3],
        &[("new_fma_fn", 0, 6)],
    );
    let x86_old_fma = build_elf_with_symbols(
        &[0xc4, 0xe2, 0x71, 0xa8, 0xc2, 0xc3],
        &[("legacy_fma_fn", 0, 6)],
    );
    let arm_base = build_aarch64_elf_with_symbols(
        &[0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6],
        &[("arm_base_fn", 0, 8)],
    );
    let arm_sve = build_aarch64_elf_with_symbols(
        &[0x20, 0x00, 0xa2, 0x04, 0xc0, 0x03, 0x5f, 0xd6],
        &[("arm_sve_fn", 0, 8)],
    );

    // Matched unchanged (x86)
    fs::write(dir_a.join("same.elf"), &x86_base).unwrap();
    fs::write(dir_b.join("same.elf"), &x86_base).unwrap();
    // Matched regressed (x86: +FMA3)
    fs::write(dir_a.join("nested/regressed.elf"), &x86_base).unwrap();
    fs::write(dir_b.join("nested/regressed.elf"), &x86_fma).unwrap();
    // Matched improved (x86: -FMA3)
    fs::write(dir_a.join("nested/improved.elf"), &x86_old_fma).unwrap();
    fs::write(dir_b.join("nested/improved.elf"), &x86_base).unwrap();
    // Matched regressed (AArch64: +ARM-SVE)
    fs::write(dir_a.join("arm/kernel.elf"), &arm_base).unwrap();
    fs::write(dir_b.join("arm/kernel.elf"), &arm_sve).unwrap();
    // Added / removed / excluded / non-ELF
    fs::write(dir_a.join("removed_only.elf"), &x86_base).unwrap();
    fs::write(dir_b.join("added_only.elf"), &x86_base).unwrap();
    fs::write(dir_a.join("skip.debug"), &x86_base).unwrap();
    fs::write(dir_b.join("skip.debug"), &x86_fma).unwrap();
    fs::write(dir_a.join("notes.txt"), b"before notes\n").unwrap();
    fs::write(dir_b.join("notes.txt"), b"after notes\n").unwrap();

    // 1. Recursive dir diff with --by-symbol and --exclude=*.debug across all 5 formats (exit 1)
    for fmt in ["text", "json", "markdown", "sarif", "github"] {
        let out = Command::new(bin)
            .args([
                "diff",
                "-r",
                dir_a.to_str().unwrap(),
                dir_b.to_str().unwrap(),
                "--exclude=*.debug",
                "--by-symbol",
                "--fail-on-regression",
                "--format",
                fmt,
            ])
            .output()
            .expect("run dir diff");
        assert_eq!(
            out.status.code(),
            Some(1),
            "dir-diff {fmt} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stdout);
        match fmt {
            "text" => {
                assert!(s.contains("matched files   : 4 (2 regressed, 1 improved, 1 unchanged)"));
                assert!(s.contains("1 added, 1 removed (2 skipped non-ELF, 2 excluded)"));
                assert!(s.contains("added_only.elf"));
                assert!(s.contains("removed_only.elf"));
                assert!(s.contains("new_fma_fn (1)"));
                assert!(s.contains("arm_sve_fn (1)"));
            }
            "json" => {
                validate_rfc8259_json(&s).expect("dir-diff JSON valid");
                assert!(s.contains("\"mode\": \"dir-diff\""));
                assert!(s.contains("\"regressed\": true"));
                assert!(s.contains("\"matched_count\": 4"));
                assert!(s.contains("\"regressed_count\": 2"));
                assert!(s.contains("\"improved_count\": 1"));
                assert!(s.contains("\"unchanged_count\": 1"));
                assert!(s.contains("\"skipped_non_elf\": 2"));
                assert!(s.contains("\"excluded\": 2"));
                assert!(s.contains("\"added_files\": [\"added_only.elf\"]"));
                assert!(s.contains("\"removed_files\": [\"removed_only.elf\"]"));
                assert!(s.contains("\"symbol\": \"new_fma_fn\""));
                assert!(s.contains("\"symbol\": \"arm_sve_fn\""));
            }
            "markdown" => {
                assert!(s.contains("### isa-audit Directory Diff"));
                assert!(s.contains("| `nested/regressed.elf` | `x86-64` |"));
                assert!(s.contains("| `arm/kernel.elf` | `aarch64` |"));
                assert!(s.contains("#### Added Binaries"));
                assert!(s.contains("#### Removed Binaries"));
                assert!(s.contains("#### Added ISA Features by Symbol"));
                assert!(s.contains("`new_fma_fn`"));
                assert!(s.contains("`arm_sve_fn`"));
            }
            "sarif" => {
                validate_rfc8259_json(&s).expect("dir-diff SARIF valid");
                assert!(s.contains("\"id\": \"isa-audit/added-fma3\""));
                assert!(s.contains("\"id\": \"isa-audit/added-arm-sve\""));
                assert!(s.contains("new_fma_fn (1)"));
                assert!(s.contains("arm_sve_fn (1)"));
            }
            "github" => {
                assert!(s.contains("title=isa-audit/fma3"));
                assert!(s.contains("title=isa-audit/arm-sve"));
                assert!(s.contains("new_fma_fn (1)"));
                assert!(s.contains("arm_sve_fn (1)"));
            }
            _ => unreachable!(),
        }
    }

    // 2. Ignoring both fma3 and arm-sve passes dir-diff with exit 0
    let pass_dir = Command::new(bin)
        .args([
            "diff",
            "-r",
            dir_a.to_str().unwrap(),
            dir_b.to_str().unwrap(),
            "--exclude=*.debug",
            "--ignore=fma3,arm-sve",
            "--fail-on-regression",
            "--format=json",
        ])
        .output()
        .expect("run ignored dir diff");
    assert_eq!(
        pass_dir.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pass_dir.stderr)
    );
    let pj = String::from_utf8_lossy(&pass_dir.stdout);
    validate_rfc8259_json(&pj).expect("ignored dir-diff JSON valid");
    assert!(pj.contains("\"regressed\": false"));

    // 3. Error cases: file-vs-dir mismatch, -r on files, and arch-mismatched --ignore (all exit 2)
    let file_vs_dir = Command::new(bin)
        .args([
            "diff",
            dir_a.join("same.elf").to_str().unwrap(),
            dir_b.to_str().unwrap(),
        ])
        .output()
        .expect("run file vs dir diff");
    assert_eq!(file_vs_dir.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&file_vs_dir.stderr).contains("cannot diff file against directory")
    );

    let rec_on_files = Command::new(bin)
        .args([
            "diff",
            "-r",
            dir_a.join("same.elf").to_str().unwrap(),
            dir_b.join("same.elf").to_str().unwrap(),
        ])
        .output()
        .expect("run -r on regular files");
    assert_eq!(rec_on_files.status.code(), Some(2));

    let x86_only_mismatch = Command::new(bin)
        .args([
            "diff",
            "-r",
            dir_a.join("nested").to_str().unwrap(),
            dir_b.join("nested").to_str().unwrap(),
            "--ignore=arm-sve",
        ])
        .output()
        .expect("run arch-mismatched --ignore on x86-only dirs");
    assert_eq!(x86_only_mismatch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&x86_only_mismatch.stderr).contains("architecture mismatch"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_man_subcommand_writes_roff_to_stdout_and_file() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_man_cli_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let man_path = dir.join("isa-audit.1");

    // 1. stdout output
    let stdout_res = Command::new(bin)
        .args(["man"])
        .output()
        .expect("run isa-audit man");
    assert_eq!(stdout_res.status.code(), Some(0));
    let page = String::from_utf8_lossy(&stdout_res.stdout);
    assert!(page.starts_with(".TH ISA\\-AUDIT 1"));
    assert!(page.contains(".SH SUBCOMMANDS"));
    assert!(page.contains("neoverse\\-v2"));
    assert!(page.contains("sapphirerapids"));

    // 2. --out FILE writes identical content and leaves stdout empty
    let file_res = Command::new(bin)
        .args(["man", "--out", man_path.to_str().unwrap()])
        .output()
        .expect("run isa-audit man --out");
    assert_eq!(file_res.status.code(), Some(0));
    assert!(file_res.stdout.is_empty());
    let written = fs::read_to_string(&man_path).expect("read written manpage");
    assert_eq!(written, page);

    // 3. Invalid extra arg fails with exit 2
    let bad = Command::new(bin)
        .args(["man", "unexpected"])
        .output()
        .expect("run isa-audit man unexpected");
    assert_eq!(bad.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

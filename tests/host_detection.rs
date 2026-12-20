use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use isa_audit::config::PolicyConfig;
use isa_audit::host::{
    detect_host, highest_matching_profile, is_host_target_name, parse_linux_cpuinfo_aarch64,
    parse_linux_cpuinfo_riscv64, parse_linux_cpuinfo_x86, render_host_json, render_host_markdown,
    render_host_text, render_host_toml, HostCapabilities, DEFAULT_HOST_PROFILE_NAME,
};
use isa_audit::isa::{IsaFeature, TargetArch, TargetProfile};

const ISA_AUDIT: &str = env!("CARGO_BIN_EXE_isa-audit");

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "isa_audit_host_test_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn host_subcommand_renders_text_json_markdown_and_rejects_bad_args() {
    let text = Command::new(ISA_AUDIT).args(["host"]).output().unwrap();
    assert_eq!(
        text.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&text.stderr)
    );
    let text_out = String::from_utf8(text.stdout).unwrap();
    assert!(text_out.contains("Host architecture"));
    assert!(text_out.contains("Highest profile"));

    let json = Command::new(ISA_AUDIT)
        .args(["host", "--format=json"])
        .output()
        .unwrap();
    assert_eq!(json.status.code(), Some(0));
    let json_out = String::from_utf8(json.stdout).unwrap();
    assert!(!json_out.contains("\"\""));
    assert!(json_out.contains("  \"arch\": \""));
    assert!(json_out.contains("  \"highest_profile\": \""));
    assert!(json_out.contains("  \"supported_features\": ["));
    assert!(json_out.contains("  \"extra_features\": ["));
    assert!(json_out.contains("  \"unprobed_features\": ["));
    assert!(json_out.contains("  \"forbidden_features\": ["));

    let dir = temp_dir("md");
    let md_path = dir.join("host.md");
    let md = Command::new(ISA_AUDIT)
        .args([
            "host",
            "--format",
            "markdown",
            "-o",
            md_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(md.status.code(), Some(0));
    let md_contents = fs::read_to_string(&md_path).unwrap();
    assert!(md_contents.contains("# Host CPU ISA Capabilities"));
    assert!(md_contents.contains("| Highest Profile |"));

    let help = Command::new(ISA_AUDIT)
        .args(["help", "host"])
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8(help.stdout)
        .unwrap()
        .contains("isa-audit host"));

    let bad_fmt = Command::new(ISA_AUDIT)
        .args(["host", "--format=sarif"])
        .output()
        .unwrap();
    assert_eq!(bad_fmt.status.code(), Some(2));

    let bad_pos = Command::new(ISA_AUDIT)
        .args(["host", "unexpected"])
        .output()
        .unwrap();
    assert_eq!(bad_pos.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

/// Minimal valid little-endian ELF64 with one `.text` section (`e_machine`: 62=x86-64, 183=AArch64, 243=RISC-V 64).
fn build_minimal_elf64(e_machine: u16, text: &[u8]) -> Vec<u8> {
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
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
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
fn check_target_host_and_native_accept_baseline_binary() {
    let dir = temp_dir("check_self");
    let host = detect_host().unwrap();
    let (e_machine, baseline_code): (u16, &[u8]) = match host.arch {
        TargetArch::X86_64 => (62, &[0x90, 0xc3]),
        TargetArch::AArch64 => (183, &[0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]),
        TargetArch::RiscV64 => (243, &[0x13, 0x00, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00]),
    };
    let baseline_elf = dir.join("baseline.elf");
    fs::write(&baseline_elf, build_minimal_elf64(e_machine, baseline_code)).unwrap();

    // Baseline-only fixture must pass on every host/OS/VM regardless of runtime-dispatched
    // extensions in the platform's own Rust stdlib (e.g. AArch64 outlined atomics or macOS stubs).
    for target in ["host", "native"] {
        let out = Command::new(ISA_AUDIT)
            .args([
                "check",
                baseline_elf.to_str().unwrap(),
                "--target",
                target,
                "--format=json",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "target={target} stdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("\"status\": \"pass\"") || stdout.contains("\"passed\": true"));
    }

    // Config file with `target = "host"` resolves dynamically.
    let cfg_path = dir.join("isa-audit.toml");
    fs::write(&cfg_path, "target = \"host\"\n").unwrap();
    let cfg_out = Command::new(ISA_AUDIT)
        .args([
            "check",
            "-c",
            cfg_path.to_str().unwrap(),
            baseline_elf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        cfg_out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&cfg_out.stdout),
        String::from_utf8_lossy(&cfg_out.stderr)
    );

    // Explicit --forbid overrides --target host, and a non-baseline instruction respects host support.
    if host.arch == TargetArch::X86_64 {
        let avx_elf = dir.join("avx.elf");
        fs::write(
            &avx_elf,
            build_minimal_elf64(62, &[0xc5, 0xf4, 0x58, 0xc2, 0xc3]),
        )
        .unwrap();
        let expected_avx = if host.forbidden_features().contains(&IsaFeature::Avx) {
            1
        } else {
            0
        };
        let avx_out = Command::new(ISA_AUDIT)
            .args(["check", avx_elf.to_str().unwrap(), "--target", "host"])
            .output()
            .unwrap();
        assert_eq!(avx_out.status.code(), Some(expected_avx));

        let forbid_out = Command::new(ISA_AUDIT)
            .args([
                "check",
                avx_elf.to_str().unwrap(),
                "--target",
                "host",
                "--forbid",
                "avx",
            ])
            .output()
            .unwrap();
        assert_eq!(forbid_out.status.code(), Some(1));
    }

    // Checking our own running binary must execute cleanly (0 pass or 1 static violation, never 2).
    let self_out = Command::new(ISA_AUDIT)
        .args(["check", ISA_AUDIT, "--target", "host", "--format=json"])
        .output()
        .unwrap();
    assert!(
        matches!(self_out.status.code(), Some(0) | Some(1)),
        "expected exit 0 or 1, got {:?}\nstderr={}",
        self_out.status.code(),
        String::from_utf8_lossy(&self_out.stderr)
    );

    // Combining --target host with an incompatible arch fails cleanly (exit 2).
    let other_arch = match host.arch {
        TargetArch::X86_64 => "aarch64",
        TargetArch::AArch64 => "x86-64",
        TargetArch::RiscV64 => "x86-64",
    };
    let mismatch = Command::new(ISA_AUDIT)
        .args([
            "check",
            baseline_elf.to_str().unwrap(),
            "--target=host",
            "--arch",
            other_arch,
        ])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("architecture mismatch"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_parses_host_and_native_targets() {
    assert!(is_host_target_name("host"));
    assert!(is_host_target_name("native"));
    let cfg = PolicyConfig::parse("target = \"host\"\n").unwrap();
    assert!(cfg.host_target);
    assert!(cfg.has_target());
    assert!(cfg.target.is_none());

    let cfg_native = PolicyConfig::parse("target = \"NATIVE\"\n").unwrap();
    assert!(cfg_native.host_target);
}

#[test]
fn host_capabilities_parsers_and_unprobed_reporting() {
    let mut supported = BTreeSet::new();
    supported.insert(IsaFeature::Sse3);
    let mut probed = BTreeSet::new();
    probed.insert(IsaFeature::Sse3);
    probed.insert(IsaFeature::Avx2);

    let caps = HostCapabilities::from_sets(
        TargetArch::X86_64,
        "test-os",
        Some("Test \"Quoted\" CPU".to_string()),
        "synthetic",
        supported,
        probed,
    );
    assert_eq!(
        highest_matching_profile(TargetArch::X86_64, &caps.supported),
        TargetProfile::X86_64V1
    );
    assert!(caps.unprobed.contains(&IsaFeature::Avx512F));
    assert!(caps.forbidden_features().contains(&IsaFeature::Avx512F));
    assert!(!caps.forbidden_features().contains(&IsaFeature::Sse3));

    let text = render_host_text(&caps);
    assert!(text.contains("Unprobed"));
    assert!(text.contains("Extra above tier"));
    let json = render_host_json(&caps);
    assert!(json.contains("  \"model_name\": \"Test \\\"Quoted\\\" CPU\","));
    assert!(json.contains("  \"supported_features\": [\"sse3\"],"));
    let md = render_host_markdown(&caps);
    assert!(md.contains("| Unprobed"));

    assert!(parse_linux_cpuinfo_x86("no flags here").is_none());
    assert!(parse_linux_cpuinfo_aarch64("no features here").is_none());
    assert!(parse_linux_cpuinfo_riscv64("no isa here").is_none());
}

#[test]
fn render_host_toml_round_trips_exact_feature_sets_and_rejects_bad_profile_names() {
    // 1. x86-64 with extra features above v1 + quotes/newlines in CPU model.
    let mut supported = BTreeSet::new();
    supported.insert(IsaFeature::Sse3);
    supported.insert(IsaFeature::Aes);
    let probed = supported.clone();
    let caps = HostCapabilities::from_sets(
        TargetArch::X86_64,
        "linux",
        Some("Custom \"Box\"\nModel".to_string()),
        "synthetic",
        supported,
        probed,
    );

    let toml = render_host_toml(&caps, DEFAULT_HOST_PROFILE_NAME).unwrap();
    let parsed = PolicyConfig::parse(&toml).unwrap();
    assert_eq!(parsed.custom_target.as_deref(), Some("host-snapshot"));
    let prof = parsed.get_custom_profile("host-snapshot").unwrap();
    assert_eq!(prof.arch, TargetArch::X86_64);
    assert_eq!(prof.allowed_features, caps.supported);
    assert_eq!(prof.forbidden_features(), caps.forbidden_features());

    // 2. AArch64 baseline-only (empty extra_features -> no allow line needed).
    let arm_caps = HostCapabilities::from_sets(
        TargetArch::AArch64,
        "linux",
        None,
        "synthetic",
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let arm_toml = render_host_toml(&arm_caps, "arm_fleet_01").unwrap();
    assert!(!arm_toml.contains("allow ="));
    let arm_parsed = PolicyConfig::parse(&arm_toml).unwrap();
    let arm_prof = arm_parsed.get_custom_profile("arm_fleet_01").unwrap();
    assert_eq!(arm_prof.allowed_features, arm_caps.supported);
    assert_eq!(arm_prof.forbidden_features(), arm_caps.forbidden_features());

    // 3. Invalid and reserved profile names are rejected cleanly.
    for bad in [
        "",
        "  ",
        "-leading",
        "has space",
        "host",
        "NATIVE",
        "x86-64-v3",
        "graviton3",
    ] {
        assert!(
            render_host_toml(&caps, bad).is_err(),
            "expected error for profile name {bad:?}"
        );
    }

    // 4. Live CLI round-trip: `host --format toml --profile-name my-box -o ...` -> `profiles -c` & `check -c`.
    let dir = temp_dir("toml_cli");
    let cfg_path = dir.join("captured.toml");
    let out = Command::new(ISA_AUDIT)
        .args([
            "host",
            "--format",
            "toml",
            "--profile-name",
            "my-box",
            "-o",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg_text = fs::read_to_string(&cfg_path).unwrap();
    let live_parsed = PolicyConfig::parse(&cfg_text).unwrap();
    let live_host = detect_host().unwrap();
    let live_prof = live_parsed.get_custom_profile("my-box").unwrap();
    assert_eq!(live_prof.allowed_features, live_host.supported);
    assert_eq!(
        live_prof.forbidden_features(),
        live_host.forbidden_features()
    );

    let prof_cli = Command::new(ISA_AUDIT)
        .args(["profiles", "-c", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(prof_cli.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&prof_cli.stdout).contains("my-box"));

    let (e_machine, nop_bytes): (u16, &[u8]) = match live_host.arch {
        TargetArch::X86_64 => (62, &[0x90, 0xc3]),
        TargetArch::AArch64 => (183, &[0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]),
        TargetArch::RiscV64 => (243, &[0x13, 0x00, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00]),
    };
    let bin_path = dir.join("baseline_elf");
    fs::write(&bin_path, build_minimal_elf64(e_machine, nop_bytes)).unwrap();
    let check_cli = Command::new(ISA_AUDIT)
        .args([
            "check",
            "-c",
            cfg_path.to_str().unwrap(),
            bin_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        check_cli.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&check_cli.stderr)
    );

    // 5. --profile-name without --format toml fails with exit code 2.
    let bad_flag = Command::new(ISA_AUDIT)
        .args(["host", "--profile-name", "my-box"])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

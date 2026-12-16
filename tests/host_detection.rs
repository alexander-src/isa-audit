use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use isa_audit::config::PolicyConfig;
use isa_audit::host::{
    detect_host, highest_matching_profile, is_host_target_name, parse_linux_cpuinfo_aarch64,
    parse_linux_cpuinfo_riscv64, parse_linux_cpuinfo_x86, render_host_json, render_host_markdown,
    render_host_text, HostCapabilities,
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

#[test]
fn check_target_host_and_native_accept_running_binary() {
    let dir = temp_dir("check_self");
    for target in ["host", "native"] {
        let out = Command::new(ISA_AUDIT)
            .args(["check", ISA_AUDIT, "--target", target, "--format=json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "target={target} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("\"status\": \"pass\"") || stdout.contains("\"passed\": true"));
    }

    // Config file with `target = "host"` resolves dynamically.
    let cfg_path = dir.join("isa-audit.toml");
    fs::write(&cfg_path, "target = \"host\"\n").unwrap();
    let cfg_out = Command::new(ISA_AUDIT)
        .args(["check", "-c", cfg_path.to_str().unwrap(), ISA_AUDIT])
        .output()
        .unwrap();
    assert_eq!(
        cfg_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cfg_out.stderr)
    );

    // Combining --target host with an incompatible arch fails cleanly (exit 2).
    let host = detect_host().unwrap();
    let other_arch = match host.arch {
        TargetArch::X86_64 => "aarch64",
        TargetArch::AArch64 => "x86-64",
        TargetArch::RiscV64 => "x86-64",
    };
    let mismatch = Command::new(ISA_AUDIT)
        .args(["check", ISA_AUDIT, "--target=host", "--arch", other_arch])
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

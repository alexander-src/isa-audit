use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use isa_audit::config::PolicyConfig;
use isa_audit::isa::{IsaFeature, TargetArch};
use isa_audit::snapshot::parse_json_snapshot;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_isa-audit")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_cprof_{tag}_{pid}_{id}"));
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

/// Minimal valid little-endian ELF64 with one `.text` section (`e_machine`: 62=x86-64, 183=AArch64, 243=RISC-V 64).
fn make_elf64(e_machine: u16, text: &[u8]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let phoff: u64 = 64;
    let mut buf = vec![0u8; 64 + 56];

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

    let mut ph = [0u8; 56];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    ph[4..8].copy_from_slice(&5u32.to_le_bytes());
    ph[8..16].copy_from_slice(&text_off.to_le_bytes());
    ph[16..24].copy_from_slice(&text_vaddr.to_le_bytes());
    ph[32..40].copy_from_slice(&(text.len() as u64).to_le_bytes());
    ph[40..48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[64..120].copy_from_slice(&ph);

    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&phoff.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&3u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

fn write_file(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, data).expect("write test file");
    p
}

#[test]
fn parse_multi_hop_forward_declared_and_from_scratch_custom_profiles() {
    let toml = r#"
target = "prod-fleet"

# Declared BEFORE its parent to verify order-independent inheritance resolution
[profiles.prod-fleet]
extends = "mid-fleet"
allow = ["avx-vnni"]
forbid = ["bmi2"]
description = "Internal production server fleet"

[profiles.mid-fleet]
extends = "x86-64-v3"
allow = ["sha"]

[profiles.arm-custom]
extends = "graviton2"
allow = ["arm-bf16", "arm-i8mm"]
forbid = ["arm-rcpc"]
description = "Custom ARMv8.2+ML nodes"

[profiles.rv-edge]
arch = "riscv64"
allow = ["rv-b", "rv-zfh"]
description = "From-scratch RISC-V edge nodes"
"#;

    let cfg = PolicyConfig::parse(toml).expect("valid multi-hop custom profiles");
    assert!(cfg.target.is_none());
    assert_eq!(cfg.custom_target.as_deref(), Some("prod-fleet"));
    assert!(cfg.has_target());
    assert_eq!(cfg.profiles.len(), 4);

    let prod = cfg.get_custom_profile("PROD-FLEET").expect("prod-fleet");
    assert_eq!(prod.name, "prod-fleet");
    assert_eq!(prod.arch, TargetArch::X86_64);
    assert_eq!(prod.extends.as_deref(), Some("mid-fleet"));
    assert_eq!(prod.description, "Internal production server fleet");
    assert!(prod.allowed_features.contains(&IsaFeature::Baseline));
    assert!(prod.allowed_features.contains(&IsaFeature::Avx2));
    assert!(prod.allowed_features.contains(&IsaFeature::Sha));
    assert!(prod.allowed_features.contains(&IsaFeature::AvxVnni));
    assert!(
        !prod.allowed_features.contains(&IsaFeature::Bmi2),
        "forbid = [\"bmi2\"] must subtract bmi2 from inherited x86-64-v3"
    );
    assert!(prod.forbidden_features().contains(&IsaFeature::Bmi2));
    assert!(!prod.forbidden_features().contains(&IsaFeature::AvxVnni));
    assert!(!prod.forbidden_features().contains(&IsaFeature::Sha));

    let arm = cfg.get_custom_profile("arm-custom").expect("arm-custom");
    assert_eq!(arm.arch, TargetArch::AArch64);
    assert!(arm.allowed_features.contains(&IsaFeature::Armv8Base));
    assert!(arm.allowed_features.contains(&IsaFeature::ArmDotprod));
    assert!(arm.allowed_features.contains(&IsaFeature::ArmBf16));
    assert!(arm.allowed_features.contains(&IsaFeature::ArmI8mm));
    assert!(!arm.allowed_features.contains(&IsaFeature::ArmRcpc));
    assert!(arm.forbidden_features().contains(&IsaFeature::ArmRcpc));

    let rv = cfg.get_custom_profile("rv-edge").expect("rv-edge");
    assert_eq!(rv.arch, TargetArch::RiscV64);
    assert!(rv.extends.is_none());
    assert!(rv.allowed_features.contains(&IsaFeature::RiscvBase));
    assert!(rv.allowed_features.contains(&IsaFeature::RiscvZba));
    assert!(rv.allowed_features.contains(&IsaFeature::RiscvZbb));
    assert!(rv.allowed_features.contains(&IsaFeature::RiscvZbs));
    assert!(rv.allowed_features.contains(&IsaFeature::RiscvZfh));
    assert!(!rv.allowed_features.contains(&IsaFeature::RiscvV));
    assert!(rv.forbidden_features().contains(&IsaFeature::RiscvV));
}

#[test]
fn custom_profile_validation_rejects_cycles_collisions_and_mismatches() {
    // Self-cycle
    let err = PolicyConfig::parse(
        r#"
[profiles.selfloop]
extends = "selfloop"
"#,
    )
    .unwrap_err();
    assert!(
        err.message.contains("cyclic") && err.message.contains("selfloop -> selfloop"),
        "unexpected self-cycle error: {err}"
    );

    // 3-hop cycle
    let err = PolicyConfig::parse(
        r#"
[profiles.alpha]
extends = "beta"
[profiles.beta]
extends = "gamma"
[profiles.gamma]
extends = "alpha"
"#,
    )
    .unwrap_err();
    assert!(
        err.message.contains("cyclic")
            && err.message.contains("alpha")
            && err.message.contains("beta")
            && err.message.contains("gamma"),
        "unexpected 3-hop cycle error: {err}"
    );

    // Unknown parent
    let err = PolicyConfig::parse(
        r#"
[profiles.child]
extends = "nonexistent-parent"
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("unknown parent profile"), "{err}");

    // Missing both extends and arch
    let err = PolicyConfig::parse(
        r#"
[profiles.untyped]
allow = ["avx2"]
"#,
    )
    .unwrap_err();
    assert!(
        err.message.contains("extends") && err.message.contains("arch"),
        "{err}"
    );

    // Built-in ID collision
    let err = PolicyConfig::parse(
        r#"
[profiles.x86-64-v3]
extends = "x86-64-v2"
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("collides with built-in"), "{err}");

    // Built-in alias collision (graviton3 -> neoverse-v1, rva22 -> rva22u64)
    for alias in ["graviton3", "rva22", "sandybridge"] {
        let doc = format!("[profiles.{alias}]\nextends = \"x86-64-v2\"\n");
        let err = PolicyConfig::parse(&doc).unwrap_err();
        assert!(
            err.message.contains("collides with built-in"),
            "alias {alias}: {err}"
        );
    }

    // Duplicate table header
    let err = PolicyConfig::parse(
        r#"
[profiles.dup]
extends = "x86-64-v2"
[profiles.dup]
extends = "x86-64-v3"
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("duplicate"), "{err}");

    // Unknown key inside profile table
    let err = PolicyConfig::parse(
        r#"
[profiles.custom]
extends = "x86-64-v2"
bogus_key = "oops"
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("unknown key 'bogus_key'"), "{err}");

    // Cross-arch explicit arch mismatch
    let err = PolicyConfig::parse(
        r#"
[profiles.mismatch]
extends = "x86-64-v3"
arch = "aarch64"
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("arch 'aarch64' conflicts"), "{err}");

    // Cross-arch allow feature mismatch
    let err = PolicyConfig::parse(
        r#"
[profiles.mismatch-allow]
extends = "rva22u64"
allow = ["avx2"]
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("architecture mismatch"), "{err}");

    // Cross-arch forbid feature mismatch
    let err = PolicyConfig::parse(
        r#"
[profiles.mismatch-forbid]
extends = "graviton3"
forbid = ["rv-v"]
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("architecture mismatch"), "{err}");

    // Cannot forbid mandatory baseline feature
    let err = PolicyConfig::parse(
        r#"
[profiles.no-base]
extends = "x86-64-v3"
forbid = ["baseline"]
"#,
    )
    .unwrap_err();
    assert!(err.message.contains("baseline"), "{err}");
}

#[test]
fn cli_check_custom_profiles_across_x86_64_aarch64_and_riscv64() {
    let dir = temp_dir("cli_check");

    let cfg_path = write_file(
        &dir,
        "isa-audit.toml",
        br#"
target = "prod-x86"

[profiles.prod-x86]
extends = "x86-64-v3"
allow = ["avx-vnni"]
forbid = ["bmi2"]
description = "Production x86-64 fleet (v3 + AVX-VNNI - BMI2)"

[profiles.prod-arm]
extends = "armv8.2-a"
allow = ["arm-sve"]
forbid = ["arm-aes"]
description = "ARMv8.2 + SVE without AES"

[profiles.prod-rv]
arch = "riscv64"
allow = ["rv-zba", "rv-zbb"]
description = "Custom RISC-V 64 Zba+Zbb fleet"
"#,
    );

    // 1. x86-64 binary with AVX-VNNI (VEX.256.66.0F38.W0 50 /r -> vpdpbusd ymm0, ymm1, ymm2)
    //    Allowed by prod-x86!
    let x86_vnni = write_file(
        &dir,
        "x86_vnni.elf",
        &make_elf64(62, &[0xC4, 0xE2, 0x75, 0x50, 0xC2, 0xC3]),
    );
    // 2. x86-64 binary with BMI2 (VEX.LZ.F2.0F38.W1 F6 /r -> mulx rax, rcx, rdx)
    //    Forbidden by prod-x86 even though x86-64-v3 normally allows BMI2!
    let x86_bmi2 = write_file(
        &dir,
        "x86_bmi2.elf",
        &make_elf64(62, &[0xC4, 0xE2, 0xF3, 0xF6, 0xC2, 0xC3]),
    );

    // Top-level `target = "prod-x86"` passes on x86_vnni.elf
    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        x86_vnni.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "prod-x86 should allow avx-vnni: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Top-level `target = "prod-x86"` fails (exit 1) on x86_bmi2.elf because forbid = ["bmi2"]
    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--format",
        "json",
        x86_bmi2.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"passed\": false"));
    assert!(stdout.contains("\"bmi2\""));
    assert!(parse_json_snapshot(&stdout).is_ok());

    // CLI --allow bmi2 overrides custom profile forbid on demand
    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--profile",
        "prod-x86",
        "--allow",
        "bmi2",
        x86_bmi2.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "CLI --allow should permit bmi2: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. AArch64 binaries: SVE allowed by prod-arm, AES forbidden by prod-arm
    let arm_sve = write_file(
        &dir,
        "arm_sve.elf",
        &make_elf64(183, &[0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6]),
    );
    let arm_aes = write_file(
        &dir,
        "arm_aes.elf",
        &make_elf64(183, &[0x20, 0x48, 0x28, 0x4E, 0xC0, 0x03, 0x5F, 0xD6]),
    );

    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--target",
        "prod-arm",
        arm_sve.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "prod-arm should allow arm-sve: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--target",
        "prod-arm",
        arm_aes.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "prod-arm must forbid arm-aes");

    // 4. RISC-V 64 binaries: Zba (sh1add) allowed by prod-rv, RVV (vsetvli) forbidden
    let rv_zba = write_file(
        &dir,
        "rv_zba.elf",
        &make_elf64(243, &[0xB3, 0x20, 0x31, 0x20, 0x82, 0x80]),
    );
    let rv_vec = write_file(
        &dir,
        "rv_vec.elf",
        &make_elf64(243, &[0xD7, 0x70, 0x01, 0x0D, 0x82, 0x80]),
    );

    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--target",
        "prod-rv",
        rv_zba.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "prod-rv should allow rv-zba: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--target",
        "prod-rv",
        rv_vec.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "prod-rv must forbid rv-v");

    // 5. Cross-arch guard: checking an x86-64 ELF against RISC-V custom profile exits 2
    let out = run_cli(&[
        "check",
        "-c",
        cfg_path.to_str().unwrap(),
        "--target",
        "prod-rv",
        x86_vnni.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("architecture mismatch"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_profiles_and_explain_support_custom_config_profiles_in_all_formats() {
    let dir = temp_dir("profiles_explain");
    let cfg_path = write_file(
        &dir,
        "isa-audit.toml",
        br#"
[profiles.prod-fleet]
extends = "x86-64-v3"
allow = ["sha", "avx-vnni"]
forbid = ["bmi2"]
description = "Internal \"prod\" fleet"

[profiles.rv-edge]
arch = "riscv64"
allow = ["rv-zba", "rv-zbb"]
description = "RISC-V edge nodes"
"#,
    );
    let cfg_str = cfg_path.to_str().unwrap();

    // profiles text
    let out = run_cli(&["profiles", "-c", cfg_str]);
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(txt.contains("custom profiles:"));
    assert!(txt.contains("prod-fleet"));
    assert!(txt.contains("rv-edge"));
    assert!(txt.contains("extends: x86-64-v3"));
    assert!(txt.contains("avxvnni"));

    // profiles json
    let out = run_cli(&["profiles", "--config", cfg_str, "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let js = String::from_utf8_lossy(&out.stdout);
    assert!(js.contains("\"custom_profiles\""));
    assert!(js.contains("\"prod-fleet\""));
    assert!(js.contains("\"rv-edge\""));
    assert!(js.contains("\"Internal \\\"prod\\\" fleet\""));
    assert!(js.contains("\"forbid\": [\"bmi2\"]"));

    // profiles markdown
    let out = run_cli(&["profiles", "-c", cfg_str, "--format", "markdown"]);
    assert_eq!(out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&out.stdout);
    assert!(md.contains("#### custom"));
    assert!(md.contains("`prod-fleet`"));
    assert!(md.contains("`rv-edge`"));

    // explain <custom> text
    let out = run_cli(&["explain", "prod-fleet", "-c", cfg_str]);
    assert_eq!(out.status.code(), Some(0));
    let ex_txt = String::from_utf8_lossy(&out.stdout);
    assert!(ex_txt.contains("Target Profile: prod-fleet (custom)"));
    assert!(ex_txt.contains("extends       : x86-64-v3"));
    assert!(ex_txt.contains("forbid        : bmi2"));
    assert!(ex_txt.contains("avxvnni"));

    // explain <custom> json
    let out = run_cli(&["explain", "prod-fleet", "--config", cfg_str, "-f", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let ex_js = String::from_utf8_lossy(&out.stdout);
    assert!(ex_js.contains("\"kind\": \"custom-profile\""));
    assert!(ex_js.contains("\"id\": \"prod-fleet\""));
    assert!(ex_js.contains("\"extends\": \"x86-64-v3\""));
    assert!(ex_js.contains("\"forbid\": [\"bmi2\"]"));
    assert!(ex_js.contains("\"avxvnni\""));

    // explain --list text & json
    let out = run_cli(&["explain", "--list", "-c", cfg_str]);
    assert_eq!(out.status.code(), Some(0));
    let list_txt = String::from_utf8_lossy(&out.stdout);
    assert!(list_txt.contains("Custom Profiles (from config):"));
    assert!(list_txt.contains("prod-fleet"));
    assert!(list_txt.contains("rv-edge"));

    let out = run_cli(&["explain", "--list", "-c", cfg_str, "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let list_js = String::from_utf8_lossy(&out.stdout);
    assert!(list_js.contains("\"custom_profiles\""));
    assert!(list_js.contains("\"prod-fleet\""));
    assert!(list_js.contains("\"rv-edge\""));

    // Unknown custom profile without --config exits 2
    let out = run_cli(&["explain", "prod-fleet"]);
    assert_eq!(out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

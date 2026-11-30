#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Instant;

use isa_audit::analyzer::{audit_archive, audit_input, audit_path, diff_reports, AuditOptions};
use isa_audit::archive::{is_thin_archive, OwnedArchive};
use isa_audit::isa::{parse_feature_list, IsaFeature, TargetProfile};
use isa_audit::report::{
    render_batch_github, render_batch_json, render_batch_markdown, render_batch_sarif,
    render_batch_text, render_diff_github, render_diff_json, render_diff_markdown,
    render_diff_sarif, render_diff_text, render_github, render_json, render_markdown,
    render_profiles_json, render_profiles_markdown, render_profiles_text, render_sarif,
    render_text, ReportFormat,
};
use isa_audit::walk::{discover_targets, DiscoverOptions};

fn usage() -> &'static str {
    "\
isa-audit: x86-64 ELF64 binary and Unix .a archive ISA feature auditor and CI gate

USAGE:
  isa-audit scan     <path>...          [-r] [-q] [--format text|json|sarif|markdown|github]
                                        [--out FILE] [--section NAME] [--by-symbol] [--top N]
  isa-audit check    <path>...          [--target PROFILE] [--allow FEAT,...] [--forbid FEAT,...]
                                        [-r] [-q] [--format text|json|sarif|markdown|github]
                                        [--out FILE] [--section NAME] [--by-symbol]
                                        [--max-findings N] [--top N]
  isa-audit diff     <before> <after>   [-q] [--format text|json|sarif|markdown|github]
                                        [--out FILE] [--section NAME] [--fail-on-regression]
  isa-audit bench    <binary|archive.a> [--iterations N]
  isa-audit profiles [--format text|json|markdown] [--out FILE]

PROFILES:
  x86-64-v1       Baseline x86-64 (SSE/SSE2)
  x86-64-v2       v1 + SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT
  avx-no-fma      v2 + AVX, AES-NI, PCLMULQDQ (forbids FMA3/AVX2/AVX-512)
  x86-64-v3       v2 + AVX, AVX2, FMA3, BMI1, BMI2, F16C, LZCNT, MOVBE
  x86-64-v4       v3 + AVX-512F/VL/BW/DQ
  icelake         v4 + VAES, VPCLMULQDQ, SHA, RDPID, RDRAND, RDSEED, ADX, GFNI, AVX-512 VNNI/VBMI/BITALG/VPOPCNTDQ/IFMA
  zen4            icelake + AVX-512BF16
  sapphirerapids  zen4 + AVX-VNNI, AVX-512FP16

Run 'isa-audit <subcommand> --help' for subcommand details.
All value-taking long flags accept both '--flag VALUE' and '--flag=VALUE'.
Use '--' to end option parsing before paths starting with '-'.

EXIT CODES:
  0  Scan succeeded / binary complies with ISA policy / no ISA regression
  1  Policy check failed or --fail-on-regression detected newly added ISA extensions
  2  CLI argument, I/O, archive, or ELF parse error
"
}

fn subcommand_usage(cmd: &str) -> Option<&'static str> {
    match cmd {
        "scan" => Some(
            "\
USAGE:
  isa-audit scan [OPTIONS] [--] <path>...

OPTIONS:
  -r, --recursive                                 Recursively scan directories (does not follow symlinks)
  -q, --quiet                                     Suppress stdout when exit code is 0
  -f, --format <text|json|sarif|markdown|github>  Output format (default: text)
  -o, --out <FILE>                                Write output to FILE instead of stdout
  -s, --section <NAME>                            Audit only executable section NAME (errors if unmatched)
      --by-symbol                                 Group non-baseline ISA extensions by function symbol
      --top <N>                                   Maximum findings/symbols shown in text/markdown (default: 25)
  -h, --help                                      Show this help message
",
        ),
        "check" => Some(
            "\
USAGE:
  isa-audit check [OPTIONS] [--] <path>...

OPTIONS:
  -t, --target <PROFILE>                          Enforce built-in profile (see 'isa-audit profiles')
      --allow <FEAT,...>                          Permit specific ISA features on top of --target
      --forbid <FEAT,...>                         Forbid specific ISA features (overrides --allow)
  -r, --recursive                                 Recursively scan directories (does not follow symlinks)
  -q, --quiet                                     Suppress stdout when exit code is 0
  -f, --format <text|json|sarif|markdown|github>  Output format (default: text)
  -o, --out <FILE>                                Write output to FILE instead of stdout
  -s, --section <NAME>                            Audit only executable section NAME (errors if unmatched)
      --by-symbol                                 Group non-baseline ISA extensions by function symbol
      --max-findings <N>                          Maximum detailed findings retained (default: 50)
      --top <N>                                   Maximum findings/symbols shown in text/markdown (default: 25)
  -h, --help                                      Show this help message

PRECEDENCE:
  --target sets the initial forbidden set; --allow removes exceptions from it;
  --forbid always takes precedence over --allow.
",
        ),
        "diff" => Some(
            "\
USAGE:
  isa-audit diff [OPTIONS] [--] <before> <after>

OPTIONS:
  -q, --quiet                                     Suppress stdout when exit code is 0
  -f, --format <text|json|sarif|markdown|github>  Output format (default: text)
  -o, --out <FILE>                                Write output to FILE instead of stdout
  -s, --section <NAME>                            Diff only executable section NAME (errors if unmatched)
      --fail-on-regression                        Exit 1 if <after> introduces new ISA extensions
  -h, --help                                      Show this help message
",
        ),
        "bench" => Some(
            "\
USAGE:
  isa-audit bench [OPTIONS] [--] <binary|archive.a>

OPTIONS:
  -n, --iterations <N>                     Number of decode passes to time (default: 50)
  -h, --help                               Show this help message
",
        ),
        "profiles" => Some(
            "\
USAGE:
  isa-audit profiles [OPTIONS]

OPTIONS:
  -f, --format <text|json|markdown>        Output format (default: text)
  -o, --out <FILE>                         Write output to FILE instead of stdout
  -h, --help                               Show this help message
",
        ),
        _ => None,
    }
}

fn parse_format(val: &str) -> Result<ReportFormat, String> {
    match val.to_ascii_lowercase().as_str() {
        "text" => Ok(ReportFormat::Text),
        "json" => Ok(ReportFormat::Json),
        "sarif" => Ok(ReportFormat::Sarif),
        "markdown" | "md" => Ok(ReportFormat::Markdown),
        "github" => Ok(ReportFormat::Github),
        other => Err(format!(
            "unsupported --format '{other}' (expected text, json, sarif, markdown, or github)"
        )),
    }
}

fn write_output(out_path: Option<&str>, rendered: &str) -> Result<(), String> {
    if let Some(path) = out_path {
        fs::write(path, rendered).map_err(|e| format!("failed to write '{path}': {e}"))?;
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((k, v)) = arg.split_once('=') {
            return (k, Some(v));
        }
    }
    (arg, None)
}

fn take_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<String, String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("missing value for {flag}"));
        }
        Ok(val.to_string())
    } else {
        *idx += 1;
        args.get(*idx)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    }
}

fn reject_inline_value(flag: &str, inline: Option<&str>) -> Result<(), String> {
    if inline.is_some() {
        return Err(format!("flag '{flag}' does not take a value"));
    }
    Ok(())
}

fn run() -> Result<ExitCode, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{}", usage());
        return Ok(ExitCode::SUCCESS);
    }
    if args[0] == "help" {
        if let Some(sub) = args.get(1) {
            if let Some(text) = subcommand_usage(sub) {
                print!("{text}");
                return Ok(ExitCode::SUCCESS);
            }
            return Err(format!("unknown subcommand '{sub}' (run --help for usage)"));
        }
        print!("{}", usage());
        return Ok(ExitCode::SUCCESS);
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("isa-audit {}", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }

    let cmd = args[0].as_str();
    match cmd {
        "scan" | "check" => {
            let mut paths: Vec<String> = Vec::new();
            let mut format = ReportFormat::Text;
            let mut out_path: Option<String> = None;
            let mut section_filter: Option<String> = None;
            let mut target_forbidden: BTreeSet<IsaFeature> = BTreeSet::new();
            let mut explicit_allow: BTreeSet<IsaFeature> = BTreeSet::new();
            let mut explicit_forbid: BTreeSet<IsaFeature> = BTreeSet::new();
            let mut has_target = false;
            let mut max_findings: usize = 50;
            let mut top_n: usize = 25;
            let mut by_symbol = false;
            let mut recursive = false;
            let mut quiet = false;
            let mut end_of_opts = false;

            let mut i = 1;
            while i < args.len() {
                let raw_arg = args[i].as_str();
                if !end_of_opts && raw_arg == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if end_of_opts || !raw_arg.starts_with('-') {
                    paths.push(raw_arg.to_string());
                    i += 1;
                    continue;
                }

                let (flag, inline) = split_flag(raw_arg);
                match flag {
                    "-h" | "--help" => {
                        reject_inline_value(flag, inline)?;
                        print!("{}", subcommand_usage(cmd).unwrap());
                        return Ok(ExitCode::SUCCESS);
                    }
                    "-r" | "--recursive" => {
                        reject_inline_value(flag, inline)?;
                        recursive = true;
                    }
                    "-q" | "--quiet" => {
                        reject_inline_value(flag, inline)?;
                        quiet = true;
                    }
                    "--format" | "-f" => {
                        let v = take_value(&args, &mut i, "--format", inline)?;
                        format = parse_format(&v)?;
                    }
                    "--out" | "-o" => {
                        out_path = Some(take_value(&args, &mut i, "--out", inline)?);
                    }
                    "--section" | "-s" => {
                        section_filter = Some(take_value(&args, &mut i, "--section", inline)?);
                    }
                    "--target" | "-t" => {
                        let v = take_value(&args, &mut i, "--target", inline)?;
                        let profile = TargetProfile::from_str(&v)?;
                        has_target = true;
                        target_forbidden.extend(profile.forbidden_features());
                    }
                    "--allow" => {
                        if cmd != "check" {
                            return Err("--allow is only supported with 'check'".to_string());
                        }
                        let v = take_value(&args, &mut i, "--allow", inline)?;
                        explicit_allow.extend(parse_feature_list(&v)?);
                    }
                    "--forbid" => {
                        let v = take_value(&args, &mut i, "--forbid", inline)?;
                        explicit_forbid.extend(parse_feature_list(&v)?);
                    }
                    "--max-findings" => {
                        let v = take_value(&args, &mut i, "--max-findings", inline)?;
                        max_findings = v
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --max-findings '{v}'"))?;
                    }
                    "--top" => {
                        let v = take_value(&args, &mut i, "--top", inline)?;
                        top_n = v
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --top '{v}'"))?;
                    }
                    "--by-symbol" => {
                        reject_inline_value(flag, inline)?;
                        by_symbol = true;
                    }
                    _ => {
                        return Err(format!("unknown flag '{raw_arg}'"));
                    }
                }
                i += 1;
            }

            if paths.is_empty() {
                return Err(format!("missing <path> argument for '{cmd}'"));
            }
            if cmd == "check" && !has_target && explicit_forbid.is_empty() {
                return Err(
                    "check requires at least one of --target <profile> or --forbid <features>"
                        .to_string(),
                );
            }

            // Policy precedence: --target forbidden set, minus --allow, plus --forbid.
            let mut forbidden = target_forbidden;
            for feat in &explicit_allow {
                forbidden.remove(feat);
            }
            forbidden.extend(explicit_forbid);

            let opts = AuditOptions {
                section_filter,
                forbidden,
                max_findings,
                by_symbol,
            };

            let any_input_is_dir = paths
                .iter()
                .any(|p| fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false));
            let is_batch = paths.len() > 1 || recursive || any_input_is_dir;

            if !is_batch {
                let report = audit_path(&paths[0], &opts)?;
                let exit_fail = cmd == "check" && !report.passed();

                if out_path.is_some() || !quiet || exit_fail {
                    let rendered = match format {
                        ReportFormat::Text => render_text(&report, top_n),
                        ReportFormat::Json => render_json(&report),
                        ReportFormat::Sarif => render_sarif(&report),
                        ReportFormat::Markdown => render_markdown(&report, top_n),
                        ReportFormat::Github => render_github(&report),
                    };
                    write_output(out_path.as_deref(), &rendered)?;
                }

                if exit_fail {
                    Ok(ExitCode::from(1))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            } else {
                let path_bufs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
                let discovered = discover_targets(&path_bufs, &DiscoverOptions { recursive })?;
                if discovered.files.is_empty() {
                    return Err(format!(
                        "no x86-64 ELF64 binaries or .a archives found (skipped {} non-ELF file(s))",
                        discovered.skipped_non_elf
                    ));
                }

                let mut reports = Vec::with_capacity(discovered.files.len());
                for file in &discovered.files {
                    reports.push(audit_path(file, &opts)?);
                }

                let exit_fail = cmd == "check" && reports.iter().any(|r| !r.passed());
                if out_path.is_some() || !quiet || exit_fail {
                    let rendered = match format {
                        ReportFormat::Text => {
                            render_batch_text(&reports, discovered.skipped_non_elf, top_n)
                        }
                        ReportFormat::Json => {
                            render_batch_json(&reports, discovered.skipped_non_elf)
                        }
                        ReportFormat::Sarif => render_batch_sarif(&reports),
                        ReportFormat::Markdown => {
                            render_batch_markdown(&reports, discovered.skipped_non_elf, top_n)
                        }
                        ReportFormat::Github => render_batch_github(&reports),
                    };
                    write_output(out_path.as_deref(), &rendered)?;
                }

                if exit_fail {
                    Ok(ExitCode::from(1))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        "diff" => {
            let mut paths: Vec<String> = Vec::new();
            let mut format = ReportFormat::Text;
            let mut out_path: Option<String> = None;
            let mut section_filter: Option<String> = None;
            let mut fail_on_regression = false;
            let mut quiet = false;
            let mut end_of_opts = false;

            let mut i = 1;
            while i < args.len() {
                let raw_arg = args[i].as_str();
                if !end_of_opts && raw_arg == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if end_of_opts || !raw_arg.starts_with('-') {
                    if paths.len() >= 2 {
                        return Err(format!("unexpected positional argument '{raw_arg}'"));
                    }
                    paths.push(raw_arg.to_string());
                    i += 1;
                    continue;
                }

                let (flag, inline) = split_flag(raw_arg);
                match flag {
                    "-h" | "--help" => {
                        reject_inline_value(flag, inline)?;
                        print!("{}", subcommand_usage("diff").unwrap());
                        return Ok(ExitCode::SUCCESS);
                    }
                    "-q" | "--quiet" => {
                        reject_inline_value(flag, inline)?;
                        quiet = true;
                    }
                    "--format" | "-f" => {
                        let v = take_value(&args, &mut i, "--format", inline)?;
                        format = parse_format(&v)?;
                    }
                    "--out" | "-o" => {
                        out_path = Some(take_value(&args, &mut i, "--out", inline)?);
                    }
                    "--section" | "-s" => {
                        section_filter = Some(take_value(&args, &mut i, "--section", inline)?);
                    }
                    "--fail-on-regression" => {
                        reject_inline_value(flag, inline)?;
                        fail_on_regression = true;
                    }
                    _ => {
                        return Err(format!("unknown flag '{raw_arg}'"));
                    }
                }
                i += 1;
            }

            if paths.len() != 2 {
                return Err("diff requires two arguments: <before> <after>".to_string());
            }

            let before_path = &paths[0];
            let after_path = &paths[1];

            let opts = AuditOptions {
                section_filter,
                ..AuditOptions::default()
            };
            let before_rep = audit_path(before_path, &opts)?;
            let after_rep = audit_path(after_path, &opts)?;
            let diff = diff_reports(&before_rep, &after_rep);

            let exit_fail = fail_on_regression && diff.has_regression();
            if out_path.is_some() || !quiet || exit_fail {
                let rendered = match format {
                    ReportFormat::Text => render_diff_text(&diff),
                    ReportFormat::Json => render_diff_json(&diff),
                    ReportFormat::Sarif => render_diff_sarif(&diff),
                    ReportFormat::Markdown => render_diff_markdown(&diff),
                    ReportFormat::Github => render_diff_github(&diff),
                };
                write_output(out_path.as_deref(), &rendered)?;
            }

            if exit_fail {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        "bench" => {
            let mut path: Option<String> = None;
            let mut iterations: usize = 50;
            let mut end_of_opts = false;
            let mut i = 1;
            while i < args.len() {
                let raw_arg = args[i].as_str();
                if !end_of_opts && raw_arg == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if end_of_opts || !raw_arg.starts_with('-') {
                    if path.is_some() {
                        return Err(format!("unexpected positional argument '{raw_arg}'"));
                    }
                    path = Some(raw_arg.to_string());
                    i += 1;
                    continue;
                }

                let (flag, inline) = split_flag(raw_arg);
                match flag {
                    "-h" | "--help" => {
                        reject_inline_value(flag, inline)?;
                        print!("{}", subcommand_usage("bench").unwrap());
                        return Ok(ExitCode::SUCCESS);
                    }
                    "--iterations" | "-n" => {
                        let v = take_value(&args, &mut i, "--iterations", inline)?;
                        iterations = v
                            .parse::<usize>()
                            .ok()
                            .filter(|&n| n > 0)
                            .ok_or_else(|| format!("invalid --iterations '{v}'"))?;
                    }
                    _ => {
                        return Err(format!("unknown flag '{raw_arg}'"));
                    }
                }
                i += 1;
            }

            let binary_path =
                path.ok_or_else(|| "missing <binary> argument for 'bench'".to_string())?;
            let raw = fs::read(&binary_path)
                .map_err(|e| format!("failed to read '{binary_path}': {e}"))?;

            let opts = AuditOptions::default();
            let owned_thin =
                if is_thin_archive(&raw) {
                    let p = Path::new(&binary_path);
                    let base_dir = p
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    Some(OwnedArchive::from_thin_bytes(&raw, base_dir).map_err(|e| {
                        format!("failed to parse thin archive '{binary_path}': {e}")
                    })?)
                } else {
                    None
                };
            let run_pass = || -> Result<_, String> {
                if let Some(ref owned) = owned_thin {
                    let borrowed = owned.as_archive();
                    audit_archive(&binary_path, &borrowed, &opts)
                } else {
                    audit_input(&binary_path, &raw, &opts)
                }
            };

            // Warmup pass
            let warmup = run_pass()?;

            let start = Instant::now();
            let mut total_insns = 0u64;
            let mut total_bytes = 0usize;
            for _ in 0..iterations {
                let r = run_pass()?;
                total_insns += r.total_instructions;
                total_bytes += r.total_bytes_scanned;
            }
            let elapsed = start.elapsed().as_secs_f64().max(1e-9);
            let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed;
            let mins_per_sec = (total_insns as f64 / 1_000_000.0) / elapsed;

            println!("isa-audit benchmark: {binary_path}");
            println!(
                "  executable bytes : {} ({} instructions/pass)",
                warmup.total_bytes_scanned, warmup.total_instructions
            );
            println!("  iterations       : {iterations}");
            println!("  elapsed          : {:.4} s", elapsed);
            println!(
                "  throughput       : {:.2} MiB/s ({:.2} M insns/s)",
                mb_per_sec, mins_per_sec
            );
            Ok(ExitCode::SUCCESS)
        }
        "profiles" => {
            let mut format = ReportFormat::Text;
            let mut out_path: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                let raw_arg = args[i].as_str();
                if !raw_arg.starts_with('-') {
                    return Err(format!("unexpected positional argument '{raw_arg}'"));
                }
                let (flag, inline) = split_flag(raw_arg);
                match flag {
                    "-h" | "--help" => {
                        reject_inline_value(flag, inline)?;
                        print!("{}", subcommand_usage("profiles").unwrap());
                        return Ok(ExitCode::SUCCESS);
                    }
                    "--format" | "-f" => {
                        let v = take_value(&args, &mut i, "--format", inline)?;
                        format = match parse_format(&v)? {
                            ReportFormat::Text => ReportFormat::Text,
                            ReportFormat::Json => ReportFormat::Json,
                            ReportFormat::Markdown => ReportFormat::Markdown,
                            _ => {
                                return Err("profiles supports --format text, json, or markdown"
                                    .to_string());
                            }
                        };
                    }
                    "--out" | "-o" => {
                        out_path = Some(take_value(&args, &mut i, "--out", inline)?);
                    }
                    _ => {
                        return Err(format!("unknown flag '{raw_arg}'"));
                    }
                }
                i += 1;
            }

            let rendered = match format {
                ReportFormat::Text => render_profiles_text(),
                ReportFormat::Json => render_profiles_json(),
                ReportFormat::Markdown => render_profiles_markdown(),
                _ => unreachable!(),
            };
            write_output(out_path.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!(
            "unknown subcommand '{other}' (run --help for usage)"
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

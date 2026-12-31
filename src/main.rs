#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Instant;

use isa_audit::analyzer::{
    audit_archive, audit_input_multi, audit_path_matrix_multi, audit_path_multi, AuditOptions,
    AuditReport, SymbolAllowRule,
};
use isa_audit::archive::{is_thin_archive, OwnedArchive};
use isa_audit::baseline_diff::{
    compare_baseline_reports, render_baseline_diff_csv, render_baseline_diff_json,
    render_baseline_diff_markdown, render_baseline_diff_text, BaselineDiffOptions, MatchBy,
};
use isa_audit::bench::{
    compute_ns_per_insn, run_synthetic_bench_all, run_synthetic_bench_single, BenchArchTarget,
};
use isa_audit::completions::{render_completions, Shell};
use isa_audit::config::{render_starter_config, CustomProfile, PolicyConfig};
use isa_audit::diff::{
    diff_batch_reports, diff_directories, diff_report_slices, diff_reports_with_options,
    diff_snapshot_and_directory, is_single_binary_fat_slices, validate_diff_arches, DiffOptions,
    DiffReport, DirDiffReport,
};
use isa_audit::explain::{
    render_explain_csv, render_explain_custom_profile_csv, render_explain_custom_profile_json,
    render_explain_custom_profile_markdown, render_explain_custom_profile_text,
    render_explain_json, render_explain_list_csv_with_custom, render_explain_list_json_with_custom,
    render_explain_list_markdown_with_custom, render_explain_list_text_with_custom,
    render_explain_markdown, render_explain_text, resolve_explain_target,
};
use isa_audit::host::{
    detect_host, is_host_target_name, render_host_json, render_host_markdown, render_host_text,
    render_host_toml, DEFAULT_HOST_PROFILE_NAME, HOST_TARGET_ID,
};
use isa_audit::isa::{parse_feature_list, IsaFeature, TargetArch, TargetProfile};
use isa_audit::manpage::render_manpage;
use isa_audit::matrix::{
    evaluate_matrix, render_matrix_csv, render_matrix_html, render_matrix_json,
    render_matrix_markdown, render_matrix_text, resolve_matrix_profiles, HtmlTheme,
    MatrixProfileSpec,
};
use isa_audit::report::{
    render_batch_csv, render_batch_github, render_batch_html_with_top_symbols, render_batch_json,
    render_batch_junit, render_batch_markdown_with_top_symbols, render_batch_sarif,
    render_batch_text_with_top_symbols, render_bench_csv, render_bench_json, render_bench_markdown,
    render_bench_suite_csv, render_bench_suite_json, render_bench_suite_markdown,
    render_bench_suite_text, render_bench_text, render_csv, render_diff_csv, render_diff_github,
    render_diff_html, render_diff_json, render_diff_junit, render_diff_markdown, render_diff_sarif,
    render_diff_text, render_dir_diff_csv, render_dir_diff_github, render_dir_diff_html,
    render_dir_diff_json, render_dir_diff_junit, render_dir_diff_markdown, render_dir_diff_sarif,
    render_dir_diff_text, render_github, render_html, render_json, render_junit, render_markdown,
    render_profiles_csv_with_custom, render_profiles_json_with_custom,
    render_profiles_markdown_with_custom, render_profiles_text_with_custom, render_sarif,
    render_summary_csv, render_summary_json, render_summary_markdown, render_summary_text,
    render_text, BenchReport, FleetSummary, ReportFormat,
};
use isa_audit::snapshot::{
    is_json_snapshot_path, load_json_snapshot, parse_json_snapshot, BaselineIndex, JsonSnapshot,
};
use isa_audit::walk::{discover_targets, DiscoverOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelpTopic {
    Root,
    Scan,
    Check,
    Matrix,
    Diff,
    BaselineDiff,
    Bench,
    Host,
    Profiles,
    Explain,
    Init,
    Completions,
    Man,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditArgs {
    paths: Vec<PathBuf>,
    opts: AuditOptions,
    format: ReportFormat,
    out: Option<PathBuf>,
    top_n: usize,
    top_explicit: bool,
    recursive: bool,
    excludes: Vec<String>,
    fail_fast: bool,
    quiet: bool,
    summary: bool,
    baseline: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostFormat {
    Text,
    Json,
    Markdown,
    Toml,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help(HelpTopic),
    Version,
    Scan(AuditArgs),
    Check(AuditArgs),
    Matrix {
        paths: Vec<PathBuf>,
        opts: AuditOptions,
        profiles: Option<Vec<MatrixProfileSpec>>,
        custom_profiles: Vec<CustomProfile>,
        format: ReportFormat,
        theme: HtmlTheme,
        out: Option<PathBuf>,
        recursive: bool,
        excludes: Vec<String>,
    },
    Diff {
        before: PathBuf,
        after: PathBuf,
        section_filter: Option<String>,
        format: ReportFormat,
        out: Option<PathBuf>,
        fail_on_regression: bool,
        ignore_features: BTreeSet<IsaFeature>,
        by_symbol: bool,
        recursive: bool,
        excludes: Vec<String>,
        arch_filter: Option<TargetArch>,
        quiet: bool,
    },
    BaselineDiff {
        old: PathBuf,
        new: PathBuf,
        match_by: MatchBy,
        strict_extensions: bool,
        fail_on_regression: bool,
        arch_filter: Option<TargetArch>,
        format: ReportFormat,
        out: Option<PathBuf>,
        quiet: bool,
    },
    Bench {
        path: Option<PathBuf>,
        iterations: usize,
        section_filter: Option<String>,
        arch_target: Option<BenchArchTarget>,
        format: ReportFormat,
        out: Option<PathBuf>,
    },
    Host {
        format: HostFormat,
        profile_name: Option<String>,
        out: Option<PathBuf>,
    },
    Profiles {
        config: Option<PathBuf>,
        format: ReportFormat,
        out: Option<PathBuf>,
    },
    Explain {
        config: Option<PathBuf>,
        target: Option<String>,
        list: bool,
        format: ReportFormat,
        out: Option<PathBuf>,
    },
    Init {
        path: PathBuf,
        force: bool,
        stdout: bool,
    },
    Completions {
        shell: Shell,
        out: Option<PathBuf>,
    },
    Man {
        out: Option<PathBuf>,
    },
}

fn help_text(topic: HelpTopic) -> &'static str {
    match topic {
        HelpTopic::Root => {
            "\
isa-audit: x86-64/AArch64/RISC-V 64 ELF64, Mach-O 64-bit, Universal/Fat, PE32+/COFF, and .a/.lib ISA auditor and CI gate

USAGE:
  isa-audit scan        <path>...          [-r] [-q] [-c FILE] [--arch x86-64|aarch64|riscv64]
                                           [--exclude GLOB]... [--member GLOB]... [--exclude-member GLOB]...
                                           [--summary] [--format text|json|sarif|markdown|github|html|junit|csv]
                                           [--out FILE] [--section NAME] [--by-symbol] [--top-symbols N]
                                           [--show-offsets] [--show-bytes] [--max-samples N] [--top N]
  isa-audit check       <path>...          [-c FILE] [--target PROFILE] [--arch x86-64|aarch64|riscv64]
                                           [--allow FEAT,...] [--forbid FEAT,...]
                                           [--allow-symbol GLOB[=FEAT,...]]... [--ignore-ifunc]
                                           [--baseline SNAPSHOT.json]
                                           [-r] [--exclude GLOB]... [--member GLOB]... [--exclude-member GLOB]...
                                           [--fail-fast] [-q] [--summary]
                                           [--format text|json|sarif|markdown|github|html|junit|csv]
                                           [--out FILE] [--section NAME] [--by-symbol] [--top-symbols N]
                                           [--show-offsets] [--show-bytes] [--max-samples N]
                                           [--max-findings N] [--top N]
  isa-audit matrix      <path>...          [-c FILE] [-p|--profiles P1,P2,...] [--arch x86-64|aarch64|riscv64]
                                           [--allow-symbol GLOB[=FEAT,...]]... [--ignore-ifunc]
                                           [-r] [--exclude GLOB]... [--member GLOB]... [--exclude-member GLOB]...
                                           [--section NAME] [--format text|json|markdown|html|csv]
                                           [--theme auto|dark|light] [--out FILE]
  isa-audit diff          <before> <after> [-r] [--arch x86-64|aarch64|riscv64] [--exclude GLOB]...
                                           [--ignore FEAT,...]... [--by-symbol] [-q]
                                           [--format text|json|sarif|markdown|github|html|junit] [--out FILE]
                                           [--section NAME] [--fail-on-regression]
  isa-audit baseline-diff <old.json> <new.json> [--match-by path|basename] [--strict-extensions]
                                           [--fail-on-regression] [--arch x86-64|aarch64|riscv64]
                                           [-q] [--format text|json|markdown|csv] [--out FILE]
  isa-audit bench       [<binary|archive>] [--arch x86-64|aarch64|riscv64|all] [--iterations N]
                                           [--format text|json] [--section NAME] [--out FILE]
  isa-audit host        [--format text|json|markdown] [--out FILE]
  isa-audit profiles    [-c FILE] [--format text|json|markdown] [--out FILE]
  isa-audit explain     <FEAT|PROFILE>|--list [-c FILE] [--format text|json] [--out FILE]
  isa-audit init        [PATH] [--force] [--stdout]
  isa-audit completions <bash|zsh|fish|powershell> [--out FILE]
  isa-audit man         [--out FILE]

PROFILES (x86-64):
  x86-64-v1       Baseline x86-64 (SSE/SSE2)
  x86-64-v2       v1 + SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B
  avx-no-fma      v2 + AVX, AES-NI, PCLMULQDQ (forbids FMA3/AVX2/AVX-512)
  x86-64-v3       v2 + AVX, AVX2, FMA3, BMI1, BMI2, F16C, LZCNT, MOVBE
  x86-64-v4       v3 + AVX-512F/VL/BW/DQ/CD
  icelake         v4 + VAES, VPCLMULQDQ, SHA, RDPID, RDRAND, RDSEED, ADX, FSGSBASE, GFNI, AVX-512 VNNI/VBMI/VBMI2/BITALG/VPOPCNTDQ/IFMA
  zen4            icelake + AVX-512BF16
  zen5            zen4 + AVX-VNNI
  sapphirerapids  zen5 + AVX-512FP16

PROFILES (aarch64):
  armv8.0-a       Baseline ARMv8.0-A (NEON/FP)
  armv8.1-a       armv8.0-a + CRC32, LSE, RDM
  armv8.2-a       armv8.1-a + AES, PMULL, SHA2, FP16, DOTPROD, RCPC
  armv8.4-a       armv8.2-a + SHA3, PAUTH
  neoverse-v1     armv8.4-a + BF16, I8MM, SVE
  neoverse-v2     neoverse-v1 + BTI, SVE2

PROFILES (riscv64):
  rv64gc          Baseline RV64GC (IMAFDC)
  rva20u64        RISC-V RVA20U64 (RV64GC application profile)
  rva22u64        RVA20U64 + Zba, Zbb, Zbs, Zfh/Zfhmin
  rva23u64        RVA22U64 + V (RVV 1.0), Zicond, Zcb

Run 'isa-audit <subcommand> --help' for subcommand details.
All value-taking long flags accept both '--flag VALUE' and '--flag=VALUE'.
Use '--' to end option parsing before paths starting with '-'.

EXIT CODES:
  0  Scan succeeded / binary complies with ISA policy / no ISA regression
  1  Policy check failed or --fail-on-regression detected newly added ISA extensions
  2  CLI argument, I/O, archive, or ELF parse error
"
        }
        HelpTopic::Scan => {
            "\
USAGE:
  isa-audit scan [OPTIONS] [--] <path>...

OPTIONS:
  -c, --config <FILE>                             Load policy/walk defaults from TOML config file
      --arch <x86-64|aarch64|riscv64>             Select one architecture slice (Universal/Fat Mach-O) or enforce arch
  -r, --recursive                                 Recursively scan directories (does not follow symlinks)
      --exclude <GLOB>                            Exclude matching directory entries (repeatable; *, ?, **)
      --member <GLOB>                             Include only matching static archive members (repeatable; *, ?, **)
      --exclude-member <GLOB>                     Exclude matching static archive members (repeatable; *, ?, **)
  -q, --quiet                                     Suppress stdout when exit code is 0
  -f, --format <text|json|sarif|markdown|github|html|junit|csv>  Output format (default: text)
  -o, --out <FILE>                                Write output to FILE instead of stdout
  -s, --section <NAME>                            Audit only executable section NAME (errors if unmatched)
      --allow-symbol <GLOB[=FEAT,...]>            Exempt matching symbols from violations (repeatable)
      --ignore-ifunc                              Suppress violations inside STT_GNU_IFUNC symbols
      --by-symbol                                 Group non-baseline ISA extensions by function symbol
      --top-symbols <N>                           Keep only the top N symbols ranked by instruction count (implies --by-symbol)
      --summary                                   Render fleet-wide counts, profile histogram, and feature frequency (text/json/markdown/csv)
      --show-offsets                              Record sample section, vaddr, file offset, and symbol per detected extension
      --show-bytes                                Include lowercase hex instruction bytes in sample sites (implies --show-offsets)
      --max-samples <N>                           Maximum sample sites per detected ISA feature (default: 5)
      --top <N>                                   Maximum findings/symbols shown in text/markdown (default: 25)
  -h, --help                                      Show this help message
"
        }
        HelpTopic::Check => {
            "\
USAGE:
  isa-audit check [OPTIONS] [--] <path>...

OPTIONS:
  -c, --config <FILE>                             Load policy/walk defaults from TOML config file
  -t, --target <PROFILE>                          Enforce built-in, custom, or 'host'/'native' profile (alias: --profile)
      --arch <x86-64|aarch64|riscv64>             Select one architecture slice (Universal/Fat Mach-O) or enforce arch
      --allow <FEAT,...>                          Permit specific ISA features on top of --target
      --forbid <FEAT,...>                         Forbid specific ISA features (overrides --allow)
      --allow-symbol <GLOB[=FEAT,...]>            Allow all or listed features inside matching symbols (repeatable)
      --ignore-ifunc                              Suppress violations inside STT_GNU_IFUNC symbols
      --baseline <FILE>                           Suppress pre-existing violations present in a JSON scan/check snapshot
  -r, --recursive                                 Recursively scan directories (does not follow symlinks)
      --exclude <GLOB>                            Exclude matching directory entries (repeatable; *, ?, **)
      --member <GLOB>                             Include only matching static archive members (repeatable; *, ?, **)
      --exclude-member <GLOB>                     Exclude matching static archive members (repeatable; *, ?, **)
      --fail-fast                                 Stop batch checking after the first failing target file
  -q, --quiet                                     Suppress stdout when exit code is 0
  -f, --format <text|json|sarif|markdown|github|html|junit|csv>  Output format (default: text)
  -o, --out <FILE>                                Write output to FILE instead of stdout
  -s, --section <NAME>                            Audit only executable section NAME (errors if unmatched)
      --by-symbol                                 Group non-baseline ISA extensions by function symbol
      --top-symbols <N>                           Keep only the top N symbols ranked by instruction count (implies --by-symbol)
      --summary                                   Render fleet-wide counts, profile histogram, and feature frequency (text/json/markdown/csv)
      --show-offsets                              Record sample section, vaddr, file offset, and symbol per detected extension
      --show-bytes                                Include lowercase hex instruction bytes in sample sites (implies --show-offsets)
      --max-samples <N>                           Maximum sample sites per detected ISA feature (default: 5)
      --max-findings <N>                          Maximum detailed findings retained (default: 50)
      --top <N>                                   Maximum findings/symbols shown in text/markdown (default: 25)
  -h, --help                                      Show this help message

PRECEDENCE:
  CLI --target overrides config target; config allow/forbid apply before CLI --allow/--forbid;
  CLI --forbid always takes precedence over --allow; --allow-symbol and --exclude extend config lists.
"
        }
        HelpTopic::Matrix => {
            "\
USAGE:
  isa-audit matrix [OPTIONS] [--] <path>...

  Decode each binary once and evaluate compatibility against all built-in profiles for its
  architecture (plus any [profiles.<name>] definitions in --config, or a --profiles subset).

OPTIONS:
  -c, --config <FILE>                     Load custom [profiles.<name>], allow_symbols, exclude, and ignore_ifunc
  -p, --profiles <P1,P2,...>              Restrict evaluation to specific built-in or custom profiles (repeatable)
      --arch <x86-64|aarch64|riscv64>     Select one architecture slice (Universal/Fat Mach-O) or enforce arch
      --allow-symbol <GLOB[=FEAT,...]>    Exempt matching symbols from blocking profile compatibility (repeatable)
      --ignore-ifunc                      Exempt STT_GNU_IFUNC symbols from blocking profile compatibility
  -r, --recursive                         Recursively scan directories (does not follow symlinks)
      --exclude <GLOB>                    Exclude matching directory entries (repeatable; *, ?, **)
      --member <GLOB>                     Include only matching static archive members (repeatable; *, ?, **)
      --exclude-member <GLOB>             Exclude matching static archive members (repeatable; *, ?, **)
  -s, --section <NAME>                        Audit only executable section NAME (errors if unmatched)
  -f, --format <text|json|markdown|html|csv>  Output format (default: text)
      --theme <auto|dark|light>               Color theme for --format html (default: auto)
  -o, --out <FILE>                        Write output to FILE instead of stdout
  -h, --help                              Show this help message
"
        }
        HelpTopic::Diff => {
            "\
USAGE:
  isa-audit diff [OPTIONS] [--] <before> <after>

  <before> and <after> may be binaries, .a archives, directories, or saved
  'isa-audit scan --format json' baseline snapshots (single or batch).

OPTIONS:
  -r, --recursive                                      Recursively diff directories (or batch JSON vs directory)
      --arch <x86-64|aarch64|riscv64>                  Select one architecture slice when diffing Universal/Fat binaries
      --exclude <GLOB>                                 Exclude matching directory entries (repeatable; *, ?, **)
      --ignore <FEAT,...>                              Exclude expected added ISA features from regression failure (repeatable)
      --by-symbol                                      Attribute newly added and removed ISA features to symbols
  -q, --quiet                                          Suppress stdout when exit code is 0
  -f, --format <text|json|sarif|markdown|github|html|junit|csv>  Output format (default: text)
  -o, --out <FILE>                                     Write output to FILE instead of stdout
  -s, --section <NAME>                                 Diff only executable section NAME (errors if unmatched)
      --fail-on-regression                             Exit 1 if <after> introduces non-ignored ISA extensions
  -h, --help                                           Show this help message
"
        }
        HelpTopic::BaselineDiff => {
            "\
USAGE:
  isa-audit baseline-diff [OPTIONS] [--] <old.json|-> <new.json|->

  Compare two saved 'isa-audit scan --format json' (single or batch) reports offline,
  reporting added, removed, and changed binaries, ISA level upgrades/downgrades, and
  optional CI regression gating. Pass '-' for one input to read from stdin.

OPTIONS:
      --match-by <path|basename>           Match binaries by normalized path (default) or filename basename
      --strict-extensions                  Also treat newly added extensions within the same ISA tier as regressions
      --fail-on-regression                 Exit 1 if any binary has an ISA regression
      --arch <x86-64|aarch64|riscv64>      Filter multi-arch baseline snapshots to one architecture
  -q, --quiet                              Suppress stdout when exit code is 0
  -f, --format <text|json|markdown|csv>    Output format (default: text; alias: md)
  -o, --out <FILE>                         Write output to FILE instead of stdout
  -h, --help                               Show this help message
"
        }
        HelpTopic::Bench => {
            "\
USAGE:
  isa-audit bench [OPTIONS] [--] <binary|archive.a>
  isa-audit bench --arch <x86-64|aarch64|riscv64|all> [OPTIONS]

  Benchmark decoding throughput (MiB/s, M insns/s, ns/insn) on a binary/archive
  or on deterministic synthetic code streams when <binary> is omitted with --arch.

OPTIONS:
  -n, --iterations <N>                         Number of decode passes to time (default: 50)
      --arch <x86-64|aarch64|riscv64|all>      Benchmark synthetic decoder(s) or select a Universal/Fat slice
  -f, --format <text|json|markdown|csv>        Output format (default: text; alias: md)
  -o, --out <FILE>                             Write output to FILE instead of stdout
  -s, --section <NAME>                         Benchmark only executable section NAME (errors if unmatched)
  -h, --help                                   Show this help message
"
        }
        HelpTopic::Host => {
            "\
USAGE:
  isa-audit host [OPTIONS]

Detect the running CPU architecture, supported ISA extensions, and highest
matching built-in target profile. Use 'isa-audit check --target host <path>'
(or 'native') to audit binaries directly against this CPU, or export a frozen
policy config with '--format toml'.

OPTIONS:
  -f, --format <text|json|markdown|toml>   Output format (default: text)
  --profile-name <NAME>                    Custom profile name for --format toml (default: host-snapshot)
  -o, --out <FILE>                         Write output to FILE instead of stdout
  -h, --help                               Show this help message
"
        }
        HelpTopic::Profiles => {
            "\
USAGE:
  isa-audit profiles [OPTIONS]

OPTIONS:
  -c, --config <FILE>                      Include custom [profiles.<name>] definitions from TOML config
  -f, --format <text|json|markdown|csv>    Output format (default: text; alias: md)
  -o, --out <FILE>                         Write output to FILE instead of stdout
  -h, --help                               Show this help message
"
        }
        HelpTopic::Explain => {
            "\
USAGE:
  isa-audit explain [OPTIONS] <FEATURE|PROFILE>
  isa-audit explain --list [OPTIONS]

OPTIONS:
  -c, --config <FILE>                      Load custom [profiles.<name>] definitions from TOML config
  -l, --list                               List all documented x86-64, AArch64, and RISC-V 64 features and profiles
  -f, --format <text|json|markdown|csv>    Output format (default: text; alias: md)
  -o, --out <FILE>                         Write output to FILE instead of stdout
  -h, --help                               Show this help message
"
        }
        HelpTopic::Init => {
            "\
USAGE:
  isa-audit init [OPTIONS] [--] [PATH]

  Write a commented starter isa-audit.toml configuration file (default: ./isa-audit.toml).

OPTIONS:
  -f, --force                              Overwrite an existing file at PATH
      --stdout                             Print starter config to stdout without writing a file
  -h, --help                               Show this help message
"
        }
        HelpTopic::Completions => {
            "\
USAGE:
  isa-audit completions [OPTIONS] <bash|zsh|fish|powershell>

OPTIONS:
  -o, --out <FILE>                         Write completion script to FILE instead of stdout
  -h, --help                               Show this help message
"
        }
        HelpTopic::Man => {
            "\
USAGE:
  isa-audit man [OPTIONS]

OPTIONS:
  -o, --out <FILE>                         Write man(1) roff page to FILE instead of stdout
  -h, --help                               Show this help message
"
        }
    }
}

fn parse_help_topic(sub: &str) -> Option<HelpTopic> {
    match sub {
        "scan" => Some(HelpTopic::Scan),
        "check" => Some(HelpTopic::Check),
        "matrix" => Some(HelpTopic::Matrix),
        "diff" => Some(HelpTopic::Diff),
        "baseline-diff" => Some(HelpTopic::BaselineDiff),
        "bench" => Some(HelpTopic::Bench),
        "host" => Some(HelpTopic::Host),
        "profiles" => Some(HelpTopic::Profiles),
        "explain" => Some(HelpTopic::Explain),
        "init" => Some(HelpTopic::Init),
        "completions" => Some(HelpTopic::Completions),
        "man" => Some(HelpTopic::Man),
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
        "html" => Ok(ReportFormat::Html),
        "junit" => Ok(ReportFormat::Junit),
        "csv" => Ok(ReportFormat::Csv),
        other => Err(format!(
            "unsupported --format '{other}' (expected text, json, sarif, markdown, github, html, junit, or csv)"
        )),
    }
}

fn write_output(out_path: Option<&Path>, rendered: &str) -> Result<(), String> {
    if let Some(path) = out_path {
        fs::write(path, rendered)
            .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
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

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        return Ok(Command::Help(HelpTopic::Root));
    }
    if args[0] == "help" {
        if let Some(sub) = args.get(1) {
            if let Some(topic) = parse_help_topic(sub) {
                return Ok(Command::Help(topic));
            }
            return Err(format!("unknown subcommand '{sub}' (run --help for usage)"));
        }
        return Ok(Command::Help(HelpTopic::Root));
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        return Ok(Command::Version);
    }

    let cmd = args[0].as_str();
    match cmd {
        "scan" | "check" => parse_scan_or_check(cmd, &args[1..]),
        "matrix" => parse_matrix(&args[1..]),
        "diff" => parse_diff(&args[1..]),
        "baseline-diff" => parse_baseline_diff(&args[1..]),
        "bench" => parse_bench(&args[1..]),
        "host" => parse_host(&args[1..]),
        "profiles" => parse_profiles(&args[1..]),
        "explain" => parse_explain(&args[1..]),
        "init" => parse_init(&args[1..]),
        "completions" => parse_completions(&args[1..]),
        "man" => parse_man(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}' (run --help for usage)"
        )),
    }
}

fn parse_scan_or_check(cmd: &str, rest: &[String]) -> Result<Command, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut config_path: Option<PathBuf> = None;
    let mut format = ReportFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut cli_section: Option<String> = None;
    let mut cli_targets: Vec<String> = Vec::new();
    let mut cli_allow: BTreeSet<IsaFeature> = BTreeSet::new();
    let mut cli_forbid: BTreeSet<IsaFeature> = BTreeSet::new();
    let mut cli_allow_symbols: Vec<SymbolAllowRule> = Vec::new();
    let mut cli_ignore_ifunc = false;
    let mut cli_baseline: Option<PathBuf> = None;
    let mut cli_excludes: Vec<String> = Vec::new();
    let mut cli_include_members: Vec<String> = Vec::new();
    let mut cli_exclude_members: Vec<String> = Vec::new();
    let mut fail_fast = false;
    let mut cli_arch_filter: Option<TargetArch> = None;
    let mut cli_max_findings: Option<usize> = None;
    let mut top_n: usize = 25;
    let mut top_explicit = false;
    let mut by_symbol = false;
    let mut top_symbols: Option<usize> = None;
    let mut show_offsets = false;
    let mut show_bytes = false;
    let mut max_samples: usize = 5;
    let mut recursive = false;
    let mut quiet = false;
    let mut summary = false;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            paths.push(PathBuf::from(raw_arg));
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                let topic = if cmd == "check" {
                    HelpTopic::Check
                } else {
                    HelpTopic::Scan
                };
                return Ok(Command::Help(topic));
            }
            "-c" | "--config" => {
                let v = take_value(rest, &mut i, "--config", inline)?;
                config_path = Some(PathBuf::from(v));
            }
            "--arch" => {
                let v = take_value(rest, &mut i, "--arch", inline)?;
                cli_arch_filter = Some(TargetArch::from_str(&v)?);
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "-q" | "--quiet" => {
                reject_inline_value(flag, inline)?;
                quiet = true;
            }
            "--summary" => {
                reject_inline_value(flag, inline)?;
                summary = true;
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = parse_format(&v)?;
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            "--section" | "-s" => {
                cli_section = Some(take_value(rest, &mut i, "--section", inline)?);
            }
            "--target" | "-t" | "--profile" => {
                let v = take_value(rest, &mut i, "--target", inline)?;
                cli_targets.push(v);
            }
            "--allow" => {
                if cmd != "check" {
                    return Err("--allow is only supported with 'check'".to_string());
                }
                let v = take_value(rest, &mut i, "--allow", inline)?;
                cli_allow.extend(parse_feature_list(&v)?);
            }
            "--forbid" => {
                let v = take_value(rest, &mut i, "--forbid", inline)?;
                cli_forbid.extend(parse_feature_list(&v)?);
            }
            "--allow-symbol" => {
                let v = take_value(rest, &mut i, "--allow-symbol", inline)?;
                cli_allow_symbols.push(SymbolAllowRule::parse(&v)?);
            }
            "--ignore-ifunc" => {
                reject_inline_value(flag, inline)?;
                cli_ignore_ifunc = true;
            }
            "--baseline" => {
                if cmd != "check" {
                    return Err("--baseline is only supported with 'check'".to_string());
                }
                let v = take_value(rest, &mut i, "--baseline", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --baseline: path cannot be empty".to_string());
                }
                cli_baseline = Some(PathBuf::from(v));
            }
            "--exclude" => {
                let v = take_value(rest, &mut i, "--exclude", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --exclude: pattern cannot be empty".to_string());
                }
                cli_excludes.push(v);
            }
            "--member" => {
                let v = take_value(rest, &mut i, "--member", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --member: pattern cannot be empty".to_string());
                }
                cli_include_members.push(v);
            }
            "--exclude-member" => {
                let v = take_value(rest, &mut i, "--exclude-member", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --exclude-member: pattern cannot be empty".to_string());
                }
                cli_exclude_members.push(v);
            }
            "--fail-fast" => {
                if cmd != "check" {
                    return Err("--fail-fast is only supported with 'check'".to_string());
                }
                reject_inline_value(flag, inline)?;
                fail_fast = true;
            }
            "--max-findings" => {
                let v = take_value(rest, &mut i, "--max-findings", inline)?;
                cli_max_findings = Some(
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid --max-findings '{v}'"))?,
                );
            }
            "--top" => {
                let v = take_value(rest, &mut i, "--top", inline)?;
                top_n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --top '{v}'"))?;
                top_explicit = true;
            }
            "--by-symbol" => {
                reject_inline_value(flag, inline)?;
                by_symbol = true;
            }
            "--top-symbols" => {
                let v = take_value(rest, &mut i, "--top-symbols", inline)?;
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --top-symbols '{v}'"))?;
                if parsed == 0 {
                    return Err("invalid --top-symbols '0' (must be >= 1)".to_string());
                }
                top_symbols = Some(parsed);
                by_symbol = true;
            }
            "--show-offsets" => {
                reject_inline_value(flag, inline)?;
                show_offsets = true;
            }
            "--show-bytes" => {
                reject_inline_value(flag, inline)?;
                show_bytes = true;
                show_offsets = true;
            }
            "--max-samples" => {
                let v = take_value(rest, &mut i, "--max-samples", inline)?;
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-samples '{v}'"))?;
                if parsed == 0 {
                    return Err("invalid --max-samples '0' (must be >= 1)".to_string());
                }
                max_samples = parsed;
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

    if summary {
        match format {
            ReportFormat::Text
            | ReportFormat::Json
            | ReportFormat::Markdown
            | ReportFormat::Csv => {}
            other => {
                let name = match other {
                    ReportFormat::Sarif => "sarif",
                    ReportFormat::Github => "github",
                    ReportFormat::Html => "html",
                    ReportFormat::Junit => "junit",
                    _ => unreachable!(),
                };
                return Err(format!(
                    "unsupported --summary --format '{name}' (expected text, json, markdown, or csv)"
                ));
            }
        }
    }

    let cfg = match config_path {
        Some(ref path) => PolicyConfig::load(path)?,
        None => PolicyConfig::default(),
    };

    let mut cli_target_arch: Option<TargetArch> = None;
    let mut cli_target_forbidden: BTreeSet<IsaFeature> = BTreeSet::new();
    let mut cli_target_labels: Vec<String> = Vec::new();
    let mut cached_host: Option<isa_audit::host::HostCapabilities> = None;
    for raw_target in &cli_targets {
        let (target_label, target_arch, target_forbid) = if is_host_target_name(raw_target) {
            let host = match cached_host {
                Some(ref h) => h.clone(),
                None => {
                    let detected = detect_host()?;
                    cached_host = Some(detected.clone());
                    detected
                }
            };
            (
                HOST_TARGET_ID.to_string(),
                host.arch,
                host.forbidden_features(),
            )
        } else if let Ok(profile) = TargetProfile::from_str(raw_target) {
            (
                profile.id().to_string(),
                profile.arch(),
                profile.forbidden_features(),
            )
        } else if let Some(custom) = cfg.get_custom_profile(raw_target) {
            (
                custom.name.clone(),
                custom.arch,
                custom.forbidden_features(),
            )
        } else {
            return Err(TargetProfile::from_str(raw_target).unwrap_err());
        };
        if let Some(prev_arch) = cli_target_arch {
            if prev_arch != target_arch {
                return Err(format!(
                    "conflicting --target architectures: cannot combine {prev_arch} with {target_label} ({target_arch})"
                ));
            }
        } else {
            cli_target_arch = Some(target_arch);
        }
        cli_target_labels.push(target_label);
        cli_target_forbidden.extend(target_forbid);
    }

    let cfg_host = if cli_target_arch.is_none() && cfg.host_target {
        Some(match cached_host {
            Some(ref h) => h.clone(),
            None => detect_host()?,
        })
    } else {
        None
    };

    let cfg_target_arch = if let Some(ref host) = cfg_host {
        Some(host.arch)
    } else {
        cfg.target.map(TargetProfile::arch).or_else(|| {
            cfg.custom_target
                .as_deref()
                .and_then(|name| cfg.get_custom_profile(name))
                .map(|p| p.arch)
        })
    };

    let has_cli_target = cli_target_arch.is_some();
    let has_effective_target = has_cli_target || cfg.has_target();
    let has_effective_forbid = !cli_forbid.is_empty() || !cfg.forbid.is_empty();
    if cmd == "check" && !has_effective_target && !has_effective_forbid {
        return Err(
            "check requires at least one of --target <profile>, --forbid <features>, or --config <file> with a target/forbid policy"
                .to_string(),
        );
    }

    // Determine and validate policy target architecture across --arch/target/allow/forbid.
    let mut expected_arch = cli_target_arch.or(cfg_target_arch);
    if let (Some(req), Some(policy_arch)) = (cli_arch_filter, expected_arch) {
        if req != policy_arch {
            return Err(format!(
                "architecture mismatch: --arch {req} conflicts with policy target architecture {policy_arch}"
            ));
        }
    }
    if expected_arch.is_none() {
        expected_arch = cli_arch_filter;
    }
    for (src_label, feats) in [
        ("config allow", &cfg.allow),
        ("config forbid", &cfg.forbid),
        ("--allow", &cli_allow),
        ("--forbid", &cli_forbid),
    ] {
        for &feat in feats {
            if let Some(arch) = expected_arch {
                if feat.arch() != arch {
                    return Err(format!(
                        "architecture mismatch in {src_label}: feature '{}' belongs to {}, but policy targets {arch}",
                        feat.id(),
                        feat.arch()
                    ));
                }
            } else {
                expected_arch = Some(feat.arch());
            }
        }
    }

    let cfg_baseline = if cmd == "check" {
        config_path
            .as_deref()
            .and_then(|cp| cfg.resolve_baseline_path(cp))
    } else {
        None
    };

    // Policy precedence:
    // 1. Target profile (CLI --target overrides config target).
    // 2. Config allow removes exceptions; config forbid adds forbidden features.
    // 3. CLI --allow removes exceptions; CLI --forbid always takes highest precedence.
    let mut forbidden = if has_cli_target {
        cli_target_forbidden
    } else if let Some(ref host) = cfg_host {
        host.forbidden_features()
    } else if let Some(profile) = cfg.target {
        profile.forbidden_features()
    } else if let Some(custom_name) = cfg.custom_target.as_deref() {
        cfg.get_custom_profile(custom_name)
            .map(isa_audit::config::CustomProfile::forbidden_features)
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    for feat in &cfg.allow {
        forbidden.remove(feat);
    }
    forbidden.extend(cfg.forbid);
    for feat in &cli_allow {
        forbidden.remove(feat);
    }
    forbidden.extend(cli_forbid);

    let section_filter = cli_section.or(cfg.section);
    let max_findings = cli_max_findings.or(cfg.max_findings).unwrap_or(50);
    let ignore_ifunc = cli_ignore_ifunc || cfg.ignore_ifunc.unwrap_or(false);

    let mut allow_symbols = cfg.allow_symbols;
    allow_symbols.extend(cli_allow_symbols);

    let mut excludes = cfg.exclude;
    excludes.extend(cli_excludes);

    let target_profile = if !cli_target_labels.is_empty() {
        Some(cli_target_labels.join(";"))
    } else if cfg_host.is_some() {
        Some(HOST_TARGET_ID.to_string())
    } else if let Some(profile) = cfg.target {
        Some(profile.id().to_string())
    } else {
        cfg.custom_target.clone()
    };

    let baseline = if cmd == "check" {
        cli_baseline.or(cfg_baseline)
    } else {
        None
    };

    let opts = AuditOptions {
        section_filter,
        forbidden,
        max_findings,
        by_symbol,
        top_symbols,
        allow_symbols,
        ignore_ifunc,
        expected_arch,
        arch_filter: cli_arch_filter,
        show_offsets,
        show_bytes,
        max_samples,
        include_members: cli_include_members,
        exclude_members: cli_exclude_members,
        target_profile,
        baseline_allow_features: BTreeSet::new(),
        baseline_allow_symbols: std::collections::BTreeMap::new(),
    };

    let audit_args = AuditArgs {
        paths,
        opts,
        format,
        out,
        top_n,
        top_explicit,
        recursive,
        excludes,
        fail_fast,
        quiet,
        summary,
        baseline,
    };

    if cmd == "check" {
        Ok(Command::Check(audit_args))
    } else {
        Ok(Command::Scan(audit_args))
    }
}

fn parse_matrix(rest: &[String]) -> Result<Command, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut config_path: Option<PathBuf> = None;
    let mut raw_profiles: Vec<String> = Vec::new();
    let mut format = ReportFormat::Text;
    let mut theme = HtmlTheme::Auto;
    let mut out: Option<PathBuf> = None;
    let mut cli_section: Option<String> = None;
    let mut cli_arch_filter: Option<TargetArch> = None;
    let mut cli_allow_symbols: Vec<SymbolAllowRule> = Vec::new();
    let mut cli_ignore_ifunc = false;
    let mut cli_excludes: Vec<String> = Vec::new();
    let mut cli_include_members: Vec<String> = Vec::new();
    let mut cli_exclude_members: Vec<String> = Vec::new();
    let mut recursive = false;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            paths.push(PathBuf::from(raw_arg));
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Matrix));
            }
            "-c" | "--config" => {
                config_path = Some(PathBuf::from(take_value(rest, &mut i, "--config", inline)?));
            }
            "-p" | "--profiles" => {
                raw_profiles.push(take_value(rest, &mut i, "--profiles", inline)?);
            }
            "--arch" => {
                let v = take_value(rest, &mut i, "--arch", inline)?;
                cli_arch_filter = Some(TargetArch::from_str(&v)?);
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--exclude" => {
                let v = take_value(rest, &mut i, "--exclude", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --exclude: pattern cannot be empty".to_string());
                }
                cli_excludes.push(v);
            }
            "--member" => {
                let v = take_value(rest, &mut i, "--member", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --member: pattern cannot be empty".to_string());
                }
                cli_include_members.push(v);
            }
            "--exclude-member" => {
                let v = take_value(rest, &mut i, "--exclude-member", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --exclude-member: pattern cannot be empty".to_string());
                }
                cli_exclude_members.push(v);
            }
            "-s" | "--section" => {
                cli_section = Some(take_value(rest, &mut i, "--section", inline)?);
            }
            "--allow-symbol" => {
                let v = take_value(rest, &mut i, "--allow-symbol", inline)?;
                cli_allow_symbols.push(SymbolAllowRule::parse(&v)?);
            }
            "--ignore-ifunc" => {
                reject_inline_value(flag, inline)?;
                cli_ignore_ifunc = true;
            }
            "-f" | "--format" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = match parse_format(&v)? {
                    ReportFormat::Text => ReportFormat::Text,
                    ReportFormat::Json => ReportFormat::Json,
                    ReportFormat::Markdown => ReportFormat::Markdown,
                    ReportFormat::Html => ReportFormat::Html,
                    ReportFormat::Csv => ReportFormat::Csv,
                    _ => {
                        return Err(format!(
                            "unsupported matrix --format '{v}' (expected text, json, markdown, html, or csv)"
                        ));
                    }
                };
            }
            "--theme" => {
                let v = take_value(rest, &mut i, "--theme", inline)?;
                theme = HtmlTheme::from_str(&v)?;
            }
            "-o" | "--out" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    if paths.is_empty() {
        return Err("missing <path> argument for 'matrix'".to_string());
    }

    let cfg = match config_path {
        Some(ref path) => PolicyConfig::load(path)?,
        None => PolicyConfig::default(),
    };

    let profiles = if raw_profiles.is_empty() {
        None
    } else {
        Some(resolve_matrix_profiles(&raw_profiles, &cfg)?)
    };

    let section_filter = cli_section.or(cfg.section);
    let ignore_ifunc = cli_ignore_ifunc || cfg.ignore_ifunc.unwrap_or(false);
    let mut allow_symbols = cfg.allow_symbols;
    allow_symbols.extend(cli_allow_symbols);
    let mut excludes = cfg.exclude;
    excludes.extend(cli_excludes);
    let custom_profiles: Vec<CustomProfile> = cfg.profiles.into_values().collect();

    let opts = AuditOptions {
        section_filter,
        allow_symbols,
        ignore_ifunc,
        arch_filter: cli_arch_filter,
        include_members: cli_include_members,
        exclude_members: cli_exclude_members,
        ..AuditOptions::default()
    };

    Ok(Command::Matrix {
        paths,
        opts,
        profiles,
        custom_profiles,
        format,
        theme,
        out,
        recursive,
        excludes,
    })
}

fn parse_diff(rest: &[String]) -> Result<Command, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut format = ReportFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut section_filter: Option<String> = None;
    let mut fail_on_regression = false;
    let mut ignore_features: BTreeSet<IsaFeature> = BTreeSet::new();
    let mut by_symbol = false;
    let mut recursive = false;
    let mut excludes: Vec<String> = Vec::new();
    let mut arch_filter: Option<TargetArch> = None;
    let mut quiet = false;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            if paths.len() >= 2 {
                return Err(format!("unexpected positional argument '{raw_arg}'"));
            }
            paths.push(PathBuf::from(raw_arg));
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Diff));
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--arch" => {
                let v = take_value(rest, &mut i, "--arch", inline)?;
                arch_filter = Some(TargetArch::from_str(&v)?);
            }
            "--exclude" => {
                let v = take_value(rest, &mut i, "--exclude", inline)?;
                if v.trim().is_empty() {
                    return Err("invalid --exclude: pattern cannot be empty".to_string());
                }
                excludes.push(v);
            }
            "--ignore" => {
                let v = take_value(rest, &mut i, "--ignore", inline)?;
                let parsed = parse_feature_list(&v)?;
                if parsed.is_empty() {
                    return Err("invalid --ignore: empty feature list".to_string());
                }
                ignore_features.extend(parsed);
            }
            "--by-symbol" => {
                reject_inline_value(flag, inline)?;
                by_symbol = true;
            }
            "-q" | "--quiet" => {
                reject_inline_value(flag, inline)?;
                quiet = true;
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = parse_format(&v)?;
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            "--section" | "-s" => {
                section_filter = Some(take_value(rest, &mut i, "--section", inline)?);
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

    if let Some(req_arch) = arch_filter {
        for &feat in &ignore_features {
            if feat.arch() != req_arch {
                return Err(format!(
                    "architecture mismatch in --ignore: feature '{}' belongs to {}, but --arch targets {req_arch}",
                    feat.id(),
                    feat.arch()
                ));
            }
        }
    }

    let mut iter = paths.into_iter();
    let before = iter.next().unwrap();
    let after = iter.next().unwrap();
    Ok(Command::Diff {
        before,
        after,
        section_filter,
        format,
        out,
        fail_on_regression,
        ignore_features,
        by_symbol,
        recursive,
        excludes,
        arch_filter,
        quiet,
    })
}

fn parse_baseline_diff(rest: &[String]) -> Result<Command, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut match_by = MatchBy::Path;
    let mut strict_extensions = false;
    let mut fail_on_regression = false;
    let mut arch_filter: Option<TargetArch> = None;
    let mut format = ReportFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut quiet = false;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || raw_arg == "-" || !raw_arg.starts_with('-') {
            paths.push(PathBuf::from(raw_arg));
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::BaselineDiff));
            }
            "--match-by" => {
                let v = take_value(rest, &mut i, "--match-by", inline)?;
                match_by = MatchBy::from_str(&v)?;
            }
            "--strict-extensions" => {
                reject_inline_value(flag, inline)?;
                strict_extensions = true;
            }
            "--fail-on-regression" => {
                reject_inline_value(flag, inline)?;
                fail_on_regression = true;
            }
            "--arch" => {
                let v = take_value(rest, &mut i, "--arch", inline)?;
                arch_filter = Some(TargetArch::from_str(&v)?);
            }
            "-q" | "--quiet" => {
                reject_inline_value(flag, inline)?;
                quiet = true;
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = match parse_format(&v)? {
                    ReportFormat::Text => ReportFormat::Text,
                    ReportFormat::Json => ReportFormat::Json,
                    ReportFormat::Markdown => ReportFormat::Markdown,
                    ReportFormat::Csv => ReportFormat::Csv,
                    _ => {
                        return Err(format!(
                            "unsupported baseline-diff --format '{v}' (expected text, json, markdown, or csv)"
                        ));
                    }
                };
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    if paths.len() != 2 {
        return Err("baseline-diff requires two arguments: <old.json> <new.json>".to_string());
    }
    let mut iter = paths.into_iter();
    let old = iter.next().unwrap();
    let new = iter.next().unwrap();
    if old == Path::new("-") && new == Path::new("-") {
        return Err("cannot read both OLD and NEW baseline reports from stdin ('-')".to_string());
    }

    Ok(Command::BaselineDiff {
        old,
        new,
        match_by,
        strict_extensions,
        fail_on_regression,
        arch_filter,
        format,
        out,
        quiet,
    })
}

fn parse_bench(rest: &[String]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    let mut iterations: usize = 50;
    let mut section_filter: Option<String> = None;
    let mut arch_target: Option<BenchArchTarget> = None;
    let mut format = ReportFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            if path.is_some() {
                return Err(format!("unexpected positional argument '{raw_arg}'"));
            }
            path = Some(PathBuf::from(raw_arg));
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Bench));
            }
            "--iterations" | "-n" => {
                let v = take_value(rest, &mut i, "--iterations", inline)?;
                iterations = v
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("invalid --iterations '{v}'"))?;
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = match parse_format(&v)? {
                    ReportFormat::Text => ReportFormat::Text,
                    ReportFormat::Json => ReportFormat::Json,
                    ReportFormat::Markdown => ReportFormat::Markdown,
                    ReportFormat::Csv => ReportFormat::Csv,
                    _ => {
                        return Err(
                            "bench supports --format text, json, markdown, or csv".to_string()
                        )
                    }
                };
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            "--section" | "-s" => {
                section_filter = Some(take_value(rest, &mut i, "--section", inline)?);
            }
            "--arch" => {
                let v = take_value(rest, &mut i, "--arch", inline)?;
                arch_target = Some(BenchArchTarget::from_str(&v)?);
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    if path.is_none() && arch_target.is_none() {
        return Err(
            "missing <binary> or --arch <x86-64|aarch64|riscv64|all> for 'bench'".to_string(),
        );
    }
    if path.is_some() && arch_target == Some(BenchArchTarget::All) {
        return Err(
            "cannot combine --arch all with a binary path; omit <binary> to benchmark all architectures"
                .to_string(),
        );
    }

    Ok(Command::Bench {
        path,
        iterations,
        section_filter,
        arch_target,
        format,
        out,
    })
}

fn parse_host(rest: &[String]) -> Result<Command, String> {
    let mut format = HostFormat::Text;
    let mut profile_name: Option<String> = None;
    let mut out: Option<PathBuf> = None;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !raw_arg.starts_with('-') {
            return Err(format!("unexpected positional argument '{raw_arg}'"));
        }
        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Host));
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = match v.trim().to_ascii_lowercase().as_str() {
                    "text" | "txt" => HostFormat::Text,
                    "json" => HostFormat::Json,
                    "markdown" | "md" => HostFormat::Markdown,
                    "toml" => HostFormat::Toml,
                    _ => {
                        return Err(
                            "host supports --format text, json, markdown, or toml".to_string()
                        );
                    }
                };
            }
            "--profile-name" => {
                let v = take_value(rest, &mut i, "--profile-name", inline)?;
                profile_name = Some(v);
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    if profile_name.is_some() && format != HostFormat::Toml {
        return Err("--profile-name requires --format toml".to_string());
    }

    Ok(Command::Host {
        format,
        profile_name,
        out,
    })
}

fn parse_profiles(rest: &[String]) -> Result<Command, String> {
    let mut config: Option<PathBuf> = None;
    let mut format = ReportFormat::Text;
    let mut out: Option<PathBuf> = None;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !raw_arg.starts_with('-') {
            return Err(format!("unexpected positional argument '{raw_arg}'"));
        }
        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Profiles));
            }
            "-c" | "--config" => {
                config = Some(PathBuf::from(take_value(rest, &mut i, "--config", inline)?));
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = match parse_format(&v)? {
                    ReportFormat::Text => ReportFormat::Text,
                    ReportFormat::Json => ReportFormat::Json,
                    ReportFormat::Markdown => ReportFormat::Markdown,
                    ReportFormat::Csv => ReportFormat::Csv,
                    _ => {
                        return Err(
                            "profiles supports --format text, json, markdown, or csv".to_string()
                        );
                    }
                };
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    Ok(Command::Profiles {
        config,
        format,
        out,
    })
}

fn parse_explain(rest: &[String]) -> Result<Command, String> {
    let mut config: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut list = false;
    let mut format = ReportFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            if target.is_some() {
                return Err(format!("unexpected positional argument '{raw_arg}'"));
            }
            target = Some(raw_arg.to_string());
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Explain));
            }
            "-c" | "--config" => {
                config = Some(PathBuf::from(take_value(rest, &mut i, "--config", inline)?));
            }
            "-l" | "--list" => {
                reject_inline_value(flag, inline)?;
                list = true;
            }
            "--format" | "-f" => {
                let v = take_value(rest, &mut i, "--format", inline)?;
                format = match parse_format(&v)? {
                    ReportFormat::Text => ReportFormat::Text,
                    ReportFormat::Json => ReportFormat::Json,
                    ReportFormat::Markdown => ReportFormat::Markdown,
                    ReportFormat::Csv => ReportFormat::Csv,
                    _ => {
                        return Err(
                            "explain supports --format text, json, markdown, or csv".to_string()
                        );
                    }
                };
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    if list && target.is_some() {
        return Err("cannot combine --list with a positional argument in 'explain'".to_string());
    }
    if !list && target.is_none() {
        return Err(
            "missing <feature|profile> argument for 'explain' (or pass --list)".to_string(),
        );
    }

    Ok(Command::Explain {
        config,
        target,
        list,
        format,
        out,
    })
}

fn parse_init(rest: &[String]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    let mut force = false;
    let mut stdout = false;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            if path.is_some() {
                return Err(format!("unexpected positional argument '{raw_arg}'"));
            }
            path = Some(PathBuf::from(raw_arg));
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Init));
            }
            "-f" | "--force" => {
                reject_inline_value(flag, inline)?;
                force = true;
            }
            "--stdout" => {
                reject_inline_value(flag, inline)?;
                stdout = true;
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    if stdout && path.is_some() {
        return Err("cannot combine --stdout with a file path in 'init'".to_string());
    }

    Ok(Command::Init {
        path: path.unwrap_or_else(|| PathBuf::from("isa-audit.toml")),
        force,
        stdout,
    })
}

fn parse_completions(rest: &[String]) -> Result<Command, String> {
    let mut shell: Option<Shell> = None;
    let mut out: Option<PathBuf> = None;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !end_of_opts && raw_arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts || !raw_arg.starts_with('-') {
            if shell.is_some() {
                return Err(format!("unexpected positional argument '{raw_arg}'"));
            }
            shell = Some(Shell::parse(raw_arg)?);
            i += 1;
            continue;
        }

        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Completions));
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    let shell = shell.ok_or_else(|| {
        "missing <shell> argument for 'completions' (expected bash, zsh, or fish)".to_string()
    })?;
    Ok(Command::Completions { shell, out })
}

fn parse_man(rest: &[String]) -> Result<Command, String> {
    let mut out: Option<PathBuf> = None;

    let mut i = 0;
    while i < rest.len() {
        let raw_arg = rest[i].as_str();
        if !raw_arg.starts_with('-') {
            return Err(format!("unexpected positional argument '{raw_arg}'"));
        }
        let (flag, inline) = split_flag(raw_arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Man));
            }
            "--out" | "-o" => {
                out = Some(PathBuf::from(take_value(rest, &mut i, "--out", inline)?));
            }
            _ => {
                return Err(format!("unknown flag '{raw_arg}'"));
            }
        }
        i += 1;
    }

    Ok(Command::Man { out })
}

fn render_single_audit(format: ReportFormat, report: &AuditReport, top_n: usize) -> String {
    match format {
        ReportFormat::Text => render_text(report, top_n),
        ReportFormat::Json => render_json(report),
        ReportFormat::Sarif => render_sarif(report),
        ReportFormat::Markdown => render_markdown(report, top_n),
        ReportFormat::Github => render_github(report),
        ReportFormat::Html => render_html(report, top_n),
        ReportFormat::Junit => render_junit(report),
        ReportFormat::Csv => render_csv(report),
    }
}

fn render_batch_audit(
    format: ReportFormat,
    reports: &[AuditReport],
    skipped_non_elf: usize,
    top_n: usize,
    top_symbols: Option<usize>,
) -> String {
    match format {
        ReportFormat::Text => {
            render_batch_text_with_top_symbols(reports, skipped_non_elf, top_n, top_symbols)
        }
        ReportFormat::Json => render_batch_json(reports, skipped_non_elf),
        ReportFormat::Sarif => render_batch_sarif(reports),
        ReportFormat::Markdown => {
            render_batch_markdown_with_top_symbols(reports, skipped_non_elf, top_n, top_symbols)
        }
        ReportFormat::Github => render_batch_github(reports),
        ReportFormat::Html => {
            render_batch_html_with_top_symbols(reports, skipped_non_elf, top_n, top_symbols)
        }
        ReportFormat::Junit => render_batch_junit(reports),
        ReportFormat::Csv => render_batch_csv(reports),
    }
}

fn render_single_diff(format: ReportFormat, diff: &DiffReport) -> String {
    match format {
        ReportFormat::Text => render_diff_text(diff),
        ReportFormat::Json => render_diff_json(diff),
        ReportFormat::Sarif => render_diff_sarif(diff),
        ReportFormat::Markdown => render_diff_markdown(diff),
        ReportFormat::Github => render_diff_github(diff),
        ReportFormat::Html => render_diff_html(diff),
        ReportFormat::Junit => render_diff_junit(diff),
        ReportFormat::Csv => render_diff_csv(diff),
    }
}

fn render_multi_diff(format: ReportFormat, diff: &DirDiffReport) -> String {
    match format {
        ReportFormat::Text => render_dir_diff_text(diff),
        ReportFormat::Json => render_dir_diff_json(diff),
        ReportFormat::Sarif => render_dir_diff_sarif(diff),
        ReportFormat::Markdown => render_dir_diff_markdown(diff),
        ReportFormat::Github => render_dir_diff_github(diff),
        ReportFormat::Html => render_dir_diff_html(diff),
        ReportFormat::Junit => render_dir_diff_junit(diff),
        ReportFormat::Csv => render_dir_diff_csv(diff),
    }
}

enum DiffFileInput {
    Live(Vec<AuditReport>),
    SnapshotSingle(Box<AuditReport>),
    SnapshotBatch(Vec<AuditReport>),
}

impl DiffFileInput {
    fn load(path: &Path, opts: &AuditOptions) -> Result<Self, String> {
        if is_json_snapshot_path(path) {
            let snap = load_json_snapshot(path)?;
            let is_batch = snap.is_batch();
            let reports = snap.into_reports(opts.arch_filter)?;
            if is_batch {
                Ok(DiffFileInput::SnapshotBatch(reports))
            } else {
                Ok(DiffFileInput::SnapshotSingle(Box::new(
                    reports.into_iter().next().unwrap(),
                )))
            }
        } else {
            let reports = audit_path_multi(path, opts)?;
            Ok(DiffFileInput::Live(reports))
        }
    }

    fn as_slice(&self) -> &[AuditReport] {
        match self {
            DiffFileInput::Live(v) | DiffFileInput::SnapshotBatch(v) => v.as_slice(),
            DiffFileInput::SnapshotSingle(r) => std::slice::from_ref(r.as_ref()),
        }
    }
}

fn render_fleet_summary(
    format: ReportFormat,
    reports: &[AuditReport],
    is_check: bool,
    skipped_non_elf: usize,
    top_n: usize,
    top_explicit: bool,
) -> String {
    let summary = FleetSummary::from_reports(reports, is_check, skipped_non_elf);
    let explicit_limit = if top_explicit { Some(top_n) } else { None };
    match format {
        ReportFormat::Text => render_summary_text(&summary, top_n),
        ReportFormat::Json => render_summary_json(&summary, explicit_limit),
        ReportFormat::Markdown => render_summary_markdown(&summary, top_n),
        ReportFormat::Csv => render_summary_csv(&summary, explicit_limit),
        _ => unreachable!(),
    }
}

fn exec_audit(is_check: bool, args: &AuditArgs) -> Result<ExitCode, String> {
    let out = args.out.as_deref();
    let baseline_index = match (is_check, args.baseline.as_deref()) {
        (true, Some(path)) => Some(BaselineIndex::load(path)?),
        _ => None,
    };
    let any_input_is_dir = args
        .paths
        .iter()
        .any(|p| fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false));
    let is_batch = args.paths.len() > 1 || args.recursive || any_input_is_dir;

    let single_top_n = if !args.top_explicit {
        args.opts
            .top_symbols
            .map_or(args.top_n, |n| n.max(args.top_n))
    } else {
        args.top_n
    };
    let batch_top_symbols = args.opts.top_symbols.map(|n| {
        if args.top_explicit {
            n.min(args.top_n)
        } else {
            n
        }
    });

    if !is_batch {
        let eff_opts = match &baseline_index {
            Some(idx) => idx.apply_to_options(&args.paths[0], true, &args.opts),
            None => args.opts.clone(),
        };
        let reports = audit_path_multi(&args.paths[0], &eff_opts)?;
        if args.summary {
            let exit_fail = is_check && reports.iter().any(|r| !r.passed());
            if out.is_some() || !args.quiet || exit_fail {
                let rendered = render_fleet_summary(
                    args.format,
                    &reports,
                    is_check,
                    0,
                    args.top_n,
                    args.top_explicit,
                );
                write_output(out, &rendered)?;
            }
            return Ok(if exit_fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            });
        }
        if reports.len() == 1 {
            let report = &reports[0];
            let exit_fail = is_check && !report.passed();

            if out.is_some() || !args.quiet || exit_fail {
                let rendered = render_single_audit(args.format, report, single_top_n);
                write_output(out, &rendered)?;
            }

            return Ok(if exit_fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            });
        }

        let exit_fail = is_check && reports.iter().any(|r| !r.passed());
        if out.is_some() || !args.quiet || exit_fail {
            let rendered =
                render_batch_audit(args.format, &reports, 0, args.top_n, batch_top_symbols);
            write_output(out, &rendered)?;
        }

        return Ok(if exit_fail {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }

    let discovered = discover_targets(
        &args.paths,
        &DiscoverOptions {
            recursive: args.recursive,
            excludes: args.excludes.clone(),
        },
    )?;
    if discovered.files.is_empty() {
        if discovered.excluded > 0 {
            return Err(format!(
                "no auditable ELF64/Mach-O/PE32+ binaries or .a archives found (skipped {} non-matching file(s), excluded {} by pattern)",
                discovered.skipped_non_elf, discovered.excluded
            ));
        }
        return Err(format!(
            "no auditable ELF64/Mach-O/PE32+ binaries or .a archives found (skipped {} non-matching file(s))",
            discovered.skipped_non_elf
        ));
    }

    let mut reports = Vec::with_capacity(discovered.files.len());
    'batch: for file in &discovered.files {
        let eff_opts = match &baseline_index {
            Some(idx) => idx.apply_to_options(file, false, &args.opts),
            None => args.opts.clone(),
        };
        let file_reports = audit_path_multi(file, &eff_opts)?;
        for report in file_reports {
            let failed = is_check && !report.passed();
            reports.push(report);
            if failed && args.fail_fast {
                break 'batch;
            }
        }
    }

    let exit_fail = is_check && reports.iter().any(|r| !r.passed());
    if out.is_some() || !args.quiet || exit_fail {
        let rendered = if args.summary {
            render_fleet_summary(
                args.format,
                &reports,
                is_check,
                discovered.skipped_non_elf,
                args.top_n,
                args.top_explicit,
            )
        } else {
            render_batch_audit(
                args.format,
                &reports,
                discovered.skipped_non_elf,
                args.top_n,
                batch_top_symbols,
            )
        };
        write_output(out, &rendered)?;
    }

    Ok(if exit_fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn exec(cmd: Command) -> Result<ExitCode, String> {
    match cmd {
        Command::Help(topic) => {
            print!("{}", help_text(topic));
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            println!("isa-audit {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan(args) => exec_audit(false, &args),
        Command::Check(args) => exec_audit(true, &args),
        Command::Matrix {
            paths,
            opts,
            profiles,
            custom_profiles,
            format,
            theme,
            out,
            recursive,
            excludes,
        } => {
            let discovered = discover_targets(
                &paths,
                &DiscoverOptions {
                    recursive,
                    excludes,
                },
            )?;
            if discovered.files.is_empty() {
                if discovered.excluded > 0 {
                    return Err(format!(
                        "no auditable ELF64/Mach-O/PE32+/COFF binaries or .a/.lib archives found (skipped {} non-matching file(s), excluded {} by pattern)",
                        discovered.skipped_non_elf, discovered.excluded
                    ));
                }
                return Err(format!(
                    "no auditable ELF64/Mach-O/PE32+/COFF binaries or .a/.lib archives found (skipped {} non-matching file(s))",
                    discovered.skipped_non_elf
                ));
            }
            let mut scan_targets = Vec::with_capacity(discovered.files.len());
            for file in &discovered.files {
                let mut per_file = audit_path_matrix_multi(file, &opts)?;
                scan_targets.append(&mut per_file);
            }
            let report = evaluate_matrix(
                &scan_targets,
                profiles.as_deref(),
                &custom_profiles,
                discovered.skipped_non_elf,
            )?;
            let rendered = match format {
                ReportFormat::Text => render_matrix_text(&report),
                ReportFormat::Json => render_matrix_json(&report),
                ReportFormat::Markdown => render_matrix_markdown(&report),
                ReportFormat::Html => render_matrix_html(&report, theme),
                ReportFormat::Csv => render_matrix_csv(&report),
                _ => unreachable!(),
            };
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Diff {
            before,
            after,
            section_filter,
            format,
            out,
            fail_on_regression,
            ignore_features,
            by_symbol,
            recursive,
            excludes,
            arch_filter,
            quiet,
        } => {
            let before_meta = fs::metadata(&before)
                .map_err(|e| format!("failed to access '{}': {e}", before.display()))?;
            let after_meta = fs::metadata(&after)
                .map_err(|e| format!("failed to access '{}': {e}", after.display()))?;

            let diff_opts = DiffOptions {
                ignore_features,
                by_symbol,
                arch_filter,
            };

            let before_is_dir = before_meta.is_dir();
            let after_is_dir = after_meta.is_dir();

            if before_is_dir && after_is_dir {
                let dir_diff = diff_directories(
                    &before,
                    &after,
                    &DiscoverOptions {
                        recursive,
                        excludes,
                    },
                    section_filter,
                    &diff_opts,
                )?;
                let exit_fail = fail_on_regression && dir_diff.has_regression();
                if out.is_some() || !quiet || exit_fail {
                    let rendered = render_multi_diff(format, &dir_diff);
                    write_output(out.as_deref(), &rendered)?;
                }
                return Ok(if exit_fail {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                });
            }

            if before_is_dir != after_is_dir {
                let (file_path, dir_path, snapshot_is_before) = if before_is_dir {
                    (&after, &before, false)
                } else {
                    (&before, &after, true)
                };
                if !is_json_snapshot_path(file_path) {
                    return Err(format!(
                        "cannot diff file against directory: '{}' vs '{}'",
                        before.display(),
                        after.display()
                    ));
                }
                let snap = load_json_snapshot(file_path)?;
                let snap_reports = match snap {
                    JsonSnapshot::Batch { .. } => snap.into_reports(arch_filter)?,
                    JsonSnapshot::Single(_) => {
                        return Err(format!(
                            "cannot diff single-binary JSON snapshot against directory: '{}' vs '{}' (scan the directory to save a batch JSON baseline)",
                            before.display(),
                            after.display()
                        ));
                    }
                };
                let dir_diff = diff_snapshot_and_directory(
                    &file_path.to_string_lossy(),
                    &snap_reports,
                    dir_path,
                    snapshot_is_before,
                    &DiscoverOptions {
                        recursive,
                        excludes,
                    },
                    section_filter,
                    &diff_opts,
                )?;
                let exit_fail = fail_on_regression && dir_diff.has_regression();
                if out.is_some() || !quiet || exit_fail {
                    let rendered = render_multi_diff(format, &dir_diff);
                    write_output(out.as_deref(), &rendered)?;
                }
                return Ok(if exit_fail {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                });
            }

            if recursive {
                return Err(
                    "--recursive requires at least one directory path for 'diff'".to_string(),
                );
            }

            let opts = AuditOptions {
                section_filter,
                by_symbol,
                arch_filter,
                ..AuditOptions::default()
            };
            let before_in = DiffFileInput::load(&before, &opts)?;
            let after_in = DiffFileInput::load(&after, &opts)?;
            let before_reps = before_in.as_slice();
            let after_reps = after_in.as_slice();

            let before_is_multi_batch = matches!(before_in, DiffFileInput::SnapshotBatch(_))
                && !is_single_binary_fat_slices(before_reps);
            let after_is_multi_batch = matches!(after_in, DiffFileInput::SnapshotBatch(_))
                && !is_single_binary_fat_slices(after_reps);

            if before_reps.len() == 1
                && after_reps.len() == 1
                && !(before_is_multi_batch && after_is_multi_batch)
            {
                let before_rep = &before_reps[0];
                let after_rep = &after_reps[0];
                validate_diff_arches(before_rep, after_rep, &diff_opts.ignore_features)?;
                let diff = diff_reports_with_options(before_rep, after_rep, &diff_opts);

                let exit_fail = fail_on_regression && diff.has_regression();
                if out.is_some() || !quiet || exit_fail {
                    let rendered = render_single_diff(format, &diff);
                    write_output(out.as_deref(), &rendered)?;
                }

                return Ok(if exit_fail {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                });
            }

            let multi_diff = if before_is_multi_batch || after_is_multi_batch {
                diff_batch_reports(
                    &before.to_string_lossy(),
                    &after.to_string_lossy(),
                    before_reps,
                    after_reps,
                    &diff_opts,
                )?
            } else {
                diff_report_slices(
                    &before.to_string_lossy(),
                    &after.to_string_lossy(),
                    before_reps,
                    after_reps,
                    &diff_opts,
                )?
            };

            let exit_fail = fail_on_regression && multi_diff.has_regression();
            if out.is_some() || !quiet || exit_fail {
                let rendered = render_multi_diff(format, &multi_diff);
                write_output(out.as_deref(), &rendered)?;
            }

            Ok(if exit_fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::BaselineDiff {
            old,
            new,
            match_by,
            strict_extensions,
            fail_on_regression,
            arch_filter,
            format,
            out,
            quiet,
        } => {
            let load_side = |p: &Path| -> Result<(String, Vec<AuditReport>), String> {
                if p == Path::new("-") {
                    let mut raw = Vec::new();
                    std::io::stdin()
                        .read_to_end(&mut raw)
                        .map_err(|e| format!("failed to read JSON snapshot from stdin: {e}"))?;
                    let text = std::str::from_utf8(&raw)
                        .map_err(|e| format!("stdin JSON snapshot is not valid UTF-8: {e}"))?;
                    let snap = parse_json_snapshot(text)
                        .map_err(|e| format!("invalid JSON snapshot from stdin: {e}"))?;
                    let reports = snap.into_reports(arch_filter)?;
                    Ok(("<stdin>".to_string(), reports))
                } else {
                    let snap = load_json_snapshot(p)?;
                    let reports = snap.into_reports(arch_filter)?;
                    Ok((p.to_string_lossy().into_owned(), reports))
                }
            };

            let (old_label, old_reports) = load_side(&old)?;
            let (new_label, new_reports) = load_side(&new)?;
            let diff = compare_baseline_reports(
                old_label,
                new_label,
                &old_reports,
                &new_reports,
                BaselineDiffOptions {
                    match_by,
                    strict_extensions,
                },
            )?;
            let exit_fail = fail_on_regression && diff.has_regression();
            if out.is_some() || !quiet || exit_fail {
                let rendered = match format {
                    ReportFormat::Text => render_baseline_diff_text(&diff),
                    ReportFormat::Json => render_baseline_diff_json(&diff),
                    ReportFormat::Markdown => render_baseline_diff_markdown(&diff),
                    ReportFormat::Csv => render_baseline_diff_csv(&diff),
                    _ => unreachable!(),
                };
                write_output(out.as_deref(), &rendered)?;
            }
            Ok(if exit_fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Bench {
            path,
            iterations,
            section_filter,
            arch_target,
            format,
            out,
        } => {
            let Some(path) = path else {
                let target = arch_target.expect("validated by parse_bench");
                let rendered = match target {
                    BenchArchTarget::Single(arch) => {
                        let bench = run_synthetic_bench_single(arch, iterations, section_filter)?;
                        match format {
                            ReportFormat::Text => render_bench_text(&bench),
                            ReportFormat::Json => render_bench_json(&bench),
                            ReportFormat::Markdown => render_bench_markdown(&bench),
                            ReportFormat::Csv => render_bench_csv(&bench),
                            _ => unreachable!(),
                        }
                    }
                    BenchArchTarget::All => {
                        let results = run_synthetic_bench_all(iterations, section_filter)?;
                        match format {
                            ReportFormat::Text => render_bench_suite_text(&results),
                            ReportFormat::Json => render_bench_suite_json(&results),
                            ReportFormat::Markdown => render_bench_suite_markdown(&results),
                            ReportFormat::Csv => render_bench_suite_csv(&results),
                            _ => unreachable!(),
                        }
                    }
                };
                write_output(out.as_deref(), &rendered)?;
                return Ok(ExitCode::SUCCESS);
            };

            let arch_filter = match arch_target {
                Some(BenchArchTarget::Single(arch)) => Some(arch),
                _ => None,
            };
            let binary_path = path.to_string_lossy().into_owned();
            let raw =
                fs::read(&path).map_err(|e| format!("failed to read '{binary_path}': {e}"))?;

            let opts = AuditOptions {
                section_filter: section_filter.clone(),
                arch_filter,
                ..AuditOptions::default()
            };
            let owned_thin =
                if is_thin_archive(&raw) {
                    let base_dir = path
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    Some(OwnedArchive::from_thin_bytes(&raw, base_dir).map_err(|e| {
                        format!("failed to parse thin archive '{binary_path}': {e}")
                    })?)
                } else {
                    None
                };
            let run_pass = || -> Result<(usize, u64, Option<String>), String> {
                if let Some(ref owned) = owned_thin {
                    let borrowed = owned.as_archive();
                    let r = audit_archive(&binary_path, &borrowed, &opts)?;
                    Ok((
                        r.total_bytes_scanned,
                        r.total_instructions,
                        Some(r.arch.as_str().to_string()),
                    ))
                } else {
                    let reports = audit_input_multi(&binary_path, &raw, &opts)?;
                    let bytes: usize = reports.iter().map(|r| r.total_bytes_scanned).sum();
                    let insns: u64 = reports.iter().map(|r| r.total_instructions).sum();
                    let mut arch: Option<TargetArch> = None;
                    let mut mixed = false;
                    for r in &reports {
                        if let Some(prev) = arch {
                            if prev != r.arch {
                                mixed = true;
                            }
                        } else {
                            arch = Some(r.arch);
                        }
                    }
                    let arch_label = if mixed {
                        Some("mixed".to_string())
                    } else {
                        arch.map(|a| a.as_str().to_string())
                    };
                    Ok((bytes, insns, arch_label))
                }
            };

            // Warmup pass
            let (warmup_bytes, warmup_insns, detected_arch) = run_pass()?;

            let start = Instant::now();
            let mut total_insns = 0u64;
            let mut total_bytes = 0usize;
            for _ in 0..iterations {
                let (b, n, _) = run_pass()?;
                total_bytes += b;
                total_insns += n;
            }
            let elapsed_secs = start.elapsed().as_secs_f64().max(1e-9);
            let mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs;
            let m_insns_per_sec = (total_insns as f64 / 1_000_000.0) / elapsed_secs;
            let ns_per_insn = compute_ns_per_insn(total_insns, elapsed_secs);

            let bench = BenchReport {
                path: binary_path,
                arch: detected_arch,
                section_filter,
                executable_bytes: warmup_bytes,
                instructions_per_pass: warmup_insns,
                iterations,
                elapsed_secs,
                mib_per_sec,
                m_insns_per_sec,
                ns_per_insn,
            };
            let rendered = match format {
                ReportFormat::Text => render_bench_text(&bench),
                ReportFormat::Json => render_bench_json(&bench),
                ReportFormat::Markdown => render_bench_markdown(&bench),
                ReportFormat::Csv => render_bench_csv(&bench),
                _ => unreachable!(),
            };
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Host {
            format,
            profile_name,
            out,
        } => {
            let host = detect_host()?;
            let rendered = match format {
                HostFormat::Text => render_host_text(&host),
                HostFormat::Json => render_host_json(&host),
                HostFormat::Markdown => render_host_markdown(&host),
                HostFormat::Toml => {
                    let name = profile_name.as_deref().unwrap_or(DEFAULT_HOST_PROFILE_NAME);
                    render_host_toml(&host, name)?
                }
            };
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Profiles {
            config,
            format,
            out,
        } => {
            let custom: Vec<_> = match config {
                Some(ref path) => PolicyConfig::load(path)?.profiles.into_values().collect(),
                None => Vec::new(),
            };
            let rendered = match format {
                ReportFormat::Text => render_profiles_text_with_custom(&custom),
                ReportFormat::Json => render_profiles_json_with_custom(&custom),
                ReportFormat::Markdown => render_profiles_markdown_with_custom(&custom),
                ReportFormat::Csv => render_profiles_csv_with_custom(&custom),
                _ => unreachable!(),
            };
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain {
            config,
            target,
            list,
            format,
            out,
        } => {
            let cfg = match config {
                Some(ref path) => PolicyConfig::load(path)?,
                None => PolicyConfig::default(),
            };
            let rendered = if list {
                let custom: Vec<_> = cfg.profiles.into_values().collect();
                match format {
                    ReportFormat::Text => render_explain_list_text_with_custom(&custom),
                    ReportFormat::Json => render_explain_list_json_with_custom(&custom),
                    ReportFormat::Markdown => render_explain_list_markdown_with_custom(&custom),
                    ReportFormat::Csv => render_explain_list_csv_with_custom(&custom),
                    _ => unreachable!(),
                }
            } else {
                let query = target.as_deref().unwrap_or("");
                if let Some(custom) = cfg.get_custom_profile(query) {
                    match format {
                        ReportFormat::Text => render_explain_custom_profile_text(custom),
                        ReportFormat::Json => render_explain_custom_profile_json(custom),
                        ReportFormat::Markdown => render_explain_custom_profile_markdown(custom),
                        ReportFormat::Csv => render_explain_custom_profile_csv(custom),
                        _ => unreachable!(),
                    }
                } else {
                    let resolved = resolve_explain_target(query)?;
                    match format {
                        ReportFormat::Text => render_explain_text(resolved),
                        ReportFormat::Json => render_explain_json(resolved),
                        ReportFormat::Markdown => render_explain_markdown(resolved),
                        ReportFormat::Csv => render_explain_csv(resolved),
                        _ => unreachable!(),
                    }
                }
            };
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Init {
            path,
            force,
            stdout,
        } => {
            let content = render_starter_config();
            if stdout {
                print!("{content}");
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "failed to create parent directory '{}': {e}",
                            parent.display()
                        )
                    })?;
                }
            }
            if force {
                fs::write(&path, content)
                    .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
            } else {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            format!(
                                "refusing to overwrite existing '{}' (pass --force to overwrite or --stdout to preview)",
                                path.display()
                            )
                        } else {
                            format!("failed to create '{}': {e}", path.display())
                        }
                    })?;
                file.write_all(content.as_bytes())
                    .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
            }
            println!("wrote {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Completions { shell, out } => {
            let rendered = render_completions(shell);
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Man { out } => {
            let rendered = render_manpage();
            write_output(out.as_deref(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = parse_args(&args)?;
    exec(cmd)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_args_handles_help_and_version() {
        assert_eq!(parse_args(&[]).unwrap(), Command::Help(HelpTopic::Root));
        assert_eq!(
            parse_args(&sv(&["--help"])).unwrap(),
            Command::Help(HelpTopic::Root)
        );
        assert_eq!(
            parse_args(&sv(&["-h"])).unwrap(),
            Command::Help(HelpTopic::Root)
        );
        assert_eq!(
            parse_args(&sv(&["help"])).unwrap(),
            Command::Help(HelpTopic::Root)
        );
        assert_eq!(
            parse_args(&sv(&["help", "scan"])).unwrap(),
            Command::Help(HelpTopic::Scan)
        );
        assert_eq!(
            parse_args(&sv(&["help", "check"])).unwrap(),
            Command::Help(HelpTopic::Check)
        );
        assert_eq!(
            parse_args(&sv(&["help", "diff"])).unwrap(),
            Command::Help(HelpTopic::Diff)
        );
        assert_eq!(
            parse_args(&sv(&["help", "bench"])).unwrap(),
            Command::Help(HelpTopic::Bench)
        );
        assert_eq!(
            parse_args(&sv(&["help", "profiles"])).unwrap(),
            Command::Help(HelpTopic::Profiles)
        );
        assert_eq!(
            parse_args(&sv(&["help", "explain"])).unwrap(),
            Command::Help(HelpTopic::Explain)
        );
        assert_eq!(
            parse_args(&sv(&["help", "completions"])).unwrap(),
            Command::Help(HelpTopic::Completions)
        );
        assert_eq!(
            parse_args(&sv(&["help", "man"])).unwrap(),
            Command::Help(HelpTopic::Man)
        );
        assert_eq!(parse_args(&sv(&["--version"])).unwrap(), Command::Version);
        assert_eq!(parse_args(&sv(&["-V"])).unwrap(), Command::Version);
        assert!(parse_args(&sv(&["help", "unknown"])).is_err());
        assert!(parse_args(&sv(&["unknown"])).is_err());
    }

    #[test]
    fn parse_args_handles_scan_flags_recursive_quiet_and_dash_sentinel() {
        let cmd = parse_args(&sv(&[
            "scan",
            "-r",
            "-q",
            "--format=github",
            "--section=.text",
            "--by-symbol",
            "--top=10",
            "--out=report.txt",
            "--",
            "-weird.elf",
            "dir/",
        ]))
        .unwrap();

        assert_eq!(
            cmd,
            Command::Scan(AuditArgs {
                paths: vec![PathBuf::from("-weird.elf"), PathBuf::from("dir/")],
                opts: AuditOptions {
                    section_filter: Some(".text".to_string()),
                    forbidden: BTreeSet::new(),
                    max_findings: 50,
                    by_symbol: true,
                    top_symbols: None,
                    allow_symbols: Vec::new(),
                    ignore_ifunc: false,
                    expected_arch: None,
                    arch_filter: None,
                    show_offsets: false,
                    show_bytes: false,
                    max_samples: 5,
                    include_members: Vec::new(),
                    exclude_members: Vec::new(),
                    target_profile: None,
                    baseline_allow_features: BTreeSet::new(),
                    baseline_allow_symbols: std::collections::BTreeMap::new(),
                },
                format: ReportFormat::Github,
                out: Some(PathBuf::from("report.txt")),
                top_n: 10,
                top_explicit: true,
                recursive: true,
                excludes: Vec::new(),
                fail_fast: false,
                quiet: true,
                summary: false,
                baseline: None,
            })
        );

        assert!(parse_args(&sv(&["scan"])).is_err());
        assert!(parse_args(&sv(&["scan", "--allow=avx", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--fail-fast", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--recursive=true", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--max-samples=0", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--top-symbols=0", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--top-symbols=abc", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--show-offsets=true", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--show-bytes=true", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--member=", "a.a"])).is_err());
        assert!(parse_args(&sv(&["scan", "--member", "   ", "a.a"])).is_err());
        assert!(parse_args(&sv(&["scan", "--exclude-member=", "a.a"])).is_err());
        assert!(parse_args(&sv(&["matrix", "--member", "", "a.a"])).is_err());
        assert!(parse_args(&sv(&["matrix", "--exclude-member", " ", "a.a"])).is_err());
        assert!(parse_args(&sv(&["scan", "--summary=true", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--summary", "--format=sarif", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--summary", "--format=html", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--summary", "--format=junit", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["scan", "--summary", "--format=github", "a.elf"])).is_err());
        assert!(matches!(
            parse_args(&sv(&[
                "scan",
                "--summary",
                "--format=csv",
                "--top=3",
                "a.elf"
            ]))
            .unwrap(),
            Command::Scan(AuditArgs {
                summary: true,
                format: ReportFormat::Csv,
                top_n: 3,
                top_explicit: true,
                ..
            })
        ));
        assert!(matches!(
            parse_args(&sv(&[
                "scan",
                "--format=csv",
                "--member=*.o",
                "--exclude-member=*_avx2.o",
                "lib.a",
            ]))
            .unwrap(),
            Command::Scan(AuditArgs {
                format: ReportFormat::Csv,
                opts: AuditOptions {
                    include_members,
                    exclude_members,
                    ..
                },
                ..
            }) if include_members == vec!["*.o"] && exclude_members == vec!["*_avx2.o"]
        ));
        assert!(matches!(
            parse_args(&sv(&["scan", "--top-symbols=5", "a.elf"])).unwrap(),
            Command::Scan(AuditArgs {
                opts: AuditOptions {
                    by_symbol: true,
                    top_symbols: Some(5),
                    ..
                },
                top_explicit: false,
                ..
            })
        ));
        assert!(matches!(
            parse_args(&sv(&["scan", "--show-bytes", "--max-samples=3", "a.elf"])).unwrap(),
            Command::Scan(AuditArgs {
                opts: AuditOptions {
                    show_offsets: true,
                    show_bytes: true,
                    max_samples: 3,
                    ..
                },
                ..
            })
        ));
    }

    #[test]
    fn parse_args_handles_check_precedence_and_errors() {
        let cmd = parse_args(&sv(&[
            "check",
            "--forbid=fma3",
            "--allow=avx,fma3,aes",
            "--target=x86-64-v2",
            "--allow-symbol=*_avx2=avx,avx2",
            "--ignore-ifunc",
            "--exclude=*.debug",
            "--exclude",
            "tests/*",
            "--fail-fast",
            "--max-findings=15",
            "--format",
            "sarif",
            "app.elf",
        ]))
        .unwrap();

        let mut expected_forbidden = TargetProfile::X86_64V2.forbidden_features();
        expected_forbidden.remove(&IsaFeature::Avx);
        expected_forbidden.remove(&IsaFeature::Aes);
        // --forbid overrides --allow for FMA3 regardless of flag order
        expected_forbidden.insert(IsaFeature::Fma3);

        assert_eq!(
            cmd,
            Command::Check(AuditArgs {
                paths: vec![PathBuf::from("app.elf")],
                opts: AuditOptions {
                    section_filter: None,
                    forbidden: expected_forbidden,
                    max_findings: 15,
                    by_symbol: false,
                    top_symbols: None,
                    allow_symbols: vec![SymbolAllowRule {
                        pattern: "*_avx2".to_string(),
                        features: Some(BTreeSet::from([IsaFeature::Avx, IsaFeature::Avx2])),
                    }],
                    ignore_ifunc: true,
                    expected_arch: Some(TargetArch::X86_64),
                    arch_filter: None,
                    show_offsets: false,
                    show_bytes: false,
                    max_samples: 5,
                    include_members: Vec::new(),
                    exclude_members: Vec::new(),
                    target_profile: Some("x86-64-v2".to_string()),
                    baseline_allow_features: BTreeSet::new(),
                    baseline_allow_symbols: std::collections::BTreeMap::new(),
                },
                format: ReportFormat::Sarif,
                out: None,
                top_n: 25,
                top_explicit: false,
                recursive: false,
                excludes: vec!["*.debug".to_string(), "tests/*".to_string()],
                fail_fast: true,
                quiet: false,
                summary: false,
                baseline: None,
            })
        );

        assert!(parse_args(&sv(&["check", "app.elf"])).is_err());
        assert!(parse_args(&sv(&["check", "--allow=avx", "app.elf"])).is_err());
        assert!(parse_args(&sv(&["check", "--target=invalid", "app.elf"])).is_err());
        assert!(parse_args(&sv(&[
            "check",
            "--target=v2",
            "--allow-symbol=foo=",
            "app.elf"
        ]))
        .is_err());
        assert!(parse_args(&sv(&[
            "check",
            "--target=v2",
            "--ignore-ifunc=true",
            "app.elf"
        ]))
        .is_err());
        assert!(parse_args(&sv(&["check", "--target=v2", "--fail-fast=1", "app.elf"])).is_err());
    }

    #[test]
    fn parse_args_handles_diff_bench_profiles_and_completions() {
        let diff = parse_args(&sv(&[
            "diff",
            "-r",
            "--exclude=*.debug",
            "--ignore=avx2,fma3",
            "--ignore",
            "arm-lse",
            "--by-symbol",
            "-q",
            "--format=github",
            "--section=.text",
            "--fail-on-regression",
            "--out=diff.txt",
            "--",
            "-before.elf",
            "-after.elf",
        ]))
        .unwrap();
        assert_eq!(
            diff,
            Command::Diff {
                before: PathBuf::from("-before.elf"),
                after: PathBuf::from("-after.elf"),
                section_filter: Some(".text".to_string()),
                format: ReportFormat::Github,
                out: Some(PathBuf::from("diff.txt")),
                fail_on_regression: true,
                ignore_features: BTreeSet::from([
                    IsaFeature::Avx2,
                    IsaFeature::Fma3,
                    IsaFeature::ArmLse
                ]),
                by_symbol: true,
                recursive: true,
                excludes: vec!["*.debug".to_string()],
                arch_filter: None,
                quiet: true,
            }
        );
        assert!(parse_args(&sv(&["diff", "only_one.elf"])).is_err());
        assert!(parse_args(&sv(&["diff", "a.elf", "b.elf", "c.elf"])).is_err());
        assert!(parse_args(&sv(&["diff", "--ignore=notreal", "a.elf", "b.elf"])).is_err());
        assert!(parse_args(&sv(&["diff", "--ignore=,", "a.elf", "b.elf"])).is_err());
        assert!(parse_args(&sv(&[
            "diff",
            "--arch=x86-64",
            "--ignore=arm-sve",
            "a",
            "b"
        ]))
        .is_err());
        assert!(parse_args(&sv(&["check", "--target=x86-64-v3", "--arch=arm64", "a"])).is_err());
        assert!(parse_args(&sv(&["check", "--target=rva22u64", "--arch=x86-64", "a"])).is_err());
        assert!(matches!(
            parse_args(&sv(&["check", "--profile=rva23u64", "--arch=rv64", "a"])).unwrap(),
            Command::Check(AuditArgs {
                opts: AuditOptions {
                    expected_arch: Some(TargetArch::RiscV64),
                    arch_filter: Some(TargetArch::RiscV64),
                    ..
                },
                ..
            })
        ));

        let bench = parse_args(&sv(&[
            "bench",
            "--iterations=5",
            "--arch=arm64",
            "--format=json",
            "--section=.text",
            "--out=bench.json",
            "--",
            "-target.elf",
        ]))
        .unwrap();
        assert_eq!(
            bench,
            Command::Bench {
                path: Some(PathBuf::from("-target.elf")),
                iterations: 5,
                section_filter: Some(".text".to_string()),
                arch_target: Some(BenchArchTarget::Single(TargetArch::AArch64)),
                format: ReportFormat::Json,
                out: Some(PathBuf::from("bench.json")),
            }
        );
        assert_eq!(
            parse_args(&sv(&[
                "bench",
                "--arch=all",
                "--iterations=3",
                "--format=json"
            ]))
            .unwrap(),
            Command::Bench {
                path: None,
                iterations: 3,
                section_filter: None,
                arch_target: Some(BenchArchTarget::All),
                format: ReportFormat::Json,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&["bench", "--arch", "riscv64"])).unwrap(),
            Command::Bench {
                path: None,
                iterations: 50,
                section_filter: None,
                arch_target: Some(BenchArchTarget::Single(TargetArch::RiscV64)),
                format: ReportFormat::Text,
                out: None,
            }
        );
        assert!(parse_args(&sv(&["bench", "--arch=all", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["bench", "--iterations=0", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["bench", "--format=sarif", "a.elf"])).is_err());
        assert!(parse_args(&sv(&["bench"])).is_err());

        assert_eq!(
            parse_args(&sv(&[
                "baseline-diff",
                "--match-by=basename",
                "--strict-extensions",
                "--fail-on-regression",
                "--format=md",
                "-q",
                "--out=drift.md",
                "old.json",
                "-",
            ]))
            .unwrap(),
            Command::BaselineDiff {
                old: PathBuf::from("old.json"),
                new: PathBuf::from("-"),
                match_by: MatchBy::Basename,
                strict_extensions: true,
                fail_on_regression: true,
                arch_filter: None,
                format: ReportFormat::Markdown,
                out: Some(PathBuf::from("drift.md")),
                quiet: true,
            }
        );
        assert!(parse_args(&sv(&["baseline-diff", "only_one.json"])).is_err());
        assert!(parse_args(&sv(&["baseline-diff", "-", "-"])).is_err());
        assert!(parse_args(&sv(&["baseline-diff", "--match-by=glob", "a", "b"])).is_err());
        assert!(parse_args(&sv(&["baseline-diff", "--format=sarif", "a", "b"])).is_err());

        let profiles = parse_args(&sv(&["profiles", "--format=md", "--out=p.md"])).unwrap();
        assert_eq!(
            profiles,
            Command::Profiles {
                config: None,
                format: ReportFormat::Markdown,
                out: Some(PathBuf::from("p.md")),
            }
        );
        assert_eq!(
            parse_args(&sv(&["profiles", "-c", "isa-audit.toml", "--format=json"])).unwrap(),
            Command::Profiles {
                config: Some(PathBuf::from("isa-audit.toml")),
                format: ReportFormat::Json,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&["profiles", "--format=csv"])).unwrap(),
            Command::Profiles {
                config: None,
                format: ReportFormat::Csv,
                out: None,
            }
        );
        assert!(parse_args(&sv(&["bench", "--arch=all", "--format=csv"])).is_ok());
        assert!(parse_args(&sv(&["bench", "--arch=x86-64", "--format=markdown"])).is_ok());
        assert!(parse_args(&sv(&["profiles", "--format=github"])).is_err());
        assert!(parse_args(&sv(&["profiles", "extra"])).is_err());

        let comp = parse_args(&sv(&["completions", "zsh", "--out=_isa-audit"])).unwrap();
        assert_eq!(
            comp,
            Command::Completions {
                shell: Shell::Zsh,
                out: Some(PathBuf::from("_isa-audit")),
            }
        );
        assert_eq!(
            parse_args(&sv(&["completions", "powershell"])).unwrap(),
            Command::Completions {
                shell: Shell::PowerShell,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&["completions", "--help"])).unwrap(),
            Command::Help(HelpTopic::Completions)
        );
        assert!(parse_args(&sv(&["completions"])).is_err());
        assert!(parse_args(&sv(&["completions", "tcsh"])).is_err());
        assert!(parse_args(&sv(&["completions", "bash", "extra"])).is_err());

        assert_eq!(
            parse_args(&sv(&["man"])).unwrap(),
            Command::Man { out: None }
        );
        assert_eq!(
            parse_args(&sv(&["man", "--out=isa-audit.1"])).unwrap(),
            Command::Man {
                out: Some(PathBuf::from("isa-audit.1")),
            }
        );
        assert_eq!(
            parse_args(&sv(&["man", "-o", "doc.1"])).unwrap(),
            Command::Man {
                out: Some(PathBuf::from("doc.1")),
            }
        );
        assert_eq!(
            parse_args(&sv(&["man", "--help"])).unwrap(),
            Command::Help(HelpTopic::Man)
        );
        assert!(parse_args(&sv(&["man", "extra"])).is_err());
        assert!(parse_args(&sv(&["man", "--unknown"])).is_err());

        assert_eq!(
            parse_args(&sv(&["explain", "avx2"])).unwrap(),
            Command::Explain {
                config: None,
                target: Some("avx2".to_string()),
                list: false,
                format: ReportFormat::Text,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&[
                "explain",
                "prod-fleet",
                "--config=isa-audit.toml",
                "--format=json"
            ]))
            .unwrap(),
            Command::Explain {
                config: Some(PathBuf::from("isa-audit.toml")),
                target: Some("prod-fleet".to_string()),
                list: false,
                format: ReportFormat::Json,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&[
                "explain",
                "--list",
                "--format=json",
                "--out=ref.json"
            ]))
            .unwrap(),
            Command::Explain {
                config: None,
                target: None,
                list: true,
                format: ReportFormat::Json,
                out: Some(PathBuf::from("ref.json")),
            }
        );
        assert_eq!(
            parse_args(&sv(&["explain", "avx2", "--format=md"])).unwrap(),
            Command::Explain {
                config: None,
                target: Some("avx2".to_string()),
                list: false,
                format: ReportFormat::Markdown,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&["explain", "--list", "--format=csv"])).unwrap(),
            Command::Explain {
                config: None,
                target: None,
                list: true,
                format: ReportFormat::Csv,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&sv(&["explain", "--help"])).unwrap(),
            Command::Help(HelpTopic::Explain)
        );
        assert!(parse_args(&sv(&["explain"])).is_err());
        assert!(parse_args(&sv(&["explain", "--list", "avx2"])).is_err());
        assert!(parse_args(&sv(&["explain", "avx2", "--format=html"])).is_err());
        assert!(parse_args(&sv(&["explain", "avx2", "extra"])).is_err());

        // --format html is accepted by scan, check, and diff
        assert!(matches!(
            parse_args(&sv(&["scan", "--format=html", "a.elf"])).unwrap(),
            Command::Scan(AuditArgs {
                format: ReportFormat::Html,
                ..
            })
        ));
        assert!(matches!(
            parse_args(&sv(&["check", "--target=v2", "--format=html", "a.elf"])).unwrap(),
            Command::Check(AuditArgs {
                format: ReportFormat::Html,
                ..
            })
        ));
        assert!(matches!(
            parse_args(&sv(&["diff", "--format=html", "a.elf", "b.elf"])).unwrap(),
            Command::Diff {
                format: ReportFormat::Html,
                ..
            }
        ));
    }

    #[test]
    fn parse_args_merges_config_with_cli_overrides() {
        let dir =
            std::env::temp_dir().join(format!("isa_audit_main_cfg_merge_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg_file = dir.join("isa-audit.toml");
        fs::write(
            &cfg_file,
            r#"
target = "x86-64-v2"
allow = ["aes"]
forbid = ["avx2"]
section = ".text"
max_findings = 12
exclude = ["*.debug"]
ignore_ifunc = true

[allow_symbols]
"*_avx2" = ["avx", "avx2"]
"#,
        )
        .unwrap();

        // CLI overrides target (v3), allows avx2 (overriding config forbid), forbids aes (overriding config allow),
        // overrides section & max_findings, and extends allow_symbols & excludes.
        let cmd = parse_args(&sv(&[
            "check",
            "-c",
            cfg_file.to_str().unwrap(),
            "--target=x86-64-v3",
            "--allow=avx2",
            "--forbid=aes",
            "--section=.text.hot",
            "--max-findings=99",
            "--allow-symbol=dispatch_*",
            "--exclude=tests/*",
            "app.elf",
        ]))
        .unwrap();

        let mut expected_forbidden = TargetProfile::X86_64V3.forbidden_features();
        expected_forbidden.remove(&IsaFeature::Avx2);
        expected_forbidden.insert(IsaFeature::Aes);

        match cmd {
            Command::Check(args) => {
                assert_eq!(args.opts.forbidden, expected_forbidden);
                assert_eq!(args.opts.section_filter.as_deref(), Some(".text.hot"));
                assert_eq!(args.opts.max_findings, 99);
                assert!(args.opts.ignore_ifunc);
                assert_eq!(args.opts.allow_symbols.len(), 2);
                assert_eq!(args.opts.allow_symbols[0].pattern, "*_avx2");
                assert_eq!(args.opts.allow_symbols[1].pattern, "dispatch_*");
                assert_eq!(args.excludes, vec!["*.debug", "tests/*"]);
            }
            other => panic!("expected Check command, got {other:?}"),
        }

        // Empty config alone does not satisfy check's policy requirement
        let empty_cfg = dir.join("empty.toml");
        fs::write(&empty_cfg, "# no policy here\n").unwrap();
        assert!(parse_args(&sv(&[
            "check",
            "-c",
            empty_cfg.to_str().unwrap(),
            "app.elf"
        ]))
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

use std::fmt::Write as _;
use std::str::FromStr;

use crate::isa::{IsaFeature, TargetProfile};

/// Supported shells for CLI tab-completion generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    PowerShell,
}

impl Shell {
    /// Parses a shell name (`bash`, `zsh`, `fish`, or `powershell`/`pwsh`, case-insensitive).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bash" => Ok(Shell::Bash),
            "zsh" => Ok(Shell::Zsh),
            "fish" => Ok(Shell::Fish),
            "powershell" | "pwsh" | "ps" | "ps1" => Ok(Shell::PowerShell),
            other => Err(format!(
                "unsupported shell '{other}' (expected bash, zsh, fish, or powershell)"
            )),
        }
    }

    /// Canonical lowercase shell identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Shell::Bash => "bash",
            Shell::Zsh => "zsh",
            Shell::Fish => "fish",
            Shell::PowerShell => "powershell",
        }
    }
}

impl FromStr for Shell {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Shell::parse(s)
    }
}

const SUBCOMMANDS: &[&str] = &[
    "scan",
    "check",
    "matrix",
    "diff",
    "baseline-diff",
    "bench",
    "host",
    "profiles",
    "explain",
    "init",
    "completions",
    "man",
    "help",
];

const AUDIT_FORMATS: &str = "text json sarif markdown github html junit csv";
const DIFF_FORMATS: &str = "text json sarif markdown github html junit csv";
const BASELINE_DIFF_FORMATS: &str = "text json markdown csv";
const MATRIX_FORMATS: &str = "text json markdown html csv";
const PROFILE_FORMATS: &str = "text json markdown csv";
const HOST_FORMATS: &str = "text json markdown toml";
const BENCH_FORMATS: &str = "text json markdown csv";
const EXPLAIN_FORMATS: &str = "text json markdown csv";
const THEME_NAMES: &str = "auto dark light";
const MATCH_BY_NAMES: &str = "path basename";
const SHELL_NAMES: &str = "bash zsh fish powershell";
const ARCH_NAMES: &str = "x86-64 aarch64 riscv64";
const BENCH_ARCH_NAMES: &str = "x86-64 aarch64 riscv64 all";

fn profile_ids_joined() -> String {
    let mut ids: Vec<&str> = TargetProfile::ALL.iter().map(|p| p.id()).collect();
    ids.extend(["host", "native"]);
    ids.join(" ")
}

fn feature_ids_joined() -> String {
    let mut ids: Vec<&str> = IsaFeature::ALL.iter().map(|f| f.id()).collect();
    ids.extend(["avx512", "avx512-v4", "bmi", "rv-b", "rv-zkn"]);
    ids.join(" ")
}

/// Generates a shell completion script for `isa-audit`.
pub fn render_completions(shell: Shell) -> String {
    let profiles = profile_ids_joined();
    let features = feature_ids_joined();
    match shell {
        Shell::Bash => render_bash(&profiles, &features),
        Shell::Zsh => render_zsh(&profiles, &features),
        Shell::Fish => render_fish(&profiles, &features),
        Shell::PowerShell => render_powershell(&profiles, &features),
    }
}

fn render_bash(profiles: &str, features: &str) -> String {
    let subcommands = SUBCOMMANDS.join(" ");
    let mut out = String::new();
    let _ = writeln!(out, "# Bash completion for isa-audit");
    let _ = writeln!(out, "_isa_audit_completions() {{");
    let _ = writeln!(out, "    local cur prev subcmd");
    let _ = writeln!(out, "    COMPREPLY=()");
    let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
    let _ = writeln!(out, "    prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"");
    let _ = writeln!(out, "    subcmd=\"${{COMP_WORDS[1]:-}}\"");
    let _ = writeln!(out, "    local subcommands=\"{subcommands}\"");
    let _ = writeln!(out, "    local profiles=\"{profiles}\"");
    let _ = writeln!(out, "    local features=\"{features}\"");
    let _ = writeln!(out, "    local audit_formats=\"{AUDIT_FORMATS}\"");
    let _ = writeln!(out, "    local diff_formats=\"{DIFF_FORMATS}\"");
    let _ = writeln!(
        out,
        "    local baseline_diff_formats=\"{BASELINE_DIFF_FORMATS}\""
    );
    let _ = writeln!(out, "    local matrix_formats=\"{MATRIX_FORMATS}\"");
    let _ = writeln!(out, "    local profile_formats=\"{PROFILE_FORMATS}\"");
    let _ = writeln!(out, "    local host_formats=\"{HOST_FORMATS}\"");
    let _ = writeln!(out, "    local bench_formats=\"{BENCH_FORMATS}\"");
    let _ = writeln!(out, "    local explain_formats=\"{EXPLAIN_FORMATS}\"");
    let _ = writeln!(out, "    local themes=\"{THEME_NAMES}\"");
    let _ = writeln!(out, "    local match_by_modes=\"{MATCH_BY_NAMES}\"");
    let _ = writeln!(out, "    local shells=\"{SHELL_NAMES}\"");
    let _ = writeln!(out, "    local arches=\"{ARCH_NAMES}\"");
    let _ = writeln!(out, "    local bench_arches=\"{BENCH_ARCH_NAMES}\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "    if [[ $COMP_CWORD -eq 1 ]]; then");
    let _ = writeln!(
        out,
        "        COMPREPLY=( $(compgen -W \"$subcommands -h --help -V --version\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "        return 0");
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$prev\" in");
    let _ = writeln!(out, "        -t|--target|--profile|-p|--profiles)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"$profiles\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --theme)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"$themes\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --match-by)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"$match_by_modes\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --arch)");
    let _ = writeln!(out, "            case \"$subcmd\" in");
    let _ = writeln!(
        out,
        "                bench) COMPREPLY=( $(compgen -W \"$bench_arches\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                *) COMPREPLY=( $(compgen -W \"$arches\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(out, "            esac");
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --allow|--forbid|--ignore)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"$features\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        -f|--format)");
    let _ = writeln!(out, "            case \"$subcmd\" in");
    let _ = writeln!(
        out,
        "                matrix) COMPREPLY=( $(compgen -W \"$matrix_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                host) COMPREPLY=( $(compgen -W \"$host_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                profiles) COMPREPLY=( $(compgen -W \"$profile_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                bench) COMPREPLY=( $(compgen -W \"$bench_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                explain) COMPREPLY=( $(compgen -W \"$explain_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                diff) COMPREPLY=( $(compgen -W \"$diff_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                baseline-diff) COMPREPLY=( $(compgen -W \"$baseline_diff_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(
        out,
        "                *) COMPREPLY=( $(compgen -W \"$audit_formats\" -- \"$cur\") ) ;;"
    );
    let _ = writeln!(out, "            esac");
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        -o|--out|-c|--config|--baseline)");
    let _ = writeln!(out, "            COMPREPLY=( $(compgen -f -- \"$cur\") )");
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(
        out,
        "        -s|--section|--allow-symbol|--exclude|--member|--exclude-member|--top|--top-symbols|--max-findings|--max-samples|-n|--iterations)"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$subcmd\" in");
    let _ = writeln!(out, "        scan)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-c --config --arch -r --recursive --exclude --member --exclude-member -q --quiet --summary -f --format -o --out -s --section --forbid --target -t --profile --allow-symbol --ignore-ifunc --by-symbol --top-symbols --show-offsets --show-bytes --max-samples --top --max-findings -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        check)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-c --config -t --target --profile --arch --allow --forbid --allow-symbol --ignore-ifunc --baseline -r --recursive --exclude --member --exclude-member --fail-fast -q --quiet --summary -f --format -o --out -s --section --by-symbol --top-symbols --show-offsets --show-bytes --max-samples --max-findings --top -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        matrix)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-c --config -p --profiles --arch --allow-symbol --ignore-ifunc -r --recursive --exclude --member --exclude-member -s --section -f --format --theme -o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        diff)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-r --recursive --arch --exclude --ignore --by-symbol -q --quiet -f --format -o --out -s --section --fail-on-regression -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        baseline-diff)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"--match-by --strict-extensions --fail-on-regression --arch -q --quiet -f --format -o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        bench)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-n --iterations --arch -f --format -o --out -s --section -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        host)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"-f --format --profile-name -o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        profiles)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"-c --config -f --format -o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        explain)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-c --config -l --list -f --format -o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"$profiles $features\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        init)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-f --force --stdout -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        completions)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"-o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"$shells\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        man)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"-o --out -h --help\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        help)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"$subcommands\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "}}");
    let _ = writeln!(
        out,
        "complete -o default -F _isa_audit_completions isa-audit"
    );
    out
}

fn render_zsh(profiles: &str, features: &str) -> String {
    let subcommands = SUBCOMMANDS.join(" ");
    let mut out = String::new();
    let _ = writeln!(out, "#compdef isa-audit");
    let _ = writeln!(out);
    let _ = writeln!(out, "_isa_audit() {{");
    let _ = writeln!(out, "    local -a subcommands");
    let _ = writeln!(out, "    subcommands=(");
    let _ = writeln!(
        out,
        "        'scan:Scan ELF64/Mach-O/PE32+ binaries, archives, or directories for x86-64/AArch64/RISC-V 64 ISA extensions'"
    );
    let _ = writeln!(
        out,
        "        'check:Enforce an ISA target profile or feature allow/forbid policy'"
    );
    let _ = writeln!(
        out,
        "        'matrix:Single-pass compatibility matrix across all built-in and custom profiles'"
    );
    let _ = writeln!(
        out,
        "        'diff:Compare ISA feature usage between two binaries or archives'"
    );
    let _ = writeln!(
        out,
        "        'baseline-diff:Compare two saved JSON scan reports offline for ISA drift'"
    );
    let _ = writeln!(
        out,
        "        'bench:Benchmark decoding throughput on a binary or archive'"
    );
    let _ = writeln!(
        out,
        "        'host:Detect running host CPU ISA extensions and highest profile'"
    );
    let _ = writeln!(
        out,
        "        'profiles:List built-in microarchitecture target profiles'"
    );
    let _ = writeln!(
        out,
        "        'explain:Explain an ISA feature or microarchitecture target profile'"
    );
    let _ = writeln!(
        out,
        "        'init:Generate a commented starter isa-audit.toml configuration file'"
    );
    let _ = writeln!(
        out,
        "        'completions:Generate shell completion script (bash, zsh, fish, powershell)'"
    );
    let _ = writeln!(out, "        'man:Generate Unix man(1) manual page'");
    let _ = writeln!(out, "        'help:Show help for a subcommand'");
    let _ = writeln!(out, "    )");
    let _ = writeln!(out);
    let _ = writeln!(out, "    local context state line");
    let _ = writeln!(out, "    _arguments -C \\");
    let _ = writeln!(
        out,
        "        '(-h --help)'{{-h,--help}}'[Show help message]' \\"
    );
    let _ = writeln!(
        out,
        "        '(-V --version)'{{-V,--version}}'[Show version]' \\"
    );
    let _ = writeln!(out, "        '1:subcommand:->subcommand' \\");
    let _ = writeln!(out, "        '*::arg:->args'");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$state\" in");
    let _ = writeln!(out, "        subcommand)");
    let _ = writeln!(
        out,
        "            _describe -t subcommands 'isa-audit subcommand' subcommands"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        args)");
    let _ = writeln!(out, "            case \"$line[1]\" in");
    let _ = writeln!(out, "                scan)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load TOML policy config file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '--arch[Select Universal/Fat architecture slice]:arch:({ARCH_NAMES})' \\"
    );
    let _ = writeln!(out, "                        '(-r --recursive)'{{-r,--recursive}}'[Recursively scan directories]' \\");
    let _ = writeln!(
        out,
        "                        '*--exclude[Exclude matching directory entries]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--member[Include only matching archive members]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude-member[Exclude matching archive members]:glob:' \\"
    );
    let _ = writeln!(out, "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout when exit code is 0]' \\");
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({AUDIT_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-s --section)'{{-s,--section}}'[Audit only section NAME]:section:' \\");
    let _ = writeln!(out, "                        '(-t --target --profile)'{{-t,--target,--profile}}'[Target profile]:profile:({profiles})' \\");
    let _ = writeln!(
        out,
        "                        '--forbid[Forbid features]:features:({features})' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-symbol[Exempt matching symbol glob]:rule:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-ifunc[Suppress violations inside STT_GNU_IFUNC symbols]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--by-symbol[Group non-baseline ISA features by symbol]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--top-symbols[Keep only top N symbols ranked by instruction count]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--summary[Render fleet-wide counts, profile histogram, and feature frequency]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--show-offsets[Record sample vaddr, file offset, section, and symbol per extension]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--show-bytes[Show lowercase hex instruction bytes in sample sites]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-samples[Maximum sample sites retained per feature]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-findings[Maximum detailed findings retained]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--top[Maximum findings or symbols shown]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:path:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                check)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load TOML policy config file]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-t --target --profile)'{{-t,--target,--profile}}'[Enforce built-in profile]:profile:({profiles})' \\");
    let _ = writeln!(
        out,
        "                        '--arch[Select Universal/Fat architecture slice]:arch:({ARCH_NAMES})' \\"
    );
    let _ = writeln!(out, "                        '--allow[Allow specific features on top of target]:features:({features})' \\");
    let _ = writeln!(
        out,
        "                        '--forbid[Forbid specific features]:features:({features})' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-symbol[Allow features inside matching symbol glob]:rule:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-ifunc[Suppress violations inside STT_GNU_IFUNC symbols]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--baseline=[Suppress pre-existing violations from a JSON snapshot]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-r --recursive)'{{-r,--recursive}}'[Recursively scan directories]' \\");
    let _ = writeln!(
        out,
        "                        '*--exclude[Exclude matching directory entries]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--member[Include only matching archive members]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude-member[Exclude matching archive members]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--fail-fast[Stop batch check after first failing target]' \\"
    );
    let _ = writeln!(out, "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout when exit code is 0]' \\");
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({AUDIT_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-s --section)'{{-s,--section}}'[Audit only section NAME]:section:' \\");
    let _ = writeln!(
        out,
        "                        '--by-symbol[Group non-baseline ISA features by symbol]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--top-symbols[Keep only top N symbols ranked by instruction count]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--summary[Render fleet-wide counts, profile histogram, and feature frequency]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--show-offsets[Record sample vaddr, file offset, section, and symbol per extension]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--show-bytes[Show lowercase hex instruction bytes in sample sites]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-samples[Maximum sample sites retained per feature]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-findings[Maximum detailed findings retained]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--top[Maximum findings or symbols shown]:count:' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:path:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                matrix)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load TOML policy and custom profiles]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '*'{{-p,--profiles}}'[Restrict matrix to listed profiles]:profiles:({profiles})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--arch[Select Universal/Fat architecture slice]:arch:({ARCH_NAMES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-symbol[Exempt matching symbol glob]:rule:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-ifunc[Exempt STT_GNU_IFUNC symbols]' \\"
    );
    let _ = writeln!(out, "                        '(-r --recursive)'{{-r,--recursive}}'[Recursively scan directories]' \\");
    let _ = writeln!(
        out,
        "                        '*--exclude[Exclude matching directory entries]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--member[Include only matching archive members]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude-member[Exclude matching archive members]:glob:' \\"
    );
    let _ = writeln!(out, "                        '(-s --section)'{{-s,--section}}'[Audit only section NAME]:section:' \\");
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({MATRIX_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '--theme[HTML color theme]:theme:({THEME_NAMES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:path:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                diff)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(out, "                        '(-r --recursive)'{{-r,--recursive}}'[Recursively diff two directories]' \\");
    let _ = writeln!(
        out,
        "                        '--arch[Select Universal/Fat architecture slice]:arch:({ARCH_NAMES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude[Exclude matching directory entries]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--ignore[Ignore expected added ISA features]:features:({features})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--by-symbol[Attribute added/removed ISA features to ELF symbols]' \\"
    );
    let _ = writeln!(out, "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout when exit code is 0]' \\");
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({DIFF_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-s --section)'{{-s,--section}}'[Diff only section NAME]:section:' \\");
    let _ = writeln!(out, "                        '--fail-on-regression[Exit 1 on newly introduced ISA extensions]' \\");
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:before:_files' \\");
    let _ = writeln!(out, "                        '2:after:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                baseline-diff)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '--match-by[Binary matching key]:mode:({MATCH_BY_NAMES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--strict-extensions[Treat same-tier added extensions as regressions]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--fail-on-regression[Exit 1 if any ISA regression is detected]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--arch[Filter multi-arch snapshots]:arch:({ARCH_NAMES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout when exit code is 0]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({BASELINE_DIFF_FORMATS})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:old_json:_files' \\");
    let _ = writeln!(out, "                        '2:new_json:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                bench)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(out, "                        '(-n --iterations)'{{-n,--iterations}}'[Number of decode passes]:iterations:' \\");
    let _ = writeln!(
        out,
        "                        '--arch[Benchmark synthetic decoder(s) or select Universal/Fat slice]:arch:({BENCH_ARCH_NAMES})' \\"
    );
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({BENCH_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-s --section)'{{-s,--section}}'[Benchmark only section NAME]:section:' \\");
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:binary:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                host)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({HOST_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '--profile-name[Custom profile name for --format toml]:name:' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                profiles)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load custom profiles from TOML config file]:file:_files' \\"
    );
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({PROFILE_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                explain)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load custom profiles from TOML config file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-l --list)'{{-l,--list}}'[List all documented features and profiles]' \\"
    );
    let _ = writeln!(out, "                        '(-f --format)'{{-f,--format}}'[Output format]:format:({EXPLAIN_FORMATS})' \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(
        out,
        "                        '1:target:({profiles} {features})'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                init)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-f --force)'{{-f,--force}}'[Overwrite existing configuration file]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--stdout[Print starter config to stdout without writing a file]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:path:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                completions)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:shell:({SHELL_NAMES})'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                man)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write man page to file]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                help)");
    let _ = writeln!(
        out,
        "                    _arguments '1:subcommand:({subcommands})'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "            esac");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "_isa_audit \"$@\"");
    out
}

fn render_fish(profiles: &str, features: &str) -> String {
    let subcommands = SUBCOMMANDS.join(" ");
    let mut out = String::new();
    let _ = writeln!(out, "# Fish completion for isa-audit");
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_use_subcommand' -s h -l help -d 'Show help message'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_use_subcommand' -s V -l version -d 'Show version'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a scan -d 'Scan ELF64 binaries, archives, or directories'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a check -d 'Enforce an ISA target profile or feature policy'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a matrix -d 'Single-pass compatibility matrix across profiles'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a diff -d 'Compare ISA features between two binaries'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a baseline-diff -d 'Compare two saved JSON scan reports offline'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a bench -d 'Benchmark decoding throughput'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a host -d 'Detect running host CPU ISA extensions'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a profiles -d 'List built-in target profiles'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a explain -d 'Explain an ISA feature or target profile'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a init -d 'Write starter isa-audit.toml config'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a completions -d 'Generate shell completions'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a man -d 'Generate Unix man(1) manual page'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_use_subcommand' -a help -d 'Show help for a subcommand'"
    );
    let _ = writeln!(out);

    // scan & check shared flags
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix profiles explain' -s c -l config -r -F -d 'Load TOML policy config file'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix diff baseline-diff' -l arch -xa '{ARCH_NAMES}' -d 'Select architecture filter'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from bench' -l arch -xa '{BENCH_ARCH_NAMES}' -d 'Benchmark synthetic decoder(s) or select Universal/Fat slice'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix diff' -s r -l recursive -d 'Recursively scan or diff directories'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix diff' -l exclude -r -d 'Exclude matching directory entries'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix' -l member -r -d 'Include only matching archive members'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix' -l exclude-member -r -d 'Exclude matching archive members'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from matrix' -s p -l profiles -xa '{profiles}' -d 'Restrict matrix to listed profiles'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from matrix' -s f -l format -xa '{MATRIX_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from matrix' -l theme -xa '{THEME_NAMES}' -d 'HTML color theme'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from diff' -l ignore -xa '{features}' -d 'Ignore expected added ISA features'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix' -l allow-symbol -r -d 'Allow features inside matching symbol glob'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix' -l ignore-ifunc -d 'Suppress violations inside STT_GNU_IFUNC symbols'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from check' -l baseline -r -F -d 'Suppress pre-existing violations from a JSON snapshot'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from check' -l fail-fast -d 'Stop batch check after first failing target'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check diff baseline-diff' -s q -l quiet -d 'Suppress stdout when exit code is 0'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -s f -l format -xa '{AUDIT_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from diff' -s f -l format -xa '{DIFF_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from baseline-diff' -s f -l format -xa '{BASELINE_DIFF_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from baseline-diff' -l match-by -xa '{MATCH_BY_NAMES}' -d 'Binary matching key'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from baseline-diff' -l strict-extensions -d 'Treat same-tier added extensions as regressions'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix diff baseline-diff bench profiles explain completions man' -s o -l out -r -F -d 'Write output to file'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix diff bench' -s s -l section -r -d 'Audit only section NAME'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -s t -l target -xa '{profiles}' -d 'Target microarchitecture profile'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l profile -xa '{profiles}' -d 'Alias for --target'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from check' -l allow -xa '{features}' -d 'Permit specific ISA features'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l forbid -xa '{features}' -d 'Forbid specific ISA features'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check diff' -l by-symbol -d 'Group or attribute ISA features by symbol'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l top-symbols -r -d 'Keep only top N symbols ranked by instruction count'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l summary -d 'Render fleet-wide counts, profile histogram, and feature frequency'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l show-offsets -d 'Record sample vaddr, file offset, section, and symbol per extension'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l show-bytes -d 'Show lowercase hex instruction bytes in sample sites'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l max-samples -r -d 'Maximum sample sites retained per feature'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l max-findings -r -d 'Maximum detailed findings retained'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check' -l top -r -d 'Maximum findings or symbols shown'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from diff baseline-diff' -l fail-on-regression -d 'Exit 1 on ISA regressions'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from bench' -s n -l iterations -r -d 'Number of decode passes'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from bench' -s f -l format -xa '{BENCH_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from host' -s f -l format -xa '{HOST_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from host' -l profile-name -r -d 'Custom profile name for --format toml'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from host' -s o -l out -r -F -d 'Write output to file'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from profiles' -s f -l format -xa '{PROFILE_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from explain' -s l -l list -d 'List all documented features and profiles'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from explain' -s f -l format -xa '{EXPLAIN_FORMATS}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_seen_subcommand_from explain' -a '{profiles} {features}' -d 'Feature or target profile'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_seen_subcommand_from completions' -a '{SHELL_NAMES}' -d 'Target shell'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -f -n '__fish_seen_subcommand_from help' -a '{subcommands}' -d 'Subcommand'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from init' -s f -l force -d 'Overwrite existing config file'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from init' -l stdout -d 'Print starter config to stdout'"
    );
    let _ = writeln!(
        out,
        "complete -c isa-audit -n '__fish_seen_subcommand_from scan check matrix diff baseline-diff bench profiles explain init completions man' -s h -l help -d 'Show help'"
    );
    out
}

fn ps_string_array(space_separated: &str) -> String {
    space_separated
        .split_whitespace()
        .map(|item| format!("'{item}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_powershell(profiles: &str, features: &str) -> String {
    let subcommands_arr = SUBCOMMANDS
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let profiles_arr = ps_string_array(profiles);
    let features_arr = ps_string_array(features);
    let audit_formats_arr = ps_string_array(AUDIT_FORMATS);
    let diff_formats_arr = ps_string_array(DIFF_FORMATS);
    let baseline_diff_formats_arr = ps_string_array(BASELINE_DIFF_FORMATS);
    let matrix_formats_arr = ps_string_array(MATRIX_FORMATS);
    let profile_formats_arr = ps_string_array(PROFILE_FORMATS);
    let host_formats_arr = ps_string_array(HOST_FORMATS);
    let bench_formats_arr = ps_string_array(BENCH_FORMATS);
    let explain_formats_arr = ps_string_array(EXPLAIN_FORMATS);
    let themes_arr = ps_string_array(THEME_NAMES);
    let match_by_arr = ps_string_array(MATCH_BY_NAMES);
    let shells_arr = ps_string_array(SHELL_NAMES);
    let arches_arr = ps_string_array(ARCH_NAMES);
    let bench_arches_arr = ps_string_array(BENCH_ARCH_NAMES);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# PowerShell completion for isa-audit");
    let _ = writeln!(
        out,
        "Register-ArgumentCompleter -Native -CommandName @('isa-audit', 'isa-audit.exe') -ScriptBlock {{"
    );
    let _ = writeln!(
        out,
        "    param($wordToComplete, $commandAst, $cursorPosition)"
    );
    let _ = writeln!(
        out,
        "    $tokens = @($commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }})"
    );
    let _ = writeln!(out, "    $subcommands = @({subcommands_arr})");
    let _ = writeln!(out, "    $profiles = @({profiles_arr})");
    let _ = writeln!(out, "    $features = @({features_arr})");
    let _ = writeln!(out, "    $auditFormats = @({audit_formats_arr})");
    let _ = writeln!(out, "    $diffFormats = @({diff_formats_arr})");
    let _ = writeln!(
        out,
        "    $baselineDiffFormats = @({baseline_diff_formats_arr})"
    );
    let _ = writeln!(out, "    $matrixFormats = @({matrix_formats_arr})");
    let _ = writeln!(out, "    $profileFormats = @({profile_formats_arr})");
    let _ = writeln!(out, "    $hostFormats = @({host_formats_arr})");
    let _ = writeln!(out, "    $benchFormats = @({bench_formats_arr})");
    let _ = writeln!(out, "    $explainFormats = @({explain_formats_arr})");
    let _ = writeln!(out, "    $themes = @({themes_arr})");
    let _ = writeln!(out, "    $matchByModes = @({match_by_arr})");
    let _ = writeln!(out, "    $shells = @({shells_arr})");
    let _ = writeln!(out, "    $arches = @({arches_arr})");
    let _ = writeln!(out, "    $benchArches = @({bench_arches_arr})");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "    if ($tokens.Count -le 1 -or ($tokens.Count -eq 2 -and $wordToComplete -ne '')) {{"
    );
    let _ = writeln!(
        out,
        "        $candidates = $subcommands + @('-h', '--help', '-V', '--version')"
    );
    let _ = writeln!(
        out,
        "        return $candidates | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{"
    );
    let _ = writeln!(
        out,
        "            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    $subcmd = $tokens[1]");
    let _ = writeln!(
        out,
        "    $prev = if ($wordToComplete -eq '') {{ $tokens[$tokens.Count - 1] }} elseif ($tokens.Count -ge 2) {{ $tokens[$tokens.Count - 2] }} else {{ '' }}"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "    $candidates = @()");
    let _ = writeln!(out, "    switch ($prev) {{");
    let _ = writeln!(
        out,
        "        {{ $_ -in @('-t', '--target', '--profile', '-p', '--profiles') }} {{ $candidates = $profiles }}"
    );
    let _ = writeln!(out, "        '--theme' {{ $candidates = $themes }}");
    let _ = writeln!(
        out,
        "        '--match-by' {{ $candidates = $matchByModes }}"
    );
    let _ = writeln!(
        out,
        "        '--arch' {{ $candidates = if ($subcmd -eq 'bench') {{ $benchArches }} else {{ $arches }} }}"
    );
    let _ = writeln!(
        out,
        "        {{ $_ -in @('--allow', '--forbid', '--ignore') }} {{ $candidates = $features }}"
    );
    let _ = writeln!(out, "        {{ $_ -in @('-f', '--format') }} {{");
    let _ = writeln!(out, "            switch ($subcmd) {{");
    let _ = writeln!(
        out,
        "                'matrix' {{ $candidates = $matrixFormats }}"
    );
    let _ = writeln!(
        out,
        "                'host' {{ $candidates = $hostFormats }}"
    );
    let _ = writeln!(
        out,
        "                'profiles' {{ $candidates = $profileFormats }}"
    );
    let _ = writeln!(
        out,
        "                'bench' {{ $candidates = $benchFormats }}"
    );
    let _ = writeln!(
        out,
        "                'explain' {{ $candidates = $explainFormats }}"
    );
    let _ = writeln!(
        out,
        "                'diff' {{ $candidates = $diffFormats }}"
    );
    let _ = writeln!(
        out,
        "                'baseline-diff' {{ $candidates = $baselineDiffFormats }}"
    );
    let _ = writeln!(
        out,
        "                default {{ $candidates = $auditFormats }}"
    );
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        default {{");
    let _ = writeln!(out, "            switch ($subcmd) {{");
    let _ = writeln!(
        out,
        "                'scan' {{ $candidates = @('-c', '--config', '--arch', '-r', '--recursive', '--exclude', '--member', '--exclude-member', '-q', '--quiet', '--summary', '-f', '--format', '-o', '--out', '-s', '--section', '--forbid', '-t', '--target', '--profile', '--allow-symbol', '--ignore-ifunc', '--by-symbol', '--top-symbols', '--show-offsets', '--show-bytes', '--max-samples', '--top', '--max-findings', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'check' {{ $candidates = @('-c', '--config', '-t', '--target', '--profile', '--arch', '--allow', '--forbid', '--allow-symbol', '--ignore-ifunc', '--baseline', '-r', '--recursive', '--exclude', '--member', '--exclude-member', '--fail-fast', '-q', '--quiet', '--summary', '-f', '--format', '-o', '--out', '-s', '--section', '--by-symbol', '--top-symbols', '--show-offsets', '--show-bytes', '--max-samples', '--max-findings', '--top', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'matrix' {{ $candidates = @('-c', '--config', '-p', '--profiles', '--arch', '--allow-symbol', '--ignore-ifunc', '-r', '--recursive', '--exclude', '--member', '--exclude-member', '-s', '--section', '-f', '--format', '--theme', '-o', '--out', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'diff' {{ $candidates = @('-r', '--recursive', '--arch', '--exclude', '--ignore', '--by-symbol', '-q', '--quiet', '-f', '--format', '-o', '--out', '-s', '--section', '--fail-on-regression', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'baseline-diff' {{ $candidates = @('--match-by', '--strict-extensions', '--fail-on-regression', '--arch', '-q', '--quiet', '-f', '--format', '-o', '--out', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'bench' {{ $candidates = @('-n', '--iterations', '--arch', '-f', '--format', '-o', '--out', '-s', '--section', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'host' {{ $candidates = @('-f', '--format', '--profile-name', '-o', '--out', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'profiles' {{ $candidates = @('-c', '--config', '-f', '--format', '-o', '--out', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'explain' {{ $candidates = if ($wordToComplete -like '-*') {{ @('-c', '--config', '-l', '--list', '-f', '--format', '-o', '--out', '-h', '--help') }} else {{ $profiles + $features }} }}"
    );
    let _ = writeln!(
        out,
        "                'init' {{ $candidates = @('-f', '--force', '--stdout', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'completions' {{ $candidates = if ($wordToComplete -like '-*') {{ @('-o', '--out', '-h', '--help') }} else {{ $shells }} }}"
    );
    let _ = writeln!(
        out,
        "                'man' {{ $candidates = @('-o', '--out', '-h', '--help') }}"
    );
    let _ = writeln!(
        out,
        "                'help' {{ $candidates = $subcommands }}"
    );
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "    $candidates | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{"
    );
    let _ = writeln!(
        out,
        "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_parse_handles_valid_and_invalid_names() {
        assert_eq!(Shell::parse("bash").unwrap(), Shell::Bash);
        assert_eq!(Shell::parse("ZSH").unwrap(), Shell::Zsh);
        assert_eq!(Shell::parse(" fish ").unwrap(), Shell::Fish);
        assert_eq!(Shell::parse("powershell").unwrap(), Shell::PowerShell);
        assert_eq!(Shell::parse("PWSH").unwrap(), Shell::PowerShell);
        assert_eq!(Shell::parse("ps1").unwrap(), Shell::PowerShell);
        assert_eq!(Shell::Bash.as_str(), "bash");
        assert_eq!(Shell::Zsh.as_str(), "zsh");
        assert_eq!(Shell::Fish.as_str(), "fish");
        assert_eq!(Shell::PowerShell.as_str(), "powershell");
        assert!(Shell::parse("tcsh").is_err());
        assert!(Shell::parse("").is_err());
    }

    #[test]
    fn completions_include_all_subcommands_flags_formats_profiles_and_features() {
        let required_flags = [
            "--config",
            "--arch",
            "--target",
            "--profile",
            "--profiles",
            "--theme",
            "--allow",
            "--forbid",
            "--allow-symbol",
            "--ignore-ifunc",
            "--baseline",
            "--ignore",
            "--exclude",
            "--member",
            "--exclude-member",
            "--fail-fast",
            "--format",
            "--section",
            "--out",
            "--top",
            "--top-symbols",
            "--max-findings",
            "--max-samples",
            "--show-offsets",
            "--show-bytes",
            "--by-symbol",
            "--summary",
            "--recursive",
            "--quiet",
            "--fail-on-regression",
            "--match-by",
            "--strict-extensions",
            "--iterations",
            "--list",
            "--force",
            "--stdout",
            "--help",
        ];
        let required_formats = [
            "text", "json", "markdown", "sarif", "github", "html", "junit", "csv",
        ];

        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let script = render_completions(shell);
            for sub in SUBCOMMANDS {
                assert!(
                    script.contains(sub),
                    "{:?} completion missing subcommand '{sub}'",
                    shell
                );
            }
            for fmt in required_formats {
                assert!(
                    script.contains(fmt),
                    "{:?} completion missing format '{fmt}'",
                    shell
                );
            }
            for &profile in TargetProfile::ALL {
                assert!(
                    script.contains(profile.id()),
                    "{:?} completion missing profile '{}'",
                    shell,
                    profile.id()
                );
            }
            for &feat in IsaFeature::ALL {
                assert!(
                    script.contains(feat.id()),
                    "{:?} completion missing feature '{}'",
                    shell,
                    feat.id()
                );
            }
            assert!(
                script.contains("riscv64") && script.contains("all"),
                "{:?} completion missing multi-arch bench targets",
                shell
            );
            if shell != Shell::Fish {
                for flag in required_flags {
                    assert!(
                        script.contains(flag),
                        "{:?} completion missing flag '{flag}'",
                        shell
                    );
                }
            } else {
                for flag in required_flags {
                    let bare = flag.trim_start_matches("--");
                    assert!(
                        script.contains(&format!("-l {bare}")),
                        "Fish completion missing -l {bare}"
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn shell_completion_scripts_pass_installed_shell_syntax_checks() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        for (bin, shell) in [
            ("bash", Shell::Bash),
            ("zsh", Shell::Zsh),
            ("fish", Shell::Fish),
        ] {
            let has_shell = Command::new(bin)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !has_shell {
                continue;
            }
            let script = render_completions(shell);
            let mut child = Command::new(bin)
                .arg("-n")
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| panic!("spawn {bin} -n: {e}"));
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(script.as_bytes())
                .expect("write script");
            let output = child.wait_with_output().expect("wait shell -n");
            assert!(
                output.status.success(),
                "{bin} -n failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

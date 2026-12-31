use std::fmt::Write as _;

use crate::isa::{IsaFeature, TargetArch, TargetProfile};

const MAN_DATE: &str = "2026-12-31";

fn escape_roff(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    if s.starts_with('.') || s.starts_with('\'') {
        out.push_str("\\&");
    }
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\e"),
            '-' => out.push_str("\\-"),
            _ => out.push(ch),
        }
    }
    out
}

fn write_profile_list(out: &mut String, profiles: &[TargetProfile]) {
    for &profile in profiles {
        let aliases = profile.aliases();
        let _ = writeln!(out, ".TP");
        if aliases.is_empty() {
            let _ = writeln!(out, ".B {}", escape_roff(profile.id()));
        } else {
            let joined = aliases
                .iter()
                .map(|a| escape_roff(a))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                ".B {} \\fR(aliases: {})\\fP",
                escape_roff(profile.id()),
                joined
            );
        }
        let _ = writeln!(out, "{}", escape_roff(profile.description()));
    }
}

fn feature_ids_for_arch(arch: TargetArch) -> String {
    IsaFeature::ALL
        .iter()
        .copied()
        .filter(|f| f.arch() == arch)
        .map(|f| escape_roff(f.id()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Renders the Unix `man(1)` roff manual page for `isa-audit`.
pub fn render_manpage() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut out = String::with_capacity(12 * 1024);

    let _ = writeln!(
        out,
        ".TH ISA\\-AUDIT 1 \"{MAN_DATE}\" \"isa\\-audit {}\" \"User Commands\"",
        escape_roff(version)
    );

    // NAME
    let _ = writeln!(out, ".SH NAME");
    let _ = writeln!(
        out,
        "isa\\-audit \\- static x86\\-64, AArch64, and RISC\\-V 64 ELF64, Mach\\-O, PE32+, and archive ISA feature auditor"
    );

    // SYNOPSIS
    let _ = writeln!(out, ".SH SYNOPSIS");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B scan");
    let _ = writeln!(out, "[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR...");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B check");
    let _ = writeln!(out, "[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR...");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B matrix");
    let _ = writeln!(out, "[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR...");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B diff");
    let _ = writeln!(
        out,
        "[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIBEFORE\\fR \\fIAFTER\\fR"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B baseline\\-diff");
    let _ = writeln!(
        out,
        "[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIOLD.JSON\\fR|\\fB\\-\\fR \\fINEW.JSON\\fR|\\fB\\-\\fR"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B bench");
    let _ = writeln!(
        out,
        "[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] [\\fIBINARY\\fR|\\fIARCHIVE.a\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B host");
    let _ = writeln!(out, "[\\fIOPTIONS\\fR]");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B profiles");
    let _ = writeln!(out, "[\\fIOPTIONS\\fR]");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B explain");
    let _ = writeln!(
        out,
        "[\\fIOPTIONS\\fR] \\fIFEATURE\\fR|\\fIPROFILE\\fR|\\fB\\-\\-list\\fR"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B init");
    let _ = writeln!(
        out,
        "[\\fB\\-f\\fR|\\fB\\-\\-force\\fR] [\\fB\\-\\-stdout\\fR] [\\fIPATH\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B completions");
    let _ = writeln!(
        out,
        "[\\fIOPTIONS\\fR] \\fBbash\\fR|\\fBzsh\\fR|\\fBfish\\fR|\\fBpowershell\\fR"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B man");
    let _ = writeln!(out, "[\\fB\\-o\\fR|\\fB\\-\\-out\\fR \\fIFILE\\fR]");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(out, ".B help");
    let _ = writeln!(out, "[\\fISUBCOMMAND\\fR]");

    // DESCRIPTION
    let _ = writeln!(out, ".SH DESCRIPTION");
    let _ = writeln!(out, ".B isa\\-audit");
    let _ = writeln!(
        out,
        "statically decodes every executable instruction in x86\\-64, AArch64, and RISC\\-V 64 ELF64 binaries (EM_X86_64, EM_AARCH64, EM_RISCV), little\\-endian 64\\-bit Mach\\-O binaries (MH_MAGIC_64), macOS Universal/Fat containers (FAT_MAGIC, FAT_MAGIC_64), Windows 64\\-bit PE32+ binaries and COFF \\&.obj objects (AMD64 0x8664 and ARM64 0xAA64 \\&.exe, \\&.dll, \\&.obj), Unix \\fBar\\fR(1) and Windows \\&.lib static archives (GNU, BSD, and GNU thin \\fB!<thin>\\fR), and directory trees."
    );
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "For ELF64 files it inspects all \\fBSHF_EXECINSTR\\fR sections (falling back to executable \\fBPT_LOAD\\fR segments on section\\-header\\-stripped binaries) and resynchronizes at \\fBSTT_FUNC\\fR and \\fBSTT_GNU_IFUNC\\fR symbol boundaries. For Mach\\-O 64\\-bit binaries it extracts executable \\fBLC_SEGMENT_64\\fR sections and \\fBLC_SYMTAB\\fR symbol spans; Universal/Fat slices are labeled \\fIpath\\fB(x86_64)\\fR and \\fIpath\\fB(arm64)\\fR while Java \\&.class files sharing the 0xCAFEBABE magic are skipped cleanly. For Windows PE32+ binaries it extracts executable/code sections (trimmed to \\fBmin(SizeOfRawData, VirtualSize)\\fR) and resolves symbol spans from both the Export Directory Table and optional COFF symbol tables while skipping non\\-PE DOS \\fBMZ\\fR files during directory walks."
    );
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "All value\\-taking long flags accept both \\fB\\-\\-flag VALUE\\fR and \\fB\\-\\-flag=VALUE\\fR syntax. Pass \\fB\\-\\-\\fR to end option parsing before paths starting with a hyphen."
    );

    // SUBCOMMANDS
    let _ = writeln!(out, ".SH SUBCOMMANDS");

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B scan");
    let _ = writeln!(
        out,
        "Audit one or more ELF64 binaries, \\&.a archives, or directories and report detected ISA extensions, minimum required CPU profile, and optional per\\-symbol breakdown. Always exits 0 on valid input."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B check");
    let _ = writeln!(
        out,
        "Audit one or more targets against a microarchitecture profile (\\fB\\-\\-target\\fR), explicit forbidden feature list (\\fB\\-\\-forbid\\fR), or TOML policy file (\\fB\\-\\-config\\fR). Exits 1 if any non\\-suppressed forbidden instruction is found."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B matrix");
    let _ = writeln!(
        out,
        "Decode each binary, archive, or directory tree once and evaluate compatibility against every built\\-in profile for its architecture (plus custom \\fB[profiles.<name>]\\fR definitions from \\fB\\-c\\fR, or a subset via \\fB\\-p\\fR/\\fB\\-\\-profiles\\fR). Reports minimum built\\-in profile and per\\-profile PASS/FAIL blocking features in \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, \\fBhtml\\fR (with \\fB\\-\\-theme auto|dark|light\\fR), or RFC 4180 \\fBcsv\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B diff");
    let _ = writeln!(
        out,
        "Compare ISA feature usage between two binaries, two \\&.a archives, two directories (with \\fB\\-r\\fR), or saved \\fBscan \\-\\-format json\\fR baseline snapshots (single or batch) against live binaries, directories, or other snapshots. Reports added and removed ISA extensions, optionally attributed by symbol (\\fB\\-\\-by\\-symbol\\fR) and filtered by expected additions (\\fB\\-\\-ignore\\fR). With \\fB\\-\\-fail\\-on\\-regression\\fR, exits 1 when non\\-ignored extensions are added."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B baseline\\-diff");
    let _ = writeln!(
        out,
        "Compare two saved \\fBscan \\-\\-format json\\fR reports (single or batch; pass \\fB\\-\\fR for one input via stdin) completely offline. Matches binaries by normalized path or filename basename (\\fB\\-\\-match\\-by path|basename\\fR), classifies added, removed, and changed binaries with ISA level direction (\\fBupgraded\\fR, \\fBdowngraded\\fR, \\fBunchanged\\fR), reports fleet drift counters in \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR (\\fBmd\\fR), or RFC 4180 \\fBcsv\\fR, and gates CI regressions via \\fB\\-\\-fail\\-on\\-regression\\fR and \\fB\\-\\-strict\\-extensions\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B bench");
    let _ = writeln!(
        out,
        "Benchmark decoding throughput (MiB/s, million instructions per second, and ns/insn) over an ELF64/Mach\\-O/PE32+ binary or \\&.a archive, or run deterministic synthetic multi\\-architecture benchmarks with \\fB\\-\\-arch x86\\-64|aarch64|riscv64|all\\fR when no path is given (\\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, or \\fBcsv\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B host");
    let _ = writeln!(
        out,
        "Detect the running CPU architecture, supported ISA extensions, and highest matching built\\-in profile (text, json, markdown, or toml with optional \\fB\\-\\-profile\\-name\\fR \\fINAME\\fR to export a frozen \\fBisa\\-audit.toml\\fR fleet profile). Pass \\fB\\-\\-target host\\fR (or \\fBnative\\fR) to \\fBcheck\\fR, or set \\fBtarget = \"host\"\\fR in \\fBisa\\-audit.toml\\fR, to audit binaries directly against the local machine."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B profiles");
    let _ = writeln!(
        out,
        "List all built\\-in x86\\-64, AArch64, and RISC\\-V 64 target profiles, their CLI aliases, and their allowed ISA extensions in text, json, markdown, or csv format. Pass \\fB\\-c\\fR/\\fB\\-\\-config\\fR to include custom \\fB[profiles.<name>]\\fR definitions from an \\fBisa\\-audit.toml\\fR file."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B explain");
    let _ = writeln!(
        out,
        "Display a concise systems reference for any tracked x86\\-64, AArch64, or RISC\\-V 64 ISA feature, built\\-in target profile, or custom \\fB[profiles.<name>]\\fR profile (with \\fB\\-c\\fR/\\fB\\-\\-config\\fR) in text, json, markdown, or csv format. Pass \\fB\\-\\-list\\fR to list all documented features and profiles."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B init");
    let _ = writeln!(
        out,
        "Write a commented starter \\fBisa\\-audit.toml\\fR policy file (default: \\fB\\&./isa\\-audit.toml\\fR) showcasing \\fBtarget\\fR, \\fBignore_ifunc\\fR, \\fBexclude\\fR, \\fB[profiles.<name>]\\fR, and \\fB[allow_symbols]\\fR. Refuses to overwrite existing files unless \\fB\\-f\\fR/\\fB\\-\\-force\\fR is passed, or prints to stdout with \\fB\\-\\-stdout\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B completions");
    let _ = writeln!(
        out,
        "Generate a shell tab\\-completion script for \\fBbash\\fR, \\fBzsh\\fR, \\fBfish\\fR, or \\fBpowershell\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B man");
    let _ = writeln!(
        out,
        "Generate this Unix \\fBman\\fR(1) roff manual page to stdout or to a file specified with \\fB\\-o\\fR/\\fB\\-\\-out\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B help");
    let _ = writeln!(
        out,
        "Display top\\-level usage summary or detailed help for a specific subcommand."
    );

    // OPTIONS
    let _ = writeln!(out, ".SH OPTIONS");

    let _ = writeln!(out, ".SS Policy and Filtering Options");

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-c \", \" \\-\\-config \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Load policy defaults and custom \\fB[profiles.<name>]\\fR definitions from a TOML configuration file (\\fBscan\\fR, \\fBcheck\\fR, \\fBmatrix\\fR, \\fBprofiles\\fR, \\fBexplain\\fR). CLI flags override config values; \\fB\\-\\-allow\\-symbol\\fR and \\fB\\-\\-exclude\\fR append to config lists."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(
        out,
        ".BR \\-p \", \" \\-\\-profiles \" \" \\fIP1,P2,...\\fR"
    );
    let _ = writeln!(
        out,
        "Restrict \\fBmatrix\\fR evaluation to a comma\\-separated list of built\\-in or custom profiles (repeatable; aliases supported)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-theme \" auto|dark|light\"");
    let _ = writeln!(
        out,
        "Select color theme for \\fBmatrix \\-\\-format html\\fR output (default: \\fBauto\\fR using \\fBprefers\\-color\\-scheme\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-t \", \" \\-\\-target \" \" \\fIPROFILE\\fR");
    let _ = writeln!(
        out,
        "Enforce a built\\-in or custom (\\fB[profiles.<name>]\\fR) x86\\-64, AArch64, or RISC\\-V 64 microarchitecture profile (alias: \\fB\\-\\-profile\\fR; \\fBscan\\fR, \\fBcheck\\fR). Architecture mismatches between the target profile and scanned binaries fail with exit status 2."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-arch \" x86\\-64|aarch64|riscv64[|all]\"");
    let _ = writeln!(
        out,
        "Select a single architecture slice when auditing, diffing, or benchmarking a Mach\\-O Universal/Fat binary, assert the architecture of a single\\-arch binary, or benchmark deterministic synthetic code streams in \\fBbench\\fR (\\fBall\\fR runs all 3 decoders in \\fBbench\\fR; aliases: \\fBx86_64\\fR, \\fBamd64\\fR, \\fBarm64\\fR, \\fBrv64\\fR, \\fBriscv\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-allow \" FEAT,...\"");
    let _ = writeln!(
        out,
        "Permit comma\\-separated ISA features or group aliases on top of \\fB\\-\\-target\\fR (\\fBcheck\\fR only, repeatable)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-forbid \" FEAT,...\"");
    let _ = writeln!(
        out,
        "Explicitly forbid comma\\-separated ISA features or group aliases (\\fBscan\\fR, \\fBcheck\\fR, repeatable). CLI \\fB\\-\\-forbid\\fR always takes precedence over \\fB\\-\\-allow\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-allow\\-symbol \" GLOB[=FEAT,...]\"");
    let _ = writeln!(
        out,
        "Suppress violations inside functions whose symbol name matches \\fIGLOB\\fR (supports \\fB*\\fR and \\fB?\\fR, repeatable; \\fBscan\\fR, \\fBcheck\\fR). Without \\fB=FEAT,...\\fR, all extensions are exempted in matching symbols; with \\fB=FEAT,...\\fR, only the listed features are exempted while other forbidden features still fail."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-ifunc");
    let _ = writeln!(
        out,
        "Suppress policy violations located inside \\fBSTT_GNU_IFUNC\\fR symbols (\\fBscan\\fR, \\fBcheck\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-baseline \" FILE\"");
    let _ = writeln!(
        out,
        "Suppress pre\\-existing violations recorded in a saved \\fBscan \\-\\-format json\\fR snapshot (single or batch; \\fBcheck\\fR only). Snapshots created with \\fB\\-\\-by\\-symbol\\fR scope exemptions strictly to each baseline symbol and its observed extensions so any new function introducing a forbidden extension fails CI; snapshots without \\fB\\-\\-by\\-symbol\\fR suppress baseline\\-observed extensions at the binary level. Newly added binaries not present in the baseline receive no exemptions."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-ignore \" FEAT,...\"");
    let _ = writeln!(
        out,
        "Exclude expected newly added ISA features from regression failures in \\fBdiff\\fR (repeatable, comma\\-separated). Unignored additions still trigger exit code 1 under \\fB\\-\\-fail\\-on\\-regression\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-s \", \" \\-\\-section \" \" \\fINAME\\fR");
    let _ = writeln!(
        out,
        "Audit, diff, or benchmark only the executable section named \\fINAME\\fR (for example, \\fB\\&.text\\fR). Returns exit status 2 if the section does not exist."
    );

    let _ = writeln!(out, ".SS Directory Traversal and Control Options");

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-r \", \" \\-\\-recursive");
    let _ = writeln!(
        out,
        "Recursively traverse directory arguments (\\fBscan\\fR, \\fBcheck\\fR, \\fBdiff\\fR). Symbolic links are skipped intentionally to prevent cycles and duplicate scans."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude \" GLOB\"");
    let _ = writeln!(
        out,
        "Exclude directory entries whose relative path or filename matches \\fIGLOB\\fR (supports \\fB*\\fR, \\fB?\\fR, and \\fB**\\fR; repeatable across \\fBscan\\fR, \\fBcheck\\fR, \\fBmatrix\\fR, and \\fBdiff\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-member \" GLOB\"");
    let _ = writeln!(
        out,
        "Restrict static archive (\\&.a and Windows \\&.lib) scanning to members whose path or basename matches \\fIGLOB\\fR (supports \\fB*\\fR, \\fB?\\fR, and \\fB**\\fR; repeatable across \\fBscan\\fR, \\fBcheck\\fR, and \\fBmatrix\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude\\-member \" GLOB\"");
    let _ = writeln!(
        out,
        "Skip static archive (\\&.a and Windows \\&.lib) members whose path or basename matches \\fIGLOB\\fR (takes precedence over \\fB\\-\\-member\\fR; repeatable across \\fBscan\\fR, \\fBcheck\\fR, and \\fBmatrix\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-fail\\-fast");
    let _ = writeln!(
        out,
        "Stop batch \\fBcheck\\fR execution immediately after the first failing target file."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-fail\\-on\\-regression");
    let _ = writeln!(
        out,
        "Exit with status 1 in \\fBdiff\\fR if \\fIAFTER\\fR introduces any non\\-ignored ISA extension absent from \\fIBEFORE\\fR, or in \\fBbaseline\\-diff\\fR if any matched binary suffers an ISA level upgrade (or any new extension under \\fB\\-\\-strict\\-extensions\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-match\\-by \" path|basename\"");
    let _ = writeln!(
        out,
        "Select how \\fBbaseline\\-diff\\fR pairs binaries between OLD and NEW JSON reports: normalized \\fBpath\\fR (default) or filename \\fBbasename\\fR (for CI builds in differing temp directories)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-strict\\-extensions");
    let _ = writeln!(
        out,
        "In \\fBbaseline\\-diff\\fR, also treat newly introduced non\\-baseline extensions within the same ISA tier as regressions (in addition to ISA tier upgrades)."
    );

    let _ = writeln!(out, ".SS Output and Diagnostic Options");

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-f \", \" \\-\\-format \" \" \\fIFORMAT\\fR");
    let _ = writeln!(
        out,
        "Select output format. Supported values are \\fBtext\\fR (default), \\fBjson\\fR, \\fBsarif\\fR, \\fBmarkdown\\fR (alias \\fBmd\\fR), \\fBgithub\\fR, \\fBhtml\\fR, \\fBjunit\\fR, and \\fBcsv\\fR for \\fBscan\\fR, \\fBcheck\\fR, and \\fBdiff\\fR; \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, \\fBhtml\\fR, and \\fBcsv\\fR for \\fBmatrix\\fR; \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, and \\fBcsv\\fR for \\fBprofiles\\fR and \\fBbench\\fR; and \\fBtext\\fR or \\fBjson\\fR for \\fBexplain\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-l \", \" \\-\\-list");
    let _ = writeln!(
        out,
        "List all documented x86\\-64, AArch64, and RISC\\-V 64 ISA features and target profiles in \\fBexplain\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-o \", \" \\-\\-out \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Write rendered output to \\fIFILE\\fR instead of stdout (supported by all output\\-producing subcommands)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-q \", \" \\-\\-quiet");
    let _ = writeln!(
        out,
        "Suppress stdout when exit status is 0 (\\fBscan\\fR, \\fBcheck\\fR, \\fBdiff\\fR). Output is still emitted on failure (exit 1) or when \\fB\\-\\-out\\fR is set."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-summary");
    let _ = writeln!(
        out,
        "Aggregate single\\-file or recursive \\fBscan\\fR and \\fBcheck\\fR sweeps into a fleet summary showing binary pass/fail counts, instruction totals, breakdowns by architecture and container, a minimum\\-profile histogram, and non\\-baseline feature frequency (respecting \\fB\\-\\-top\\fR). Supported with \\fB\\-\\-format text\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, or \\fBcsv\\fR; preserves exit code 1 on policy failures in \\fBcheck\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-by\\-symbol");
    let _ = writeln!(
        out,
        "Group non\\-baseline ISA features by function symbol in \\fBscan\\fR and \\fBcheck\\fR (single\\-file and batch), or attribute added and removed features to ELF symbols in \\fBdiff\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-top\\-symbols \" N\"");
    let _ = writeln!(
        out,
        "Keep only the top \\fIN\\fR symbols ranked descending by non\\-baseline instruction count with deterministic tie\\-breaking by symbol name (implies \\fB\\-\\-by\\-symbol\\fR; must be >= 1). Emits a \\fB... and K more symbols\\fR summary in \\fBtext\\fR, \\fBmarkdown\\fR, and \\fBhtml\\fR and \\fBtruncated_symbols\\fR metadata in \\fBjson\\fR."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-show\\-offsets");
    let _ = writeln!(
        out,
        "Record sample instruction sites (section, virtual address, file offset, symbol, and raw hex bytes in JSON/SARIF) for each detected non\\-baseline ISA extension in \\fBscan\\fR and \\fBcheck\\fR, with zero overhead when disabled."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-show\\-bytes");
    let _ = writeln!(
        out,
        "Include lowercase hexadecimal instruction bytes alongside sample offsets in \\fBtext\\fR, \\fBmarkdown\\fR, and \\fBhtml\\fR reports (implies \\fB\\-\\-show\\-offsets\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-samples \" N\"");
    let _ = writeln!(
        out,
        "Maximum number of sample instruction sites retained per detected ISA extension when \\fB\\-\\-show\\-offsets\\fR or \\fB\\-\\-show\\-bytes\\fR is enabled (default: 5; must be >= 1)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-findings \" N\"");
    let _ = writeln!(
        out,
        "Maximum number of detailed violation records retained per binary (default: 50; \\fBscan\\fR, \\fBcheck\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-top \" N\"");
    let _ = writeln!(
        out,
        "Maximum findings or symbols displayed in \\fBtext\\fR and \\fBmarkdown\\fR output (default: 25; \\fBscan\\fR, \\fBcheck\\fR)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-n \", \" \\-\\-iterations \" \" \\fIN\\fR");
    let _ = writeln!(
        out,
        "Number of timed decode passes in \\fBbench\\fR (default: 50)."
    );

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-h \", \" \\-\\-help");
    let _ = writeln!(out, "Print usage help and exit 0.");

    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-V \", \" \\-\\-version");
    let _ = writeln!(out, "Print program version and exit 0.");

    // ARCHITECTURES AND PROFILES
    let _ = writeln!(out, ".SH ARCHITECTURES AND PROFILES");
    let _ = writeln!(
        out,
        "\\fBisa\\-audit\\fR supports 73 ISA feature variants (44 x86\\-64, 17 AArch64, and 12 RISC\\-V 64, including baselines) and 19 built\\-in microarchitecture profiles (9 x86\\-64, 6 AArch64, and 4 RISC\\-V 64)."
    );

    let _ = writeln!(out, ".SS x86\\-64 Profiles");
    write_profile_list(&mut out, TargetProfile::X86_64_ALL);

    let _ = writeln!(out, ".SS AArch64 Profiles");
    write_profile_list(&mut out, TargetProfile::AARCH64_ALL);

    let _ = writeln!(out, ".SS RISC\\-V 64 Profiles");
    write_profile_list(&mut out, TargetProfile::RISCV64_ALL);

    let _ = writeln!(out, ".SS Tracked ISA Features and Group Aliases");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B x86\\-64 features");
    let _ = writeln!(out, "{}", feature_ids_for_arch(TargetArch::X86_64));
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B AArch64 features");
    let _ = writeln!(out, "{}", feature_ids_for_arch(TargetArch::AArch64));
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B RISC\\-V 64 features");
    let _ = writeln!(out, "{}", feature_ids_for_arch(TargetArch::RiscV64));
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B Group aliases");
    let _ = writeln!(
        out,
        "\\fBavx512\\fR expands all 13 AVX\\-512 variants; \\fBavx512\\-v4\\fR expands \\fBavx512f\\fR, \\fBavx512vl\\fR, \\fBavx512bw\\fR, \\fBavx512dq\\fR, and \\fBavx512cd\\fR; \\fBbmi\\fR expands \\fBbmi1\\fR and \\fBbmi2\\fR; \\fBrv\\-b\\fR (\\fBbitmanip\\fR) expands \\fBrv\\-zba\\fR, \\fBrv\\-zbb\\fR, and \\fBrv\\-zbs\\fR; \\fBrv\\-zkn\\fR (\\fBzkn\\fR) expands \\fBrv\\-zknd\\fR, \\fBrv\\-zkne\\fR, and \\fBrv\\-zknh\\fR."
    );

    // OUTPUT FORMATS
    let _ = writeln!(out, ".SH OUTPUT FORMATS");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B text");
    let _ = writeln!(
        out,
        "Human\\-readable summary table with feature counts, violation locations, and optional per\\-symbol breakdown."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B json");
    let _ = writeln!(
        out,
        "Structured RFC 8259 JSON report suitable for programmatic checks and dashboards."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B sarif");
    let _ = writeln!(
        out,
        "SARIF 2.1.0 log with \\fBtool.driver.rules\\fR, \\fBruleIndex\\fR, and \\fBinvocations\\fR for GitHub Code Scanning."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR markdown \" (alias \" md \")\"");
    let _ = writeln!(
        out,
        "GitHub\\-flavored Markdown tables formatted for pull request comments and \\fB$GITHUB_STEP_SUMMARY\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B github");
    let _ = writeln!(
        out,
        "GitHub Actions workflow command annotations (\\fB::error\\fR and \\fB::notice\\fR)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B html");
    let _ = writeln!(
        out,
        "Self\\-contained, zero\\-JavaScript, dark/light HTML report with inline CSS (\\fBprefers\\-color\\-scheme\\fR), summary cards, feature breakdown tables, per\\-symbol attribution, and diff highlights."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B junit");
    let _ = writeln!(
        out,
        "Standards\\-compliant JUnit XML (\\fB<testsuites>\\fR/\\fB<testsuite>\\fR/\\fB<testcase>\\fR) with strict XML 1.0 escaping, archive member expansion (\\fIarchive(member)\\fR), and \\fB<failure>\\fR diagnostics for GitLab CI, Jenkins, Azure DevOps, and GitHub Test Reporter."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B csv");
    let _ = writeln!(
        out,
        "Strict RFC 4180 CSV output for \\fBscan\\fR, \\fBcheck\\fR (columns: \\fBpath\\fR, \\fBarch\\fR, \\fBcontainer\\fR, \\fBprofile\\fR, \\fBstatus\\fR, \\fBmin_profile\\fR, \\fBtotal_insns\\fR, \\fBnon_baseline_insns\\fR, \\fBfeatures\\fR, and \\fBviolation_count\\fR), \\fBdiff\\fR (single\\-binary, recursive directory, and snapshot diffs), \\fBbaseline\\-diff\\fR, and \\fBmatrix\\fR (\\fBPASS\\fR, \\fBFAIL:<features>\\fR, and \\fBN/A\\fR cells) for DuckDB, pandas, CI ingestion, and spreadsheets."
    );

    // CONFIGURATION FILE
    let _ = writeln!(out, ".SH CONFIGURATION FILE");
    let _ = writeln!(
        out,
        "Pass \\fB\\-c isa\\-audit.toml\\fR (or \\fB\\-\\-config\\fR) to \\fBscan\\fR, \\fBcheck\\fR, \\fBprofiles\\fR, or \\fBexplain\\fR to load repository\\-wide ISA policy defaults and custom named fleet profiles. Supported top\\-level keys are \\fBtarget\\fR (built\\-in or custom profile name), \\fBallow\\fR, \\fBforbid\\fR, \\fBsection\\fR, \\fBmax_findings\\fR, \\fBexclude\\fR, \\fBignore_ifunc\\fR, and \\fBbaseline\\fR (resolved relative to the config directory for \\fBcheck\\fR), plus optional \\fB[allow_symbols]\\fR and \\fB[profiles.<name>]\\fR tables."
    );
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Each \\fB[profiles.<name>]\\fR table supports \\fBextends\\fR (a built\\-in profile or another custom profile, with cycle detection), \\fBarch\\fR (inferred from \\fBextends\\fR or required when defining a profile from scratch), \\fBallow\\fR, \\fBforbid\\fR (subtracted from inherited extensions), and optional \\fBdescription\\fR:"
    );
    let _ = writeln!(out, ".PP");
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "target = \"prod\\-fleet\"");
    let _ = writeln!(out, "section = \".text\"");
    let _ = writeln!(out, "max_findings = 100");
    let _ = writeln!(out, "exclude = [\"*.debug\", \"tests/*\"]");
    let _ = writeln!(out, "ignore_ifunc = true");
    let _ = writeln!(out);
    let _ = writeln!(out, "[profiles.prod\\-fleet]");
    let _ = writeln!(out, "extends = \"x86\\-64\\-v3\"");
    let _ = writeln!(out, "allow = [\"sha\", \"avx\\-vnni\"]");
    let _ = writeln!(out, "forbid = [\"bmi2\"]");
    let _ = writeln!(out, "description = \"Internal production server fleet\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "[allow_symbols]");
    let _ = writeln!(out, "\"*_avx2\" = [\"avx\", \"avx2\", \"fma3\"]");
    let _ = writeln!(out, "\"dispatch_*\" = \"*\"");
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");

    // EXIT STATUS
    let _ = writeln!(out, ".SH EXIT STATUS");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B 0");
    let _ = writeln!(
        out,
        "Scan succeeded, binary complies with the configured ISA policy, or diff found no unignored ISA regression."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B 1");
    let _ = writeln!(
        out,
        "Policy check detected forbidden instructions, or \\fBdiff \\-\\-fail\\-on\\-regression\\fR detected newly introduced non\\-ignored ISA extensions."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B 2");
    let _ = writeln!(
        out,
        "Invalid CLI arguments, TOML configuration error, target architecture mismatch, I/O error, unmatched \\fB\\-\\-section\\fR, or malformed ELF/archive input."
    );

    // EXAMPLES
    let _ = writeln!(out, ".SH EXAMPLES");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Audit a binary with per\\-symbol extension attribution:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "isa\\-audit scan ./build/app \\-\\-by\\-symbol");
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Enforce an AWS Graviton3 (Neoverse V1) policy on an AArch64 artifact tree:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit check \\-r ./dist/arm64/ \\-\\-target graviton3 \\-\\-exclude \"*.debug\" \\-\\-fail\\-fast"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Enforce the RISC\\-V RVA22U64 profile on a RISC\\-V 64 ELF64 binary (rejecting RVV 1.0 or Zicond):"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit check ./dist/app\\-riscv64 \\-\\-target rva22u64 \\-\\-by\\-symbol"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Check an x86\\-64 binary with a policy file and scoped runtime\\-dispatch allowlisting:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit check \\-c isa\\-audit.toml \\-\\-ignore\\-ifunc \\-\\-allow\\-symbol \"*_avx2=avx,avx2\" ./build/app"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Recursively diff two release directories while ignoring an intentional AVX2 upgrade:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit diff \\-r ./release\\-old ./release\\-new \\-\\-by\\-symbol \\-\\-ignore avx2 \\-\\-fail\\-on\\-regression"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Check only the x86\\-64 slice of a macOS Universal/Fat Mach\\-O binary against x86\\-64\\-v3:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit check ./dist/app.universal \\-\\-arch x86\\-64 \\-\\-target x86\\-64\\-v3"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Audit a Windows PE32+ DLL with export symbol attribution and check against x86\\-64\\-v3:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit check ./dist/native.dll \\-\\-target x86\\-64\\-v3 \\-\\-by\\-symbol"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Save a JSON ISA baseline in CI and diff a new build against it as an HTML report:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit scan ./build/app \\-\\-by\\-symbol \\-\\-format json \\-\\-out baseline.json"
    );
    let _ = writeln!(
        out,
        "isa\\-audit diff baseline.json ./build/app \\-\\-by\\-symbol \\-\\-format html \\-\\-out diff.html \\-\\-fail\\-on\\-regression"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Look up CPU generations and compiler flags for an ISA feature or profile:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "isa\\-audit explain avx512bf16");
    let _ = writeln!(out, "isa\\-audit explain graviton3 \\-\\-format json");
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "List or explain custom fleet profiles defined in \\fBisa\\-audit.toml\\fR and enforce one on a binary:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "isa\\-audit profiles \\-c isa\\-audit.toml");
    let _ = writeln!(
        out,
        "isa\\-audit explain prod\\-fleet \\-c isa\\-audit.toml"
    );
    let _ = writeln!(
        out,
        "isa\\-audit check \\-c isa\\-audit.toml \\-\\-target prod\\-fleet ./build/app"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Evaluate a single\\-pass compatibility matrix across all built\\-in and custom profiles and write a dark HTML grid:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit matrix \\-r ./dist/ \\-c isa\\-audit.toml \\-\\-format html \\-\\-theme dark \\-\\-out matrix.html"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Generate a starter \\fBisa\\-audit.toml\\fR policy file and export a multi\\-binary compatibility matrix as RFC 4180 CSV:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "isa\\-audit init");
    let _ = writeln!(
        out,
        "isa\\-audit matrix \\-r ./dist/ \\-c isa\\-audit.toml \\-\\-format csv \\-\\-out matrix.csv"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Audit a large library and keep only the top 10 highest\\-count non\\-baseline symbols:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit scan ./build/liblarge.so \\-\\-by\\-symbol \\-\\-top\\-symbols 10"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Benchmark all three built\\-in decoders (x86\\-64, AArch64, and RISC\\-V 64) on deterministic synthetic code streams:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit bench \\-\\-arch all \\-\\-iterations 20 \\-\\-format json"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Export a recursive directory scan as strict RFC 4180 CSV or filter specific members inside a static archive:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit scan \\-r ./dist/ \\-\\-format csv \\-\\-out audit.csv"
    );
    let _ = writeln!(
        out,
        "isa\\-audit check ./build/libvendor.a \\-\\-target x86\\-64\\-v3 \\-\\-member \"core_*.o\" \\-\\-exclude\\-member \"*_avx512.o\""
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Summarize an entire directory tree with architecture/container counts, a minimum\\-profile histogram, and the top 10 non\\-baseline features:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit scan \\-r ./dist/ \\-\\-summary \\-\\-top 10"
    );
    let _ = writeln!(
        out,
        "isa\\-audit check \\-r ./dist/ \\-\\-target x86\\-64\\-v3 \\-\\-summary \\-\\-format json"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Compare two saved JSON scan baselines offline across differing build directories and gate CI on ISA tier upgrades:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit baseline\\-diff old.json new.json \\-\\-match\\-by basename \\-\\-fail\\-on\\-regression"
    );
    let _ = writeln!(
        out,
        "isa\\-audit baseline\\-diff old.json \\- \\-\\-strict\\-extensions \\-\\-format csv < new.json"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Ratchet an existing build against x86\\-64\\-v3 by suppressing pre\\-existing per\\-symbol violations from a saved JSON baseline while failing CI on any newly introduced violations:"
    );
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(
        out,
        "isa\\-audit scan \\-r ./dist/ \\-\\-by\\-symbol \\-\\-format json \\-\\-out baseline.json"
    );
    let _ = writeln!(
        out,
        "isa\\-audit check \\-r ./dist/ \\-\\-target x86\\-64\\-v3 \\-\\-baseline baseline.json"
    );
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");
    let _ = writeln!(out, ".PP");
    let _ = writeln!(out, "Generate and save the manual page to disk:");
    let _ = writeln!(out, ".RS");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "isa\\-audit man \\-\\-out isa\\-audit.1");
    let _ = writeln!(out, ".EE");
    let _ = writeln!(out, ".RE");

    // SEE ALSO
    let _ = writeln!(out, ".SH SEE ALSO");
    let _ = writeln!(out, ".BR readelf (1),");
    let _ = writeln!(out, ".BR objdump (1),");
    let _ = writeln!(out, ".BR ar (1)");

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manpage_includes_required_sections_subcommands_profiles_features_and_flags() {
        let page = render_manpage();
        assert!(page.contains(env!("CARGO_PKG_VERSION")));
        assert!(!page.contains('\u{2014}'), "em dash not allowed in manpage");
        assert!(!page.contains('\u{2013}'), "en dash not allowed in manpage");

        for section in [
            ".SH NAME",
            ".SH SYNOPSIS",
            ".SH DESCRIPTION",
            ".SH SUBCOMMANDS",
            ".SH OPTIONS",
            ".SH ARCHITECTURES AND PROFILES",
            ".SH OUTPUT FORMATS",
            ".SH CONFIGURATION FILE",
            ".SH EXIT STATUS",
            ".SH EXAMPLES",
            ".SH SEE ALSO",
        ] {
            assert!(page.contains(section), "missing manpage section {section}");
        }

        for sub in [
            ".B scan",
            ".B check",
            ".B matrix",
            ".B diff",
            ".B baseline\\-diff",
            ".B bench",
            ".B profiles",
            ".B explain",
            ".B init",
            ".B completions",
            ".B man",
            ".B help",
        ] {
            assert!(page.contains(sub), "missing subcommand {sub}");
        }

        for &profile in TargetProfile::ALL {
            let escaped = escape_roff(profile.id());
            assert!(
                page.contains(&escaped),
                "manpage missing profile '{}'",
                profile.id()
            );
        }

        for &feat in IsaFeature::ALL {
            let escaped = escape_roff(feat.id());
            assert!(
                page.contains(&escaped),
                "manpage missing feature '{}'",
                feat.id()
            );
        }

        for flag in [
            "\\-\\-config",
            "\\-\\-profiles",
            "\\-\\-theme",
            "\\-\\-arch",
            "\\-\\-allow\\-symbol",
            "\\-\\-ignore\\-ifunc",
            "\\-\\-baseline",
            "\\-\\-ignore",
            "\\-\\-by\\-symbol",
            "\\-\\-summary",
            "\\-\\-top\\-symbols",
            "\\-\\-show\\-offsets",
            "\\-\\-show\\-bytes",
            "\\-\\-max\\-samples",
            "powershell",
            "\\-\\-recursive",
            "\\-\\-exclude",
            "\\-\\-member",
            "\\-\\-exclude\\-member",
            "\\-\\-fail\\-fast",
            "\\-\\-fail\\-on\\-regression",
            "\\-\\-match\\-by",
            "\\-\\-strict\\-extensions",
            "\\-\\-format",
            "\\-\\-list",
            "\\-\\-out",
            "sarif",
            "markdown",
            "github",
            "html",
            "junit",
            "csv",
            "json",
            "text",
            "PE32+",
            "[profiles.",
        ] {
            assert!(page.contains(flag), "manpage missing '{flag}'");
        }
    }

    #[cfg(unix)]
    #[test]
    fn manpage_passes_groff_strict_warning_check_when_installed() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let has_groff = Command::new("groff")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !has_groff {
            return;
        }

        let page = render_manpage();
        let mut child = Command::new("groff")
            .args(["-Tutf8", "-man", "-ww", "-z"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn groff");
        child
            .stdin
            .as_mut()
            .expect("groff stdin")
            .write_all(page.as_bytes())
            .expect("write manpage to groff");
        let output = child.wait_with_output().expect("wait groff");
        assert!(
            output.status.success(),
            "groff exited non-zero: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "groff emitted warnings:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

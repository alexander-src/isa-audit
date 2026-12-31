# Changelog

All notable changes to `isa-audit` are documented here.

## [0.17.0] - 2026-12-31

### Markdown and RFC 4180 CSV export for `isa-audit explain`

- Added `render_explain_markdown`, `render_explain_custom_profile_markdown`, `render_explain_list_markdown`, `render_explain_list_markdown_with_custom`, `render_explain_csv`, `render_explain_custom_profile_csv`, `render_explain_list_csv`, and `render_explain_list_csv_with_custom` (`src/explain.rs`) supporting `--format markdown` (`md`) and strict RFC 4180 `--format csv` across single ISA features, built-in profiles, custom `[profiles.<name>]` profiles, and `--list` directories.
- Updated `explain --help` (`src/main.rs`), all 4 shell completions (`src/completions.rs`), `isa-audit(1)` man page (`src/manpage.rs`), `action.yml`, `README.md`, and unit and CLI integration tests (`tests/init_and_matrix_csv.rs`).

## [0.16.0] - 2026-12-28

### Markdown and RFC 4180 CSV export for `isa-audit bench` and `isa-audit profiles`

- Added `render_bench_markdown`, `render_bench_suite_markdown`, `render_bench_csv`, and `render_bench_suite_csv` (`src/report.rs`) supporting `--format markdown` (`md`) and `--format csv` across both single-target binary/archive benchmarks and `--arch all` synthetic suites.
- Added `render_profiles_csv` and `render_profiles_csv_with_custom` (`src/report.rs`) supporting `--format csv` on `isa-audit profiles` (exporting `built-in` and custom `[profiles.<name>]` rows with semicolon-delimited aliases and features).
- Updated CLI help (`src/main.rs`), all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `isa-audit(1)` man page (`src/manpage.rs`), `action.yml`, `README.md`, and unit and CLI integration tests (`tests/init_and_matrix_csv.rs`).

## [0.15.0] - 2026-12-23

### Strict RFC 4180 CSV export for `isa-audit diff`

- Added `render_diff_csv` and `render_dir_diff_csv` (`src/report.rs`) implementing strict RFC 4180 CSV output (`--format csv` / `-f csv`) for single-binary, static-archive, Universal/Fat slice, recursive directory (`-r`), and JSON-baseline-to-directory diffs.
- Emits deterministic target, status (`regressed`, `improved`, `unchanged`, `added_file`, `removed_file`), architecture, min-profile transitions, instruction counts, semicolon-delimited feature deltas, boolean `regression`, and optional `--by-symbol` attributions, preserving `--fail-on-regression` exit gating and atomic `-o`/`--out` writes.
- Updated `diff --help`, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), the `isa-audit(1)` man page, `README.md`, and integration tests (`tests/init_and_matrix_csv.rs`, `tests/diff_csv.rs`).

## [0.14.0] - 2026-12-16

### Native host CPU detection (`isa-audit host` and `--target host`)
- Added `isa-audit host` (`src/host.rs`) to detect the running machine's CPU architecture (`x86-64`, `aarch64`, or `riscv64`), supported ISA extensions, and highest matching built-in profile in `text`, `json`, or `markdown` format (with `-o`/`--out`), using zero dependencies and `#![forbid(unsafe_code)]`.
- Added `--target host` (alias `native`) on `isa-audit check` and `target = "host"` in `isa-audit.toml` so binaries can be gated directly against the local CPU; on Linux, `/proc/cpuinfo` feature flags are intersected across all cores (covering newer x86-64 extensions on older Rust compilers down to MSRV 1.75 via `build.rs` version detection, plus RISC-V 64 ISA strings), and any unprobed extensions are reported explicitly and treated as forbidden.
- Wired `host` and `native` into CLI help, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `isa-audit man`, the Linux CI smoke test, `README.md`, and integration tests (`tests/host_detection.rs`).

## [0.13.0] - 2026-12-05

### Baseline violation suppression on `isa-audit check`
- Added `isa-audit check --baseline <FILE>` (and config-file `baseline` support) so a JSON file of previous `scan` or `check` results can be supplied as a baseline for violations and only fail on new violations, wired through CLI help text, shell completions, the man page, and integration tests (#41).
- Switched macOS CI and release builds to `macos-15-intel` runners (#41).

## [0.12.0] - 2026-11-30

### Offline JSON baseline drift comparison (`isa-audit baseline-diff`)
- Added `isa-audit baseline-diff <OLD_JSON> <NEW_JSON>` (`src/baseline_diff.rs`) to compare two saved single-file or batch `isa-audit scan --format json` reports completely offline, reusing `src/snapshot.rs` with stdin (`-`) support for one input, `--match-by path|basename` (with duplicate-basename protection), optional `--arch` filtering, `-q`/`--quiet`, and `-o`/`--out` (#39).
- Added deterministic fleet drift classification tracking `added`, `removed`, `changed`, and `unchanged` binaries, ISA tier direction (`upgraded`, `downgraded`, `unchanged`), per-binary `added_extensions` and `removed_extensions`, and fleet summary counters (`total_old`, `total_new`, `added`, `removed`, `changed`, `unchanged`, `upgraded`, `downgraded`, `extensions_added_count`, `regressions`) (#39).
- Added CI exit gating via `--fail-on-regression` (exit `1` on ISA tier upgrades by default, plus `--strict-extensions` to also flag newly added non-baseline extensions within the same tier) and 4 renderers (`text`, strict RFC 8259 `json`, `markdown`/`md`, and strict RFC 4180 `csv`), wired into all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `isa-audit man`, `README.md`, and E2E tests (`tests/baseline_diff.rs`) (#39).

## [0.11.0] - 2026-11-30

### Scan/check RFC 4180 CSV export and static archive member filtering
- Added strict RFC 4180 `--format csv` support to `isa-audit scan` and `isa-audit check` (single-file and `-r` recursive batches, `render_csv` / `render_batch_csv`), emitting 10 deterministic columns (`path`, `arch`, `container`, `profile`, `status`, `min_profile`, `total_insns`, `non_baseline_insns`, `features`, `violation_count`) with exact container tracking (`elf64`, `macho64`, `macho-fat`, `pe32+`, `coff64`, `archive`, `thin-archive`) for DuckDB, pandas, and spreadsheet ingestion (#36).
- Added repeatable `--member <GLOB>` and `--exclude-member <GLOB>` archive member filtering across `scan`, `check`, and `matrix` (with `--exclude-member` taking precedence and empty globs rejected with exit code 2), matching both normalized full paths and basenames across Unix `.a` (standard and thin `!<thin>`) and Windows COFF64 `.lib` static archives before decoding (#36).
- Wired CSV audit formats and archive member filters into CLI help, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `isa-audit man` (verified with zero `groff 1.23` line-wrap warnings), `README.md`, and integration tests (`tests/scan_csv_and_member_filter.rs`) (#36).

### Fleet-wide summary and minimum-profile histogram (`--summary`)
- Added `isa-audit scan --summary` and `isa-audit check --summary` (`src/summary.rs`) aggregating single-file or recursive directory sweeps into total binary and pass/fail counts, total and non-baseline instruction totals, architecture and container breakdowns, a minimum-profile histogram (sorted descending by binary count with alphabetical tie-break), and non-baseline ISA feature frequency ranking respecting `--top <N>` (#37).
- Added `text`, strict RFC 8259 `json` (`"mode": "summary"` with `"truncated_features"`), `markdown`, and strict RFC 4180 `csv` (`section,key,count,instructions`) summary renderers while preserving exit code `1` on policy violations in `check` and rejecting unsupported formats (`sarif`, `github`, `html`, `junit`) with exit code `2` (#37).
- Wired `--summary` into CLI help, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `isa-audit man`, `README.md`, and unit/CLI integration tests (`tests/fleet_summary.rs`) (#37).

## [0.10.0] - 2026-11-30

### Starter policy generator, RFC 4180 CSV matrix, and adversarial fuzzing
- Added `isa-audit init [PATH]` (`--force`, `--stdout`) writing a commented starter `isa-audit.toml` via atomic `create_new` file creation (refusing to overwrite existing files unless `--force` is passed) showcasing `target`, `ignore_ifunc`, `exclude`, `[profiles.<name>]`, and `[allow_symbols]` (#33).
- Added strict RFC 4180 CSV output (`isa-audit matrix --format csv`, `render_matrix_csv`) quoting fields containing commas, double quotes, CR, or LF and emitting `PASS`, `FAIL:<features>`, and `N/A` cells for CI pipelines and spreadsheets; wired `init` and `csv` into `bash`/`zsh`/`fish`/`powershell` completions and `isa-audit man` (#33).
- Added 1,600 deterministic adversarial fuzz cases (`tests/fuzz_decoders.rs`) exercising RISC-V 64 decoding/ELF64 parsing (600 cases), COFF64 objects and `.a`/`.lib` static archive envelopes (600 cases), and hostile matrix CSV/JSON/HTML escaping (400 cases) (#33).

### Multi-architecture synthetic benchmarks and `--top-symbols <N>` ranking
- Added multi-architecture synthetic benchmarking (`isa-audit bench --arch x86-64|aarch64|riscv64|all`, `src/bench.rs`) over deterministic 512 KiB mixed baseline and extension ELF64 code streams (x86-64, AArch64, and mixed 16-bit RVC/32-bit RV64 RISC-V), reporting `MiB/s`, `insns_per_sec`, `m_insns_per_sec`, and `ns_per_insn` in `text` and RFC 8259 `json` alongside real-binary/archive benchmarks (#34).
- Added `--top-symbols <N>` on `scan` and `check` (implies `--by-symbol`, rejects `0` with exit code 2) to rank non-baseline symbols descending by instruction count with deterministic alphabetical tie-breaking by symbol name, emitting `... and K more symbols` in `text`/`markdown`/`html` and `"truncated_symbols": K` in single and batch `json` (round-tripped in `src/snapshot.rs`) (#34).
- Wired `bench --arch ...|all` and `--top-symbols <N>` into CLI help, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `isa-audit man`, `README.md`, and unit/CLI integration tests (`tests/bench_and_top_symbols.rs`) (#34).

## [0.9.0] - 2026-11-30

### Single-pass multi-profile compatibility matrix (`isa-audit matrix`)
- Added `isa-audit matrix <PATH...>` (`src/matrix.rs`) to decode each binary, static archive, Universal/Fat slice, or recursive directory tree once and evaluate compatibility against every built-in profile for its architecture (x86-64, AArch64, RISC-V 64) plus custom `[profiles.<name>]` definitions from `-c isa-audit.toml` or a subset via `-p`/`--profiles` (#31).
- Added exact `minimum_profile` calculation (reporting the lowest-tier compatible built-in profile, or `"none"` when an un-exempted extension exceeds all built-in tiers) and single-pass per-feature suppression accounting in `src/analyzer.rs` so `--allow-symbol` and `--ignore-ifunc` accurately flip affected profiles from `FAIL` to `PASS` with zero extra decode passes (#31).
- Added `text`, `json`, `markdown`, and self-contained zero-JavaScript `html` (`--theme auto|dark|light`) matrix renderers, wired `matrix` into `bash`/`zsh`/`fish`/`powershell` completions and `isa-audit man`, and added unit and CLI integration tests across all 3 CPU architectures (#31).

### Windows COFF64 `.obj`/`.lib` static archive scanning and JUnit XML format
- Added zero-dependency, safe (`#![forbid(unsafe_code)]`) 64-bit Windows COFF `.obj` relocatable object parsing (`AMD64` `0x8664` and `ARM64` `0xAA64`) in `src/pe.rs` and wired it into `audit_archive`, `audit_input_multi`, and `-r` directory discovery so MSVC/LLVM `.lib` static archives and standalone `.obj` files scan cleanly with COFF symbol attribution while skipping Windows import stubs (`0x0000 0xFFFF`) and metadata members (#30).
- Hardened `src/archive.rs` with a `MAX_ARCHIVE_MEMBERS = 100_000` (`ArchiveError::TooManyMembers`) guard against crafted archive bombs and added 1,500 mutated archive and COFF64 object fuzz cases (#30).
- Added standards-compliant JUnit XML output (`--format junit`, `src/junit.rs`) across `scan`, `check`, `diff`, recursive batches, and directory diffs with strict XML 1.0 character escaping and control-char stripping, archive member expansion (`<archive>(<member>)`), `<properties>`, `<system-out>`, and `<failure>` diagnostics for GitLab CI, Jenkins, Azure DevOps, and GitHub Test Reporter, plus `junit` and `junit-file` support in `action.yml`, shell completions, and `isa-audit man` (#30).

## [0.8.0] - 2026-11-30

### RISC-V 64 (`EM_RISCV`) support
- Added zero-dependency, safe (`#![forbid(unsafe_code)]`) RISC-V 64 (`EM_RISCV`, `ELFCLASS64`, little-endian) ELF64 instruction decoding in `src/decoder_riscv64.rs` handling mixed 16-bit RVC and 32-bit RV64 instruction streams, expanding `isa-audit` to 3 CPU architectures (x86-64, AArch64, RISC-V 64) across 3 OS binary formats (ELF64, Mach-O/Universal Fat, PE32+) (#26).
- Added 12 RISC-V 64 ISA feature variants (`rv64gc-base`, `rv-zba`, `rv-zbb`, `rv-zbc`, `rv-zbs`, `rv-zfh`, `rv-v`, `rv-zknd`, `rv-zkne`, `rv-zknh`, `rv-zicond`, `rv-zcb`; 73 tracked features total), group aliases (`rv-b`/`bitmanip`, `rv-zkn`/`zkn`), and 4 RVA application profiles (`rv64gc`, `rva20u64`, `rva22u64`, `rva23u64`; 19 built-in profiles total) across `scan`, `check`, `diff`, `bench`, `profiles`, `explain`, `completions`, and `man` (#26).
- Verified instruction encodings against 154 `llvm-mc`-assembled ground-truth vectors, added 60,000 RISC-V decoder fuzz slices and 2,400 mutated RISC-V ELF64 fuzz inputs, and fixed a symbol-table entry size overflow in `parse_symtab_into` (#26).

### Sample offsets, PowerShell completions, and GitHub Action
- Added zero-overhead `--show-offsets`, `--show-bytes`, and `--max-samples <N>` across `scan` and `check` for all 3 CPU architectures and all 3 binary formats, recording sample section, virtual address, file offset, symbol, and hex bytes across `text`, `json`, `sarif` (with `region` and `objdump` hints), `markdown`, `github`, and `html` reports (#27).
- Added PowerShell tab-completion generation (`isa-audit completions powershell`) alongside `bash`, `zsh`, and `fish` (#27).
- Added a composite GitHub Action (`action.yml`) that verifies release archives against `SHA256SUMS.txt`, passes all inputs via environment variables to avoid shell injection, and emits GitHub annotations, step summaries, SARIF, HTML, and JSON artifacts (#27).

### Custom TOML fleet profiles and RISC-V 64 throughput (`oa`-verified)
- Added custom named fleet profiles (`[profiles.<name>]`) in `isa-audit.toml` supporting `extends` (built-in or custom profiles, order-independent, with cycle detection), `arch` (inferred or explicit for from-scratch profiles), `allow`, `forbid` (subtracted from inherited extensions), and `description`, integrated across `scan`, `check`, `profiles -c`, and `explain -c` plus 1,200 mutated custom-profile TOML fuzz inputs (#28).
- Added a 256-entry RISC-V 64 first-byte lookup table and inline 4-byte baseline fast path (`decode_fast_baseline_rv64`) in `src/decoder_riscv64.rs` and `src/analyzer.rs`, proven exhaustively equivalent across all 65,536 16-bit halfwords and 1,048,576 32-bit opcode/funct3/upper-byte combinations (#28).
- Verified with `oa compare` (`pairs=11`, `warmup=2`) on a 16 MiB mixed 16-bit RVC and 32-bit RV64 ELF64 binary (5.6M instructions/pass) (#28):
  - Single-core `bench --iterations 20`: 424.67 ms -> 191.53 ms (**2.21x**, 95% CI [2.20x, 2.24x], p=0.0001).
  - Multi-core `bench --iterations 20`: 75.49 ms -> 41.79 ms (**1.82x**, 95% CI [1.70x, 1.87x], p=0.0001; 4,562 -> **8,289 MiB/s**, -0.0% peak RSS).
  - Single-core `scan --format json`: 24.66 ms -> 12.77 ms (**1.93x**, 95% CI [1.84x, 1.95x], p=0.0001, identical stdout SHA-256).

## [0.7.0] - 2026-11-30

### Cross-platform binary formats (macOS Mach-O/Universal Fat and Windows PE32+)
- Added zero-dependency, safe (`#![forbid(unsafe_code)]`) little-endian 64-bit Mach-O (`MH_MAGIC_64`, `CPU_TYPE_X86_64` and `CPU_TYPE_ARM64`) and macOS Universal/Fat (`FAT_MAGIC` and `FAT_MAGIC_64`) parsing in `src/macho.rs`, extracting executable `LC_SEGMENT_64` sections and `LC_SYMTAB` symbol spans (#22).
- Added `--arch <x86-64|aarch64>` (aliases `x86_64`, `amd64`, `x64`, `arm64`) across `scan`, `check`, `diff`, and `bench`, `<path>(x86_64)` / `<path>(arm64)` Fat slice labeling, Mach-O `.o` support inside Unix `.a` archives, strict Java `.class` (`0xCAFEBABE`) disambiguation during `-r` directory walks, and 2,400 mutated Mach-O/Fat fuzz inputs (#22).
- Added zero-dependency, safe Windows 64-bit PE32+ (`MZ` -> `e_lfanew` -> `PE\0\0`, `0x20B`) parsing for `AMD64` (`0x8664`) and `ARM64` (`0xAA64`) `.exe` and `.dll` binaries in `src/pe.rs`, trimming code sections to `min(SizeOfRawData, VirtualSize)`, resolving symbol spans from both the Export Directory Table (skipping forwarders) and optional COFF symbol tables, skipping non-PE `MZ` files and 32-bit PE32 binaries during `-r` walks, and adding 2,400 mutated PE32+ fuzz inputs (#24).

### JSON baseline diffs, HTML reports, and `explain` reference
- Added RFC 8259 JSON baseline snapshot input (`src/snapshot.rs`) for `isa-audit diff <before> <after>` so CI can diff live binaries, directories, or other snapshots against saved `scan --format json` / `check --format json` baselines (single or batch) with `--by-symbol`, `--ignore`, and `--arch`, plus 2,400 mutated JSON fuzz inputs (#23).
- Added `--format html` (`src/html.rs`) across `scan`, `check`, and `diff` (single, batch, Universal/Fat, and directory/snapshot diffs) emitting self-contained, zero-JavaScript, dark/light (`prefers-color-scheme`) HTML reports with strict entity escaping, summary cards, feature breakdown tables, symbol attribution, and diff highlights (#23).
- Added `isa-audit explain <FEATURE|PROFILE>` and `isa-audit explain --list` (`--format text|json`, `src/explain.rs`) documenting all 61 tracked ISA features (44 x86-64, 17 AArch64) and 15 built-in profiles (9 x86-64, 6 AArch64) with minimum profiles, example CPU generations, `gcc`/`clang` and `rustc` flags, and representative instructions; updated `bash`/`zsh`/`fish` completions and `isa-audit man` (#23).

### Performance and memory optimization (`oa`-verified)
- Replaced legacy x86-64 prefix/opcode branching with compile-time lookup tables and a branchless 16-byte-window baseline fast path, added a 256-entry AArch64 top-byte prefilter table (`chunks_exact(4)`), added monotonic symbol cursor resolution, single-entry `by_symbol` caching, deterministic `std::thread::scope` parallel chunk scanning for sections >= 1 MiB, selective ELF64 section loading for files >= 1 MiB, and direct JSON `by_symbol` buffer formatting (#21).
- Verified with `oa compare` (`--check-output`, `pairs=11`, `warmup=2`, bit-for-bit identical stdout SHA-256) on 148 MiB `/usr/lib/libLLVM.so.23.1` (78.7 MiB `.text`, 19.3M instructions) and a 16 MiB AArch64 ELF binary (#21):
  - `libLLVM.so.23.1` `scan --format json`: 317.09 ms -> 34.93 ms (**8.72x**, 95% CI [8.35x, 9.16x], p=0.0001), peak RSS 168,340 KiB -> 99,104 KiB (**-41.1%**).
  - `libLLVM.so.23.1` `scan --by-symbol --format json`: 330.58 ms -> 48.46 ms (**6.84x**, 95% CI [6.78x, 7.01x], p=0.0001), peak RSS 177,528 KiB -> 108,536 KiB (**-38.9%**).
  - `libLLVM.so.23.1` `check --target icelake --format json`: 306.05 ms -> 34.08 ms (**9.09x**, 95% CI [8.88x, 9.48x], p=0.0001), peak RSS 168,296 KiB -> 100,092 KiB (**-40.5%**).
  - `libLLVM.so.23.1` `scan --format json` (1 core, `--pin-core 0`): 304.39 ms -> 129.18 ms (**2.36x**, 95% CI [2.34x, 2.38x], p=0.0001), peak RSS **-43.1%**.
  - 16 MiB AArch64 ELF `scan --format json` (1 core, `--pin-core 0`): 44.03 ms -> 7.51 ms (**5.90x**, 95% CI [5.77x, 6.35x], p=0.0001).
  - `bench` on `libLLVM.so.23.1`: 265.37 MiB/s -> **641.02 MiB/s** single-core, **3,389.44 MiB/s** multi-core.

## [0.6.0] - 2026-11-30

### AArch64 support and x86-64 decoder accuracy
- Added native AArch64 (`EM_AARCH64`) ELF64 instruction decoding with 17 ARMv8/ARMv9 ISA features (`armv8-base`, `arm-crc32`, `arm-lse`, `arm-rdm`, `arm-aes`, `arm-pmull`, `arm-sha2`, `arm-sha3`, `arm-fp16`, `arm-dotprod`, `arm-rcpc`, `arm-pauth`, `arm-bti`, `arm-bf16`, `arm-i8mm`, `arm-sve`, `arm-sve2`) and 6 profiles (`armv8.0-a`, `armv8.1-a`, `armv8.2-a`/`neoverse-n1`/`graviton2`, `armv8.4-a`, `neoverse-v1`/`graviton3`, `neoverse-v2`/`graviton4`) (#18).
- Widened internal feature bitmasks to `u128` (61 total features, 15 profiles) and enforced architecture-mismatch checks across `check` policies and `diff` inputs (#18).
- Fixed scalar `AVX-512FP16` EVEX map 3 `pp == 2` decoding (`VRNDSCALESH`, `VGETMANTSH`, `VREDUCESH`, `VFPCLASSSH`), added `AVX-512CD`, `AVX-512VBMI2`, `CMPXCHG16B`, `FSGSBASE`, `AVX-IFMA`, `AVX-VNNI-INT8`, `AVX-NE-CONVERT`, and `SHA512`, added the `zen5` (`turin`) profile, and updated `avx512` (13 variants) and `avx512-v4` (5 variants) group aliases (#16).
- Fixed nested and zero-size symbol resynchronization in the analyzer and added batch `--by-symbol` symbol aggregation across `text`, `markdown`, and `json` reports (#16).

### Policy configuration, dispatch exemptions, and diffing
- Added `STT_GNU_IFUNC` tracking on ELF symbol spans with `--ignore-ifunc` and scoped per-symbol runtime-dispatch exemptions via `--allow-symbol <GLOB[=FEAT,...]>`, tracking `suppressed_violations` in reports (#17).
- Added a zero-dependency TOML policy config parser (`-c`/`--config isa-audit.toml`, `[allow_symbols]`, 1-based line diagnostics), directory `--exclude <GLOB>` filtering (`*`, `?`, `**`), and batch `--fail-fast` (#17).
- Added `diff --ignore <FEAT,...>` to exclude expected ISA additions from regression failure, `diff --by-symbol` for symbol-level regression attribution, and recursive directory diffing (`diff -r <before> <after>`) across `text`, `json`, `sarif`, `markdown`, and `github` output formats (#19).

### Manual page, fuzz testing, and CI/release packaging
- Added `isa-audit man [-o|--out <FILE>]` to generate a `man(1)` roff page (verified with `groff -Tutf8 -man -ww -z`) and updated `bash`, `zsh`, and `fish` completions to include `man` (#20).
- Added a deterministic zero-dependency fuzz stress suite (`tests/fuzz_corpus.rs`) exercising 60,000 x86-64 slices, 60,000 AArch64 words and short tails, and 3,600 mutated ELF64, `.a` archive, and TOML config inputs; fixed multibyte UTF-8 handling in `\uXXXX` TOML escapes (#20).
- Added `cargo test --doc` to the Rust 1.75 MSRV CI job and bundled `isa-audit.1` into every Unix `tar.gz` and Windows `zip` release archive (#20).

## [0.5.0]

### Decoder and ISA profiles
- Added 12 ISA feature classifications (36 total, including baseline): `RDRAND`, `RDSEED`, `RDPID`, `AVX-VNNI`, `GFNI` (legacy SSE, VEX, and EVEX), `AVX-512VNNI`, `AVX-512VBMI`, `AVX-512BITALG`, `AVX-512VPOPCNTDQ`, `AVX-512IFMA`, `AVX-512BF16`, and `AVX-512FP16` (EVEX maps 5, 6, and map 3 FP16 encodings).
- Fixed VEX-encoded AVX-512 opmask instructions (`kmov*`, `kand*`, `kadd*`, `kunpck*`, `ktest*`, `kshift*`), 256-bit AVX2 `vpshufhw`/`vpshuflw`/`vpblendvb`, and EVEX scalar FP / 512-bit BW / DQ classification.
- Added server microarchitecture profiles `icelake` (`icelake-server`), `zen4` (`genoa`), and `sapphirerapids` (`emeraldrapids`) while keeping `x86-64-v1` through `x86-64-v4` aligned with the x86-64 psABI.
- Updated the `avx512` group alias to expand all 11 AVX-512 variants and added `avx512-v4` for `avx512f`/`vl`/`bw`/`dq`.

### ELF and archive parsing
- Added extended ELF64 section numbering (`e_shnum == 0`, `SHN_XINDEX`, `SHT_SYMTAB_SHNDX`), `STT_GNU_IFUNC` symbol capture, and `PT_LOAD` executable segment fallback for section-header-stripped binaries.
- Preserved nested directory paths in GNU `//` archive string tables and added GNU thin archive (`!<thin>`) reading with canonicalized path-traversal and regular-file checks.

### CLI and reporting
- Added recursive non-symlink-following directory discovery (`-r`/`--recursive`, multiple `<path>...`) with aggregated batch reports across `text`, `json`, `sarif`, `markdown`, and `github` formats while preserving single-file output.
- Added `--format github` workflow annotations (`::error` / `::notice`) for `scan`, `check`, and `diff`.
- Added `-q`/`--quiet` mode, `--by-symbol` per-function breakdown, `--allow` exceptions (with `--forbid` precedence), `--flag=value` parsing, `--` end-of-options handling, and strict errors for unmatched `--section` filters.
- Added `isa-audit profiles` (`text`, `json`, `markdown`), `isa-audit completions <bash|zsh|fish>`, and `bench --format json`, `--section`, and `--out`.
- Populated SARIF 2.1.0 `tool.driver.rules`, `ruleIndex`, `invocations`, URI colon encoding, and `diff --format sarif`; added `sections_scanned` and `violations_truncated` to JSON reports; fixed backtick fence escaping in Markdown code spans.

### Performance and release packaging
- Replaced per-instruction `BTreeMap`/`BTreeSet` lookups in the decode hot loop with stack-allocated `[u64; IsaFeature::COUNT]` counters, a `u64` forbidden bitmask, and a single-entry cached symbol-span lookup for `--by-symbol`.
- Added Rust 1.75.0 MSRV verification in CI and expanded release builds to 6 targets (Linux x86-64 gnu/musl, Linux ARM64 gnu, macOS ARM64/x86-64, Windows x86-64).

## [0.4.0]

- Added `--format markdown` (alias `md`) for GitHub PR comments and `$GITHUB_STEP_SUMMARY`.
- Added `--out <FILE>` to write reports to disk instead of stdout across `scan`, `check`, and `diff`.

## [0.3.0]

- Added Unix `ar` (`.a`) static archive scanning for GNU and BSD archive formats, including member-attributed findings and archive diffing.
- Added decoder classification for `SHA-NI`, `VAES`, and `VPCLMULQDQ`.

## [0.2.0]

- Added `isa-audit diff <before> <after>` with `--fail-on-regression` for tracking ISA changes between builds.
- Added multi-platform GitHub Actions release workflow and `CONTRIBUTING.md`.

## [0.1.0]

- Initial zero-dependency x86-64 ELF64 parser, legacy/REX/VEX/EVEX instruction decoder, microarchitecture policy checker (`scan`, `check`, `bench`), and `text`, `json`, and `sarif` output formats.

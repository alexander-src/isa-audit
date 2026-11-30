# Changelog

All notable changes to `isa-audit` are documented here.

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

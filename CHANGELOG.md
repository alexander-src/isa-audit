# Changelog

All notable changes to `isa-audit` are documented here.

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

# `isa-audit` Engineering Specification

## 1. Problem Statement

When building portable Linux binaries, binary relinkers, or instruction-lowering passes (such as lowering FMA3 or AVX2 down to baseline AVX or x86-64-v2 for older CPUs), a single accidental compiler-emitted or unlowered instruction causes `SIGILL` at runtime, often inside a cold error path that tests do not reach.

`isa-audit` is a standalone, zero-dependency static binary auditor and CI gate that scans x86-64 ELF64 binaries, static archives, and directory trees, decodes executable sections, classifies CPU ISA extensions, attributes offending instructions to files, archive members, symbols, and virtual addresses, and fails CI when forbidden extensions or regressions appear.

## 2. Constraints

1. Zero external crates: `Cargo.toml` `[dependencies]` stays empty to guarantee deterministic offline builds with no third-party supply-chain exposure.
2. Safe Rust only: `#![forbid(unsafe_code)]` applies across the entire crate. Binary parsing uses explicit bounds-checked slice reads and checked arithmetic.
3. MSRV Rust 1.75.0: all library, CLI, and test code compiles and passes under Rust 1.75.0.
4. Adversarial input safety: truncated headers, extended section indices, overlapping spans, symlink loops, path-traversal thin archive entries, and non-ELF files must return typed errors or be skipped safely without panicking.
5. Ground-truth verification: decoder accuracy is verified with byte-level unit tests and live C++ kernels compiled by `g++` across `-m*` ISA flags.

## 3. Functional Requirements

### 3.1 Supported Input Formats
- 64-bit little-endian ELF (`ELFCLASS64`, `ELFDATA2LSB`, `EM_X86_64`), including extended section numbering (`e_shnum == 0`, `SHN_XINDEX`, `SHT_SYMTAB_SHNDX`), `STT_FUNC` and `STT_GNU_IFUNC` symbols, and `PT_LOAD` (`PF_X`) fallback when section headers are stripped.
- Unix `ar` static archives (`!<arch>\n`, GNU and BSD long names including nested GNU `//` paths) and GNU thin archives (`!<thin>\n`) with canonicalized path-traversal and regular-file checks.
- Directory trees via non-symlink-following lexicographical walks (`-r`/`--recursive`) with 20-byte header sniffing that skips non-matching files into `skipped_non_elf`.

### 3.2 Tracked x86-64 ISA Features (36 total)
- Baseline and SSE lineage: `baseline`, `sse3`, `ssse3`, `sse4.1`, `sse4.2`, `popcnt`, `pclmulqdq`, `aes`
- Crypto, RNG, bit manipulation, and misc: `vaes`, `vpclmulqdq`, `gfni`, `movbe`, `lzcnt`, `bmi1`, `bmi2`, `adx`, `sha`, `rdrand`, `rdseed`, `rdpid`, `f16c`
- Vector and matrix extensions: `avx`, `avx2`, `fma3`, `avxvnni`
- AVX-512 family (11 variants): `avx512f`, `avx512vl`, `avx512bw`, `avx512dq`, `avx512vnni`, `avx512vbmi`, `avx512bitalg`, `avx512vpopcntdq`, `avx512ifma`, `avx512bf16`, `avx512fp16`

### 3.3 Microarchitecture Target Profiles
- `x86-64-v1` (aliases `x86-64`, `v1`, `baseline`): baseline SSE/SSE2
- `x86-64-v2` (`v2`): v1 + `sse3`, `ssse3`, `sse4.1`, `sse4.2`, `popcnt`
- `avx-no-fma` (`avx`, `sandybridge`): v2 + `avx`, `aes`, `pclmulqdq`
- `x86-64-v3` (`v3`): v2 + `avx`, `avx2`, `fma3`, `bmi1`, `bmi2`, `f16c`, `lzcnt`, `movbe`, `aes`, `pclmulqdq`
- `x86-64-v4` (`v4`): v3 + `avx512f`, `avx512vl`, `avx512bw`, `avx512dq` (strict x86-64 psABI)
- `icelake` (`icelake-server`): v4 + `vaes`, `vpclmulqdq`, `sha`, `rdpid`, `rdrand`, `rdseed`, `adx`, `gfni`, `avx512vnni`, `avx512vbmi`, `avx512bitalg`, `avx512vpopcntdq`, `avx512ifma`
- `zen4` (`genoa`): `icelake` + `avx512bf16`
- `sapphirerapids` (`emeraldrapids`): `zen4` + `avxvnni`, `avx512fp16`

### 3.4 CLI Interface
- `isa-audit scan <path>... [-r] [-q] [--format text|json|sarif|markdown|github] [--out FILE] [--section NAME] [--by-symbol] [--top N]`
- `isa-audit check <path>... [--target PROFILE] [--allow FEAT,...] [--forbid FEAT,...] [-r] [-q] [--format text|json|sarif|markdown|github] [--out FILE] [--section NAME] [--by-symbol] [--max-findings N] [--top N]`
- `isa-audit diff <before> <after> [-q] [--format text|json|sarif|markdown|github] [--out FILE] [--section NAME] [--fail-on-regression]`
- `isa-audit bench <binary|archive.a> [--iterations N] [--format text|json] [--section NAME] [--out FILE]`
- `isa-audit profiles [--format text|json|markdown] [--out FILE]`
- `isa-audit completions <bash|zsh|fish> [--out FILE]`

Exit codes:
- `0`: scan succeeded, policy passed, or no regression detected.
- `1`: policy check failed or `--fail-on-regression` detected newly introduced ISA extensions.
- `2`: invalid arguments, unmatched `--section`, I/O error, empty directory scan, or malformed ELF/archive.

## 4. Non-Goals
- Full symbolic disassembly (mnemonics are classified into ISA family and instruction class labels rather than replicating full operand printers).
- Control-flow graph reconstruction (function-symbol-resynchronized linear sweep handles standard compiler output while staying single-pass O(n)).

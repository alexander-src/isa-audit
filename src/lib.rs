#![forbid(unsafe_code)]

//! `isa-audit`: Zero-dependency x86-64, AArch64, and RISC-V 64 ELF64, Mach-O, and PE32+ binary ISA feature auditor and CI gate.

pub mod analyzer;
pub mod archive;
pub mod baseline_diff;
pub mod bench;
pub mod completions;
pub mod config;
pub mod decoder;
pub mod decoder_aarch64;
pub mod decoder_riscv64;
pub mod diff;
pub mod elf;
pub mod explain;
pub mod host;
pub mod html;
pub mod isa;
pub mod junit;
pub mod macho;
pub mod manpage;
pub mod matrix;
pub mod pe;
pub mod report;
pub mod snapshot;
pub mod summary;
pub mod walk;

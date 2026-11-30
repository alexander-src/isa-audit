#![forbid(unsafe_code)]

//! `isa-audit`: Zero-dependency x86-64 and AArch64 ELF64 binary ISA feature auditor and CI verification gate.

pub mod analyzer;
pub mod archive;
pub mod completions;
pub mod config;
pub mod decoder;
pub mod decoder_aarch64;
pub mod diff;
pub mod elf;
pub mod isa;
pub mod manpage;
pub mod report;
pub mod walk;

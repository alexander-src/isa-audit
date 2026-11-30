use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::isa::TargetArch;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const SHT_SYMTAB_SHNDX: u32 = 18;
const SHF_EXECINSTR: u64 = 0x4;

const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;
const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xFF00;
const SHN_XINDEX: u16 = 0xFFFF;
const ET_REL: u16 = 1;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_SHDR_SIZE: usize = 64;
const ELF64_SYM_SIZE: usize = 24;
const ELF64_SHNDX_SIZE: usize = 4;

/// Typed errors returned while parsing an ELF64 binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    TooSmall { expected: usize, actual: usize },
    BadMagic,
    UnsupportedClass(u8),
    UnsupportedEndianness(u8),
    UnsupportedMachine(u16),
    InvalidSectionTable(String),
    OutOfBounds(&'static str),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElfError::TooSmall { expected, actual } => {
                write!(
                    f,
                    "input too small for ELF64 header (need {expected} bytes, got {actual})"
                )
            }
            ElfError::BadMagic => write!(f, "file does not start with ELF magic bytes"),
            ElfError::UnsupportedClass(c) => {
                write!(
                    f,
                    "unsupported ELF class {c} (only 64-bit ELFCLASS64 supported)"
                )
            }
            ElfError::UnsupportedEndianness(e) => {
                write!(
                    f,
                    "unsupported ELF endianness {e} (only little-endian ELFDATA2LSB supported)"
                )
            }
            ElfError::UnsupportedMachine(m) => {
                write!(
                    f,
                    "unsupported ELF machine {m} (only x86-64 / EM_X86_64=62, aarch64 / EM_AARCH64=183, and riscv64 / EM_RISCV=243 supported)"
                )
            }
            ElfError::InvalidSectionTable(msg) => write!(f, "invalid ELF section table: {msg}"),
            ElfError::OutOfBounds(ctx) => write!(f, "ELF field points outside file bounds: {ctx}"),
        }
    }
}

impl std::error::Error for ElfError {}

/// An executable `SHT_PROGBITS` section (or `PT_LOAD` `PF_X` segment fallback) extracted from an ELF64 file.
#[derive(Debug, Clone)]
pub struct ExecSection<'a> {
    pub index: u32,
    pub name: String,
    pub vaddr: u64,
    pub offset: u64,
    pub bytes: &'a [u8],
}

/// A function symbol span used for attribution and decoder resynchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSpan {
    pub name: String,
    pub section_index: u32,
    pub addr: u64,
    pub size: u64,
    /// True when the symbol originated from an `STT_GNU_IFUNC` (type 10) ELF symbol entry.
    pub is_ifunc: bool,
}

/// Parsed view over an x86-64 or AArch64 ELF64 binary.
#[derive(Debug)]
pub struct ElfBinary<'a> {
    pub arch: TargetArch,
    pub elf_type: u16,
    pub entry_point: u64,
    pub exec_sections: Vec<ExecSection<'a>>,
    pub symbols: Vec<SymbolSpan>,
}

/// Selectively loaded ELF64 binary holding only executable sections and parsed symbols.
/// Avoids reading large non-executable sections (such as `.rodata`, `.eh_frame`, and `.data`)
/// from disk, reducing both I/O time and peak RSS on large binaries.
pub(crate) struct OwnedSelectiveElf {
    pub arch: TargetArch,
    pub elf_type: u16,
    pub entry_point: u64,
    pub available_exec_names: Vec<String>,
    pub exec_sections: Vec<(u32, String, u64, u64, Vec<u8>)>,
    pub symbols: Vec<SymbolSpan>,
}

fn read_exact_at(file: &mut File, offset: u64, len: usize) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn parse_symtab_into(
    elf_type: u16,
    sym_bytes: &[u8],
    entsize: u64,
    strtab: &[u8],
    symtab_shndx: Option<&[u8]>,
    symbols: &mut Vec<SymbolSpan>,
) {
    let step = match usize::try_from(entsize) {
        Ok(s) if s >= ELF64_SYM_SIZE => s,
        _ => return,
    };
    let approx = (sym_bytes.len() / step) / 2;
    symbols.reserve(approx.min(262_144));
    let mut pos = 0usize;
    let mut sym_idx = 0usize;
    while let Some(end) = pos.checked_add(ELF64_SYM_SIZE) {
        if end > sym_bytes.len() {
            break;
        }
        let st_info = sym_bytes[pos + 4];
        let st_type = st_info & 0x0F;
        // Fast reject non-function symbols before reading name/value/size.
        if matches!(st_type, STT_FUNC | STT_GNU_IFUNC) {
            let st_shndx = u16::from_le_bytes([sym_bytes[pos + 6], sym_bytes[pos + 7]]);
            let resolved_shndx = if st_shndx == SHN_XINDEX {
                symtab_shndx.and_then(|table| {
                    let off = sym_idx.checked_mul(ELF64_SHNDX_SIZE)?;
                    let end = off.checked_add(ELF64_SHNDX_SIZE)?;
                    let slice = table.get(off..end)?;
                    let idx = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                    (idx != u32::from(SHN_UNDEF)).then_some(idx)
                })
            } else if st_shndx == SHN_UNDEF || st_shndx >= SHN_LORESERVE {
                None
            } else {
                Some(u32::from(st_shndx))
            };

            if let Some(section_index) = resolved_shndx {
                let st_value = u64::from_le_bytes([
                    sym_bytes[pos + 8],
                    sym_bytes[pos + 9],
                    sym_bytes[pos + 10],
                    sym_bytes[pos + 11],
                    sym_bytes[pos + 12],
                    sym_bytes[pos + 13],
                    sym_bytes[pos + 14],
                    sym_bytes[pos + 15],
                ]);
                // In ET_REL object files, the first function in a section legitimately
                // lives at st_value == 0, so we filter undefined imports via st_shndx.
                if elf_type == ET_REL || st_value != 0 {
                    let st_name = u32::from_le_bytes([
                        sym_bytes[pos],
                        sym_bytes[pos + 1],
                        sym_bytes[pos + 2],
                        sym_bytes[pos + 3],
                    ]);
                    let name = read_cstr(strtab, st_name);
                    if !name.is_empty() {
                        let st_size = u64::from_le_bytes([
                            sym_bytes[pos + 16],
                            sym_bytes[pos + 17],
                            sym_bytes[pos + 18],
                            sym_bytes[pos + 19],
                            sym_bytes[pos + 20],
                            sym_bytes[pos + 21],
                            sym_bytes[pos + 22],
                            sym_bytes[pos + 23],
                        ]);
                        symbols.push(SymbolSpan {
                            name,
                            section_index,
                            addr: st_value,
                            size: st_size,
                            is_ifunc: st_type == STT_GNU_IFUNC,
                        });
                    }
                }
            }
        }
        sym_idx += 1;
        pos = match pos.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
}

fn sort_and_dedup_symbols(symbols: &mut Vec<SymbolSpan>) {
    symbols.sort_by(|a, b| {
        a.section_index
            .cmp(&b.section_index)
            .then_with(|| a.addr.cmp(&b.addr))
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| b.is_ifunc.cmp(&a.is_ifunc))
    });
    symbols.dedup_by(|later, kept| {
        if later.section_index == kept.section_index
            && later.addr == kept.addr
            && later.size == kept.size
        {
            kept.is_ifunc |= later.is_ifunc;
            true
        } else {
            false
        }
    });
}

/// Attempts to selectively load only executable sections and symbol tables from a large
/// standalone ELF64 file on disk. Returns `None` on any non-ELF, stripped, or malformed
/// input so the caller falls back to full `fs::read` + `ElfBinary::parse` with identical errors.
pub(crate) fn try_load_selective_elf(
    path: &Path,
    file_len: u64,
    section_filter: Option<&str>,
) -> Option<OwnedSelectiveElf> {
    if file_len < ELF64_EHDR_SIZE as u64 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut ehdr = [0u8; ELF64_EHDR_SIZE];
    file.read_exact(&mut ehdr).ok()?;

    if ehdr[0..4] != ELF_MAGIC || ehdr[4] != ELFCLASS64 || ehdr[5] != ELFDATA2LSB {
        return None;
    }
    let elf_type = u16::from_le_bytes([ehdr[16], ehdr[17]]);
    let machine = u16::from_le_bytes([ehdr[18], ehdr[19]]);
    let arch = match machine {
        EM_X86_64 => TargetArch::X86_64,
        EM_AARCH64 => TargetArch::AArch64,
        EM_RISCV => TargetArch::RiscV64,
        _ => return None,
    };
    let entry_point = u64::from_le_bytes(ehdr[24..32].try_into().ok()?);
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().ok()?);
    let e_shentsize = u16::from_le_bytes([ehdr[58], ehdr[59]]) as usize;
    let e_shnum_raw = u16::from_le_bytes([ehdr[60], ehdr[61]]);
    let e_shstrndx_raw = u16::from_le_bytes([ehdr[62], ehdr[63]]);

    if e_shoff == 0 || e_shentsize < ELF64_SHDR_SIZE {
        return None;
    }

    let (e_shnum, e_shstrndx) = if e_shnum_raw == 0 || e_shstrndx_raw == SHN_XINDEX {
        let sh0_end = e_shoff.checked_add(e_shentsize as u64)?;
        if sh0_end > file_len {
            return None;
        }
        let sh0 = read_exact_at(&mut file, e_shoff, e_shentsize)?;
        let sh0_size = u64::from_le_bytes(sh0[32..40].try_into().ok()?);
        let sh0_link = u32::from_le_bytes(sh0[40..44].try_into().ok()?);
        let shnum = if e_shnum_raw == 0 {
            if sh0_size == 0 {
                return None;
            }
            usize::try_from(sh0_size).ok()?
        } else {
            e_shnum_raw as usize
        };
        let shstrndx = if e_shstrndx_raw == SHN_XINDEX {
            sh0_link as usize
        } else {
            e_shstrndx_raw as usize
        };
        (shnum, shstrndx)
    } else {
        (e_shnum_raw as usize, e_shstrndx_raw as usize)
    };

    if u32::try_from(e_shnum).is_err() {
        return None;
    }
    let total_sh_bytes = e_shentsize.checked_mul(e_shnum)?;
    let sh_end = e_shoff.checked_add(total_sh_bytes as u64)?;
    if sh_end > file_len {
        return None;
    }

    let sh_table = read_exact_at(&mut file, e_shoff, total_sh_bytes)?;
    let mut raw_sections = Vec::with_capacity(e_shnum);
    for idx in 0..e_shnum {
        let base = idx * e_shentsize;
        raw_sections.push(RawSectionHeader {
            sh_name: read_u32_le(&sh_table, base, "sh_name").ok()?,
            sh_type: read_u32_le(&sh_table, base + 4, "sh_type").ok()?,
            sh_flags: read_u64_le(&sh_table, base + 8, "sh_flags").ok()?,
            sh_addr: read_u64_le(&sh_table, base + 16, "sh_addr").ok()?,
            sh_offset: read_u64_le(&sh_table, base + 24, "sh_offset").ok()?,
            sh_size: read_u64_le(&sh_table, base + 32, "sh_size").ok()?,
            sh_link: read_u32_le(&sh_table, base + 40, "sh_link").ok()?,
            sh_entsize: read_u64_le(&sh_table, base + 56, "sh_entsize").ok()?,
        });
    }

    let check_bounds = |off: u64, sz: u64| -> Option<usize> {
        let len = usize::try_from(sz).ok()?;
        let end = off.checked_add(sz)?;
        (end <= file_len).then_some(len)
    };

    let shstrtab: Vec<u8> = if e_shstrndx < raw_sections.len() {
        let sh = raw_sections[e_shstrndx];
        if sh.sh_type == SHT_STRTAB {
            let len = check_bounds(sh.sh_offset, sh.sh_size)?;
            read_exact_at(&mut file, sh.sh_offset, len)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Load optional SHT_SYMTAB_SHNDX tables (typically absent unless >65k sections).
    let mut symtab_shndx_map: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for sh in &raw_sections {
        if sh.sh_type == SHT_SYMTAB_SHNDX
            && sh.sh_size > 0
            && (sh.sh_entsize == 0 || sh.sh_entsize >= ELF64_SHNDX_SIZE as u64)
        {
            if let Some(len) = check_bounds(sh.sh_offset, sh.sh_size) {
                if let Some(bytes) = read_exact_at(&mut file, sh.sh_offset, len) {
                    symtab_shndx_map.insert(sh.sh_link, bytes);
                }
            }
        }
    }

    // Parse symbols FIRST and immediately drop temporary symtab/strtab buffers before reading .text,
    // minimizing peak live RSS!
    let mut strtab_cache: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut symbols = Vec::new();
    for (sec_idx, sh) in raw_sections.iter().enumerate() {
        if matches!(sh.sh_type, SHT_SYMTAB | SHT_DYNSYM) && sh.sh_size > 0 {
            let entsize = if sh.sh_entsize == 0 {
                ELF64_SYM_SIZE as u64
            } else {
                sh.sh_entsize
            };
            if entsize < ELF64_SYM_SIZE as u64 {
                continue;
            }
            let Some(sym_len) = check_bounds(sh.sh_offset, sh.sh_size) else {
                continue;
            };
            let Some(sym_bytes) = read_exact_at(&mut file, sh.sh_offset, sym_len) else {
                continue;
            };
            let link = sh.sh_link as usize;
            let strtab_slice: &[u8] = if let Some(str_sh) = raw_sections.get(link) {
                if str_sh.sh_type == SHT_STRTAB {
                    strtab_cache
                        .entry(link)
                        .or_insert_with(|| {
                            check_bounds(str_sh.sh_offset, str_sh.sh_size)
                                .and_then(|l| read_exact_at(&mut file, str_sh.sh_offset, l))
                                .unwrap_or_default()
                        })
                        .as_slice()
                } else {
                    &[]
                }
            } else {
                &[]
            };
            let shndx = symtab_shndx_map.get(&(sec_idx as u32)).map(Vec::as_slice);
            parse_symtab_into(
                elf_type,
                &sym_bytes,
                entsize,
                strtab_slice,
                shndx,
                &mut symbols,
            );
        }
    }
    drop(strtab_cache);
    drop(symtab_shndx_map);
    sort_and_dedup_symbols(&mut symbols);

    // Now load executable SHT_PROGBITS sections (validating bounds of all exec sections first).
    let mut available_exec_names = Vec::new();
    let mut exec_sections = Vec::new();
    for (sec_idx, sh) in raw_sections.iter().enumerate() {
        if sh.sh_type == SHT_PROGBITS && (sh.sh_flags & SHF_EXECINSTR) != 0 && sh.sh_size > 0 {
            let len = check_bounds(sh.sh_offset, sh.sh_size)?;
            let mut name = read_cstr(&shstrtab, sh.sh_name);
            if name.is_empty() {
                name = format!("<exec@0x{:x}>", sh.sh_addr);
            }
            available_exec_names.push(name.clone());
            if let Some(req) = section_filter {
                if name != req {
                    continue;
                }
            }
            let bytes = read_exact_at(&mut file, sh.sh_offset, len)?;
            exec_sections.push((sec_idx as u32, name, sh.sh_addr, sh.sh_offset, bytes));
        }
    }

    Some(OwnedSelectiveElf {
        arch,
        elf_type,
        entry_point,
        available_exec_names,
        exec_sections,
        symbols,
    })
}

#[derive(Debug, Clone, Copy)]
struct RawSectionHeader {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
}

fn read_u16_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u16, ElfError> {
    let end = off.checked_add(2).ok_or(ElfError::OutOfBounds(ctx))?;
    let slice = data.get(off..end).ok_or(ElfError::OutOfBounds(ctx))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u32, ElfError> {
    let end = off.checked_add(4).ok_or(ElfError::OutOfBounds(ctx))?;
    let slice = data.get(off..end).ok_or(ElfError::OutOfBounds(ctx))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u64, ElfError> {
    let end = off.checked_add(8).ok_or(ElfError::OutOfBounds(ctx))?;
    let slice = data.get(off..end).ok_or(ElfError::OutOfBounds(ctx))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn slice_range<'a>(
    data: &'a [u8],
    offset: u64,
    size: u64,
    ctx: &'static str,
) -> Result<&'a [u8], ElfError> {
    let start = usize::try_from(offset).map_err(|_| ElfError::OutOfBounds(ctx))?;
    let len = usize::try_from(size).map_err(|_| ElfError::OutOfBounds(ctx))?;
    let end = start.checked_add(len).ok_or(ElfError::OutOfBounds(ctx))?;
    data.get(start..end).ok_or(ElfError::OutOfBounds(ctx))
}

fn read_cstr(strtab: &[u8], offset: u32) -> String {
    let start = offset as usize;
    if start >= strtab.len() {
        return String::new();
    }
    let tail = &strtab[start..];
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..nul]).into_owned()
}

fn parse_pt_load_exec_segments<'a>(
    data: &'a [u8],
    e_phoff: u64,
    e_phentsize: usize,
    e_phnum: usize,
) -> Result<Vec<ExecSection<'a>>, ElfError> {
    if e_phoff == 0 || e_phnum == 0 {
        return Err(ElfError::InvalidSectionTable(
            "binary has no section headers or program headers".to_string(),
        ));
    }
    if e_phentsize < ELF64_PHDR_SIZE {
        return Err(ElfError::InvalidSectionTable(format!(
            "e_phentsize ({e_phentsize}) smaller than ELF64 program header ({ELF64_PHDR_SIZE})"
        )));
    }

    let phoff_usize = usize::try_from(e_phoff).map_err(|_| ElfError::OutOfBounds("e_phoff"))?;
    let total_ph_bytes = e_phentsize
        .checked_mul(e_phnum)
        .ok_or(ElfError::OutOfBounds("program header table size"))?;
    let ph_end = phoff_usize
        .checked_add(total_ph_bytes)
        .ok_or(ElfError::OutOfBounds("program header table end"))?;
    if ph_end > data.len() {
        return Err(ElfError::OutOfBounds("program header table"));
    }

    let mut exec_sections = Vec::new();
    for idx in 0..e_phnum {
        let base = phoff_usize + idx * e_phentsize;
        let p_type = read_u32_le(data, base, "p_type")?;
        let p_flags = read_u32_le(data, base + 4, "p_flags")?;
        let p_offset = read_u64_le(data, base + 8, "p_offset")?;
        let p_vaddr = read_u64_le(data, base + 16, "p_vaddr")?;
        let p_filesz = read_u64_le(data, base + 32, "p_filesz")?;

        if p_type == PT_LOAD && (p_flags & PF_X) != 0 && p_filesz > 0 {
            let bytes = slice_range(data, p_offset, p_filesz, "executable PT_LOAD segment")?;
            exec_sections.push(ExecSection {
                index: idx as u32,
                name: format!("<pt_load@0x{p_vaddr:x}>"),
                vaddr: p_vaddr,
                offset: p_offset,
                bytes,
            });
        }
    }

    Ok(exec_sections)
}

impl<'a> ElfBinary<'a> {
    /// Parses an x86-64 ELF64 binary completely in memory with zero `unsafe` code.
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        if data.len() < ELF64_EHDR_SIZE {
            return Err(ElfError::TooSmall {
                expected: ELF64_EHDR_SIZE,
                actual: data.len(),
            });
        }
        if data[0..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        if data[4] != ELFCLASS64 {
            return Err(ElfError::UnsupportedClass(data[4]));
        }
        if data[5] != ELFDATA2LSB {
            return Err(ElfError::UnsupportedEndianness(data[5]));
        }

        let elf_type = read_u16_le(data, 16, "e_type")?;
        let machine = read_u16_le(data, 18, "e_machine")?;
        let arch = match machine {
            EM_X86_64 => TargetArch::X86_64,
            EM_AARCH64 => TargetArch::AArch64,
            EM_RISCV => TargetArch::RiscV64,
            other => return Err(ElfError::UnsupportedMachine(other)),
        };

        let entry_point = read_u64_le(data, 24, "e_entry")?;
        let e_phoff = read_u64_le(data, 32, "e_phoff")?;
        let e_shoff = read_u64_le(data, 40, "e_shoff")?;
        let e_phentsize = read_u16_le(data, 54, "e_phentsize")? as usize;
        let e_phnum = read_u16_le(data, 56, "e_phnum")? as usize;
        let e_shentsize = read_u16_le(data, 58, "e_shentsize")? as usize;
        let e_shnum_raw = read_u16_le(data, 60, "e_shnum")?;
        let e_shstrndx_raw = read_u16_le(data, 62, "e_shstrndx")?;

        // Fallback for section-header-stripped ELF64 binaries: scan executable PT_LOAD segments.
        if e_shoff == 0 {
            let exec_sections = parse_pt_load_exec_segments(data, e_phoff, e_phentsize, e_phnum)?;
            return Ok(ElfBinary {
                arch,
                elf_type,
                entry_point,
                exec_sections,
                symbols: Vec::new(),
            });
        }

        if e_shentsize < ELF64_SHDR_SIZE {
            return Err(ElfError::InvalidSectionTable(format!(
                "e_shentsize ({e_shentsize}) smaller than ELF64 section header ({ELF64_SHDR_SIZE})"
            )));
        }

        let shoff_usize = usize::try_from(e_shoff).map_err(|_| ElfError::OutOfBounds("e_shoff"))?;

        // Support ELF64 extended section numbering:
        // - e_shnum == 0 -> real count lives in section 0 sh_size
        // - e_shstrndx == SHN_XINDEX (0xFFFF) -> real index lives in section 0 sh_link
        let (e_shnum, e_shstrndx) = if e_shnum_raw == 0 || e_shstrndx_raw == SHN_XINDEX {
            let sh0_end = shoff_usize
                .checked_add(e_shentsize)
                .ok_or(ElfError::OutOfBounds("section header 0"))?;
            if sh0_end > data.len() {
                return Err(ElfError::OutOfBounds("section header 0"));
            }
            let sh0_size = read_u64_le(data, shoff_usize + 32, "sh0.sh_size")?;
            let sh0_link = read_u32_le(data, shoff_usize + 40, "sh0.sh_link")?;

            let shnum = if e_shnum_raw == 0 {
                if sh0_size == 0 {
                    return Err(ElfError::InvalidSectionTable(
                        "binary has no section headers".to_string(),
                    ));
                }
                usize::try_from(sh0_size).map_err(|_| ElfError::OutOfBounds("sh0.sh_size"))?
            } else {
                e_shnum_raw as usize
            };
            let shstrndx = if e_shstrndx_raw == SHN_XINDEX {
                sh0_link as usize
            } else {
                e_shstrndx_raw as usize
            };
            (shnum, shstrndx)
        } else {
            (e_shnum_raw as usize, e_shstrndx_raw as usize)
        };

        if u32::try_from(e_shnum).is_err() {
            return Err(ElfError::OutOfBounds("section count exceeds u32"));
        }

        let total_sh_bytes = e_shentsize
            .checked_mul(e_shnum)
            .ok_or(ElfError::OutOfBounds("section header table size"))?;
        let sh_end = shoff_usize
            .checked_add(total_sh_bytes)
            .ok_or(ElfError::OutOfBounds("section header table end"))?;
        if sh_end > data.len() {
            return Err(ElfError::OutOfBounds("section header table"));
        }

        let mut raw_sections = Vec::with_capacity(e_shnum);
        for idx in 0..e_shnum {
            let base = shoff_usize + idx * e_shentsize;
            raw_sections.push(RawSectionHeader {
                sh_name: read_u32_le(data, base, "sh_name")?,
                sh_type: read_u32_le(data, base + 4, "sh_type")?,
                sh_flags: read_u64_le(data, base + 8, "sh_flags")?,
                sh_addr: read_u64_le(data, base + 16, "sh_addr")?,
                sh_offset: read_u64_le(data, base + 24, "sh_offset")?,
                sh_size: read_u64_le(data, base + 32, "sh_size")?,
                sh_link: read_u32_le(data, base + 40, "sh_link")?,
                sh_entsize: read_u64_le(data, base + 56, "sh_entsize")?,
            });
        }

        let shstrtab: &[u8] = if e_shstrndx < raw_sections.len() {
            let sh = raw_sections[e_shstrndx];
            if sh.sh_type == SHT_STRTAB {
                slice_range(data, sh.sh_offset, sh.sh_size, "shstrtab")?
            } else {
                &[]
            }
        } else {
            &[]
        };

        // Index optional SHT_SYMTAB_SHNDX tables by their linked symbol table section index.
        let mut symtab_shndx_map: BTreeMap<u32, &'a [u8]> = BTreeMap::new();
        for sh in &raw_sections {
            if sh.sh_type == SHT_SYMTAB_SHNDX
                && sh.sh_size > 0
                && (sh.sh_entsize == 0 || sh.sh_entsize >= ELF64_SHNDX_SIZE as u64)
            {
                if let Ok(shndx_bytes) = slice_range(data, sh.sh_offset, sh.sh_size, "symtab_shndx")
                {
                    symtab_shndx_map.insert(sh.sh_link, shndx_bytes);
                }
            }
        }

        let mut exec_sections = Vec::new();
        let mut symbols = Vec::new();

        for (sec_idx, sh) in raw_sections.iter().enumerate() {
            let sec_idx_u32 = sec_idx as u32;
            if sh.sh_type == SHT_PROGBITS && (sh.sh_flags & SHF_EXECINSTR) != 0 && sh.sh_size > 0 {
                let bytes = slice_range(data, sh.sh_offset, sh.sh_size, "executable section")?;
                let mut name = read_cstr(shstrtab, sh.sh_name);
                if name.is_empty() {
                    name = format!("<exec@0x{:x}>", sh.sh_addr);
                }
                exec_sections.push(ExecSection {
                    index: sec_idx_u32,
                    name,
                    vaddr: sh.sh_addr,
                    offset: sh.sh_offset,
                    bytes,
                });
            } else if matches!(sh.sh_type, SHT_SYMTAB | SHT_DYNSYM) && sh.sh_size > 0 {
                let entsize = if sh.sh_entsize == 0 {
                    ELF64_SYM_SIZE as u64
                } else {
                    sh.sh_entsize
                };
                if entsize < ELF64_SYM_SIZE as u64 {
                    continue;
                }
                let link = sh.sh_link as usize;
                let strtab = match raw_sections.get(link) {
                    Some(str_sh) if str_sh.sh_type == SHT_STRTAB => {
                        slice_range(data, str_sh.sh_offset, str_sh.sh_size, "symbol strtab")
                            .unwrap_or(&[])
                    }
                    _ => &[],
                };
                let symtab_shndx = symtab_shndx_map.get(&sec_idx_u32).copied();
                if let Ok(sym_bytes) = slice_range(data, sh.sh_offset, sh.sh_size, "symtab") {
                    parse_symtab_into(
                        elf_type,
                        sym_bytes,
                        entsize,
                        strtab,
                        symtab_shndx,
                        &mut symbols,
                    );
                }
            }
        }

        sort_and_dedup_symbols(&mut symbols);

        Ok(ElfBinary {
            arch,
            elf_type,
            entry_point,
            exec_sections,
            symbols,
        })
    }

    /// Resolves a virtual address inside a specific executable section to its function symbol.
    pub fn resolve_symbol(&self, section_index: u32, vaddr: u64) -> Option<(&str, u64)> {
        let (sym_idx, _) = self.resolve_symbol_cached(section_index, vaddr);
        let sym = &self.symbols[sym_idx?];
        Some((sym.name.as_str(), vaddr - sym.addr))
    }

    /// Resolves `vaddr` within `section_index` to `(symbol_idx_in_symbols, valid_end_vaddr)`.
    /// The returned `Option<usize>` resolution is guaranteed identical for all addresses in
    /// `vaddr..valid_end_vaddr`, enabling sequential single-entry caching without losing
    /// overlapping-symbol fidelity.
    pub(crate) fn resolve_symbol_cached(
        &self,
        section_index: u32,
        vaddr: u64,
    ) -> (Option<usize>, u64) {
        if self.symbols.is_empty() {
            return (None, u64::MAX);
        }
        let sec_start = self
            .symbols
            .partition_point(|s| s.section_index < section_index);
        let sec_end = self
            .symbols
            .partition_point(|s| s.section_index <= section_index);
        let slice = &self.symbols[sec_start..sec_end];
        if slice.is_empty() {
            return (None, u64::MAX);
        }

        let idx = slice.partition_point(|s| s.addr <= vaddr);
        let next_addr = slice.get(idx).map(|s| s.addr).unwrap_or(u64::MAX);
        if idx == 0 {
            return (None, next_addr);
        }
        // Walk backwards across co-located aliases if needed.
        for (rev_off, sym) in slice[..idx].iter().rev().take(8).enumerate() {
            let offset = vaddr - sym.addr;
            if sym.size > 0 && offset < sym.size {
                let global_idx = sec_start + (idx - 1 - rev_off);
                let valid_end = sym.addr.saturating_add(sym.size).min(next_addr);
                return (Some(global_idx), valid_end);
            }
        }
        // Fallback: if symbol has st_size == 0 (assembly label), allow small proximity window.
        let nearest = &slice[idx - 1];
        if nearest.size == 0 && vaddr - nearest.addr < 0x1000 {
            let global_idx = sec_start + (idx - 1);
            let valid_end = nearest.addr.saturating_add(0x1000).min(next_addr);
            return (Some(global_idx), valid_end);
        }
        (None, next_addr)
    }

    /// Monotonic-cursor variant of `resolve_symbol_cached` operating on a pre-sliced
    /// section symbol range `sec_lo..sec_hi`.
    ///
    /// Callers must pass non-decreasing `vaddr` values within the same `section_index`.
    #[inline]
    pub(crate) fn resolve_symbol_monotonic(
        &self,
        sec_lo: usize,
        sec_hi: usize,
        cursor: &mut usize,
        vaddr: u64,
    ) -> (Option<usize>, u64) {
        let slice = &self.symbols[sec_lo..sec_hi];
        if slice.is_empty() {
            return (None, u64::MAX);
        }
        let mut idx = *cursor;
        if idx < slice.len() && slice[idx].addr <= vaddr {
            let mut steps = 0usize;
            while idx < slice.len() && slice[idx].addr <= vaddr && steps < 8 {
                idx += 1;
                steps += 1;
            }
            if idx < slice.len() && slice[idx].addr <= vaddr {
                idx += slice[idx..].partition_point(|s| s.addr <= vaddr);
            }
            *cursor = idx;
        }
        let next_addr = slice.get(idx).map(|s| s.addr).unwrap_or(u64::MAX);
        if idx == 0 {
            return (None, next_addr);
        }
        for (rev_off, sym) in slice[..idx].iter().rev().take(8).enumerate() {
            let offset = vaddr - sym.addr;
            if sym.size > 0 && offset < sym.size {
                let global_idx = sec_lo + (idx - 1 - rev_off);
                let valid_end = sym.addr.saturating_add(sym.size).min(next_addr);
                return (Some(global_idx), valid_end);
            }
        }
        let nearest = &slice[idx - 1];
        if nearest.size == 0 && vaddr - nearest.addr < 0x1000 {
            let global_idx = sec_lo + (idx - 1);
            let valid_end = nearest.addr.saturating_add(0x1000).min(next_addr);
            return (Some(global_idx), valid_end);
        }
        (None, next_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_elf_with_symbols(mut symbols: Vec<SymbolSpan>) -> ElfBinary<'static> {
        symbols.sort_by(|a, b| {
            a.section_index
                .cmp(&b.section_index)
                .then_with(|| a.addr.cmp(&b.addr))
                .then_with(|| b.size.cmp(&a.size))
                .then_with(|| b.is_ifunc.cmp(&a.is_ifunc))
        });
        symbols.dedup_by(|later, kept| {
            if later.section_index == kept.section_index
                && later.addr == kept.addr
                && later.size == kept.size
            {
                kept.is_ifunc |= later.is_ifunc;
                true
            } else {
                false
            }
        });
        ElfBinary {
            arch: TargetArch::X86_64,
            elf_type: 2,
            entry_point: 0x401000,
            exec_sections: Vec::new(),
            symbols,
        }
    }

    #[test]
    fn resolve_symbol_checks_start_middle_exclusive_end_and_gaps() {
        let elf = make_elf_with_symbols(vec![
            SymbolSpan {
                name: "second_fn".to_string(),
                section_index: 1,
                addr: 0x401040,
                size: 0x10,
                is_ifunc: false,
            },
            SymbolSpan {
                name: "first_fn".to_string(),
                section_index: 1,
                addr: 0x401010,
                size: 0x20,
                is_ifunc: false,
            },
        ]);

        // Before first symbol
        assert_eq!(elf.resolve_symbol(1, 0x40100f), None);
        // Exact start, middle, and last inclusive byte
        assert_eq!(elf.resolve_symbol(1, 0x401010), Some(("first_fn", 0)));
        assert_eq!(elf.resolve_symbol(1, 0x401017), Some(("first_fn", 7)));
        assert_eq!(elf.resolve_symbol(1, 0x40102f), Some(("first_fn", 0x1f)));
        // Exclusive end of first_fn and gap before second_fn
        assert_eq!(elf.resolve_symbol(1, 0x401030), None);
        assert_eq!(elf.resolve_symbol(1, 0x40103f), None);
        // Second symbol start and exclusive end
        assert_eq!(elf.resolve_symbol(1, 0x401040), Some(("second_fn", 0)));
        assert_eq!(elf.resolve_symbol(1, 0x401050), None);
        // Wrong section index
        assert_eq!(elf.resolve_symbol(2, 0x401010), None);
    }

    #[test]
    fn resolve_symbol_handles_overlapping_zero_size_and_extended_u32_sections() {
        // Deliberately unsorted inputs including overlapping outer/inner spans,
        // a zero-size assembly label, and extended u32 section indices > u16::MAX.
        let elf = make_elf_with_symbols(vec![
            SymbolSpan {
                name: "high_sec_b".to_string(),
                section_index: 70_001,
                addr: 0x500000,
                size: 0x10,
                is_ifunc: false,
            },
            SymbolSpan {
                name: "asm_label".to_string(),
                section_index: 2,
                addr: 0x402000,
                size: 0,
                is_ifunc: false,
            },
            SymbolSpan {
                name: "inner_alias".to_string(),
                section_index: 1,
                addr: 0x401000,
                size: 0x10,
                is_ifunc: false,
            },
            SymbolSpan {
                name: "outer_wrapper".to_string(),
                section_index: 1,
                addr: 0x401000,
                size: 0x40,
                is_ifunc: false,
            },
            SymbolSpan {
                name: "high_sec_a".to_string(),
                section_index: 70_000,
                addr: 0x500000,
                size: 0x10,
                is_ifunc: false,
            },
        ]);

        // Inside inner alias and beyond inner alias into outer_wrapper
        assert_eq!(elf.resolve_symbol(1, 0x401008), Some(("inner_alias", 8)));
        assert_eq!(
            elf.resolve_symbol(1, 0x401020),
            Some(("outer_wrapper", 0x20))
        );
        assert_eq!(elf.resolve_symbol(1, 0x401040), None);

        // Zero-size label proximity fallback (< 0x1000)
        assert_eq!(elf.resolve_symbol(2, 0x402100), Some(("asm_label", 0x100)));
        assert_eq!(elf.resolve_symbol(2, 0x403000), None);

        // Extended u32 section indices stay isolated from truncated u16 values
        assert_eq!(
            elf.resolve_symbol(70_000, 0x500004),
            Some(("high_sec_a", 4))
        );
        assert_eq!(
            elf.resolve_symbol(70_001, 0x500004),
            Some(("high_sec_b", 4))
        );
        assert_eq!(elf.resolve_symbol(70_000 & 0xFFFF, 0x500004), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selective_elf_loader_matches_full_parse_on_current_test_binary() {
        let exe = std::env::current_exe().expect("current test executable path");
        let raw = std::fs::read(&exe).expect("read test executable");
        let full = ElfBinary::parse(&raw).expect("full ElfBinary::parse");
        let selective = try_load_selective_elf(&exe, raw.len() as u64, None)
            .expect("selective loader must accept native ELF64 test binary");

        assert_eq!(selective.arch, full.arch);
        assert_eq!(selective.elf_type, full.elf_type);
        assert_eq!(selective.entry_point, full.entry_point);
        assert_eq!(selective.symbols, full.symbols);
        assert_eq!(selective.exec_sections.len(), full.exec_sections.len());
        for (sel, full_sec) in selective
            .exec_sections
            .iter()
            .zip(full.exec_sections.iter())
        {
            assert_eq!(sel.0, full_sec.index);
            assert_eq!(sel.1, full_sec.name);
            assert_eq!(sel.2, full_sec.vaddr);
            assert_eq!(sel.3, full_sec.offset);
            assert_eq!(sel.4.as_slice(), full_sec.bytes);
        }

        // Also test monotonic symbol cursor equivalence against resolve_symbol_cached
        if let Some(text) = full.exec_sections.iter().find(|s| s.name == ".text") {
            let sym_lo = full
                .symbols
                .partition_point(|s| s.section_index < text.index);
            let sym_hi = full
                .symbols
                .partition_point(|s| s.section_index <= text.index);
            let mut cursor = 0usize;
            for step in (0..text.bytes.len()).step_by(257) {
                let vaddr = text.vaddr + step as u64;
                let a = full.resolve_symbol_cached(text.index, vaddr);
                let b = full.resolve_symbol_monotonic(sym_lo, sym_hi, &mut cursor, vaddr);
                assert_eq!(a, b, "monotonic cursor mismatch at vaddr 0x{vaddr:x}");
            }
        }
    }
}

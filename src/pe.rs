use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use crate::elf::{ElfBinary, ExecSection, SymbolSpan};
use crate::isa::TargetArch;

/// DOS header magic (`"MZ"`).
pub const DOS_MAGIC: &[u8; 2] = b"MZ";
/// PE header signature (`"PE\0\0"`).
pub const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";

/// COFF machine type for x86-64 (`IMAGE_FILE_MACHINE_AMD64`).
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// COFF machine type for AArch64 (`IMAGE_FILE_MACHINE_ARM64`).
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
/// COFF machine type for 32-bit x86 (`IMAGE_FILE_MACHINE_I386`).
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;

/// Optional header magic for 32-bit PE32 (`0x010B`).
pub const PE32_MAGIC: u16 = 0x010B;
/// Optional header magic for 64-bit PE32+ (`0x020B`).
pub const PE32_PLUS_MAGIC: u16 = 0x020B;

const DOS_HEADER_MIN_SIZE: usize = 64;
const DOS_LFANEW_OFFSET: usize = 60;
const COFF_HEADER_SIZE: usize = 20;
const PE32_PLUS_OPT_MIN_SIZE: usize = 112;
const DATA_DIR_ENTRY_SIZE: usize = 8;
const SECTION_HEADER_SIZE: usize = 40;
const EXPORT_DIR_SIZE: usize = 40;
const COFF_SYMBOL_SIZE: usize = 18;

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;

const MAX_EXPORT_ENTRIES: u32 = 1_000_000;

/// Typed errors returned while parsing Windows PE32+ binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    TooSmall { expected: usize, actual: usize },
    BadDosMagic,
    MissingPeSignature,
    Unsupported32Bit,
    UnsupportedMachine(u16),
    InvalidOptionalHeader(String),
    OutOfBounds(&'static str),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::TooSmall { expected, actual } => write!(
                f,
                "input too small for PE header (need {expected} bytes, got {actual})"
            ),
            PeError::BadDosMagic => write!(f, "file does not start with DOS 'MZ' magic"),
            PeError::MissingPeSignature => write!(
                f,
                "missing 'PE\\0\\0' signature (DOS stub or non-PE MZ file)"
            ),
            PeError::Unsupported32Bit => {
                write!(f, "unsupported 32-bit PE32 binary (only 64-bit PE32+ supported)")
            }
            PeError::UnsupportedMachine(m) => write!(
                f,
                "unsupported PE machine architecture 0x{m:04x} (only AMD64 / 0x8664 and ARM64 / 0xaa64 supported)"
            ),
            PeError::InvalidOptionalHeader(msg) => {
                write!(f, "invalid PE optional header: {msg}")
            }
            PeError::OutOfBounds(ctx) => {
                write!(f, "PE field points outside file bounds: {ctx}")
            }
        }
    }
}

impl std::error::Error for PeError {}

#[inline]
fn machine_to_arch(machine: u16) -> Option<TargetArch> {
    match machine {
        IMAGE_FILE_MACHINE_AMD64 => Some(TargetArch::X86_64),
        IMAGE_FILE_MACHINE_ARM64 => Some(TargetArch::AArch64),
        _ => None,
    }
}

fn read_u16_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u16, PeError> {
    let end = off.checked_add(2).ok_or(PeError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(PeError::OutOfBounds(ctx))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_i16_le(data: &[u8], off: usize, ctx: &'static str) -> Result<i16, PeError> {
    let end = off.checked_add(2).ok_or(PeError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(PeError::OutOfBounds(ctx))?;
    Ok(i16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u32, PeError> {
    let end = off.checked_add(4).ok_or(PeError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(PeError::OutOfBounds(ctx))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize, ctx: &'static str) -> Result<u64, PeError> {
    let end = off.checked_add(8).ok_or(PeError::OutOfBounds(ctx))?;
    let s = data.get(off..end).ok_or(PeError::OutOfBounds(ctx))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_cstr(buf: &[u8], start: usize) -> Option<String> {
    if start >= buf.len() {
        return None;
    }
    let tail = &buf[start..];
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    Some(String::from_utf8_lossy(&tail[..nul]).into_owned())
}

/// Returns true if `data` starts with the DOS `"MZ"` magic bytes.
pub fn is_pe_magic(data: &[u8]) -> bool {
    data.len() >= 2 && &data[0..2] == DOS_MAGIC
}

/// Returns true if `data` has a valid PE32+ 64-bit header for AMD64 or ARM64.
pub fn is_pe32plus_header(data: &[u8]) -> bool {
    if data.len() < DOS_HEADER_MIN_SIZE || &data[0..2] != DOS_MAGIC {
        return false;
    }
    let lfanew = u32::from_le_bytes([
        data[DOS_LFANEW_OFFSET],
        data[DOS_LFANEW_OFFSET + 1],
        data[DOS_LFANEW_OFFSET + 2],
        data[DOS_LFANEW_OFFSET + 3],
    ]);
    let Ok(pe_off) = usize::try_from(lfanew) else {
        return false;
    };
    let Some(hdr_end) = pe_off.checked_add(4 + COFF_HEADER_SIZE + 2) else {
        return false;
    };
    if hdr_end > data.len() {
        return false;
    }
    if &data[pe_off..pe_off + 4] != PE_SIGNATURE {
        return false;
    }
    let coff_off = pe_off + 4;
    let machine = u16::from_le_bytes([data[coff_off], data[coff_off + 1]]);
    if machine_to_arch(machine).is_none() {
        return false;
    }
    let size_of_opt = u16::from_le_bytes([data[coff_off + 16], data[coff_off + 17]]) as usize;
    if size_of_opt < PE32_PLUS_OPT_MIN_SIZE {
        return false;
    }
    let opt_off = coff_off + COFF_HEADER_SIZE;
    let opt_magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
    opt_magic == PE32_PLUS_MAGIC
}

/// Sniffs an open file whose initial bytes were already read into `header` to determine whether
/// it is an auditable 64-bit Windows PE32+ binary (AMD64 or ARM64).
///
/// Rejects arbitrary DOS stubs, text files starting with `"MZ"`, 32-bit PE32 binaries, and
/// unsupported machine architectures cleanly without reading the entire file.
pub(crate) fn sniff_pe32plus_file(file: &mut File, header: &[u8]) -> std::io::Result<bool> {
    if !is_pe_magic(header) {
        return Ok(false);
    }
    let file_len = file.metadata()?.len();
    if file_len < DOS_HEADER_MIN_SIZE as u64 {
        return Ok(false);
    }

    let mut lfanew_buf = [0u8; 4];
    file.seek(SeekFrom::Start(DOS_LFANEW_OFFSET as u64))?;
    if file.read_exact(&mut lfanew_buf).is_err() {
        return Ok(false);
    }
    let pe_off = u32::from_le_bytes(lfanew_buf) as u64;
    let Some(min_end) = pe_off.checked_add((4 + COFF_HEADER_SIZE + PE32_PLUS_OPT_MIN_SIZE) as u64)
    else {
        return Ok(false);
    };
    if min_end > file_len {
        return Ok(false);
    }

    let mut probe = [0u8; 4 + COFF_HEADER_SIZE + 2];
    file.seek(SeekFrom::Start(pe_off))?;
    if file.read_exact(&mut probe).is_err() {
        return Ok(false);
    }
    if &probe[0..4] != PE_SIGNATURE {
        return Ok(false);
    }
    let machine = u16::from_le_bytes([probe[4], probe[5]]);
    if machine_to_arch(machine).is_none() {
        return Ok(false);
    }
    let size_of_opt = u16::from_le_bytes([probe[20], probe[21]]) as usize;
    if size_of_opt < PE32_PLUS_OPT_MIN_SIZE {
        return Ok(false);
    }
    let opt_magic = u16::from_le_bytes([probe[24], probe[25]]);
    Ok(opt_magic == PE32_PLUS_MAGIC)
}

#[derive(Debug, Clone)]
struct PeSectionInfo {
    ordinal: u32,
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

impl PeSectionInfo {
    fn rva_span(&self) -> u32 {
        if self.virtual_size > 0 {
            self.virtual_size
        } else {
            self.raw_size
        }
    }

    fn effective_code_size(&self) -> u32 {
        if self.virtual_size > 0 {
            self.raw_size.min(self.virtual_size)
        } else {
            self.raw_size
        }
    }

    fn is_executable(&self) -> bool {
        (self.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) != 0
            && self.raw_size > 0
            && self.raw_offset > 0
    }
}

fn rva_to_file_offset(sections: &[PeSectionInfo], rva: u32, file_len: usize) -> Option<usize> {
    for sec in sections {
        let span = sec.rva_span();
        if span == 0 || sec.raw_size == 0 || sec.raw_offset == 0 {
            continue;
        }
        let end_rva = sec.virtual_address.checked_add(span)?;
        if rva >= sec.virtual_address && rva < end_rva {
            let delta = rva - sec.virtual_address;
            if delta >= sec.raw_size {
                return None;
            }
            let off = (sec.raw_offset as usize).checked_add(delta as usize)?;
            if off < file_len {
                return Some(off);
            }
            return None;
        }
    }
    None
}

fn parse_coff_string_table(data: &[u8], ptr_symtab: u32, num_symbols: u32) -> Option<&[u8]> {
    if ptr_symtab == 0 || num_symbols == 0 {
        return None;
    }
    let sym_off = usize::try_from(ptr_symtab).ok()?;
    let sym_bytes = (num_symbols as usize).checked_mul(COFF_SYMBOL_SIZE)?;
    let strtab_off = sym_off.checked_add(sym_bytes)?;
    if strtab_off.checked_add(4)? > data.len() {
        return None;
    }
    let declared_len = u32::from_le_bytes([
        data[strtab_off],
        data[strtab_off + 1],
        data[strtab_off + 2],
        data[strtab_off + 3],
    ]) as usize;
    if declared_len < 4 {
        return None;
    }
    let end = strtab_off.checked_add(declared_len)?.min(data.len());
    Some(&data[strtab_off..end])
}

fn decode_section_name(raw_name: &[u8], coff_strtab: Option<&[u8]>) -> String {
    let nul = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_name.len());
    let short = &raw_name[..nul];
    if let Some(rest) = short.strip_prefix(b"/") {
        if let Ok(digits) = std::str::from_utf8(rest) {
            if let Ok(offset) = digits.parse::<usize>() {
                if let Some(strtab) = coff_strtab {
                    if let Some(long_name) = read_cstr(strtab, offset) {
                        if !long_name.is_empty() {
                            return long_name;
                        }
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(short).into_owned()
}

fn parse_export_symbols(
    data: &[u8],
    sections: &[PeSectionInfo],
    exec_section_lookup: &BTreeMap<u32, (u32, u32)>,
    image_base: u64,
    export_rva: u32,
    export_size: u32,
    out_by_sec: &mut BTreeMap<u32, Vec<(u64, String, u8)>>,
) {
    if export_rva == 0 || export_size < EXPORT_DIR_SIZE as u32 {
        return;
    }
    let Some(dir_off) = rva_to_file_offset(sections, export_rva, data.len()) else {
        return;
    };
    if dir_off.saturating_add(EXPORT_DIR_SIZE) > data.len() {
        return;
    }

    let Ok(num_functions) = read_u32_le(data, dir_off + 20, "export NumberOfFunctions") else {
        return;
    };
    let Ok(num_names) = read_u32_le(data, dir_off + 24, "export NumberOfNames") else {
        return;
    };
    let Ok(funcs_rva) = read_u32_le(data, dir_off + 28, "export AddressOfFunctions") else {
        return;
    };
    let Ok(names_rva) = read_u32_le(data, dir_off + 32, "export AddressOfNames") else {
        return;
    };
    let Ok(ords_rva) = read_u32_le(data, dir_off + 36, "export AddressOfNameOrdinals") else {
        return;
    };

    if num_functions == 0
        || num_names == 0
        || num_functions > MAX_EXPORT_ENTRIES
        || num_names > MAX_EXPORT_ENTRIES
    {
        return;
    }

    let Some(funcs_off) = rva_to_file_offset(sections, funcs_rva, data.len()) else {
        return;
    };
    let Some(names_off) = rva_to_file_offset(sections, names_rva, data.len()) else {
        return;
    };
    let Some(ords_off) = rva_to_file_offset(sections, ords_rva, data.len()) else {
        return;
    };

    let Some(funcs_bytes) = (num_functions as usize).checked_mul(4) else {
        return;
    };
    let Some(names_bytes) = (num_names as usize).checked_mul(4) else {
        return;
    };
    let Some(ords_bytes) = (num_names as usize).checked_mul(2) else {
        return;
    };
    if funcs_off.saturating_add(funcs_bytes) > data.len()
        || names_off.saturating_add(names_bytes) > data.len()
        || ords_off.saturating_add(ords_bytes) > data.len()
    {
        return;
    }

    let export_end_rva = export_rva.saturating_add(export_size);

    for i in 0..(num_names as usize) {
        let Ok(ord_idx) = read_u16_le(data, ords_off + i * 2, "export ordinal") else {
            break;
        };
        let ord_idx = ord_idx as usize;
        if ord_idx >= num_functions as usize {
            continue;
        }
        let Ok(func_rva) = read_u32_le(data, funcs_off + ord_idx * 4, "export function RVA") else {
            continue;
        };
        // Skip export forwarder strings whose RVA lies inside the export directory range.
        if func_rva >= export_rva && func_rva < export_end_rva {
            continue;
        }
        let Ok(name_rva) = read_u32_le(data, names_off + i * 4, "export name RVA") else {
            continue;
        };
        let Some(name_off) = rva_to_file_offset(sections, name_rva, data.len()) else {
            continue;
        };
        let Some(name) = read_cstr(data, name_off) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }

        // Map function RVA to its containing executable section.
        for (&sec_ordinal, &(sec_rva, sec_eff_size)) in exec_section_lookup {
            if func_rva >= sec_rva && func_rva < sec_rva.saturating_add(sec_eff_size) {
                let vaddr = image_base.wrapping_add(func_rva as u64);
                // Priority 0 for Export Table entries (preferred over duplicate COFF symbols at same address).
                out_by_sec
                    .entry(sec_ordinal)
                    .or_default()
                    .push((vaddr, name, 0));
                break;
            }
        }
    }
}

struct CoffSymTab<'a> {
    ptr_symtab: u32,
    num_symbols: u32,
    strtab: Option<&'a [u8]>,
}

fn parse_coff_symbols(
    data: &[u8],
    sections: &[PeSectionInfo],
    exec_section_lookup: &BTreeMap<u32, (u32, u32)>,
    image_base: u64,
    coff: &CoffSymTab<'_>,
    out_by_sec: &mut BTreeMap<u32, Vec<(u64, String, u8)>>,
) {
    let ptr_symtab = coff.ptr_symtab;
    let num_symbols = coff.num_symbols;
    let coff_strtab = coff.strtab;
    if ptr_symtab == 0 || num_symbols == 0 || num_symbols > MAX_EXPORT_ENTRIES {
        return;
    }
    let Ok(sym_base) = usize::try_from(ptr_symtab) else {
        return;
    };
    let Some(total_bytes) = (num_symbols as usize).checked_mul(COFF_SYMBOL_SIZE) else {
        return;
    };
    if sym_base.saturating_add(total_bytes) > data.len() {
        return;
    }

    let sec_names: BTreeMap<u32, &str> = sections
        .iter()
        .map(|s| (s.ordinal, s.name.as_str()))
        .collect();

    let mut idx = 0usize;
    let count = num_symbols as usize;
    while idx < count {
        let off = sym_base + idx * COFF_SYMBOL_SIZE;
        let Ok(value) = read_u32_le(data, off + 8, "COFF symbol value") else {
            break;
        };
        let Ok(section_number) = read_i16_le(data, off + 12, "COFF symbol section") else {
            break;
        };
        let storage_class = data[off + 16];
        let num_aux = data[off + 17] as usize;

        idx = idx.saturating_add(1).saturating_add(num_aux);

        if section_number <= 0 {
            continue;
        }
        if !matches!(
            storage_class,
            IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_STATIC
        ) {
            continue;
        }

        let sec_ordinal = section_number as u32;
        let Some(&(sec_rva, sec_eff_size)) = exec_section_lookup.get(&sec_ordinal) else {
            continue;
        };
        if value >= sec_eff_size {
            continue;
        }

        let raw_name = &data[off..off + 8];
        let name = if raw_name[0..4] == [0, 0, 0, 0] {
            let str_off = u32::from_le_bytes([raw_name[4], raw_name[5], raw_name[6], raw_name[7]]);
            match coff_strtab.and_then(|st| read_cstr(st, str_off as usize)) {
                Some(s) => s,
                None => continue,
            }
        } else {
            let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            String::from_utf8_lossy(&raw_name[..nul]).into_owned()
        };

        if name.is_empty() {
            continue;
        }
        // Skip COFF section header symbols (e.g. `.text` with storage class STATIC, value 0, aux >= 1).
        if storage_class == IMAGE_SYM_CLASS_STATIC
            && value == 0
            && num_aux > 0
            && sec_names.get(&sec_ordinal).copied() == Some(name.as_str())
        {
            continue;
        }

        let vaddr = image_base
            .wrapping_add(sec_rva as u64)
            .wrapping_add(value as u64);
        // Priority 1 for EXTERNAL COFF symbols, 2 for STATIC COFF symbols.
        let prio = if storage_class == IMAGE_SYM_CLASS_EXTERNAL {
            1
        } else {
            2
        };
        out_by_sec
            .entry(sec_ordinal)
            .or_default()
            .push((vaddr, name, prio));
    }
}

/// Parses a 64-bit Windows PE32+ binary (AMD64 or ARM64) into the common `ElfBinary<'_>` view
/// used by `isa-audit`'s x86-64 and AArch64 instruction decoders and symbol attribution engine.
pub fn parse_pe32plus(data: &[u8]) -> Result<ElfBinary<'_>, PeError> {
    if data.len() < DOS_HEADER_MIN_SIZE {
        return Err(PeError::TooSmall {
            expected: DOS_HEADER_MIN_SIZE,
            actual: data.len(),
        });
    }
    if &data[0..2] != DOS_MAGIC {
        return Err(PeError::BadDosMagic);
    }

    let lfanew = read_u32_le(data, DOS_LFANEW_OFFSET, "DOS e_lfanew")?;
    let pe_off = usize::try_from(lfanew).map_err(|_| PeError::MissingPeSignature)?;
    let pe_sig_end = pe_off.checked_add(4).ok_or(PeError::MissingPeSignature)?;
    let sig = data
        .get(pe_off..pe_sig_end)
        .ok_or(PeError::MissingPeSignature)?;
    if sig != PE_SIGNATURE {
        return Err(PeError::MissingPeSignature);
    }

    let coff_off = pe_sig_end;
    let coff_end = coff_off
        .checked_add(COFF_HEADER_SIZE)
        .ok_or(PeError::OutOfBounds("COFF header"))?;
    if coff_end > data.len() {
        return Err(PeError::TooSmall {
            expected: coff_end,
            actual: data.len(),
        });
    }

    let machine = read_u16_le(data, coff_off, "COFF Machine")?;
    let num_sections = read_u16_le(data, coff_off + 2, "COFF NumberOfSections")? as usize;
    let ptr_symtab = read_u32_le(data, coff_off + 8, "COFF PointerToSymbolTable")?;
    let num_symbols = read_u32_le(data, coff_off + 12, "COFF NumberOfSymbols")?;
    let size_of_opt = read_u16_le(data, coff_off + 16, "COFF SizeOfOptionalHeader")? as usize;
    let characteristics = read_u16_le(data, coff_off + 18, "COFF Characteristics")?;

    let opt_off = coff_end;
    if size_of_opt < 2 {
        if machine == IMAGE_FILE_MACHINE_I386 {
            return Err(PeError::Unsupported32Bit);
        }
        return Err(PeError::InvalidOptionalHeader(format!(
            "SizeOfOptionalHeader ({size_of_opt}) too small for PE32+ image"
        )));
    }
    let opt_end = opt_off
        .checked_add(size_of_opt)
        .ok_or(PeError::OutOfBounds("optional header"))?;
    if opt_end > data.len() {
        return Err(PeError::OutOfBounds("optional header"));
    }

    let opt_magic = read_u16_le(data, opt_off, "OptionalHeader.Magic")?;
    if opt_magic == PE32_MAGIC || machine == IMAGE_FILE_MACHINE_I386 {
        return Err(PeError::Unsupported32Bit);
    }
    if opt_magic != PE32_PLUS_MAGIC {
        return Err(PeError::InvalidOptionalHeader(format!(
            "unexpected optional header magic 0x{opt_magic:04x} (expected PE32+ 0x020b)"
        )));
    }

    let arch = machine_to_arch(machine).ok_or(PeError::UnsupportedMachine(machine))?;

    if size_of_opt < PE32_PLUS_OPT_MIN_SIZE {
        return Err(PeError::InvalidOptionalHeader(format!(
            "PE32+ optional header size {size_of_opt} < minimum {PE32_PLUS_OPT_MIN_SIZE}"
        )));
    }

    let entry_rva = read_u32_le(data, opt_off + 16, "AddressOfEntryPoint")?;
    let image_base = read_u64_le(data, opt_off + 24, "ImageBase")?;
    let num_rva_and_sizes = read_u32_le(data, opt_off + 108, "NumberOfRvaAndSizes")? as usize;

    let max_data_dirs = (size_of_opt - PE32_PLUS_OPT_MIN_SIZE) / DATA_DIR_ENTRY_SIZE;
    let avail_data_dirs = num_rva_and_sizes.min(max_data_dirs);
    let (export_rva, export_size) = if avail_data_dirs >= 1 {
        let dd0 = opt_off + PE32_PLUS_OPT_MIN_SIZE;
        (
            read_u32_le(data, dd0, "ExportDirectory.VirtualAddress")?,
            read_u32_le(data, dd0 + 4, "ExportDirectory.Size")?,
        )
    } else {
        (0, 0)
    };

    let sec_table_off = opt_end;
    let sec_table_bytes = num_sections
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(PeError::OutOfBounds("section header table"))?;
    let sec_table_end = sec_table_off
        .checked_add(sec_table_bytes)
        .ok_or(PeError::OutOfBounds("section header table"))?;
    if sec_table_end > data.len() {
        return Err(PeError::OutOfBounds("section header table"));
    }

    let coff_strtab = parse_coff_string_table(data, ptr_symtab, num_symbols);

    let mut sections = Vec::with_capacity(num_sections);
    let mut exec_sections = Vec::new();
    let mut exec_section_lookup: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    let mut exec_section_bounds: BTreeMap<u32, (u64, u64)> = BTreeMap::new();

    for i in 0..num_sections {
        let sh_off = sec_table_off + i * SECTION_HEADER_SIZE;
        let name = decode_section_name(&data[sh_off..sh_off + 8], coff_strtab);
        let virtual_size = read_u32_le(data, sh_off + 8, "section VirtualSize")?;
        let virtual_address = read_u32_le(data, sh_off + 12, "section VirtualAddress")?;
        let raw_size = read_u32_le(data, sh_off + 16, "section SizeOfRawData")?;
        let raw_offset = read_u32_le(data, sh_off + 20, "section PointerToRawData")?;
        let sec_chars = read_u32_le(data, sh_off + 36, "section Characteristics")?;

        let ordinal = (i + 1) as u32;
        let info = PeSectionInfo {
            ordinal,
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics: sec_chars,
        };

        if info.is_executable() {
            let eff_size = info.effective_code_size();
            if eff_size > 0 {
                let start = info.raw_offset as usize;
                let end = start
                    .checked_add(eff_size as usize)
                    .ok_or(PeError::OutOfBounds("executable section raw data"))?;
                let bytes = data
                    .get(start..end)
                    .ok_or(PeError::OutOfBounds("executable section raw data"))?;
                let vaddr = image_base.wrapping_add(info.virtual_address as u64);
                exec_section_lookup.insert(ordinal, (info.virtual_address, eff_size));
                exec_section_bounds.insert(ordinal, (vaddr, vaddr.saturating_add(eff_size as u64)));
                exec_sections.push(ExecSection {
                    index: ordinal,
                    name: info.name.clone(),
                    vaddr,
                    offset: info.raw_offset as u64,
                    bytes,
                });
            }
        }

        sections.push(info);
    }

    // Collect symbols from Export Directory Table and optional COFF symbol table.
    let mut raw_syms_by_sec: BTreeMap<u32, Vec<(u64, String, u8)>> = BTreeMap::new();
    parse_export_symbols(
        data,
        &sections,
        &exec_section_lookup,
        image_base,
        export_rva,
        export_size,
        &mut raw_syms_by_sec,
    );
    parse_coff_symbols(
        data,
        &sections,
        &exec_section_lookup,
        image_base,
        &CoffSymTab {
            ptr_symtab,
            num_symbols,
            strtab: coff_strtab,
        },
        &mut raw_syms_by_sec,
    );

    let mut symbols: Vec<SymbolSpan> = Vec::new();
    for (sec_ordinal, mut entries) in raw_syms_by_sec {
        let Some(&(_, sec_end)) = exec_section_bounds.get(&sec_ordinal) else {
            continue;
        };
        entries.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.1.cmp(&b.1))
        });
        entries.dedup_by(|b, a| a.0 == b.0);
        for i in 0..entries.len() {
            let (addr, ref name, _) = entries[i];
            let next_addr = entries.get(i + 1).map(|e| e.0).unwrap_or(sec_end);
            let clamped_end = next_addr.min(sec_end);
            let size = clamped_end.saturating_sub(addr);
            if size == 0 {
                continue;
            }
            symbols.push(SymbolSpan {
                name: name.clone(),
                section_index: sec_ordinal,
                addr,
                size,
                is_ifunc: false,
            });
        }
    }
    symbols.sort_by_key(|s| (s.section_index, s.addr, std::cmp::Reverse(s.size)));

    Ok(ElfBinary {
        arch,
        elf_type: characteristics,
        entry_point: image_base.wrapping_add(entry_rva as u64),
        exec_sections,
        symbols,
    })
}

/// Returns true if `data` looks like a standalone 64-bit Windows COFF `.obj` relocatable object
/// (AMD64 `0x8664` or ARM64 `0xAA64`, zero optional header, valid section table bounds).
///
/// Rejects Windows import-library short descriptors (`0x0000 0xFFFF`), bigobj headers, and
/// non-COFF archive metadata cleanly.
pub fn is_coff64_object(data: &[u8]) -> bool {
    if data.len() < COFF_HEADER_SIZE {
        return false;
    }
    let machine = u16::from_le_bytes([data[0], data[1]]);
    if machine_to_arch(machine).is_none() {
        return false;
    }
    let num_sections = u16::from_le_bytes([data[2], data[3]]) as usize;
    let size_of_opt = u16::from_le_bytes([data[16], data[17]]);
    if num_sections == 0 || size_of_opt != 0 {
        return false;
    }
    let Some(sec_bytes) = num_sections.checked_mul(SECTION_HEADER_SIZE) else {
        return false;
    };
    let Some(sec_table_end) = COFF_HEADER_SIZE.checked_add(sec_bytes) else {
        return false;
    };
    if sec_table_end > data.len() {
        return false;
    }
    for i in 0..num_sections {
        let sh = COFF_HEADER_SIZE + i * SECTION_HEADER_SIZE;
        let raw_size =
            u32::from_le_bytes([data[sh + 16], data[sh + 17], data[sh + 18], data[sh + 19]])
                as usize;
        let raw_off =
            u32::from_le_bytes([data[sh + 20], data[sh + 21], data[sh + 22], data[sh + 23]])
                as usize;
        if raw_size > 0 && raw_off > 0 {
            if raw_off < sec_table_end {
                return false;
            }
            let Some(end) = raw_off.checked_add(raw_size) else {
                return false;
            };
            if end > data.len() {
                return false;
            }
        }
    }
    true
}

/// Sniffs an open file whose initial bytes were already read into `header` to determine whether
/// it is an auditable 64-bit Windows COFF `.obj` object file (AMD64 or ARM64) containing at least
/// one valid executable section.
pub(crate) fn sniff_coff64_object_file(file: &mut File, header: &[u8]) -> std::io::Result<bool> {
    if header.len() < COFF_HEADER_SIZE {
        return Ok(false);
    }
    let machine = u16::from_le_bytes([header[0], header[1]]);
    if machine_to_arch(machine).is_none() {
        return Ok(false);
    }
    let num_sections = u16::from_le_bytes([header[2], header[3]]) as usize;
    let size_of_opt = u16::from_le_bytes([header[16], header[17]]);
    if num_sections == 0 || size_of_opt != 0 {
        return Ok(false);
    }
    let file_len = file.metadata()?.len();
    let Some(sec_bytes) = num_sections.checked_mul(SECTION_HEADER_SIZE) else {
        return Ok(false);
    };
    let Some(sec_table_end) = COFF_HEADER_SIZE.checked_add(sec_bytes) else {
        return Ok(false);
    };
    if (sec_table_end as u64) > file_len || sec_bytes > 2 * 1024 * 1024 {
        return Ok(false);
    }
    let mut table = vec![0u8; sec_bytes];
    file.seek(SeekFrom::Start(COFF_HEADER_SIZE as u64))?;
    if file.read_exact(&mut table).is_err() {
        return Ok(false);
    }
    let mut has_exec = false;
    for i in 0..num_sections {
        let sh = i * SECTION_HEADER_SIZE;
        let raw_size = u32::from_le_bytes([
            table[sh + 16],
            table[sh + 17],
            table[sh + 18],
            table[sh + 19],
        ]) as u64;
        let raw_off = u32::from_le_bytes([
            table[sh + 20],
            table[sh + 21],
            table[sh + 22],
            table[sh + 23],
        ]) as u64;
        let chars = u32::from_le_bytes([
            table[sh + 36],
            table[sh + 37],
            table[sh + 38],
            table[sh + 39],
        ]);
        if raw_size > 0 && raw_off > 0 {
            if raw_off < sec_table_end as u64 {
                return Ok(false);
            }
            let Some(end) = raw_off.checked_add(raw_size) else {
                return Ok(false);
            };
            if end > file_len {
                return Ok(false);
            }
            if (chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) != 0 {
                has_exec = true;
            }
        }
    }
    Ok(has_exec)
}

/// Parses a 64-bit Windows COFF `.obj` relocatable object file (AMD64 or ARM64, standalone or
/// extracted from an MSVC/LLVM `.lib` static archive) into the common `ElfBinary<'_>` view.
pub fn parse_coff64_object(data: &[u8]) -> Result<ElfBinary<'_>, PeError> {
    if data.len() < COFF_HEADER_SIZE {
        return Err(PeError::TooSmall {
            expected: COFF_HEADER_SIZE,
            actual: data.len(),
        });
    }
    let machine = read_u16_le(data, 0, "COFF Machine")?;
    if machine == IMAGE_FILE_MACHINE_I386 {
        return Err(PeError::Unsupported32Bit);
    }
    let arch = machine_to_arch(machine).ok_or(PeError::UnsupportedMachine(machine))?;
    let num_sections = read_u16_le(data, 2, "COFF NumberOfSections")? as usize;
    let ptr_symtab = read_u32_le(data, 8, "COFF PointerToSymbolTable")?;
    let num_symbols = read_u32_le(data, 12, "COFF NumberOfSymbols")?;
    let size_of_opt = read_u16_le(data, 16, "COFF SizeOfOptionalHeader")? as usize;
    let characteristics = read_u16_le(data, 18, "COFF Characteristics")?;

    if size_of_opt != 0 {
        return Err(PeError::InvalidOptionalHeader(format!(
            "COFF object expects SizeOfOptionalHeader == 0, got {size_of_opt}"
        )));
    }

    let sec_table_bytes = num_sections
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(PeError::OutOfBounds("COFF section header table"))?;
    let sec_table_end = COFF_HEADER_SIZE
        .checked_add(sec_table_bytes)
        .ok_or(PeError::OutOfBounds("COFF section header table"))?;
    if sec_table_end > data.len() {
        return Err(PeError::OutOfBounds("COFF section header table"));
    }

    let coff_strtab = parse_coff_string_table(data, ptr_symtab, num_symbols);

    let mut sections = Vec::with_capacity(num_sections);
    let mut exec_sections = Vec::new();
    let mut exec_section_lookup: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    let mut exec_section_bounds: BTreeMap<u32, (u64, u64)> = BTreeMap::new();

    for i in 0..num_sections {
        let sh_off = COFF_HEADER_SIZE + i * SECTION_HEADER_SIZE;
        let name = decode_section_name(&data[sh_off..sh_off + 8], coff_strtab);
        let virtual_size = read_u32_le(data, sh_off + 8, "COFF section VirtualSize")?;
        let virtual_address = read_u32_le(data, sh_off + 12, "COFF section VirtualAddress")?;
        let raw_size = read_u32_le(data, sh_off + 16, "COFF section SizeOfRawData")?;
        let raw_offset = read_u32_le(data, sh_off + 20, "COFF section PointerToRawData")?;
        let sec_chars = read_u32_le(data, sh_off + 36, "COFF section Characteristics")?;

        let ordinal = (i + 1) as u32;
        let info = PeSectionInfo {
            ordinal,
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics: sec_chars,
        };

        if info.is_executable() {
            let eff_size = info.effective_code_size();
            if eff_size > 0 {
                let start = info.raw_offset as usize;
                let end = start
                    .checked_add(eff_size as usize)
                    .ok_or(PeError::OutOfBounds("COFF executable section raw data"))?;
                let bytes = data
                    .get(start..end)
                    .ok_or(PeError::OutOfBounds("COFF executable section raw data"))?;
                let vaddr = info.virtual_address as u64;
                exec_section_lookup.insert(ordinal, (info.virtual_address, eff_size));
                exec_section_bounds.insert(ordinal, (vaddr, vaddr.saturating_add(eff_size as u64)));
                exec_sections.push(ExecSection {
                    index: ordinal,
                    name: info.name.clone(),
                    vaddr,
                    offset: info.raw_offset as u64,
                    bytes,
                });
            }
        }

        sections.push(info);
    }

    let mut raw_syms_by_sec: BTreeMap<u32, Vec<(u64, String, u8)>> = BTreeMap::new();
    parse_coff_symbols(
        data,
        &sections,
        &exec_section_lookup,
        0,
        &CoffSymTab {
            ptr_symtab,
            num_symbols,
            strtab: coff_strtab,
        },
        &mut raw_syms_by_sec,
    );

    let mut symbols: Vec<SymbolSpan> = Vec::new();
    for (sec_ordinal, mut entries) in raw_syms_by_sec {
        let Some(&(_, sec_end)) = exec_section_bounds.get(&sec_ordinal) else {
            continue;
        };
        entries.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.1.cmp(&b.1))
        });
        entries.dedup_by(|b, a| a.0 == b.0);
        for i in 0..entries.len() {
            let (addr, ref name, _) = entries[i];
            let next_addr = entries.get(i + 1).map(|e| e.0).unwrap_or(sec_end);
            let clamped_end = next_addr.min(sec_end);
            let size = clamped_end.saturating_sub(addr);
            if size == 0 {
                continue;
            }
            symbols.push(SymbolSpan {
                name: name.clone(),
                section_index: sec_ordinal,
                addr,
                size,
                is_ifunc: false,
            });
        }
    }
    symbols.sort_by_key(|s| (s.section_index, s.addr, std::cmp::Reverse(s.size)));

    Ok(ElfBinary {
        arch,
        elf_type: characteristics,
        entry_point: 0,
        exec_sections,
        symbols,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_pe32plus(
        machine: u16,
        opt_magic: u16,
        text_code: &[u8],
        exports: &[(&str, u32)],
        coff_syms: &[(&str, u32, u8)],
    ) -> Vec<u8> {
        let image_base: u64 = 0x1_4000_0000;
        let text_rva: u32 = 0x1000;
        let edata_rva: u32 = 0x2000;
        let has_exports = !exports.is_empty();
        let num_sections: u16 = if has_exports { 2 } else { 1 };
        let opt_size: u16 = 240; // Standard PE32+ optional header with 16 data directories
        let pe_off: u32 = 0x80;
        let headers_end = pe_off as usize + 4 + 20 + opt_size as usize + num_sections as usize * 40;
        let text_file_off = ((headers_end + 0x1FF) & !0x1FF) as u32;
        let text_raw_size = ((text_code.len() + 0x1FF) & !0x1FF).max(0x200) as u32;

        // Build .edata section payload if exports are present
        let mut edata = Vec::new();
        if has_exports {
            let n = exports.len() as u32;
            let funcs_rva = edata_rva + 40;
            let names_rva = funcs_rva + n * 4;
            let ords_rva = names_rva + n * 4;
            let mut str_rva = ords_rva + n * 2;

            edata.resize(40, 0);
            edata[16..20].copy_from_slice(&1u32.to_le_bytes()); // Base
            edata[20..24].copy_from_slice(&n.to_le_bytes()); // NumberOfFunctions
            edata[24..28].copy_from_slice(&n.to_le_bytes()); // NumberOfNames
            edata[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
            edata[32..36].copy_from_slice(&names_rva.to_le_bytes());
            edata[36..40].copy_from_slice(&ords_rva.to_le_bytes());

            for &(_, fn_off) in exports {
                edata.extend_from_slice(&(text_rva + fn_off).to_le_bytes());
            }
            let mut str_blob = Vec::new();
            for &(name, _) in exports {
                edata.extend_from_slice(&str_rva.to_le_bytes());
                str_blob.extend_from_slice(name.as_bytes());
                str_blob.push(0);
                str_rva += (name.len() + 1) as u32;
            }
            for i in 0..exports.len() {
                edata.extend_from_slice(&(i as u16).to_le_bytes());
            }
            edata.extend_from_slice(&str_blob);
        }

        let edata_file_off = text_file_off + text_raw_size;
        let edata_raw_size = if has_exports {
            ((edata.len() + 0x1FF) & !0x1FF).max(0x200) as u32
        } else {
            0
        };

        let mut buf = vec![0u8; (edata_file_off + edata_raw_size) as usize];
        // DOS header
        buf[0..2].copy_from_slice(DOS_MAGIC);
        buf[DOS_LFANEW_OFFSET..DOS_LFANEW_OFFSET + 4].copy_from_slice(&pe_off.to_le_bytes());

        // PE signature + COFF header
        let p = pe_off as usize;
        buf[p..p + 4].copy_from_slice(PE_SIGNATURE);
        let coff = p + 4;
        buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
        buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes()); // EXECUTABLE | DLL

        // Optional header
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&opt_magic.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&text_rva.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        if has_exports {
            buf[opt + 112..opt + 116].copy_from_slice(&edata_rva.to_le_bytes());
            buf[opt + 116..opt + 120].copy_from_slice(&(edata.len() as u32).to_le_bytes());
        }

        // Section 1: .text
        let sec1 = opt + opt_size as usize;
        buf[sec1..sec1 + 5].copy_from_slice(b".text");
        buf[sec1 + 8..sec1 + 12].copy_from_slice(&(text_code.len() as u32).to_le_bytes());
        buf[sec1 + 12..sec1 + 16].copy_from_slice(&text_rva.to_le_bytes());
        buf[sec1 + 16..sec1 + 20].copy_from_slice(&text_raw_size.to_le_bytes());
        buf[sec1 + 20..sec1 + 24].copy_from_slice(&text_file_off.to_le_bytes());
        buf[sec1 + 36..sec1 + 40]
            .copy_from_slice(&(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE).to_le_bytes());

        // Section 2: .edata
        if has_exports {
            let sec2 = sec1 + 40;
            buf[sec2..sec2 + 6].copy_from_slice(b".edata");
            buf[sec2 + 8..sec2 + 12].copy_from_slice(&(edata.len() as u32).to_le_bytes());
            buf[sec2 + 12..sec2 + 16].copy_from_slice(&edata_rva.to_le_bytes());
            buf[sec2 + 16..sec2 + 20].copy_from_slice(&edata_raw_size.to_le_bytes());
            buf[sec2 + 20..sec2 + 24].copy_from_slice(&edata_file_off.to_le_bytes());
            buf[sec2 + 36..sec2 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        }

        // Copy section payloads
        buf[text_file_off as usize..text_file_off as usize + text_code.len()]
            .copy_from_slice(text_code);
        if has_exports {
            buf[edata_file_off as usize..edata_file_off as usize + edata.len()]
                .copy_from_slice(&edata);
        }

        // Optional COFF symbol table + string table at end of file
        if !coff_syms.is_empty() {
            let sym_off = buf.len() as u32;
            let mut strtab = vec![0u8; 4]; // 4-byte total size header
            let mut sym_records = Vec::new();
            for &(name, val, class) in coff_syms {
                let mut rec = [0u8; COFF_SYMBOL_SIZE];
                if name.len() <= 8 {
                    rec[..name.len()].copy_from_slice(name.as_bytes());
                } else {
                    let off = strtab.len() as u32;
                    rec[4..8].copy_from_slice(&off.to_le_bytes());
                    strtab.extend_from_slice(name.as_bytes());
                    strtab.push(0);
                }
                rec[8..12].copy_from_slice(&val.to_le_bytes());
                rec[12..14].copy_from_slice(&1i16.to_le_bytes()); // section 1 (.text)
                rec[14..16].copy_from_slice(&0x20u16.to_le_bytes());
                rec[16] = class;
                sym_records.extend_from_slice(&rec);
            }
            let st_len = strtab.len() as u32;
            strtab[0..4].copy_from_slice(&st_len.to_le_bytes());
            buf.extend_from_slice(&sym_records);
            buf.extend_from_slice(&strtab);

            buf[coff + 8..coff + 12].copy_from_slice(&sym_off.to_le_bytes());
            buf[coff + 12..coff + 16].copy_from_slice(&(coff_syms.len() as u32).to_le_bytes());
        }

        buf
    }

    #[test]
    fn parses_x86_64_and_arm64_pe32plus_with_exports_and_coff_symbols() {
        // x86-64: two functions in .text (one exported, one COFF-only long name)
        let mut x86_code = Vec::new();
        x86_code.extend_from_slice(&[0xC5, 0xF4, 0x58, 0xC2, 0xC3]); // offset 0: vaddps; ret (5 bytes)
        x86_code.extend_from_slice(&[0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3]); // offset 5: vfmadd; ret (6 bytes)

        let pe_x86 = build_synthetic_pe32plus(
            IMAGE_FILE_MACHINE_AMD64,
            PE32_PLUS_MAGIC,
            &x86_code,
            &[("avx_export_fn", 0)],
            &[("internal_fma3_worker", 5, IMAGE_SYM_CLASS_STATIC)],
        );
        assert!(is_pe32plus_header(&pe_x86));
        let parsed = parse_pe32plus(&pe_x86).expect("parse x86-64 PE32+");
        assert_eq!(parsed.arch, TargetArch::X86_64);
        assert_eq!(parsed.exec_sections.len(), 1);
        assert_eq!(parsed.exec_sections[0].name, ".text");
        // Effective code size trims 512-byte FileAlignment zero padding down to VirtualSize (11 bytes)
        assert_eq!(parsed.exec_sections[0].bytes.len(), 11);
        assert_eq!(parsed.symbols.len(), 2);
        assert_eq!(parsed.symbols[0].name, "avx_export_fn");
        assert_eq!(parsed.symbols[0].addr, 0x1_4000_1000);
        assert_eq!(parsed.symbols[0].size, 5);
        assert_eq!(parsed.symbols[1].name, "internal_fma3_worker");
        assert_eq!(parsed.symbols[1].addr, 0x1_4000_1005);
        assert_eq!(parsed.symbols[1].size, 6);

        // ARM64 PE32+ DLL
        let arm_code = [
            0x20, 0x00, 0xA2, 0x04, // sve add
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ];
        let pe_arm = build_synthetic_pe32plus(
            IMAGE_FILE_MACHINE_ARM64,
            PE32_PLUS_MAGIC,
            &arm_code,
            &[("arm64_sve_kernel", 0)],
            &[],
        );
        assert!(is_pe32plus_header(&pe_arm));
        let parsed_arm = parse_pe32plus(&pe_arm).expect("parse ARM64 PE32+");
        assert_eq!(parsed_arm.arch, TargetArch::AArch64);
        assert_eq!(parsed_arm.exec_sections[0].bytes.len(), 8);
        assert_eq!(parsed_arm.symbols.len(), 1);
        assert_eq!(parsed_arm.symbols[0].name, "arm64_sve_kernel");
        assert_eq!(parsed_arm.symbols[0].size, 8);
    }

    #[test]
    fn rejects_32bit_pe32_unsupported_machine_and_plain_mz_stubs() {
        let pe32 =
            build_synthetic_pe32plus(IMAGE_FILE_MACHINE_I386, PE32_MAGIC, &[0x90, 0xC3], &[], &[]);
        assert!(!is_pe32plus_header(&pe32));
        assert_eq!(
            parse_pe32plus(&pe32).unwrap_err(),
            PeError::Unsupported32Bit
        );

        let riscv_pe = build_synthetic_pe32plus(0x5064, PE32_PLUS_MAGIC, &[0x90, 0xC3], &[], &[]);
        assert!(!is_pe32plus_header(&riscv_pe));
        assert_eq!(
            parse_pe32plus(&riscv_pe).unwrap_err(),
            PeError::UnsupportedMachine(0x5064)
        );

        let mut dos_stub = vec![0u8; 128];
        dos_stub[0..2].copy_from_slice(b"MZ");
        dos_stub[60..64].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        assert!(!is_pe32plus_header(&dos_stub));
        assert_eq!(
            parse_pe32plus(&dos_stub).unwrap_err(),
            PeError::MissingPeSignature
        );

        let text_mz = b"MZ this is just a plain text document starting with MZ\n".repeat(4);
        assert!(!is_pe32plus_header(&text_mz));
        assert_eq!(
            parse_pe32plus(&text_mz).unwrap_err(),
            PeError::MissingPeSignature
        );
    }
}

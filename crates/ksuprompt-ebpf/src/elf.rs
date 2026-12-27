//! Minimal, zero-dependency ELF64 little-endian parser for Clang `-target bpf` objects.
//! Supports legacy `maps` section (`struct bpf_map_def`), `license` section, `kprobe/*`
//! and `kretprobe/*` program sections, and `R_BPF_64_64` map FD relocations.

use anyhow::{Result, bail};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_BPF: u16 = 247;

const SHT_SYMTAB: u32 = 2;
const SHT_REL: u32 = 9;
const SHT_PROGBITS: u32 = 1;

const R_BPF_64_64: u32 = 1;
pub const BPF_PSEUDO_MAP_FD: u8 = 1;

#[derive(Debug, Clone)]
pub struct MapDef {
    pub name: String,
    pub offset: usize,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

#[derive(Debug, Clone)]
pub struct MapReloc {
    /// Byte offset inside the program instruction stream (must be multiple of 8).
    pub insn_byte_offset: usize,
    /// Name of the referenced map symbol.
    pub map_name: String,
}

#[derive(Debug, Clone)]
pub struct ProgDef {
    pub section: String,
    pub attach_symbol: String,
    pub insns: Vec<u8>,
    pub relocs: Vec<MapReloc>,
}

#[derive(Debug, Clone)]
pub struct ParsedBpfObject {
    pub license: String,
    pub maps: Vec<MapDef>,
    pub programs: Vec<ProgDef>,
}

struct Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_entsize: u64,
}

struct Sym {
    st_name: u32,
    st_shndx: u16,
    st_value: u64,
}

fn read_u16(b: &[u8], off: usize) -> Result<u16> {
    let slice = b
        .get(off..off + 2)
        .ok_or_else(|| anyhow::anyhow!("ELF truncated at {off}"))?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("ELF truncated at {off}"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64> {
    let slice = b
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("ELF truncated at {off}"))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn read_cstr(table: &[u8], off: usize) -> String {
    if off >= table.len() {
        return String::new();
    }
    let slice = &table[off..];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub fn parse_bpf_elf(bytes: &[u8]) -> Result<ParsedBpfObject> {
    if bytes.len() < 64 || &bytes[0..4] != ELF_MAGIC {
        bail!("not an ELF file");
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        bail!("unsupported ELF class/endianness");
    }
    let e_machine = read_u16(bytes, 18)?;
    if e_machine != EM_BPF {
        bail!("unexpected ELF machine {e_machine}, expected EM_BPF ({EM_BPF})");
    }
    let e_shoff = read_u64(bytes, 40)? as usize;
    let e_shentsize = read_u16(bytes, 58)? as usize;
    let e_shnum = read_u16(bytes, 60)? as usize;
    let e_shstrndx = read_u16(bytes, 62)? as usize;

    if e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        bail!("invalid ELF section header table");
    }

    let mut shdrs = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        shdrs.push(Shdr {
            sh_name: read_u32(bytes, base)?,
            sh_type: read_u32(bytes, base + 4)?,
            sh_offset: read_u64(bytes, base + 24)?,
            sh_size: read_u64(bytes, base + 32)?,
            sh_link: read_u32(bytes, base + 40)?,
            sh_info: read_u32(bytes, base + 44)?,
            sh_entsize: read_u64(bytes, base + 56)?,
        });
    }

    let shstr_hdr = &shdrs[e_shstrndx];
    let shstrtab = bytes
        .get(shstr_hdr.sh_offset as usize..(shstr_hdr.sh_offset + shstr_hdr.sh_size) as usize)
        .ok_or_else(|| anyhow::anyhow!("shstrtab out of bounds"))?;

    let sec_names: Vec<String> = shdrs
        .iter()
        .map(|s| read_cstr(shstrtab, s.sh_name as usize))
        .collect();

    // Parse symbol table
    let mut syms = Vec::new();
    let mut sym_strtab: &[u8] = &[];
    for hdr in &shdrs {
        if hdr.sh_type == SHT_SYMTAB {
            let entsize = hdr.sh_entsize.max(24) as usize;
            let count = (hdr.sh_size as usize) / entsize;
            let str_idx = hdr.sh_link as usize;
            if str_idx < shdrs.len() {
                let sh = &shdrs[str_idx];
                sym_strtab = bytes
                    .get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize)
                    .unwrap_or(&[]);
            }
            for idx in 0..count {
                let base = hdr.sh_offset as usize + idx * entsize;
                syms.push(Sym {
                    st_name: read_u32(bytes, base)?,
                    st_shndx: read_u16(bytes, base + 6)?,
                    st_value: read_u64(bytes, base + 8)?,
                });
            }
            break;
        }
    }

    // Parse license
    let mut license = String::from("GPL");
    let mut maps_sec_idx: Option<usize> = None;
    for (idx, name) in sec_names.iter().enumerate() {
        if name == "license" {
            let h = &shdrs[idx];
            if let Some(sec) = bytes.get(h.sh_offset as usize..(h.sh_offset + h.sh_size) as usize) {
                license = read_cstr(sec, 0);
            }
        } else if name == "maps" {
            maps_sec_idx = Some(idx);
        }
    }

    // Parse legacy `maps` section (`struct bpf_map_def`: 5 x u32 = 20 bytes each).
    let mut maps = Vec::new();
    if let Some(m_idx) = maps_sec_idx {
        let mh = &shdrs[m_idx];
        let mbytes = bytes
            .get(mh.sh_offset as usize..(mh.sh_offset + mh.sh_size) as usize)
            .ok_or_else(|| anyhow::anyhow!("maps section out of bounds"))?;
        for sym in &syms {
            if sym.st_shndx as usize == m_idx {
                let name = read_cstr(sym_strtab, sym.st_name as usize);
                if name.is_empty() {
                    continue;
                }
                let off = sym.st_value as usize;
                if off + 20 > mbytes.len() {
                    bail!("map {name} out of bounds in maps section");
                }
                maps.push(MapDef {
                    name,
                    offset: off,
                    map_type: read_u32(mbytes, off)?,
                    key_size: read_u32(mbytes, off + 4)?,
                    value_size: read_u32(mbytes, off + 8)?,
                    max_entries: read_u32(mbytes, off + 12)?,
                    map_flags: read_u32(mbytes, off + 16)?,
                });
            }
        }
    }

    // Collect relocations keyed by target section index (`sh_info`).
    let mut relocs_by_sec: std::collections::HashMap<usize, Vec<MapReloc>> =
        std::collections::HashMap::new();
    for hdr in &shdrs {
        if hdr.sh_type != SHT_REL {
            continue;
        }
        let target_sec = hdr.sh_info as usize;
        let entsize = hdr.sh_entsize.max(16) as usize;
        let count = (hdr.sh_size as usize) / entsize;
        for i in 0..count {
            let base = hdr.sh_offset as usize + i * entsize;
            let r_offset = read_u64(bytes, base)? as usize;
            let r_info = read_u64(bytes, base + 8)?;
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;
            if r_type != R_BPF_64_64 {
                bail!("unsupported BPF relocation type {r_type} in section {target_sec}");
            }
            let sym = syms
                .get(r_sym)
                .ok_or_else(|| anyhow::anyhow!("relocation symbol index {r_sym} out of bounds"))?;
            let map_name = if maps_sec_idx == Some(sym.st_shndx as usize) {
                let direct = read_cstr(sym_strtab, sym.st_name as usize);
                if !direct.is_empty() {
                    direct
                } else {
                    // Section-relative relocation (st_name empty): resolve by offset in `maps`.
                    // Note: ld_imm64 imm field holds addend in REL relocations; resolved at patch time if needed.
                    maps.iter()
                        .find(|m| m.offset == sym.st_value as usize)
                        .map(|m| m.name.clone())
                        .unwrap_or_default()
                }
            } else {
                bail!(
                    "relocation in section {target_sec} points outside maps section (shndx={})",
                    sym.st_shndx
                );
            };
            relocs_by_sec.entry(target_sec).or_default().push(MapReloc {
                insn_byte_offset: r_offset,
                map_name,
            });
        }
    }

    // Keep the section prefix to distinguish entry and return probes on the same symbol.
    let mut programs = Vec::new();
    for (idx, name) in sec_names.iter().enumerate() {
        let Some(attach_symbol) = name
            .strip_prefix("kprobe/")
            .or_else(|| name.strip_prefix("kretprobe/"))
        else {
            continue;
        };
        let hdr = &shdrs[idx];
        if hdr.sh_type != SHT_PROGBITS || hdr.sh_size == 0 || hdr.sh_size % 8 != 0 {
            continue;
        }
        let insns = bytes
            .get(hdr.sh_offset as usize..(hdr.sh_offset + hdr.sh_size) as usize)
            .ok_or_else(|| anyhow::anyhow!("program section {name} out of bounds"))?
            .to_vec();
        let relocs = relocs_by_sec.remove(&idx).unwrap_or_default();
        programs.push(ProgDef {
            section: name.clone(),
            attach_symbol: attach_symbol.to_string(),
            insns,
            relocs,
        });
    }

    Ok(ParsedBpfObject {
        license,
        maps,
        programs,
    })
}

/// Apply `R_BPF_64_64` map FD relocations onto a copy of `prog.insns`.
/// If a relocation had an empty symbol name (section-relative), uses the instruction's
/// `imm` field as the byte offset into the `maps` section.
pub fn patch_map_relocations(
    prog: &ProgDef,
    maps: &[MapDef],
    map_fds: &std::collections::HashMap<String, i32>,
) -> Result<Vec<u8>> {
    let mut patched = prog.insns.clone();
    for rel in &prog.relocs {
        if rel.insn_byte_offset + 16 > patched.len() || rel.insn_byte_offset % 8 != 0 {
            bail!(
                "invalid relocation offset {} in {}",
                rel.insn_byte_offset,
                prog.section
            );
        }
        let map_name = if !rel.map_name.is_empty() {
            rel.map_name.as_str()
        } else {
            let addend = i32::from_le_bytes(
                patched[rel.insn_byte_offset + 4..rel.insn_byte_offset + 8]
                    .try_into()
                    .unwrap(),
            ) as usize;
            maps.iter()
                .find(|m| m.offset == addend)
                .map(|m| m.name.as_str())
                .ok_or_else(|| anyhow::anyhow!("no map at section offset {addend}"))?
        };
        let &fd = map_fds
            .get(map_name)
            .ok_or_else(|| anyhow::anyhow!("missing created map fd for {map_name}"))?;
        // In BPF ld_imm64 (`struct bpf_insn`):
        // byte 0: code (0x18)
        // byte 1: dst_reg (low nibble) | src_reg (high nibble) -> set src_reg = BPF_PSEUDO_MAP_FD (1)
        // bytes 4..8: imm (i32) -> map fd
        // bytes 12..16 (second insn imm): 0
        patched[rel.insn_byte_offset + 1] =
            (patched[rel.insn_byte_offset + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
        patched[rel.insn_byte_offset + 4..rel.insn_byte_offset + 8]
            .copy_from_slice(&fd.to_le_bytes());
        patched[rel.insn_byte_offset + 12..rel.insn_byte_offset + 16]
            .copy_from_slice(&0i32.to_le_bytes());
    }
    Ok(patched)
}

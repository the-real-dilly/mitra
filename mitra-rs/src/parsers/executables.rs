//! Executable parsers:
//! - PE(hdr) & PE(sec) (PE32, PE32+, ARM64; real e_lfanew, FileAlignment, Security Dir relocation)
//! - ELF (ELF32 & ELF64, LE & BE; fixed `sh_offset >= cut`, > 4 GiB ELF64 support!)
//! - NES (iNES 512-byte trainer)
//! - WASM (O(1) 64-bit LEB128 custom section + wrappend)
//! - Java Class (fixed Long/Double 2-slot constant pool bug + modern tags 17/19/20)

use crate::format::{payload_into_segments, BuildOptions, FormatMeta, FormatParser};
use crate::io::{
    splice_patches, ChunkPayload, InputFile, Patch, Plan, Segment, SourceId, Sources,
};
use std::io;

// ============================================================================
// Portable Executable helpers (shared by PE(hdr) and PE(sec))
// ============================================================================

struct PeInfo {
    pe_offset: u64,
    num_sections: u16,
    sec_tbl_off: u64,
    first_sec_raw: u64,
    file_alignment: u64,
    sym_tbl_ptr: u32,
    security_dir_off: Option<u64>, // offset of IMAGE_DIRECTORY_ENTRY_SECURITY.VirtualAddress (a file offset!)
    security_file_off: u32,
}

fn parse_pe_info(file: &InputFile) -> io::Result<Option<PeInfo>> {
    if !file.starts_with(b"MZ")? || file.len() < 0x40 {
        return Ok(None);
    }
    let e_lfanew = file.read_u32_le(0x3c)? as u64;
    if e_lfanew + 24 > file.len() || !file.matches_at(e_lfanew, b"PE\0\0")? {
        return Ok(None);
    }

    let machine = file.read_u16_le(e_lfanew + 4)?;
    let num_sections = file.read_u16_le(e_lfanew + 6)?;
    let sym_tbl_ptr = file.read_u32_le(e_lfanew + 12)?;
    let opt_hdr_size = file.read_u16_le(e_lfanew + 20)? as u64;
    let opt_off = e_lfanew + 24;
    if opt_off + opt_hdr_size > file.len() || opt_hdr_size < 0x40 {
        return Ok(None);
    }

    let opt_magic = file.read_u16_le(opt_off)?;
    let bits = match (opt_magic, machine) {
        (0x010b, _) => 32,
        (0x020b, _) => 64,
        (_, 0x014c) => 32,
        (_, 0x8664 | 0xaa64) => 64,
        _ => return Ok(None),
    };

    let file_alignment = file.read_u32_le(opt_off + 0x24)?.max(0x200) as u64;
    let size_of_headers = file.read_u32_le(opt_off + 0x3c)?;
    let num_rva_off = opt_off + if bits == 32 { 0x5c } else { 0x6c };
    let num_dd = if num_rva_off + 4 <= opt_off + opt_hdr_size {
        file.read_u32_le(num_rva_off)? as u64
    } else {
        0
    };

    // Data directory entry #4 is Security / Certificate Table (its VirtualAddress is actually a FILE OFFSET!)
    let (security_dir_off, security_file_off) = if num_dd > 4 {
        let dd4 = num_rva_off + 4 + 4 * 8;
        if dd4 + 8 <= opt_off + opt_hdr_size {
            let v = file.read_u32_le(dd4)?;
            (Some(dd4), v)
        } else {
            (None, 0)
        }
    } else {
        (None, 0)
    };

    let sec_tbl_off = opt_off + opt_hdr_size;
    if sec_tbl_off + (num_sections as u64) * 40 > file.len() {
        return Ok(None);
    }

    // Find lowest non-zero PointerToRawData across all sections
    let mut first_sec_raw = u64::MAX;
    for i in 0..num_sections as u64 {
        let raw_ptr = file.read_u32_le(sec_tbl_off + i * 40 + 20)? as u64;
        if raw_ptr != 0 {
            first_sec_raw = first_sec_raw.min(raw_ptr);
        }
    }
    if first_sec_raw == u64::MAX {
        first_sec_raw = size_of_headers as u64;
    }

    Ok(Some(PeInfo {
        pe_offset: e_lfanew,
        num_sections,
        sec_tbl_off,
        first_sec_raw,
        file_alignment,
        sym_tbl_ptr,
        security_dir_off,
        security_file_off,
    }))
}

// ============================================================================
// PE(hdr) — inserts parasite between DOS header (0x40) and PE header
// ============================================================================

pub struct PeHdrParser {
    meta: FormatMeta,
    info: PeInfo,
}

pub fn detect_pe_hdr(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    let Some(info) = parse_pe_info(file)? else {
        return Ok(None);
    };
    let pe_hdr_end = info.sec_tbl_off + (info.num_sections as u64) * 40;
    let pe_hdr_len = pe_hdr_end.saturating_sub(info.pe_offset);
    let max_space = info.first_sec_raw.saturating_sub(0x40).saturating_sub(pe_hdr_len);

    let mut meta = FormatMeta::new("PE(hdr)", "Portable Executable (hdr)");
    meta.b_app_data = true;
    meta.b_parasite = max_space > 0;
    meta.cut = Some(0x40);
    meta.prewrap = 0;
    meta.parasite_o = Some(0x40);
    meta.parasite_s = max_space;
    meta.chunked_parasite_s = max_space;
    Ok(Some(Box::new(PeHdrParser { meta, info })))
}

impl FormatParser for PeHdrParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn uses_custom_parasitize(&self) -> bool {
        true
    }

    fn custom_parasitize(
        &self,
        host: &InputFile,
        host_id: SourceId,
        _parasite: &InputFile,
        parasite_id: SourceId,
        _parasite_fmt: &dyn FormatParser,
        _sources: &Sources,
        _opts: &BuildOptions,
        p_off: u64,
        p_len: u64,
    ) -> io::Result<Option<Plan>> {
        let dos_hdr_s = 0x40u64;
        let pad = (4 - (p_len % 4)) % 4;
        let delta = p_len + pad;
        let new_pe_off = dos_hdr_s + delta;

        let pe_hdr_end = self.info.sec_tbl_off + (self.info.num_sections as u64) * 40;
        let pe_hdr_len = pe_hdr_end - self.info.pe_offset;
        let headers_limit = self.info.first_sec_raw;

        if new_pe_off + pe_hdr_len > headers_limit {
            return Ok(None);
        }

        let mut pe_hdr = host.read_exact_at(self.info.pe_offset, pe_hdr_len as usize)?;
        // Update SizeOfHeaders at PE + 0x54
        if pe_hdr.len() >= 0x58 {
            let new_soh = headers_limit as u32;
            pe_hdr[0x54..0x58].copy_from_slice(&new_soh.to_le_bytes());
        }

        let mut dos_hdr = vec![0u8; dos_hdr_s as usize];
        dos_hdr[0..2].copy_from_slice(b"MZ");
        dos_hdr[0x3c..0x40].copy_from_slice(&(new_pe_off as u32).to_le_bytes());

        let trailing_hdr_pad = headers_limit - (new_pe_off + pe_hdr_len);

        let mut segs = vec![Segment::Bytes(dos_hdr)];
        if p_len > 0 {
            segs.push(Segment::FileSlice {
                source: parasite_id,
                offset: p_off,
                len: p_len,
            });
        }
        if pad > 0 {
            segs.push(Segment::Fill { byte: 0, len: pad });
        }
        segs.push(Segment::Bytes(pe_hdr));
        if trailing_hdr_pad > 0 {
            segs.push(Segment::Fill {
                byte: 0,
                len: trailing_hdr_pad,
            });
        }
        if headers_limit < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: headers_limit,
                len: host.len() - headers_limit,
            });
        }

        let swaps = vec![dos_hdr_s, new_pe_off];
        Ok(Some(Plan::new(segs, swaps)))
    }
}

// ============================================================================
// PE(sec) — inserts parasite between headers and first section (up to ~4 GiB!)
// ============================================================================

pub struct PeSecParser {
    meta: FormatMeta,
    info: PeInfo,
}

pub fn detect_pe_sec(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    let Some(info) = parse_pe_info(file)? else {
        return Ok(None);
    };
    let max_add = (u32::MAX as u64).saturating_sub(file.len());
    let mut meta = FormatMeta::new("PE(sec)", "Portable Executable (sec)");
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(info.first_sec_raw);
    meta.parasite_o = Some(info.first_sec_raw);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(PeSecParser { meta, info })))
}

impl FormatParser for PeSecParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn uses_custom_parasitize(&self) -> bool {
        true
    }

    fn custom_parasitize(
        &self,
        host: &InputFile,
        host_id: SourceId,
        _parasite: &InputFile,
        parasite_id: SourceId,
        parasite_fmt: &dyn FormatParser,
        _sources: &Sources,
        _opts: &BuildOptions,
        p_off: u64,
        p_len: u64,
    ) -> io::Result<Option<Plan>> {
        let cut = self.info.first_sec_raw;
        let align = self.info.file_alignment;

        // Handle guest precav_s if any
        let (actual_off, actual_len) = if parasite_fmt.meta().precav_s > 0 && p_off == 0 {
            if cut > parasite_fmt.meta().precav_s || cut > p_len {
                return Ok(None);
            }
            (cut, p_len - cut)
        } else {
            (p_off, p_len)
        };

        let rem = actual_len % align;
        let pad = if rem == 0 { 0 } else { align - rem };
        let delta = actual_len + pad;

        if host.len().checked_add(delta).is_none_or(|t| t > u32::MAX as u64) {
            return Ok(None);
        }

        let mut patches = Vec::new();
        // Relocate every section's PointerToRawData (if >= cut)
        for i in 0..self.info.num_sections as u64 {
            let ptr_off = self.info.sec_tbl_off + i * 40 + 20;
            let old = host.read_u32_le(ptr_off)? as u64;
            if old >= cut && old != 0 {
                let new = match old.checked_add(delta) {
                    Some(v) if v <= u32::MAX as u64 => v as u32,
                    _ => return Ok(None),
                };
                patches.push(Patch {
                    offset: ptr_off,
                    data: new.to_le_bytes().to_vec(),
                });
            }
        }
        // Relocate COFF PointerToSymbolTable if >= cut
        if self.info.sym_tbl_ptr as u64 >= cut && self.info.sym_tbl_ptr != 0 {
            if let Some(new) = (self.info.sym_tbl_ptr as u64)
                .checked_add(delta)
                .filter(|&v| v <= u32::MAX as u64)
            {
                patches.push(Patch {
                    offset: self.info.pe_offset + 12,
                    data: (new as u32).to_le_bytes().to_vec(),
                });
            }
        }
        // Relocate Security Directory (Certificate Table) file offset if >= cut
        if let Some(sec_dd_off) = self.info.security_dir_off {
            if self.info.security_file_off as u64 >= cut && self.info.security_file_off != 0 {
                if let Some(new) = (self.info.security_file_off as u64)
                    .checked_add(delta)
                    .filter(|&v| v <= u32::MAX as u64)
                {
                    patches.push(Patch {
                        offset: sec_dd_off,
                        data: (new as u32).to_le_bytes().to_vec(),
                    });
                }
            }
        }

        let mut segs = splice_patches(host_id, 0, cut, patches);
        if actual_len > 0 {
            segs.push(Segment::FileSlice {
                source: parasite_id,
                offset: actual_off,
                len: actual_len,
            });
        }
        if pad > 0 {
            segs.push(Segment::Fill { byte: 0, len: pad });
        }
        if cut < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: cut,
                len: host.len() - cut,
            });
        }

        let swaps = vec![cut, cut + delta];
        Ok(Some(Plan::new(segs, swaps)))
    }
}

// ============================================================================
// ELF (ELF32 & ELF64, LE & BE; fixed `sh_offset >= cut`, > 4 GiB ELF64!)
// ============================================================================

pub struct ElfParser {
    meta: FormatMeta,
    is_64: bool,
    big_endian: bool,
    ph_o: u64,
    ph_s: u64,
    ph_c: u64,
    sh_o: u64,
    sh_s: u64,
    sh_c: u64,
}

fn r16(f: &InputFile, o: u64, be: bool) -> io::Result<u16> {
    if be { f.read_u16_be(o) } else { f.read_u16_le(o) }
}
fn r32(f: &InputFile, o: u64, be: bool) -> io::Result<u32> {
    if be { f.read_u32_be(o) } else { f.read_u32_le(o) }
}
fn r64(f: &InputFile, o: u64, be: bool) -> io::Result<u64> {
    if be { f.read_u64_be(o) } else { f.read_u64_le(o) }
}
fn p32(v: u32, be: bool) -> Vec<u8> {
    if be { v.to_be_bytes().to_vec() } else { v.to_le_bytes().to_vec() }
}
fn p64(v: u64, be: bool) -> Vec<u8> {
    if be { v.to_be_bytes().to_vec() } else { v.to_le_bytes().to_vec() }
}

pub fn detect_elf(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"\x7fELF")? || file.len() < 0x34 {
        return Ok(None);
    }
    let class = file.read_u8(4)?;
    let data_enc = file.read_u8(5)?;
    let is_64 = match class {
        1 => false,
        2 => true,
        _ => return Ok(None),
    };
    let big_endian = match data_enc {
        1 => false,
        2 => true,
        _ => return Ok(None),
    };
    if is_64 && file.len() < 0x40 {
        return Ok(None);
    }

    let (ph_o, ph_s, ph_c, sh_o, sh_s, sh_c) = if !is_64 {
        (
            r32(file, 0x1c, big_endian)? as u64,
            r16(file, 0x2a, big_endian)? as u64,
            r16(file, 0x2c, big_endian)? as u64,
            r32(file, 0x20, big_endian)? as u64,
            r16(file, 0x2e, big_endian)? as u64,
            r16(file, 0x30, big_endian)? as u64,
        )
    } else {
        (
            r64(file, 0x20, big_endian)?,
            r16(file, 0x36, big_endian)? as u64,
            r16(file, 0x38, big_endian)? as u64,
            r64(file, 0x28, big_endian)?,
            r16(file, 0x3a, big_endian)? as u64,
            r16(file, 0x3c, big_endian)? as u64,
        )
    };

    // Choose safe cut after all PT_LOAD segments and allocated section data (before section headers if possible)
    let mut cut = if is_64 { 0x40u64 } else { 0x34u64 };
    if ph_o != 0 && ph_c > 0 {
        cut = cut.max(ph_o + ph_s * ph_c);
        for i in 0..ph_c {
            let entry = ph_o + i * ph_s;
            if entry + ph_s <= file.len() {
                let (p_off, p_filesz) = if !is_64 {
                    (
                        r32(file, entry + 0x04, big_endian)? as u64,
                        r32(file, entry + 0x10, big_endian)? as u64,
                    )
                } else {
                    (
                        r64(file, entry + 0x08, big_endian)?,
                        r64(file, entry + 0x20, big_endian)?,
                    )
                };
                cut = cut.max(p_off.saturating_add(p_filesz));
            }
        }
    }
    if sh_o != 0 && sh_c > 1 && sh_o < file.len() {
        let mut max_sec_end = cut;
        for i in 1..sh_c {
            let entry = sh_o + i * sh_s;
            if entry + sh_s <= file.len() {
                let sh_type = r32(file, entry + 4, big_endian)?;
                if sh_type == 8 {
                    // SHT_NOBITS (.bss) occupies 0 file bytes
                    continue;
                }
                let (so, ss) = if !is_64 {
                    (
                        r32(file, entry + 0x10, big_endian)? as u64,
                        r32(file, entry + 0x14, big_endian)? as u64,
                    )
                } else {
                    (
                        r64(file, entry + 0x18, big_endian)?,
                        r64(file, entry + 0x20, big_endian)?,
                    )
                };
                if so < sh_o {
                    max_sec_end = max_sec_end.max(so.saturating_add(ss));
                }
            }
        }
        // Place cut right before `sh_o` if all section bodies precede it; otherwise at `max_sec_end.min(file.len())`
        if max_sec_end <= sh_o {
            cut = sh_o;
        } else {
            cut = max_sec_end.min(file.len());
        }
    }
    cut = cut.min(file.len());

    let max_add = if is_64 {
        u64::MAX.saturating_sub(file.len())
    } else {
        (u32::MAX as u64).saturating_sub(file.len())
    };

    let mut meta = FormatMeta::new("ELF", "ELF / Executable and Linkable Format");
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.parasite_o = Some(cut);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;

    Ok(Some(Box::new(ElfParser {
        meta,
        is_64,
        big_endian,
        ph_o,
        ph_s,
        ph_c,
        sh_o,
        sh_s,
        sh_c,
    })))
}

impl FormatParser for ElfParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let be = self.big_endian;
        let mut head_patches = Vec::new();
        let mut tail_patches = Vec::new();

        // Update e_shoff if >= cut
        if self.sh_o != 0 && self.sh_o >= cut {
            let new_sh = match self.sh_o.checked_add(delta) {
                Some(v) if self.is_64 || v <= u32::MAX as u64 => v,
                _ => return Ok(None),
            };
            head_patches.push(Patch {
                offset: if self.is_64 { 0x28 } else { 0x20 },
                data: if self.is_64 {
                    p64(new_sh, be)
                } else {
                    p32(new_sh as u32, be)
                },
            });
        }

        // Update e_phoff if >= cut
        if self.ph_o != 0 && self.ph_o >= cut {
            let new_ph = match self.ph_o.checked_add(delta) {
                Some(v) if self.is_64 || v <= u32::MAX as u64 => v,
                _ => return Ok(None),
            };
            head_patches.push(Patch {
                offset: if self.is_64 { 0x20 } else { 0x1c },
                data: if self.is_64 {
                    p64(new_ph, be)
                } else {
                    p32(new_ph as u32, be)
                },
            });
        }

        // Relocate ONLY section headers whose sh_offset >= cut (fixes mitra.py bug!)
        if self.sh_o != 0 && self.sh_c > 1 {
            for i in 1..self.sh_c {
                let entry = self.sh_o + i * self.sh_s;
                let off_pos = entry + if self.is_64 { 0x18 } else { 0x10 };
                if off_pos + (if self.is_64 { 8 } else { 4 }) > host.len() {
                    break;
                }
                let old_so = if self.is_64 {
                    r64(host, off_pos, be)?
                } else {
                    r32(host, off_pos, be)? as u64
                };
                if old_so >= cut {
                    let new_so = match old_so.checked_add(delta) {
                        Some(v) if self.is_64 || v <= u32::MAX as u64 => v,
                        _ => return Ok(None),
                    };
                    let patch = Patch {
                        offset: off_pos,
                        data: if self.is_64 {
                            p64(new_so, be)
                        } else {
                            p32(new_so as u32, be)
                        },
                    };
                    if off_pos < cut {
                        head_patches.push(patch);
                    } else {
                        tail_patches.push(patch);
                    }
                }
            }
        }

        // Relocate program headers whose p_offset >= cut
        if self.ph_o != 0 && self.ph_c > 0 {
            for i in 0..self.ph_c {
                let entry = self.ph_o + i * self.ph_s;
                let off_pos = entry + if self.is_64 { 0x08 } else { 0x04 };
                if off_pos + (if self.is_64 { 8 } else { 4 }) > host.len() {
                    break;
                }
                let old_po = if self.is_64 {
                    r64(host, off_pos, be)?
                } else {
                    r32(host, off_pos, be)? as u64
                };
                if old_po >= cut {
                    let new_po = match old_po.checked_add(delta) {
                        Some(v) if self.is_64 || v <= u32::MAX as u64 => v,
                        _ => return Ok(None),
                    };
                    let patch = Patch {
                        offset: off_pos,
                        data: if self.is_64 {
                            p64(new_po, be)
                        } else {
                            p32(new_po as u32, be)
                        },
                    };
                    if off_pos < cut {
                        head_patches.push(patch);
                    } else {
                        tail_patches.push(patch);
                    }
                }
            }
        }

        let mut segs = splice_patches(host_id, 0, cut, head_patches);
        segs.extend(wrapped);
        if cut < host.len() {
            segs.extend(splice_patches(
                host_id,
                cut,
                host.len() - cut,
                tail_patches,
            ));
        }
        Ok(Some(segs))
    }
}

// ============================================================================
// NES (iNES ROM — 512-byte trainer)
// ============================================================================

pub struct NesParser {
    meta: FormatMeta,
    flag6: u8,
}

pub fn detect_nes(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"NES\x1a")? || file.len() < 16 {
        return Ok(None);
    }
    let flag6 = file.read_u8(6)?;
    let mut meta = FormatMeta::new("NES", "iNES rom");
    meta.b_parasite = true;
    meta.cut = Some(16);
    meta.parasite_o = Some(16);
    meta.parasite_s = 512;
    meta.chunked_parasite_s = 512;
    Ok(Some(Box::new(NesParser { meta, flag6 })))
}

impl FormatParser for NesParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn parasite_pad_len(&self, raw_len: u64) -> u64 {
        512u64.saturating_sub(raw_len)
    }

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        _delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 6,
                data: vec![self.flag6 | (1 << 2)],
            }],
        );
        segs.extend(wrapped);
        if cut < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: cut,
                len: host.len() - cut,
            });
        }
        Ok(Some(segs))
    }
}

// ============================================================================
// WASM (O(1) 64-bit LEB128 custom section + wrappend!)
// ============================================================================

fn encode_leb128_u64(mut n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
    out
}

fn leb128_len_u64(n: u64) -> u64 {
    if n == 0 {
        return 1;
    }
    let bits = 64 - n.leading_zeros() as u64;
    bits.div_ceil(7)
}

pub struct WasmParser {
    meta: FormatMeta,
}

pub fn detect_wasm(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"\0asm\x01\0\0\0")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("WASM", "WASM / WebAssembly");
    meta.b_app_data = true;
    meta.has_wrappend = true;
    meta.b_parasite = true;
    meta.cut = Some(8);
    meta.prewrap = 4; // 0x00 (custom section) + leb128(len + 2) + 0x00 0x00 (empty name)
    meta.parasite_o = Some(12);
    meta.parasite_s = u64::MAX / 2; // 64-bit LEB128 supports > 4 GiB!
    meta.chunked_parasite_s = meta.parasite_s;
    Ok(Some(Box::new(WasmParser { meta })))
}

fn wasm_section_header(payload_len: u64) -> Vec<u8> {
    // Matches mitra.py: b"\0" + toLEB128(2 + len) + b"\0\0" (empty name with 2-byte length)
    let inner_len = payload_len.saturating_add(2);
    let leb = encode_leb128_u64(inner_len);
    let mut hdr = Vec::with_capacity(1 + leb.len() + 2);
    hdr.push(0x00);
    hdr.extend_from_slice(&leb);
    hdr.extend_from_slice(&[0x00, 0x00]);
    hdr
}

impl FormatParser for WasmParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        Some(1 + leb128_len_u64(parasite_len.saturating_add(2)) + 2)
    }

    fn wrappend_header(&self, payload_len: u64) -> Vec<u8> {
        wasm_section_header(payload_len)
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        let mut segs = vec![Segment::Bytes(wasm_section_header(len))];
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }
}

// ============================================================================
// Java Class (fixed CONSTANT_Long / CONSTANT_Double 2-slot bug + tags 17/19/20)
// ============================================================================

pub struct JavaParser {
    meta: FormatMeta,
    pool_count: u16,
}

pub fn detect_java(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0xca, 0xfe, 0xba, 0xbe])? || file.len() < 10 {
        return Ok(None);
    }
    let pool_count = file.read_u16_be(8)?;
    if pool_count == 0 {
        return Ok(None);
    }

    // Walk constant pool to find cut offset (handling Long=5 & Double=6 taking 2 slots!)
    let mut off = 10u64;
    let mut idx = 1u32;
    while idx < pool_count as u32 {
        if off >= file.len() {
            return Ok(None);
        }
        let tag = file.read_u8(off)?;
        off += 1;
        match tag {
            1 => {
                // CONSTANT_Utf8
                let slen = file.read_u16_be(off)? as u64;
                off += 2 + slen;
            }
            7 | 8 | 16 | 19 | 20 => {
                // Class, String, MethodType, Module, Package
                off += 2;
            }
            15 => {
                // MethodHandle
                off += 3;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => {
                // Integer, Float, Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
                off += 4;
            }
            5 | 6 => {
                // Long, Double — occupy TWO constant pool entries!
                off += 8;
                idx += 1;
            }
            _ => return Ok(None),
        }
        idx += 1;
    }

    if off > file.len() {
        return Ok(None);
    }

    let mut meta = FormatMeta::new("Java", "Java Class");
    meta.b_app_data = false;
    meta.b_parasite = true;
    meta.cut = Some(off);
    meta.prewrap = 3;
    meta.parasite_o = Some(off + 3);
    meta.parasite_s = 0xFFFF;
    meta.chunked_parasite_s = 0xFFFF;
    Ok(Some(Box::new(JavaParser { meta, pool_count })))
}

impl FormatParser for JavaParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if len > 0xFFFF {
            return Ok(None);
        }
        let mut hdr = vec![0x01, 0, 0];
        hdr[1..3].copy_from_slice(&(len as u16).to_be_bytes());
        let mut segs = vec![Segment::Bytes(hdr)];
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        _delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let Some(new_count) = self.pool_count.checked_add(1) else {
            return Ok(None);
        };
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 8,
                data: new_count.to_be_bytes().to_vec(),
            }],
        );
        segs.extend(wrapped);
        if cut < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: cut,
                len: host.len() - cut,
            });
        }
        Ok(Some(segs))
    }
}

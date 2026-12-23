//! Image parsers: PNG, JPG, GIF, BMP, BPG, ICO, ICC, ILDA, JP2, PSD, TIFF (+ BigTIFF 64-bit!).

use crate::format::{payload_into_segments, BuildOptions, FormatMeta, FormatParser};
use crate::io::{
    splice_patches, ChunkMode, ChunkPayload, InputFile, Patch, Plan, Segment, SourceId, Sources,
};
use std::io;

// ============================================================================
// PNG (streaming IEEE CRC32 + multi-chunk mode!)
// ============================================================================

pub struct PngParser {
    meta: FormatMeta,
}

pub fn detect_png(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"\x89PNG\r\n\x1a\n")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("PNG", "PNG / Portable Network Graphics");
    meta.b_parasite = true;
    meta.cut = Some(8);
    meta.prewrap = 8;
    meta.postwrap = 4;
    meta.parasite_o = Some(16);
    meta.parasite_s = i32::MAX as u64; // PNG spec max chunk data length = 2^31 - 1 (~2 GiB)
    meta.chunked_parasite_s = u64::MAX; // Unlimited via multiple cOMM chunks!
    Ok(Some(Box::new(PngParser { meta })))
}

impl FormatParser for PngParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if !chunked && len > i32::MAX as u64 {
            return Ok(None);
        }
        Ok(Some(vec![Segment::Chunked {
            mode: ChunkMode::PngChunks {
                chunk_type: *b"cOMM",
                max_chunk: i32::MAX as u32,
            },
            payload,
        }]))
    }
}

// ============================================================================
// JPG / JFIF (single COM up to 65533 B + multi-COM unlimited in chunked mode!)
// ============================================================================

pub struct JpgParser {
    meta: FormatMeta,
}

pub fn detect_jpg(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0xFF, 0xD8])? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("JPG", "JFIF / JPEG File Interchange Format");
    meta.b_parasite = true;
    meta.cut = Some(2);
    meta.prewrap = 4;
    meta.parasite_o = Some(6);
    meta.parasite_s = 0xFFFD;
    meta.chunked_parasite_s = u64::MAX; // Unlimited via multiple COM markers!
    Ok(Some(Box::new(JpgParser { meta })))
}

impl FormatParser for JpgParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if !chunked {
            if len > 0xFFFD {
                return Ok(None);
            }
            let len16 = (len as u16) + 2;
            let mut hdr = vec![0xFF, 0xFE, 0, 0];
            hdr[2..4].copy_from_slice(&len16.to_be_bytes());
            let mut segs = vec![Segment::Bytes(hdr)];
            payload_into_segments(payload, &mut segs);
            Ok(Some(segs))
        } else {
            Ok(Some(vec![Segment::Chunked {
                mode: ChunkMode::JpegCom,
                payload,
            }]))
        }
    }
}

// ============================================================================
// GIF (GCT-aware cut + streaming 255-byte subblocks!)
// ============================================================================

pub struct GifParser {
    meta: FormatMeta,
}

pub fn detect_gif(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 13 {
        return Ok(None);
    }
    let hdr = file.read_exact_at(0, 13)?;
    if &hdr[0..6] != b"GIF87a" && &hdr[0..6] != b"GIF89a" {
        return Ok(None);
    }
    let flags = hdr[0x0A];
    let has_gct = (flags & 0x80) != 0;
    let gct_size = if has_gct {
        3u64 * (1u64 << ((flags & 0x07) + 1))
    } else {
        0
    };
    let cut = 13 + gct_size;
    if cut > file.len() {
        return Ok(None);
    }

    let mut meta = FormatMeta::new("GIF", "GIF / Graphics Interchange Format");
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.prewrap = 3; // "!\xfe" + length byte
    meta.postwrap = 1; // 0x00 subblock terminator
    meta.parasite_o = Some(cut + 3);
    meta.parasite_s = 255; // single contiguous subblock
    meta.chunked_parasite_s = u64::MAX; // unlimited via 255-byte subblocks!
    Ok(Some(Box::new(GifParser { meta })))
}

impl FormatParser for GifParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        if !chunked && payload.total_len() > 255 {
            return Ok(None);
        }
        Ok(Some(vec![Segment::Chunked {
            mode: ChunkMode::GifSubblocks,
            payload,
        }]))
    }
}

// ============================================================================
// BMP
// ============================================================================

pub struct BmpParser {
    meta: FormatMeta,
    orig_size: u32,
    orig_offset: u32,
}

pub fn detect_bmp(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"BM")? || file.len() < 14 {
        return Ok(None);
    }
    let orig_size = file.read_u32_le(2)?;
    let orig_offset = file.read_u32_le(0x0A)?;
    if (orig_offset as u64) > file.len() {
        return Ok(None);
    }
    let max_add = (u32::MAX as u64).saturating_sub(orig_size.max(orig_offset) as u64);
    let mut meta = FormatMeta::new("BMP", "BMP / Windows Bitmap");
    meta.b_parasite = true;
    meta.cut = Some(orig_offset as u64);
    meta.parasite_o = Some(orig_offset as u64);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(BmpParser {
        meta,
        orig_size,
        orig_offset,
    })))
}

impl FormatParser for BmpParser {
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
        let new_size = match (self.orig_size as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let new_off = match (self.orig_offset as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![
                Patch {
                    offset: 2,
                    data: new_size.to_le_bytes().to_vec(),
                },
                Patch {
                    offset: 0x0A,
                    data: new_off.to_le_bytes().to_vec(),
                },
            ],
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
// BPG (fixed ue7_dec `< 0x80`, fixed `parasite_o = cut + prewrap`, O(1) 64-bit ue7!)
// ============================================================================

fn ue7_encode(mut n: u64) -> Vec<u8> {
    if n == 0 {
        return vec![0];
    }
    let mut rev = Vec::with_capacity(10);
    while n > 0 {
        rev.push((n & 0x7f) as u8);
        n >>= 7;
    }
    for b in rev.iter_mut().skip(1) {
        *b |= 0x80;
    }
    rev.reverse();
    rev
}

fn ue7_encoded_len(n: u64) -> u64 {
    if n == 0 {
        return 1;
    }
    let bits = 64 - n.leading_zeros() as u64;
    bits.div_ceil(7)
}

fn ue7_decode_file(file: &InputFile, offset: u64) -> io::Result<Option<(u64, u64)>> {
    let buf = file.read_range(offset, 10)?;
    let mut n = 0u64;
    for (i, &c) in buf.iter().enumerate() {
        n = (n << 7) | ((c & 0x7f) as u64);
        if c < 0x80 {
            return Ok(Some((n, (i + 1) as u64)));
        }
    }
    Ok(None)
}

pub struct BpgParser {
    meta: FormatMeta,
    flags_byte: u8,
}

pub fn detect_bpg(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"BPG\xFB")? || file.len() < 9 {
        return Ok(None);
    }
    let flags_byte = file.read_u8(5)?;
    let ext_present = ((flags_byte >> 3) & 1) == 1;

    let mut off = 6u64;
    // width, height, image_data_length
    for _ in 0..3 {
        let Some((_, d)) = ue7_decode_file(file, off)? else {
            return Ok(None);
        };
        off += d;
    }
    if ext_present {
        let Some((ext_l, d)) = ue7_decode_file(file, off)? else {
            return Ok(None);
        };
        off += d + ext_l;
    }
    if off > file.len() {
        return Ok(None);
    }

    let mut meta = FormatMeta::new("BPG", "BPG / Better Portable Graphics");
    meta.b_app_data = false;
    meta.b_parasite = true;
    meta.cut = Some(off);
    meta.prewrap = 3;
    meta.parasite_o = Some(off + 3);
    meta.parasite_s = u64::MAX / 2; // 64-bit ue7 supports huge extensions!
    meta.chunked_parasite_s = meta.parasite_s;
    Ok(Some(Box::new(BpgParser { meta, flags_byte })))
}

impl FormatParser for BpgParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        // O(1) math — no allocating `b"\0" * parasite_len`!
        let tag_len_s = ue7_encoded_len(parasite_len);
        let tag_s = 1u64; // tag = 1
        let ext_l = tag_len_s + tag_s + parasite_len;
        let ext_l_s = ue7_encoded_len(ext_l);
        Some(ext_l_s + tag_s + tag_len_s)
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let tag_len = payload.total_len();
        let tag_len_b = ue7_encode(tag_len);
        let tag_b = ue7_encode(1);
        let ext_l = (tag_len_b.len() as u64) + (tag_b.len() as u64) + tag_len;
        let ext_l_b = ue7_encode(ext_l);

        let mut pre = Vec::with_capacity(ext_l_b.len() + tag_b.len() + tag_len_b.len());
        pre.extend_from_slice(&ext_l_b);
        pre.extend_from_slice(&tag_b);
        pre.extend_from_slice(&tag_len_b);

        let mut segs = vec![Segment::Bytes(pre)];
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
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 5,
                data: vec![self.flags_byte | 0x08],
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
// ICO
// ============================================================================

pub struct IcoParser {
    meta: FormatMeta,
    count: u16,
}

pub fn detect_ico(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0, 0, 1, 0])? || file.len() < 6 {
        return Ok(None);
    }
    let count = file.read_u16_le(4)?;
    let cut = 6u64 + (count as u64) * 16;
    if cut > file.len() {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("ICO", "ICO / Windows icon");
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.parasite_o = Some(cut);
    meta.parasite_s = (u32::MAX as u64).saturating_sub(file.len());
    meta.chunked_parasite_s = meta.parasite_s;
    Ok(Some(Box::new(IcoParser { meta, count })))
}

impl FormatParser for IcoParser {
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
        let mut patches = Vec::with_capacity(self.count as usize);
        for i in 0..self.count as u64 {
            let off = 6 + i * 16 + 12;
            let old = host.read_u32_le(off)? as u64;
            let new = match old.checked_add(delta) {
                Some(v) if v <= u32::MAX as u64 => v as u32,
                _ => return Ok(None),
            };
            patches.push(Patch {
                offset: off,
                data: new.to_le_bytes().to_vec(),
            });
        }
        let mut segs = splice_patches(host_id, 0, cut, patches);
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
// ICC (fixed tag table cut bug!)
// ============================================================================

pub struct IccParser {
    meta: FormatMeta,
    orig_size: u32,
    tag_count: u32,
}

pub fn detect_icc(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 0x84 || !file.matches_at(0x24, b"acsp")? {
        return Ok(None);
    }
    let orig_size = file.read_u32_be(0)?;
    let tag_count = file.read_u32_be(0x80)?;
    let table_end = 0x84u64 + (tag_count as u64) * 12;
    if table_end > file.len() {
        return Ok(None);
    }
    // New tag table adds 12 bytes, so parasite starts at `table_end + 12`
    let parasite_o = table_end + 12;
    let max_add = (u32::MAX as u64)
        .saturating_sub(orig_size as u64)
        .saturating_sub(12);

    let mut meta = FormatMeta::new("ICC", "ICC / International Color Consortium profiles");
    meta.b_parasite = true;
    meta.cut = Some(table_end);
    meta.prewrap = 12;
    meta.parasite_o = Some(parasite_o);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(IccParser {
        meta,
        orig_size,
        tag_count,
    })))
}

impl FormatParser for IccParser {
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
        let table_o = 0x84u64;
        let table_end = table_o + (self.tag_count as u64) * 12;
        let new_tag_count = self.tag_count + 1;
        let parasite_start = table_o + (new_tag_count as u64) * 12;

        // Handle guest precav_s if any
        let (actual_off, actual_len) = if parasite_fmt.meta().precav_s > 0 && p_off == 0 {
            if parasite_start > parasite_fmt.meta().precav_s || parasite_start > p_len {
                return Ok(None);
            }
            (parasite_start, p_len - parasite_start)
        } else {
            (p_off, p_len)
        };

        // Pad to 4-byte boundary per ICC spec
        let pad = (4 - (actual_len % 4)) % 4;
        let padded_len = actual_len + pad;
        let fdelta = padded_len + 12;

        let new_size = match (self.orig_size as u64).checked_add(fdelta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };

        let mut patches = vec![
            Patch {
                offset: 0,
                data: new_size.to_be_bytes().to_vec(),
            },
            Patch {
                offset: 0x80,
                data: new_tag_count.to_be_bytes().to_vec(),
            },
        ];

        for i in 0..self.tag_count as u64 {
            let off_field = table_o + i * 12 + 4;
            let old = host.read_u32_be(off_field)? as u64;
            let new = match old.checked_add(fdelta) {
                Some(v) if v <= u32::MAX as u64 => v as u32,
                _ => return Ok(None),
            };
            patches.push(Patch {
                offset: off_field,
                data: new.to_be_bytes().to_vec(),
            });
        }

        let mut new_tag = Vec::with_capacity(12);
        new_tag.extend_from_slice(b"junk");
        new_tag.extend_from_slice(&(parasite_start as u32).to_be_bytes());
        new_tag.extend_from_slice(&(actual_len as u32).to_be_bytes());

        let mut segs = splice_patches(host_id, 0, table_end, patches);
        segs.push(Segment::Bytes(new_tag));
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
        if table_end < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: table_end,
                len: host.len() - table_end,
            });
        }

        let swaps = vec![parasite_start, parasite_start + padded_len];
        Ok(Some(Plan::new(segs, swaps)))
    }
}

// ============================================================================
// ILDA
// ============================================================================

pub struct IldaParser {
    meta: FormatMeta,
}

pub fn detect_ilda(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"ILDA")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new(
        "ILDA",
        "ILDA / International Laser Display Association vector images",
    );
    meta.b_parasite = true;
    meta.cut = Some(0);
    meta.prewrap = 32;
    meta.parasite_o = Some(32);
    meta.parasite_s = 0xFFFF * 3;
    meta.chunked_parasite_s = 0xFFFF * 3;
    Ok(Some(Box::new(IldaParser { meta })))
}

impl FormatParser for IldaParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn parasite_pad_len(&self, raw_len: u64) -> u64 {
        let rem = raw_len % 3;
        if rem == 0 { 0 } else { 3 - rem }
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        let rec_nb = len / 3;
        if rec_nb > 0xFFFF {
            return Ok(None);
        }
        let mut hdr = vec![0u8; 32];
        hdr[0..4].copy_from_slice(b"ILDA");
        hdr[7] = 2; // format code 2 = RGB color palette
        hdr[24..26].copy_from_slice(&(rec_nb as u16).to_be_bytes());
        let mut segs = vec![Segment::Bytes(hdr)];
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }
}

// ============================================================================
// JP2 (JPEG 2000 — supports 64-bit extended `free` box for > 4 GiB!)
// ============================================================================

pub struct Jp2Parser {
    meta: FormatMeta,
}

pub fn detect_jp2(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"\0\0\0\x0cjP  ")? || file.len() < 0x20 {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("JP2", "JP2 / JPEG 2000");
    meta.b_parasite = true;
    meta.cut = Some(0x20);
    meta.prewrap = 8;
    meta.parasite_o = Some(0x28);
    meta.parasite_s = u64::MAX - 16; // 64-bit extended box!
    meta.chunked_parasite_s = u64::MAX - 16;
    Ok(Some(Box::new(Jp2Parser { meta })))
}

impl FormatParser for Jp2Parser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        if parasite_len + 8 <= u32::MAX as u64 {
            Some(8)
        } else {
            Some(16)
        }
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        let hdr = if let Some(s32) = len.checked_add(8).filter(|&v| v <= u32::MAX as u64) {
            let mut b = Vec::with_capacity(8);
            b.extend_from_slice(&(s32 as u32).to_be_bytes());
            b.extend_from_slice(b"free");
            b
        } else if let Some(s64) = len.checked_add(16) {
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(&1u32.to_be_bytes());
            b.extend_from_slice(b"free");
            b.extend_from_slice(&s64.to_be_bytes());
            b
        } else {
            return Ok(None);
        };
        let mut segs = vec![Segment::Bytes(hdr)];
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }
}

// ============================================================================
// PSD (Photoshop)
// ============================================================================

pub struct PsdParser {
    meta: FormatMeta,
    resource_o: u64,
    orig_resource_len: u32,
}

pub fn detect_psd(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"8BPS")? || file.len() < 0x22 {
        return Ok(None);
    }
    let cmd_s = file.read_u32_be(0x1a)? as u64;
    let resource_o = 0x1a + 4 + cmd_s;
    if resource_o + 4 > file.len() {
        return Ok(None);
    }
    let orig_resource_len = file.read_u32_be(resource_o)?;
    let cut = resource_o + 4;
    let max_add = (u32::MAX as u64)
        .saturating_sub(orig_resource_len as u64)
        .saturating_sub(12);

    let mut meta = FormatMeta::new("PSD", "PSD / Photoshop");
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.prewrap = 12;
    meta.parasite_o = Some(cut + 12);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(PsdParser {
        meta,
        resource_o,
        orig_resource_len,
    })))
}

impl FormatParser for PsdParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn parasite_pad_len(&self, raw_len: u64) -> u64 {
        raw_len % 2
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if len > u32::MAX as u64 {
            return Ok(None);
        }
        let mut hdr = Vec::with_capacity(12);
        hdr.extend_from_slice(b"8BIM");
        hdr.extend_from_slice(&[0, 0, 0, 0]);
        hdr.extend_from_slice(&(len as u32).to_be_bytes());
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
        delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let new_len = match (self.orig_resource_len as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: self.resource_o,
                data: new_len.to_be_bytes().to_vec(),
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
// TIFF + BigTIFF (multi-strip, tiles, out-of-line tags, SubIFDs, ExifIFD, 64-bit BigTIFF!)
// ============================================================================

pub struct TiffParser {
    meta: FormatMeta,
    big_endian: bool,
    big_tiff: bool,
}

pub fn detect_tiff(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 8 {
        return Ok(None);
    }
    let hdr = file.read_exact_at(0, 8)?;
    let (big_endian, big_tiff) = if &hdr[0..4] == b"MM\x00\x2a" {
        (true, false)
    } else if &hdr[0..4] == b"II\x2a\x00" {
        (false, false)
    } else if &hdr[0..4] == b"MM\x00\x2b" && file.len() >= 16 {
        (true, true)
    } else if &hdr[0..4] == b"II\x2b\x00" && file.len() >= 16 {
        (false, true)
    } else {
        return Ok(None);
    };

    let data_o = if big_tiff { 16u64 } else { 8u64 };
    let max_add = if big_tiff {
        u64::MAX.saturating_sub(file.len())
    } else {
        (u32::MAX as u64).saturating_sub(file.len())
    };

    let mut meta = FormatMeta::new(
        "TIFF",
        if big_tiff {
            "BigTIFF / 64-bit Tagged Image File Format"
        } else {
            "TIFF / Tagged Image File Format"
        },
    );
    meta.b_parasite = true;
    meta.cut = Some(data_o);
    meta.parasite_o = Some(data_o);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(TiffParser {
        meta,
        big_endian,
        big_tiff,
    })))
}

fn tiff_type_size(ty: u16) -> Option<u64> {
    match ty {
        1 | 2 | 6 | 7 => Some(1),    // BYTE, ASCII, SBYTE, UNDEFINED
        3 | 8 => Some(2),            // SHORT, SSHORT
        4 | 9 | 11 | 13 => Some(4),  // LONG, SLONG, FLOAT, IFD
        5 | 10 | 12 | 16 | 17 | 18 => Some(8), // RATIONAL, SRATIONAL, DOUBLE, LONG8, SLONG8, IFD8
        _ => None,
    }
}

fn read_u16_e(file: &InputFile, off: u64, be: bool) -> io::Result<u16> {
    if be { file.read_u16_be(off) } else { file.read_u16_le(off) }
}
fn read_u32_e(file: &InputFile, off: u64, be: bool) -> io::Result<u32> {
    if be { file.read_u32_be(off) } else { file.read_u32_le(off) }
}
fn read_u64_e(file: &InputFile, off: u64, be: bool) -> io::Result<u64> {
    if be { file.read_u64_be(off) } else { file.read_u64_le(off) }
}
fn pack_u16_e(v: u16, be: bool) -> Vec<u8> {
    if be { v.to_be_bytes().to_vec() } else { v.to_le_bytes().to_vec() }
}
fn pack_u32_e(v: u32, be: bool) -> Vec<u8> {
    if be { v.to_be_bytes().to_vec() } else { v.to_le_bytes().to_vec() }
}
fn pack_u64_e(v: u64, be: bool) -> Vec<u8> {
    if be { v.to_be_bytes().to_vec() } else { v.to_le_bytes().to_vec() }
}

/// Tags whose values are file offsets to data or sub-IFDs.
fn is_offset_tag(tag: u16) -> bool {
    matches!(
        tag,
        273   // StripOffsets
        | 288 // FreeOffsets
        | 324 // TileOffsets
        | 330 // SubIFDs
        | 513 // JPEGInterchangeFormat
        | 34665 // ExifIFD
        | 34853 // GPSIFD
        | 40965 // InteroperabilityIFD
    )
}

fn is_subifd_tag(tag: u16) -> bool {
    matches!(tag, 330 | 34665 | 34853 | 40965)
}

impl TiffParser {
    fn relocate_classic_ifd(
        &self,
        host: &InputFile,
        ifd_off: u64,
        cut: u64,
        delta: u64,
        visited: &mut std::collections::HashSet<u64>,
        patches: &mut Vec<Patch>,
    ) -> io::Result<bool> {
        let mut cur = ifd_off;
        let be = self.big_endian;
        while cur != 0 && cur + 2 <= host.len() {
            if !visited.insert(cur) {
                break;
            }
            let count = read_u16_e(host, cur, be)? as u64;
            let mut o = cur + 2;
            for _ in 0..count {
                if o + 12 > host.len() {
                    return Ok(false);
                }
                let tag = read_u16_e(host, o, be)?;
                let ty = read_u16_e(host, o + 2, be)?;
                let cnt = read_u32_e(host, o + 4, be)? as u64;
                let val_off_pos = o + 8;

                let val_bytes = tiff_type_size(ty).unwrap_or(1).saturating_mul(cnt);
                if val_bytes > 4 {
                    // Out-of-line value array: relocate pointer at `val_off_pos`
                    let old_ptr = read_u32_e(host, val_off_pos, be)? as u64;
                    if old_ptr >= cut {
                        let new_ptr = match old_ptr.checked_add(delta) {
                            Some(v) if v <= u32::MAX as u64 => v as u32,
                            _ => return Ok(false),
                        };
                        patches.push(Patch {
                            offset: val_off_pos,
                            data: pack_u32_e(new_ptr, be),
                        });
                    }
                    // If the array itself contains offsets (e.g. multi-strip StripOffsets, TileOffsets, SubIFDs),
                    // relocate each entry inside the out-of-line array!
                    if is_offset_tag(tag) {
                        for k in 0..cnt {
                            if ty == 4 || ty == 13 {
                                let e_pos = old_ptr + k * 4;
                                if e_pos + 4 <= host.len() {
                                    let old_v = read_u32_e(host, e_pos, be)? as u64;
                                    if old_v >= cut {
                                        let new_v = match old_v.checked_add(delta) {
                                            Some(v) if v <= u32::MAX as u64 => v as u32,
                                            _ => return Ok(false),
                                        };
                                        patches.push(Patch {
                                            offset: e_pos,
                                            data: pack_u32_e(new_v, be),
                                        });
                                        if is_subifd_tag(tag) {
                                            self.relocate_classic_ifd(
                                                host, old_v, cut, delta, visited, patches,
                                            )?;
                                        }
                                    }
                                }
                            } else if ty == 3 {
                                let e_pos = old_ptr + k * 2;
                                if e_pos + 2 <= host.len() {
                                    let old_v = read_u16_e(host, e_pos, be)? as u64;
                                    if old_v >= cut {
                                        let new_v = match old_v.checked_add(delta) {
                                            Some(v) if v <= u16::MAX as u64 => v as u16,
                                            _ => return Ok(false),
                                        };
                                        patches.push(Patch {
                                            offset: e_pos,
                                            data: pack_u16_e(new_v, be),
                                        });
                                    }
                                }
                            }
                        }
                    }
                } else if is_offset_tag(tag) {
                    // Inline value(s) inside the 4-byte field
                    if (ty == 4 || ty == 13) && cnt == 1 {
                        let old_v = read_u32_e(host, val_off_pos, be)? as u64;
                        if old_v >= cut {
                            let new_v = match old_v.checked_add(delta) {
                                Some(v) if v <= u32::MAX as u64 => v as u32,
                                _ => return Ok(false),
                            };
                            patches.push(Patch {
                                offset: val_off_pos,
                                data: pack_u32_e(new_v, be),
                            });
                            if is_subifd_tag(tag) {
                                self.relocate_classic_ifd(
                                    host, old_v, cut, delta, visited, patches,
                                )?;
                            }
                        }
                    } else if ty == 3 && (cnt == 1 || cnt == 2) {
                        for k in 0..cnt {
                            let e_pos = val_off_pos + k * 2;
                            let old_v = read_u16_e(host, e_pos, be)? as u64;
                            if old_v >= cut {
                                let new_v = match old_v.checked_add(delta) {
                                    Some(v) if v <= u16::MAX as u64 => v as u16,
                                    _ => return Ok(false),
                                };
                                patches.push(Patch {
                                    offset: e_pos,
                                    data: pack_u16_e(new_v, be),
                                });
                            }
                        }
                    }
                }
                o += 12;
            }

            if o + 4 > host.len() {
                break;
            }
            let next_ifd = read_u32_e(host, o, be)? as u64;
            if next_ifd != 0 && next_ifd >= cut {
                let new_next = match next_ifd.checked_add(delta) {
                    Some(v) if v <= u32::MAX as u64 => v as u32,
                    _ => return Ok(false),
                };
                patches.push(Patch {
                    offset: o,
                    data: pack_u32_e(new_next, be),
                });
            }
            cur = next_ifd;
        }
        Ok(true)
    }

    fn relocate_bigtiff_ifd(
        &self,
        host: &InputFile,
        ifd_off: u64,
        cut: u64,
        delta: u64,
        visited: &mut std::collections::HashSet<u64>,
        patches: &mut Vec<Patch>,
    ) -> io::Result<bool> {
        let mut cur = ifd_off;
        let be = self.big_endian;
        while cur != 0 && cur + 8 <= host.len() {
            if !visited.insert(cur) {
                break;
            }
            let count = read_u64_e(host, cur, be)?;
            let mut o = cur + 8;
            for _ in 0..count {
                if o + 20 > host.len() {
                    return Ok(false);
                }
                let tag = read_u16_e(host, o, be)?;
                let ty = read_u16_e(host, o + 2, be)?;
                let cnt = read_u64_e(host, o + 4, be)?;
                let val_off_pos = o + 12;

                let val_bytes = tiff_type_size(ty).unwrap_or(1).saturating_mul(cnt);
                if val_bytes > 8 {
                    let old_ptr = read_u64_e(host, val_off_pos, be)?;
                    if old_ptr >= cut {
                        let Some(new_ptr) = old_ptr.checked_add(delta) else {
                            return Ok(false);
                        };
                        patches.push(Patch {
                            offset: val_off_pos,
                            data: pack_u64_e(new_ptr, be),
                        });
                    }
                    if is_offset_tag(tag) {
                        for k in 0..cnt {
                            if ty == 16 || ty == 18 {
                                let e_pos = old_ptr + k * 8;
                                if e_pos + 8 <= host.len() {
                                    let old_v = read_u64_e(host, e_pos, be)?;
                                    if old_v >= cut {
                                        let Some(new_v) = old_v.checked_add(delta) else {
                                            return Ok(false);
                                        };
                                        patches.push(Patch {
                                            offset: e_pos,
                                            data: pack_u64_e(new_v, be),
                                        });
                                        if is_subifd_tag(tag) {
                                            self.relocate_bigtiff_ifd(
                                                host, old_v, cut, delta, visited, patches,
                                            )?;
                                        }
                                    }
                                }
                            } else if ty == 4 || ty == 13 {
                                let e_pos = old_ptr + k * 4;
                                if e_pos + 4 <= host.len() {
                                    let old_v = read_u32_e(host, e_pos, be)? as u64;
                                    if old_v >= cut {
                                        let new_v = match old_v.checked_add(delta) {
                                            Some(v) if v <= u32::MAX as u64 => v as u32,
                                            _ => return Ok(false),
                                        };
                                        patches.push(Patch {
                                            offset: e_pos,
                                            data: pack_u32_e(new_v, be),
                                        });
                                    }
                                }
                            }
                        }
                    }
                } else if is_offset_tag(tag) {
                    if (ty == 16 || ty == 18) && cnt == 1 {
                        let old_v = read_u64_e(host, val_off_pos, be)?;
                        if old_v >= cut {
                            let Some(new_v) = old_v.checked_add(delta) else {
                                return Ok(false);
                            };
                            patches.push(Patch {
                                offset: val_off_pos,
                                data: pack_u64_e(new_v, be),
                            });
                            if is_subifd_tag(tag) {
                                self.relocate_bigtiff_ifd(
                                    host, old_v, cut, delta, visited, patches,
                                )?;
                            }
                        }
                    } else if (ty == 4 || ty == 13) && cnt <= 2 {
                        for k in 0..cnt {
                            let e_pos = val_off_pos + k * 4;
                            let old_v = read_u32_e(host, e_pos, be)? as u64;
                            if old_v >= cut {
                                let new_v = match old_v.checked_add(delta) {
                                    Some(v) if v <= u32::MAX as u64 => v as u32,
                                    _ => return Ok(false),
                                };
                                patches.push(Patch {
                                    offset: e_pos,
                                    data: pack_u32_e(new_v, be),
                                });
                            }
                        }
                    }
                }
                o += 20;
            }

            if o + 8 > host.len() {
                break;
            }
            let next_ifd = read_u64_e(host, o, be)?;
            if next_ifd != 0 && next_ifd >= cut {
                let Some(new_next) = next_ifd.checked_add(delta) else {
                    return Ok(false);
                };
                patches.push(Patch {
                    offset: o,
                    data: pack_u64_e(new_next, be),
                });
            }
            cur = next_ifd;
        }
        Ok(true)
    }
}

impl FormatParser for TiffParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn parasite_pad_len(&self, raw_len: u64) -> u64 {
        raw_len % 2
    }

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let mut head_patches = Vec::new();
        let mut tail_patches = Vec::new();
        let mut visited = std::collections::HashSet::new();

        if self.big_tiff {
            let first_ifd = read_u64_e(host, 8, self.big_endian)?;
            let Some(new_first) = first_ifd.checked_add(delta) else {
                return Ok(None);
            };
            head_patches.push(Patch {
                offset: 8,
                data: pack_u64_e(new_first, self.big_endian),
            });
            if !self.relocate_bigtiff_ifd(
                host,
                first_ifd,
                cut,
                delta,
                &mut visited,
                &mut tail_patches,
            )? {
                return Ok(None);
            }
        } else {
            let first_ifd = read_u32_e(host, 4, self.big_endian)? as u64;
            let new_first = match first_ifd.checked_add(delta) {
                Some(v) if v <= u32::MAX as u64 => v as u32,
                _ => return Ok(None),
            };
            head_patches.push(Patch {
                offset: 4,
                data: pack_u32_e(new_first, self.big_endian),
            });
            if !self.relocate_classic_ifd(
                host,
                first_ifd,
                cut,
                delta,
                &mut visited,
                &mut tail_patches,
            )? {
                return Ok(None);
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

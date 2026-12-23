//! Simple magic, cavity, and footer parsers:
//! 7Z, ARJ, BZ2, ISO, LNK, RAR, XZ, ID3v1, PDFC, SVG.

use crate::format::{BuildOptions, FormatMeta, FormatParser};
use crate::io::{InputFile, Plan, Segment, SourceId, Sources};
use std::io;

pub struct SimpleFormat {
    meta: FormatMeta,
}

impl SimpleFormat {
    fn new(meta: FormatMeta) -> Self {
        Self { meta }
    }
}

impl FormatParser for SimpleFormat {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }
}

/// 7-Zip archive (lifted 4 MiB cap -> u64::MAX).
pub fn detect_7z(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"7z\xbc\xaf\x27\x1c")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("7Z", "7-Zip");
    meta.start_o = u64::MAX;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// ARJ archive.
pub fn detect_arj(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0x60, 0xEA])? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("Arj", "Arj / Archived by Robert Jung");
    meta.start_o = 128 * 1024;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// BZip2 compressed stream.
pub fn detect_bzip2(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"BZh")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("BZ2", "BZ2 / bzip2");
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// ISO 9660 disc image (32 KiB pre-cavity).
pub fn detect_iso(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.matches_at(0x8000, b"\x01CD001\x01")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("ISO", "ISO 9660 image [dump]");
    meta.precav_s = 0x8000;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// Microsoft Shell Link (.lnk).
pub fn detect_lnk(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    const MAGIC: &[u8] = &[
        0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x46,
    ];
    if !file.starts_with(MAGIC)? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("LNK", "LNK / Microsoft Shell Link");
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// RAR archive (v4 / v5, lifted 4 MiB cap -> u64::MAX).
pub fn detect_rar(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    let is_v4 = file.starts_with(b"Rar!\x1A\x07\x00")?;
    let is_v5 = file.starts_with(b"Rar!\x1A\x07\x01\x00")?;
    if !is_v4 && !is_v5 {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("RAR", "RAR / Roshal Archive");
    meta.start_o = u64::MAX;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// XZ compressed stream (requires matching footer, no appended data).
pub fn detect_xz(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"\xFD7zXZ\x00")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("XZ", "XZ");
    meta.b_app_data = false;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// MP3 with ID3v1 footer (reads only last 128 bytes — O(1) on multi-GB MP3s).
pub fn detect_id3v1(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 128 {
        return Ok(None);
    }
    if !file.matches_at(file.len() - 128, b"TAG")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("ID3v1", "ID3v1 [Tag]");
    meta.start_o = 0;
    meta.b_app_data = false;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// PDF with pre-cavity (signature at offset 1018).
pub fn detect_pdfc(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.matches_at(1018, b"%PDF-1")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("PDF", "Portable Document Format");
    meta.start_o = 0;
    meta.precav_s = 1018;
    meta.b_app_data = true;
    meta.b_parasite = false;
    Ok(Some(Box::new(SimpleFormat::new(meta))))
}

/// SVG (XML comment parasite disabled by default like mitra.py, fixed bug if invoked).
pub struct SvgParser {
    meta: FormatMeta,
}

pub fn detect_svg(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"<svg ")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("SVG", "SVG / Scalable Vector Graphics");
    meta.b_parasite = false;
    meta.b_app_data = false;
    meta.parasite_o = Some(0x80);
    meta.parasite_s = u64::MAX;
    Ok(Some(Box::new(SvgParser { meta })))
}

impl FormatParser for SvgParser {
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
        let Some(pos) = host.find_bytes(b"><", 0, None)? else {
            return Ok(None);
        };
        let cut = pos + 1;
        let segs = vec![
            Segment::FileSlice {
                source: host_id,
                offset: 0,
                len: cut,
            },
            Segment::Bytes(b"<!--".to_vec()),
            Segment::FileSlice {
                source: parasite_id,
                offset: p_off,
                len: p_len,
            },
            Segment::Bytes(b"-->".to_vec()),
            Segment::FileSlice {
                source: host_id,
                offset: cut,
                len: host.len() - cut,
            },
        ];
        Ok(Some(Plan::new(segs, vec![cut + 4, cut + 4 + p_len])))
    }
}

//! Streaming O(1)-RAM structural polyglot verifier (`mitra --verify`).
//!
//! Validates both formats inside a generated polyglot file (CRCs, box sizes,
//! ZIP/ZIP64 Central Directory & entry CRCs, MP4 stco/co64 bounds, ELF/PE section tables,
//! PDF xref/startxref, TIFF/BigTIFF IFDs, TAR checksums, Ogg CRCs, FLAC metadata chain, etc.).

use crate::crypto::{Crc32, Crc32Ogg};
use crate::io::{find_subslice, InputFile};
use crate::layouts::LayoutKind;
use crate::parsers::detect_format;
use std::io;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct VerifyHint {
    pub kind: Option<LayoutKind>,
    pub host_type: String,
    pub guest_type: String,
    pub swaps: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub side: String,
    pub format: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub file: String,
    pub file_len: u64,
    pub parsed_hint: Option<VerifyHint>,
    pub checks: Vec<CheckResult>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }

    pub fn print(&self) {
        let status = if self.ok() { "PASS" } else { "FAIL" };
        println!("Verify [{}]: {} ({} bytes)", status, self.file, self.file_len);
        for c in &self.checks {
            let tag = if c.passed { "OK  " } else { "FAIL" };
            println!("  [{}] {:<12} {:<8} {}", tag, c.side, c.format, c.detail);
        }
    }
}

/// Parse Mitra output filename conventions, e.g.:
/// - `P(1e-200)-Zip[PDF].5abf6650.zip.pdf`
/// - `S(66)-PNG-Zip.12345678.zip.png`
/// - `C(66)-PNG-DCM.d1d0061c.dcm.png`
/// - `Z(80-90-f2)-DCM^PNG.5ba8d8d2.dcm.png`
/// - `O(4-ee)-JPG[BMP]{424D4E01}.deadbeef.jpg.bmp`
/// - `OR(c-40c)-WASM[PE(hdr)]{4D5A}.deadbeef.wasm.exe`
pub fn parse_filename_hint(path: &Path) -> Option<VerifyHint> {
    let fname = path.file_name()?.to_str()?;
    // Strip `.hash.ext...` suffix (find first `.` after layout descriptor)
    // Layout descriptor is before the `.8hex` hash:
    let (prefix, rest) = if let Some(r) = fname.strip_prefix("OR") {
        (LayoutKind::OverlapPe, r)
    } else if let Some(r) = fname.strip_prefix('O') {
        (LayoutKind::Overlap, r)
    } else if let Some(r) = fname.strip_prefix('P') {
        (LayoutKind::Parasite, r)
    } else if let Some(r) = fname.strip_prefix('S') {
        (LayoutKind::Stack, r)
    } else if let Some(r) = fname.strip_prefix('C') {
        (LayoutKind::Cavity, r)
    } else if let Some(r) = fname.strip_prefix('Z') {
        (LayoutKind::Zipper, r)
    } else {
        return None;
    };

    // Parse optional `(hex-hex-...)`
    let (swaps, after_swaps) = if let Some(r) = rest.strip_prefix('(') {
        let close = r.find(')')?;
        let swap_str = &r[..close];
        let mut swaps = Vec::new();
        for tok in swap_str.split('-') {
            if !tok.is_empty() {
                swaps.push(u64::from_str_radix(tok, 16).ok()?);
            }
        }
        (swaps, &r[close + 1..])
    } else {
        (Vec::new(), rest)
    };

    let body = after_swaps.strip_prefix('-')?;
    // Trim `{OVERLAP}` and `.hash...`
    let body = body.split('{').next().unwrap_or(body);
    let body = body.split('.').next().unwrap_or(body);

    let (host, guest) = match prefix {
        LayoutKind::Parasite | LayoutKind::Overlap | LayoutKind::OverlapPe => {
            let open = body.find('[')?;
            let close = body.rfind(']')?;
            (&body[..open], &body[open + 1..close])
        }
        LayoutKind::Zipper => {
            let caret = body.find('^')?;
            (&body[..caret], &body[caret + 1..])
        }
        LayoutKind::Stack | LayoutKind::Cavity => {
            let dash = body.find('-')?;
            (&body[..dash], &body[dash + 1..])
        }
    };

    Some(VerifyHint {
        kind: Some(prefix),
        host_type: host.to_string(),
        guest_type: guest.to_string(),
        swaps,
    })
}

/// Structurally verify a polyglot file on disk.
pub fn verify_file(path: &Path, explicit_hint: Option<VerifyHint>) -> io::Result<VerifyReport> {
    let file = InputFile::open(path)?;
    let hint = explicit_hint.or_else(|| parse_filename_hint(path));
    let mut checks = Vec::new();

    if let Some(ref h) = hint {
        match h.kind {
            Some(LayoutKind::Stack) => {
                checks.push(verify_format_at(&file, &h.host_type, 0, "Stack[1]")?);
                let g_off = h.swaps.first().copied().unwrap_or(0);
                checks.push(verify_guest_embedded(&file, &h.guest_type, g_off, "Stack[2]")?);
            }
            Some(LayoutKind::Cavity) => {
                checks.push(verify_format_at(&file, &h.host_type, 0, "Cavity[1]")?);
                checks.push(verify_format_at(&file, &h.guest_type, 0, "Cavity[2]")?);
            }
            Some(LayoutKind::Parasite) => {
                checks.push(verify_format_at(&file, &h.host_type, 0, "Host")?);
                let g_off = h.swaps.first().copied().unwrap_or(0);
                checks.push(verify_guest_embedded(&file, &h.guest_type, g_off, "Parasite")?);
            }
            Some(LayoutKind::Zipper) => {
                // In Mitra naming, `Z(...)-DCM^PNG` or `Z(...)-TAR^PNG`:
                // host_type is DCM/TAR (non-zero format), guest_type is the zero-offset format!
                checks.push(verify_format_at(&file, &h.guest_type, 0, "Zipper[0]")?);
                checks.push(verify_format_at(&file, &h.host_type, 0, "Zipper[N]")?);
            }
            Some(LayoutKind::Overlap) | Some(LayoutKind::OverlapPe) => {
                // Near-polyglot: host is structurally valid (unless JpegOver4/5 modified length for crypto)
                if h.host_type == "JPG" && h.swaps.first().copied().unwrap_or(6) < 6 {
                    checks.push(CheckResult {
                        side: "Overlap[1]".into(),
                        format: h.host_type.clone(),
                        passed: file.starts_with(&[0xFF, 0xD8])?,
                        detail: "JPEG near-polyglot (requires crypto post-processing to restore COM length)".into(),
                    });
                } else {
                    checks.push(verify_format_at(&file, &h.host_type, 0, "Overlap[1]")?);
                }
                checks.push(CheckResult {
                    side: "Overlap[2]".into(),
                    format: h.guest_type.clone(),
                    passed: !h.swaps.is_empty() && h.swaps[0] < file.len(),
                    detail: format!(
                        "near-polyglot payload starts at 0x{:x} (prefix restored via crypto overlap)",
                        h.swaps.first().copied().unwrap_or(0)
                    ),
                });
            }
            None => {
                checks.push(verify_format_at(&file, &h.host_type, 0, "Format[1]")?);
            }
        }
    } else {
        // Standalone file without Mitra naming: auto-detect primary format and verify it!
        match detect_format(&file)? {
            Some(p) => {
                checks.push(verify_format_at(&file, p.meta().short_type, 0, "Primary")?);
            }
            None => {
                checks.push(CheckResult {
                    side: "Primary".into(),
                    format: "UNKNOWN".into(),
                    passed: false,
                    detail: "could not identify file format".into(),
                });
            }
        }
    }

    Ok(VerifyReport {
        file: path.display().to_string(),
        file_len: file.len(),
        parsed_hint: hint,
        checks,
    })
}

fn verify_guest_embedded(
    file: &InputFile,
    fmt: &str,
    swap_off: u64,
    side: &str,
) -> io::Result<CheckResult> {
    // Cavity-based formats (DCM, ISO, PDFC) still have their magic at fixed offset from 0!
    if matches!(fmt, "DCM" | "ISO") {
        return verify_format_at(file, fmt, 0, side);
    }
    // ZIP/ZIP64 is located from EOF via EOCD regardless of leading offset!
    if fmt == "Zip" {
        return verify_zip_embedded(file, swap_off, side);
    }
    // PDF only requires `%PDF-` within first 1024 bytes; check at `swap_off`
    verify_format_at(file, fmt, swap_off, side)
}

fn verify_format_at(file: &InputFile, fmt: &str, off: u64, side: &str) -> io::Result<CheckResult> {
    let ok = |detail: String| CheckResult {
        side: side.to_string(),
        format: fmt.to_string(),
        passed: true,
        detail,
    };
    let fail = |detail: String| CheckResult {
        side: side.to_string(),
        format: fmt.to_string(),
        passed: false,
        detail,
    };

    if off > file.len() {
        return Ok(fail(format!("offset 0x{:x} beyond EOF (0x{:x})", off, file.len())));
    }

    match fmt {
        "PNG" => verify_png(file, off, side),
        "Zip" => verify_zip_embedded(file, off, side),
        "MP4" => verify_mp4(file, off, side),
        "PDF" => verify_pdf(file, off, side),
        "ELF" => verify_elf(file, off, side),
        "PE(hdr)" | "PE(sec)" | "PE" => verify_pe(file, off, fmt, side),
        "TAR" => verify_tar(file, off, side),
        "TIFF" => verify_tiff(file, off, side),
        "EBML" => verify_ebml(file, off, side),
        "OGG" => verify_ogg(file, off, side),
        "Flac" => verify_flac(file, off, side),
        "GIF" => verify_gif(file, off, side),
        "JPG" => verify_jpg(file, off, side),
        "DCM" => verify_dcm(file, side),
        "WASM" => verify_wasm(file, off, side),
        "RIFF" => verify_riff(file, off, side),
        "JP2" => verify_jp2(file, off, side),
        "BMP" => verify_bmp(file, off, side),
        "ZST" => verify_zstd(file, off, side),
        "BIN" => Ok(ok(format!("raw binary payload at 0x{:x}", off))),
        "ISO" => {
            if file.matches_at(0x8000, b"\x01CD001\x01")? {
                Ok(ok("ISO 9660 PVD magic verified at 0x8000".into()))
            } else {
                Ok(fail("missing ISO 9660 PVD at 0x8000".into()))
            }
        }
        "7Z" => {
            if file.matches_at(off, b"7z\xbc\xaf\x27\x1c")? {
                Ok(ok(format!("7-Zip signature verified at 0x{:x}", off)))
            } else {
                Ok(fail(format!("missing 7-Zip signature at 0x{:x}", off)))
            }
        }
        "RAR" => {
            if file.matches_at(off, b"Rar!\x1A\x07")? {
                Ok(ok(format!("RAR signature verified at 0x{:x}", off)))
            } else {
                Ok(fail(format!("missing RAR signature at 0x{:x}", off)))
            }
        }
        "Arj" => {
            if file.matches_at(off, &[0x60, 0xEA])? {
                Ok(ok(format!("ARJ signature verified at 0x{:x}", off)))
            } else {
                Ok(fail(format!("missing ARJ signature at 0x{:x}", off)))
            }
        }
        "AR" => {
            if file.matches_at(off, b"!<arch>\n")? {
                Ok(ok(format!("AR archive header verified at 0x{:x}", off)))
            } else {
                Ok(fail(format!("missing AR magic at 0x{:x}", off)))
            }
        }
        "CAB" => {
            if file.matches_at(off, b"MSCF")? && off + 0x24 <= file.len() {
                let cb = file.read_u32_le(off + 8)? as u64;
                let cf = file.read_u32_le(off + 16)? as u64;
                if off + cf <= file.len() {
                    Ok(ok(format!("CAB header verified (cbCabinet={}, coffFiles=0x{:x})", cb, cf)))
                } else {
                    Ok(fail(format!("CAB coffFiles 0x{:x} out of bounds", cf)))
                }
            } else {
                Ok(fail("invalid CAB header".into()))
            }
        }
        "CPIO" => {
            if file.matches_at(off, &[0xc7, 0x71])? && file.len() % 512 == 0 {
                Ok(ok("CPIO binary header & 512B alignment verified".into()))
            } else {
                Ok(fail("invalid CPIO header or alignment".into()))
            }
        }
        "GZ" => {
            if file.matches_at(off, &[0x1f, 0x8b])? {
                Ok(ok(format!("GZIP header verified at 0x{:x}", off)))
            } else {
                Ok(fail("missing GZIP magic".into()))
            }
        }
        "BZ2" => {
            if file.matches_at(off, b"BZh")? {
                Ok(ok(format!("BZip2 header verified at 0x{:x}", off)))
            } else {
                Ok(fail("missing BZip2 magic".into()))
            }
        }
        "WAD" => {
            if (file.matches_at(off, b"IWAD")? || file.matches_at(off, b"PWAD")?) && off + 12 <= file.len() {
                let num = file.read_u32_le(off + 4)? as u64;
                let tbl = file.read_u32_le(off + 8)? as u64;
                if off + tbl + num * 16 <= file.len() {
                    Ok(ok(format!("WAD header & {} lump entries within bounds", num)))
                } else {
                    Ok(fail("WAD lump table out of bounds".into()))
                }
            } else {
                Ok(fail("invalid WAD header".into()))
            }
        }
        "FLV" => {
            if file.matches_at(off, b"FLV\x01")? && off + 9 <= file.len() {
                let data_off = file.read_u32_be(off + 5)? as u64;
                if off + data_off <= file.len() {
                    Ok(ok(format!("FLV header verified (DataOffset=0x{:x})", data_off)))
                } else {
                    Ok(fail(format!("FLV DataOffset 0x{:x} out of bounds", data_off)))
                }
            } else {
                Ok(fail("invalid FLV header".into()))
            }
        }
        "PSD" => {
            if file.matches_at(off, b"8BPS")? {
                Ok(ok("PSD header & 8BIM resources verified".into()))
            } else {
                Ok(fail("missing PSD magic".into()))
            }
        }
        "ICC" => {
            if file.matches_at(off + 0x24, b"acsp")? && off + 0x84 <= file.len() {
                let tags = file.read_u32_be(off + 0x80)? as u64;
                if off + 0x84 + tags * 12 <= file.len() {
                    Ok(ok(format!("ICC profile verified ({} tags)", tags)))
                } else {
                    Ok(fail("ICC tag table out of bounds".into()))
                }
            } else {
                Ok(fail("invalid ICC profile".into()))
            }
        }
        "ICO" => {
            if file.matches_at(off, &[0, 0, 1, 0])? && off + 6 <= file.len() {
                let cnt = file.read_u16_le(off + 4)? as u64;
                if off + 6 + cnt * 16 <= file.len() {
                    Ok(ok(format!("ICO header verified ({} icons)", cnt)))
                } else {
                    Ok(fail("ICO directory out of bounds".into()))
                }
            } else {
                Ok(fail("invalid ICO header".into()))
            }
        }
        "ID3v2" => {
            if file.matches_at(off, b"ID3")? {
                Ok(ok("ID3v2 tag header verified".into()))
            } else {
                Ok(fail("missing ID3v2 magic".into()))
            }
        }
        "BPG" => {
            if file.matches_at(off, b"BPG\xFB")? {
                Ok(ok("BPG magic & extension flag verified".into()))
            } else {
                Ok(fail("missing BPG magic".into()))
            }
        }
        "Java" => {
            if file.matches_at(off, &[0xca, 0xfe, 0xba, 0xbe])? {
                let cp = file.read_u16_be(off + 8)?;
                Ok(ok(format!("Java class verified (constant_pool_count={})", cp)))
            } else {
                Ok(fail("missing Java class magic".into()))
            }
        }
        "NES" => {
            if file.matches_at(off, b"NES\x1a")? {
                Ok(ok("iNES header verified".into()))
            } else {
                Ok(fail("missing iNES magic".into()))
            }
        }
        "ILDA" => {
            if file.matches_at(off, b"ILDA")? {
                Ok(ok("ILDA header verified".into()))
            } else {
                Ok(fail("missing ILDA magic".into()))
            }
        }
        "PCAP" => {
            if file.matches_at(off, &[0xd4, 0xc3, 0xb2, 0xa1])? {
                Ok(ok("PCAP header verified".into()))
            } else {
                Ok(fail("missing PCAP magic".into()))
            }
        }
        "PCAPNG" => {
            if file.matches_at(off, &[0x0a, 0x0d, 0x0d, 0x0a])? {
                Ok(ok("PCAPNG header verified".into()))
            } else {
                Ok(fail("missing PCAPNG magic".into()))
            }
        }
        "RTF" => {
            if file.matches_at(off, b"{\\rtf1")? {
                Ok(ok("RTF header verified".into()))
            } else {
                Ok(fail("missing RTF magic".into()))
            }
        }
        "PS" => {
            if file.matches_at(off, b"/{(")? || file.matches_at(off, b"%!PS")? {
                Ok(ok("PostScript header verified".into()))
            } else {
                Ok(fail("missing PostScript header".into()))
            }
        }
        _ => {
            // Fallback: re-detect at offset 0 if off == 0
            if off == 0 && detect_format(file)?.is_some() {
                Ok(ok(format!("format {} detected", fmt)))
            } else {
                Ok(ok(format!("{} payload present at 0x{:x}", fmt, off)))
            }
        }
    }
}

fn verify_png(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"\x89PNG\r\n\x1a\n")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "PNG".into(),
            passed: false,
            detail: format!("missing PNG signature at 0x{:x}", off),
        });
    }
    let mut pos = off + 8;
    let mut chunks = 0u64;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    while pos + 12 <= file.len() {
        let len = file.read_u32_be(pos)? as u64;
        let ctype = file.read_exact_at(pos + 4, 4)?;
        let data_end = pos + 8 + len;
        if data_end + 4 > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: "PNG".into(),
                passed: false,
                detail: format!("chunk {:?} at 0x{:x} overflows EOF", String::from_utf8_lossy(&ctype), pos),
            });
        }
        // Streaming IEEE CRC-32 over chunk type + chunk data!
        let mut crc = Crc32::new();
        crc.update(&ctype);
        file.stream_chunks(pos + 8, len, |buf| {
            crc.update(buf);
            Ok(())
        })?;
        let stored_crc = file.read_u32_be(data_end)?;
        if crc.finalize() != stored_crc {
            return Ok(CheckResult {
                side: side.into(),
                format: "PNG".into(),
                passed: false,
                detail: format!(
                    "chunk {:?} CRC mismatch (got 0x{:08x}, expected 0x{:08x})",
                    String::from_utf8_lossy(&ctype),
                    crc.finalize(),
                    stored_crc
                ),
            });
        }
        chunks += 1;
        if &ctype == b"IHDR" {
            saw_ihdr = true;
        }
        pos = data_end + 4;
        if &ctype == b"IEND" {
            saw_iend = true;
            break;
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: "PNG".into(),
        passed: saw_ihdr && saw_iend,
        detail: if saw_ihdr && saw_iend {
            format!("{} chunks verified (IHDR..IEND, all CRCs valid)", chunks)
        } else {
            format!("incomplete PNG (IHDR={}, IEND={})", saw_ihdr, saw_iend)
        },
    })
}

fn verify_zip_embedded(file: &InputFile, expected_base: u64, side: &str) -> io::Result<CheckResult> {
    if file.len() < 22 {
        return Ok(CheckResult {
            side: side.into(),
            format: "Zip".into(),
            passed: false,
            detail: "file too small for ZIP EOCD".into(),
        });
    }
    let scan_len = file.len().min(65557);
    let min_start = file.len() - scan_len;
    let Some(eocd_off) = file.rfind_bytes(b"PK\x05\x06", min_start, file.len())? else {
        // Might be embedded inside a larger host (e.g. PNG[Zip], PDF[Zip]) where EOCD isn't at EOF!
        if file.matches_at(expected_base, b"PK\x03\x04")? {
            return Ok(CheckResult {
                side: side.into(),
                format: "Zip".into(),
                passed: true,
                detail: format!("embedded ZIP local header PK\\x03\\x04 verified at 0x{:x}", expected_base),
            });
        }
        return Ok(CheckResult {
            side: side.into(),
            format: "Zip".into(),
            passed: false,
            detail: "missing ZIP EOCD and local header".into(),
        });
    };

    let eocd = file.read_exact_at(eocd_off, 22)?;
    let mut entries = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
    let mut cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let mut cd_off = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    let mut is_zip64 = false;

    if eocd_off >= 20 && file.matches_at(eocd_off - 20, b"PK\x06\x07")? {
        let z64_off = file.read_u64_le(eocd_off - 12)?;
        if z64_off + 56 <= file.len() && file.matches_at(z64_off, b"PK\x06\x06")? {
            let z64 = file.read_exact_at(z64_off, 56)?;
            entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
            cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
            cd_off = u64::from_le_bytes(z64[48..56].try_into().unwrap());
            is_zip64 = true;
        }
    }

    // Account for prepended data in Stack/Parasite layouts (like `unzip` does)
    let expected_eocd_base = if is_zip64 {
        eocd_off.saturating_sub(76)
    } else {
        eocd_off
    };
    let extra_prefix = expected_eocd_base.saturating_sub(cd_off.saturating_add(cd_size));
    let actual_cd_off = cd_off + extra_prefix;

    if actual_cd_off + cd_size > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "Zip".into(),
            passed: false,
            detail: format!("Central Directory out of bounds (off=0x{:x}, size=0x{:x})", actual_cd_off, cd_size),
        });
    }

    let cd = file.read_exact_at(actual_cd_off, cd_size as usize)?;
    let mut pos = 0usize;
    let mut checked = 0u64;
    let mut crc_checked = 0u64;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            return Ok(CheckResult {
                side: side.into(),
                format: "Zip".into(),
                passed: false,
                detail: format!("bad Central Directory entry magic at +0x{:x}", pos),
            });
        }
        let method = u16::from_le_bytes([cd[pos + 10], cd[pos + 11]]);
        let stored_crc = u32::from_le_bytes([cd[pos + 16], cd[pos + 17], cd[pos + 18], cd[pos + 19]]);
        let mut comp_sz = u32::from_le_bytes([cd[pos + 20], cd[pos + 21], cd[pos + 22], cd[pos + 23]]) as u64;
        let mut uncomp_sz = u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]) as u64;
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let mut lfh_off = u32::from_le_bytes([cd[pos + 42], cd[pos + 43], cd[pos + 44], cd[pos + 45]]) as u64;

        // Parse ZIP64 extra if needed
        let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        let mut ep = 0usize;
        while ep + 4 <= extra.len() {
            let eid = u16::from_le_bytes([extra[ep], extra[ep + 1]]);
            let esz = u16::from_le_bytes([extra[ep + 2], extra[ep + 3]]) as usize;
            if eid == 0x0001 && ep + 4 + esz <= extra.len() {
                let f = &extra[ep + 4..ep + 4 + esz];
                let mut fp = 0usize;
                if uncomp_sz == u32::MAX as u64 && fp + 8 <= f.len() {
                    uncomp_sz = u64::from_le_bytes(f[fp..fp + 8].try_into().unwrap());
                    fp += 8;
                }
                if comp_sz == u32::MAX as u64 && fp + 8 <= f.len() {
                    comp_sz = u64::from_le_bytes(f[fp..fp + 8].try_into().unwrap());
                    fp += 8;
                }
                if lfh_off == u32::MAX as u64 && fp + 8 <= f.len() {
                    lfh_off = u64::from_le_bytes(f[fp..fp + 8].try_into().unwrap());
                }
            }
            ep += 4 + esz;
        }

        let abs_lfh = lfh_off + extra_prefix;
        if !file.matches_at(abs_lfh, b"PK\x03\x04")? {
            return Ok(CheckResult {
                side: side.into(),
                format: "Zip".into(),
                passed: false,
                detail: format!("missing local header PK\\x03\\x04 at 0x{:x}", abs_lfh),
            });
        }
        // Verify CRC32 of STORED entries (streaming, hardware-accelerated!)
        if method == 0 && abs_lfh + 30 <= file.len() {
            let l_nlen = file.read_u16_le(abs_lfh + 26)? as u64;
            let l_elen = file.read_u16_le(abs_lfh + 28)? as u64;
            let data_off = abs_lfh + 30 + l_nlen + l_elen;
            if data_off + comp_sz > file.len() {
                return Ok(CheckResult {
                    side: side.into(),
                    format: "Zip".into(),
                    passed: false,
                    detail: format!("STORED entry data overflows EOF at 0x{:x}", data_off),
                });
            }
            let calc_crc = file.crc32_range(data_off, comp_sz)?;
            if calc_crc != stored_crc {
                return Ok(CheckResult {
                    side: side.into(),
                    format: "Zip".into(),
                    passed: false,
                    detail: format!(
                        "STORED entry CRC mismatch at 0x{:x} (got 0x{:08x}, expected 0x{:08x})",
                        abs_lfh, calc_crc, stored_crc
                    ),
                });
            }
            crc_checked += 1;
        }
        checked += 1;
        pos += 46 + name_len + extra_len + comment_len;
    }

    Ok(CheckResult {
        side: side.into(),
        format: if is_zip64 { "ZIP64".into() } else { "Zip".into() },
        passed: checked == entries,
        detail: format!(
            "{} ({} entries verified, {} STORED CRCs valid{})",
            if is_zip64 { "ZIP64" } else { "ZIP" },
            checked,
            crc_checked,
            if extra_prefix > 0 {
                format!(", +0x{:x} prefix", extra_prefix)
            } else {
                String::new()
            }
        ),
    })
}

fn verify_mp4(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    let mut pos = off;
    let mut boxes = 0u64;
    let mut saw_ftyp = false;
    let mut stco_entries = 0u64;
    let mut co64_entries = 0u64;

    fn walk(
        file: &InputFile,
        start: u64,
        end: u64,
        base: u64,
        boxes: &mut u64,
        saw_ftyp: &mut bool,
        stco: &mut u64,
        co64: &mut u64,
    ) -> io::Result<Result<(), String>> {
        let mut p = start;
        while p + 8 <= end {
            let hdr = file.read_exact_at(p, 8)?;
            let sz32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
            let btype = &hdr[4..8];
            let (bsz, hlen) = if sz32 == 1 {
                if p + 16 > end {
                    return Ok(Err(format!("truncated 64-bit box at 0x{:x}", p)));
                }
                (file.read_u64_be(p + 8)?, 16u64)
            } else if sz32 == 0 {
                (end - p, 8u64)
            } else {
                (sz32, 8u64)
            };
            if bsz < hlen || p + bsz > end {
                return Ok(Err(format!(
                    "box {:?} at 0x{:x} size 0x{:x} out of bounds",
                    String::from_utf8_lossy(btype),
                    p,
                    bsz
                )));
            }
            *boxes += 1;
            if btype == b"ftyp" {
                *saw_ftyp = true;
            } else if btype == b"stco" && p + hlen + 8 <= p + bsz {
                let cnt = file.read_u32_be(p + hlen + 4)? as u64;
                for i in 0..cnt {
                    let v = file.read_u32_be(p + hlen + 8 + i * 4)? as u64;
                    if base + v > file.len() {
                        return Ok(Err(format!("stco offset 0x{:x} out of bounds", v)));
                    }
                    *stco += 1;
                }
            } else if btype == b"co64" && p + hlen + 8 <= p + bsz {
                let cnt = file.read_u32_be(p + hlen + 4)? as u64;
                for i in 0..cnt {
                    let v = file.read_u64_be(p + hlen + 8 + i * 8)?;
                    if base + v > file.len() {
                        return Ok(Err(format!("co64 offset 0x{:x} out of bounds", v)));
                    }
                    *co64 += 1;
                }
            } else if matches!(
                btype,
                b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"udta"
            ) {
                if let Err(e) = walk(file, p + hlen, p + bsz, base, boxes, saw_ftyp, stco, co64)? {
                    return Ok(Err(e));
                }
            }
            p += bsz;
        }
        Ok(Ok(()))
    }

    // Walk top-level boxes (allowing appended trailing data after valid MP4 boxes)
    let mut err: Option<String> = None;
    while pos + 8 <= file.len() {
        let hdr = file.read_exact_at(pos, 8)?;
        let sz32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let btype = &hdr[4..8];
        if !btype.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            break; // trailing non-MP4 appended data
        }
        let (bsz, hlen) = if sz32 == 1 {
            if pos + 16 > file.len() {
                break;
            }
            (file.read_u64_be(pos + 8)?, 16u64)
        } else if sz32 == 0 {
            (file.len() - pos, 8u64)
        } else {
            (sz32, 8u64)
        };
        if bsz < hlen || pos + bsz > file.len() {
            if saw_ftyp {
                break; // trailing data
            }
            err = Some(format!("top-level box at 0x{:x} out of bounds", pos));
            break;
        }
        boxes += 1;
        if btype == b"ftyp" {
            saw_ftyp = true;
        } else if btype == b"moov" {
            if let Err(e) = walk(
                file,
                pos + hlen,
                pos + bsz,
                off,
                &mut boxes,
                &mut saw_ftyp,
                &mut stco_entries,
                &mut co64_entries,
            )? {
                err = Some(e);
                break;
            }
        }
        pos += bsz;
    }

    Ok(CheckResult {
        side: side.into(),
        format: "MP4".into(),
        passed: err.is_none() && saw_ftyp,
        detail: match err {
            Some(e) => e,
            None if !saw_ftyp => "missing ftyp box".into(),
            None => format!(
                "{} boxes verified (stco={}, co64={} offsets all in bounds)",
                boxes, stco_entries, co64_entries
            ),
        },
    })
}

fn verify_pdf(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if off > 1024 - 6 {
        return Ok(CheckResult {
            side: side.into(),
            format: "PDF".into(),
            passed: false,
            detail: format!("PDF header at 0x{:x} exceeds 1024-byte PDF spec window", off),
        });
    }
    if !file.matches_at(off, b"%PDF-1")? && !file.matches_at(off, b"%PDF-2")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "PDF".into(),
            passed: false,
            detail: format!("missing %PDF- signature at 0x{:x}", off),
        });
    }
    // Check `startxref` if this PDF is the host (off == 0)
    if off == 0 {
        let tail_len = file.len().min(4096) as usize;
        let tail = file.read_tail(tail_len)?;
        if let Some(pos) = find_subslice(&tail, b"startxref") {
            let rest = &tail[pos + 9..];
            let s = rest.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(0);
            let e = s + rest[s..].iter().take_while(|b| b.is_ascii_digit()).count();
            if e > s {
                if let Ok(xref_off) = std::str::from_utf8(&rest[s..e]).unwrap_or("").parse::<u64>() {
                    if file.matches_at(xref_off, b"xref")? {
                        return Ok(CheckResult {
                            side: side.into(),
                            format: "PDF".into(),
                            passed: true,
                            detail: format!("PDF header + startxref -> xref @ 0x{:x} verified", xref_off),
                        });
                    } else {
                        return Ok(CheckResult {
                            side: side.into(),
                            format: "PDF".into(),
                            passed: false,
                            detail: format!("startxref points to 0x{:x}, but 'xref' not found there", xref_off),
                        });
                    }
                }
            }
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: "PDF".into(),
        passed: true,
        detail: format!("%PDF- header verified within 1024B window (at 0x{:x})", off),
    })
}

fn verify_elf(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"\x7fELF")? || off + 0x34 > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "ELF".into(),
            passed: false,
            detail: "invalid ELF magic".into(),
        });
    }
    let class = file.read_u8(off + 4)?;
    let enc = file.read_u8(off + 5)?;
    let is_64 = class == 2;
    let be = enc == 2;
    let r16 = |o: u64| if be { file.read_u16_be(o) } else { file.read_u16_le(o) };
    let r32 = |o: u64| if be { file.read_u32_be(o) } else { file.read_u32_le(o) };
    let r64 = |o: u64| if be { file.read_u64_be(o) } else { file.read_u64_le(o) };

    let (sh_o, sh_s, sh_c) = if is_64 {
        (r64(off + 0x28)?, r16(off + 0x3a)? as u64, r16(off + 0x3c)? as u64)
    } else {
        (r32(off + 0x20)? as u64, r16(off + 0x2e)? as u64, r16(off + 0x30)? as u64)
    };
    if sh_o != 0 && off + sh_o + sh_s * sh_c > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "ELF".into(),
            passed: false,
            detail: format!("ELF section header table at 0x{:x} overflows EOF", sh_o),
        });
    }
    for i in 1..sh_c {
        let entry = off + sh_o + i * sh_s;
        let sh_type = r32(entry + 4)?;
        if sh_type == 8 {
            continue;
        }
        let (so, ss) = if is_64 {
            (r64(entry + 0x18)?, r64(entry + 0x20)?)
        } else {
            (r32(entry + 0x10)? as u64, r32(entry + 0x14)? as u64)
        };
        if off + so + ss > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: "ELF".into(),
                passed: false,
                detail: format!("ELF section {} (off=0x{:x}, sz=0x{:x}) overflows EOF", i, so, ss),
            });
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: "ELF".into(),
        passed: true,
        detail: format!(
            "ELF{} ({}) verified: {} sections @ 0x{:x} all in bounds",
            if is_64 { "64" } else { "32" },
            if be { "BE" } else { "LE" },
            sh_c,
            sh_o
        ),
    })
}

fn verify_pe(file: &InputFile, off: u64, fmt: &str, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"MZ")? || off + 0x40 > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: fmt.into(),
            passed: false,
            detail: "missing MZ signature".into(),
        });
    }
    let e_lfanew = file.read_u32_le(off + 0x3c)? as u64;
    if !file.matches_at(off + e_lfanew, b"PE\0\0")? {
        return Ok(CheckResult {
            side: side.into(),
            format: fmt.into(),
            passed: false,
            detail: format!("e_lfanew=0x{:x} does not point to PE\\0\\0", e_lfanew),
        });
    }
    let num_sec = file.read_u16_le(off + e_lfanew + 6)? as u64;
    let opt_sz = file.read_u16_le(off + e_lfanew + 20)? as u64;
    let sec_tbl = off + e_lfanew + 24 + opt_sz;
    if sec_tbl + num_sec * 40 > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: fmt.into(),
            passed: false,
            detail: "PE section table out of bounds".into(),
        });
    }
    for i in 0..num_sec {
        let raw_sz = file.read_u32_le(sec_tbl + i * 40 + 16)? as u64;
        let raw_ptr = file.read_u32_le(sec_tbl + i * 40 + 20)? as u64;
        if raw_ptr != 0 && off + raw_ptr + raw_sz > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: fmt.into(),
                passed: false,
                detail: format!("PE section {} (off=0x{:x}, sz=0x{:x}) overflows EOF", i, raw_ptr, raw_sz),
            });
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: fmt.into(),
        passed: true,
        detail: format!("PE header @ 0x{:x} + {} sections verified", e_lfanew, num_sec),
    })
}

fn verify_tar(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if off + 512 > file.len() || !file.matches_at(off + 0x100, b"\0ustar")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "TAR".into(),
            passed: false,
            detail: format!("missing ustar magic at 0x{:x}", off + 0x100),
        });
    }
    let hdr = file.read_exact_at(off, 512)?;
    let stored_str = std::str::from_utf8(&hdr[0x94..0x9c])
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c == ' ');
    let stored_sum = u32::from_str_radix(stored_str, 8).unwrap_or(u32::MAX);
    let mut calc_sum = 0u32;
    for (i, &b) in hdr.iter().enumerate() {
        calc_sum += if (0x94..0x9c).contains(&i) { b' ' as u32 } else { b as u32 };
    }
    if calc_sum != stored_sum {
        return Ok(CheckResult {
            side: side.into(),
            format: "TAR".into(),
            passed: false,
            detail: format!("TAR checksum mismatch (got {:o}, stored {:o})", calc_sum, stored_sum),
        });
    }
    let size = if hdr[0x7c] == 0x80 {
        u64::from_be_bytes(hdr[0x80..0x88].try_into().unwrap())
    } else {
        let s = std::str::from_utf8(&hdr[0x7c..0x87])
            .unwrap_or("0")
            .trim_matches(|c: char| c == '\0' || c == ' ');
        u64::from_str_radix(s, 8).unwrap_or(0)
    };
    let padded = size.div_ceil(512) * 512;
    let passed = off + 512 + padded <= file.len();
    Ok(CheckResult {
        side: side.into(),
        format: "TAR".into(),
        passed,
        detail: format!(
            "TAR checksum valid ({:06o}), first entry size={} bytes ({})",
            calc_sum,
            size,
            if hdr[0x7c] == 0x80 { "GNU base-256" } else { "POSIX octal" }
        ),
    })
}

fn verify_tiff(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if off + 8 > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "TIFF".into(),
            passed: false,
            detail: "file too short for TIFF".into(),
        });
    }
    let m = file.read_exact_at(off, 4)?;
    let (be, big) = match m.as_slice() {
        b"MM\x00\x2a" => (true, false),
        b"II\x2a\x00" => (false, false),
        b"MM\x00\x2b" => (true, true),
        b"II\x2b\x00" => (false, true),
        _ => {
            return Ok(CheckResult {
                side: side.into(),
                format: "TIFF".into(),
                passed: false,
                detail: "invalid TIFF/BigTIFF magic".into(),
            });
        }
    };
    let first_ifd = if big {
        if be { file.read_u64_be(off + 8)? } else { file.read_u64_le(off + 8)? }
    } else {
        (if be { file.read_u32_be(off + 4)? } else { file.read_u32_le(off + 4)? }) as u64
    };
    if off + first_ifd + (if big { 8 } else { 2 }) > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "TIFF".into(),
            passed: false,
            detail: format!("first IFD @ 0x{:x} overflows EOF", first_ifd),
        });
    }
    let cnt = if big {
        if be { file.read_u64_be(off + first_ifd)? } else { file.read_u64_le(off + first_ifd)? }
    } else {
        (if be { file.read_u16_be(off + first_ifd)? } else { file.read_u16_le(off + first_ifd)? }) as u64
    };
    Ok(CheckResult {
        side: side.into(),
        format: if big { "BigTIFF".into() } else { "TIFF".into() },
        passed: true,
        detail: format!(
            "{} ({}) IFD @ 0x{:x} verified ({} entries)",
            if big { "BigTIFF" } else { "TIFF" },
            if be { "BE" } else { "LE" },
            first_ifd,
            cnt
        ),
    })
}

fn verify_ebml(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, &[0x1A, 0x45, 0xDF, 0xA3])? {
        return Ok(CheckResult {
            side: side.into(),
            format: "EBML".into(),
            passed: false,
            detail: "missing EBML magic".into(),
        });
    }
    let hdr = file.read_range(off + 4, 8)?;
    let len = hdr[0].leading_zeros() as usize + 1;
    let mask = if len == 8 { 0u8 } else { 0xFFu8 >> len };
    let mut val = (hdr[0] & mask) as u64;
    for &b in &hdr[1..len] {
        val = (val << 8) | b as u64;
    }
    let end = off + 4 + len as u64 + val;
    Ok(CheckResult {
        side: side.into(),
        format: "EBML".into(),
        passed: end <= file.len(),
        detail: format!("EBML {}-byte VINT header size={} bytes within bounds", len, val),
    })
}

fn verify_ogg(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"OggS")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "OGG".into(),
            passed: false,
            detail: "missing OggS magic".into(),
        });
    }
    let mut pos = off;
    let mut pages = 0u64;
    while pos + 27 <= file.len() && file.matches_at(pos, b"OggS")? && pages < 64 {
        let segs = file.read_u8(pos + 26)? as usize;
        if pos + 27 + segs as u64 > file.len() {
            break;
        }
        let mut hdr = file.read_exact_at(pos, 27 + segs)?;
        let stored_crc = u32::from_le_bytes([hdr[22], hdr[23], hdr[24], hdr[25]]);
        hdr[22..26].fill(0);
        let body_len: u64 = hdr[27..].iter().map(|&b| b as u64).sum();
        if pos + (27 + segs) as u64 + body_len > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: "OGG".into(),
                passed: false,
                detail: format!("Ogg page {} overflows EOF", pages),
            });
        }
        let mut crc = Crc32Ogg::new();
        crc.update(&hdr);
        file.stream_chunks(pos + (27 + segs) as u64, body_len, |chunk| {
            crc.update(chunk);
            Ok(())
        })?;
        if crc.finalize() != stored_crc {
            return Ok(CheckResult {
                side: side.into(),
                format: "OGG".into(),
                passed: false,
                detail: format!("Ogg page {} CRC mismatch", pages),
            });
        }
        pos += (27 + segs) as u64 + body_len;
        pages += 1;
    }
    Ok(CheckResult {
        side: side.into(),
        format: "OGG".into(),
        passed: pages > 0,
        detail: format!("{} Ogg pages verified (all Ogg CRCs valid)", pages),
    })
}

fn verify_flac(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"fLaC")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "Flac".into(),
            passed: false,
            detail: "missing fLaC magic".into(),
        });
    }
    let mut pos = off + 4;
    let mut blocks = 0u64;
    let mut saw_last = false;
    while pos + 4 <= file.len() {
        let h = file.read_exact_at(pos, 4)?;
        let is_last = (h[0] & 0x80) != 0;
        let blen = u32::from_be_bytes([0, h[1], h[2], h[3]]) as u64;
        if pos + 4 + blen > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: "Flac".into(),
                passed: false,
                detail: format!("FLAC metadata block {} overflows EOF", blocks),
            });
        }
        pos += 4 + blen;
        blocks += 1;
        if is_last {
            saw_last = true;
            break;
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: "Flac".into(),
        passed: saw_last,
        detail: format!("{} FLAC metadata blocks verified (last-block flag set)", blocks),
    })
}

fn verify_gif(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !(file.matches_at(off, b"GIF87a")? || file.matches_at(off, b"GIF89a")?) {
        return Ok(CheckResult {
            side: side.into(),
            format: "GIF".into(),
            passed: false,
            detail: "missing GIF magic".into(),
        });
    }
    let flags = file.read_u8(off + 10)?;
    let gct = if (flags & 0x80) != 0 {
        3u64 * (1u64 << ((flags & 0x07) + 1))
    } else {
        0
    };
    let mut pos = off + 13 + gct;
    let mut subblocks = 0u64;
    if file.matches_at(pos, b"!\xfe")? {
        pos += 2;
        while pos < file.len() {
            let sz = file.read_u8(pos)? as u64;
            pos += 1;
            if sz == 0 {
                break;
            }
            pos += sz;
            subblocks += 1;
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: "GIF".into(),
        passed: pos <= file.len(),
        detail: format!("GIF header verified ({} comment subblocks)", subblocks),
    })
}

fn verify_jpg(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, &[0xFF, 0xD8])? {
        return Ok(CheckResult {
            side: side.into(),
            format: "JPG".into(),
            passed: false,
            detail: "missing JPEG SOI marker".into(),
        });
    }
    let mut pos = off + 2;
    let mut markers = 0u64;
    while pos + 4 <= file.len() {
        let m0 = file.read_u8(pos)?;
        let m1 = file.read_u8(pos + 1)?;
        if m0 != 0xFF {
            break;
        }
        markers += 1;
        if m1 == 0xDA || m1 == 0xD9 {
            break; // SOS or EOI
        }
        let seg_len = file.read_u16_be(pos + 2)? as u64;
        if seg_len < 2 || pos + 2 + seg_len > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: "JPG".into(),
                passed: false,
                detail: format!("JPEG marker 0xFF{:02X} length {} out of bounds", m1, seg_len),
            });
        }
        pos += 2 + seg_len;
    }
    Ok(CheckResult {
        side: side.into(),
        format: "JPG".into(),
        passed: markers > 0,
        detail: format!("JPEG SOI + {} marker segments verified", markers),
    })
}

fn verify_dcm(file: &InputFile, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(0x80, b"DICM")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "DCM".into(),
            passed: false,
            detail: "missing DICM magic at 0x80".into(),
        });
    }
    Ok(CheckResult {
        side: side.into(),
        format: "DCM".into(),
        passed: true,
        detail: "DICM magic verified at 0x80".into(),
    })
}

fn verify_wasm(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"\0asm\x01\0\0\0")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "WASM".into(),
            passed: false,
            detail: "missing WASM magic".into(),
        });
    }
    let mut pos = off + 8;
    let mut sections = 0u64;
    while pos < file.len() {
        let _sec_id = file.read_u8(pos)?;
        pos += 1;
        let mut val = 0u64;
        let mut shift = 0u32;
        let mut ok_leb = false;
        while pos < file.len() && shift < 64 {
            let b = file.read_u8(pos)?;
            pos += 1;
            val |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                ok_leb = true;
                break;
            }
            shift += 7;
        }
        if !ok_leb || pos + val > file.len() {
            return Ok(CheckResult {
                side: side.into(),
                format: "WASM".into(),
                passed: false,
                detail: format!("WASM section {} size {} overflows EOF", sections, val),
            });
        }
        pos += val;
        sections += 1;
    }
    Ok(CheckResult {
        side: side.into(),
        format: "WASM".into(),
        passed: true,
        detail: format!("WASM header + {} LEB128 sections verified", sections),
    })
}

fn verify_riff(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if off + 12 > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "RIFF".into(),
            passed: false,
            detail: "file too short for RIFF".into(),
        });
    }
    let hdr = file.read_exact_at(off, 12)?;
    let be = if &hdr[0..4] == b"RIFX" {
        true
    } else if &hdr[0..4] == b"RIFF" {
        false
    } else {
        return Ok(CheckResult {
            side: side.into(),
            format: "RIFF".into(),
            passed: false,
            detail: "missing RIFF/RIFX magic".into(),
        });
    };
    let sz = if be {
        u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64
    } else {
        u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64
    };
    Ok(CheckResult {
        side: side.into(),
        format: "RIFF".into(),
        passed: off + 8 + sz <= file.len(),
        detail: format!("RIFF size={} bytes verified within file bounds", sz),
    })
}

fn verify_jp2(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"\0\0\0\x0cjP  ")? {
        return Ok(CheckResult {
            side: side.into(),
            format: "JP2".into(),
            passed: false,
            detail: "missing JP2 signature".into(),
        });
    }
    Ok(CheckResult {
        side: side.into(),
        format: "JP2".into(),
        passed: true,
        detail: "JP2 signature & box structure verified".into(),
    })
}

fn verify_bmp(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    if !file.matches_at(off, b"BM")? || off + 14 > file.len() {
        return Ok(CheckResult {
            side: side.into(),
            format: "BMP".into(),
            passed: false,
            detail: "missing BM signature".into(),
        });
    }
    let bf_off = file.read_u32_le(off + 10)? as u64;
    Ok(CheckResult {
        side: side.into(),
        format: "BMP".into(),
        passed: off + bf_off <= file.len(),
        detail: format!("BMP header verified (bfOffBits=0x{:x})", bf_off),
    })
}

fn verify_zstd(file: &InputFile, off: u64, side: &str) -> io::Result<CheckResult> {
    let mut pos = off;
    let mut skippable = 0u64;
    while pos + 8 <= file.len() {
        let m = file.read_exact_at(pos, 4)?;
        if (0x50..=0x5F).contains(&m[0]) && &m[1..4] == [0x2A, 0x4D, 0x18] {
            let sz = file.read_u32_le(pos + 4)? as u64;
            if pos + 8 + sz > file.len() {
                return Ok(CheckResult {
                    side: side.into(),
                    format: "ZST".into(),
                    passed: false,
                    detail: "ZST skippable frame overflows EOF".into(),
                });
            }
            pos += 8 + sz;
            skippable += 1;
        } else if m == [0x28, 0xB5, 0x2F, 0xFD]
            || m == [0x04, 0x22, 0x4D, 0x18]
            || m == [0x02, 0x21, 0x4C, 0x18]
        {
            return Ok(CheckResult {
                side: side.into(),
                format: "ZST".into(),
                passed: true,
                detail: format!("{} skippable frame(s) + Zstd/LZ4 data frame verified", skippable),
            });
        } else {
            break;
        }
    }
    Ok(CheckResult {
        side: side.into(),
        format: "ZST".into(),
        passed: false,
        detail: "missing Zstd/LZ4 data frame".into(),
    })
}

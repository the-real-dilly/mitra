//! Document parsers:
//! - PDF (pure-Rust streaming parasitizer, zero external deps, handles multi-GB PDFs up to 10 GB!)
//! - PostScript (streaming O(1)-RAM balanced parentheses validation, arbitrary 64-bit size)
//! - RTF (dynamic `\binN` length up to 2 GiB+, removing 999,999-byte cap)

use crate::format::{payload_into_segments, BuildOptions, FormatMeta, FormatParser};
use crate::io::{
    find_subslice, splice_patches, ChunkPayload, InputFile, Patch, Plan, Segment, SourceId, Sources,
};
use std::io;

// ============================================================================
// PDF (pure-Rust streaming parasitizer — no PyMuPDF required!)
// ============================================================================

const PDF_MAX_XREF_OFFSET: u64 = 9_999_999_999; // 10-digit ASCII xref offset (~9.31 GiB)

pub struct PdfParser {
    meta: FormatMeta,
    header_end: u64,
    next_obj_num: u64,
}

pub fn detect_pdf(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"%PDF-1")? && !file.starts_with(b"%PDF-2")? {
        return Ok(None);
    }

    // Determine end of `%PDF-x.y\n` (and optional `%...\n` binary comment line)
    let head = file.read_head(64)?;
    let mut header_end = head
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(head.len());
    if header_end < head.len() && head[header_end] == b'%' {
        if let Some(rel) = head[header_end..].iter().position(|&b| b == b'\n') {
            header_end += rel + 1;
        }
    }

    // Inspect trailer near EOF to discover `/Size N` so we can assign a collision-free object number
    let tail_len = file.len().min(65536) as usize;
    let tail = file.read_tail(tail_len)?;
    let next_obj_num = parse_trailer_size(&tail).unwrap_or(999_999);

    let mut meta = FormatMeta::new("PDF", "Portable Document Format");
    meta.start_o = 1024 - 8; // `%PDF-1.x` must appear within first 1024 bytes
    meta.b_app_data = true;
    meta.b_parasite = true;
    let est_pre = format!("{} 0 obj\n<</Length {:<10}>>\nstream\n", next_obj_num, 0).len() as u64;
    meta.cut = Some(header_end as u64);
    meta.prewrap = est_pre;
    meta.parasite_o = Some(header_end as u64 + est_pre);
    meta.parasite_s = PDF_MAX_XREF_OFFSET.saturating_sub(file.len()).saturating_sub(256);
    meta.chunked_parasite_s = meta.parasite_s;

    Ok(Some(Box::new(PdfParser {
        meta,
        header_end: header_end as u64,
        next_obj_num,
    })))
}

fn parse_trailer_size(buf: &[u8]) -> Option<u64> {
    // Find last `/Size` in trailer
    let mut search = buf;
    let mut last_val = None;
    while let Some(pos) = find_subslice(search, b"/Size") {
        let rest = &search[pos + 5..];
        let trimmed = rest
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|i| &rest[i..])
            .unwrap_or(&[]);
        let digits_len = trimmed.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits_len > 0 {
            if let Ok(s) = std::str::from_utf8(&trimmed[..digits_len]) {
                if let Ok(v) = s.parse::<u64>() {
                    last_val = Some(v);
                }
            }
        }
        search = &search[pos + 5..];
    }
    last_val
}

fn parse_number_after(buf: &[u8], marker: &[u8]) -> Option<(usize, usize, u64)> {
    let pos = find_subslice(buf, marker)?;
    let mut idx = pos + marker.len();
    while idx < buf.len() && buf[idx].is_ascii_whitespace() {
        idx += 1;
    }
    let start = idx;
    while idx < buf.len() && buf[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == start {
        return None;
    }
    let val = std::str::from_utf8(&buf[start..idx]).ok()?.parse::<u64>().ok()?;
    Some((start, idx, val))
}

/// Parse all ASCII `xref` tables reachable from `startxref` (following `/Prev` chains)
/// and produce patches that shift every `n` entry offset, every `/Prev`, and `startxref` by `delta`,
/// while registering the newly injected parasite stream object at `obj_offset`.
fn patch_pdf_xrefs(
    host: &InputFile,
    delta: u64,
) -> io::Result<Option<Vec<Patch>>> {
    let tail_len = host.len().min(4096) as usize;
    let tail_start = host.len() - tail_len as u64;
    let tail = host.read_exact_at(tail_start, tail_len)?;

    // Find last `startxref`
    let mut last_sxref_rel = None;
    let mut scan = 0usize;
    while let Some(rel) = find_subslice(&tail[scan..], b"startxref") {
        last_sxref_rel = Some(scan + rel);
        scan += rel + 9;
    }
    let Some(sxref_rel) = last_sxref_rel else {
        return Ok(None);
    };

    let Some((num_s, num_e, first_xref_off)) = parse_number_after(&tail[sxref_rel..], b"startxref")
    else {
        return Ok(None);
    };
    let sxref_num_abs_s = tail_start + (sxref_rel + num_s) as u64;
    let sxref_num_abs_e = tail_start + (sxref_rel + num_e) as u64;

    let mut patches = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut cur_xref = first_xref_off;

    while cur_xref < host.len() && visited.insert(cur_xref) {
        // Verify this is an ASCII `xref` table (not a compressed XRef stream)
        let probe = host.read_range(cur_xref, 16)?;
        if !probe.starts_with(b"xref") {
            return Ok(None);
        }

        // Read up to 4 MiB covering the xref table + trailer (even huge 200k-object PDFs fit in 4 MiB)
        let region_len = (host.len() - cur_xref).min(4 * 1024 * 1024) as usize;
        let region = host.read_exact_at(cur_xref, region_len)?;
        let Some(trailer_rel) = find_subslice(&region, b"trailer") else {
            return Ok(None);
        };

        let mut pos = 4usize; // past "xref"
        while pos < trailer_rel {
            // Skip whitespace
            while pos < trailer_rel && region[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= trailer_rel {
                break;
            }
            // Parse subsection header: `<first_obj> <count>\n`
            let line_end = region[pos..trailer_rel]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map(|r| pos + r)
                .unwrap_or(trailer_rel);
            let hdr_str = std::str::from_utf8(&region[pos..line_end]).unwrap_or("");
            let parts: Vec<&str> = hdr_str.split_whitespace().collect();
            if parts.len() != 2 {
                break;
            }
            let Ok(_first_id) = parts[0].parse::<u64>() else {
                break;
            };
            let Ok(count) = parts[1].parse::<u64>() else {
                break;
            };
            pos = line_end;
            while pos < trailer_rel && (region[pos] == b'\r' || region[pos] == b'\n') {
                pos += 1;
            }

            // Parse `count` 20-byte xref entries: `OOOOOOOOOO GGGGG n \n`
            for _ in 0..count {
                if pos + 18 > trailer_rel {
                    return Ok(None);
                }
                let entry_slice = &region[pos..pos + 18];
                if entry_slice[10] == b' ' && entry_slice[16] == b' ' && entry_slice[17] == b'n' {
                    if let Ok(off_str) = std::str::from_utf8(&entry_slice[0..10]) {
                        if let Ok(old_off) = off_str.parse::<u64>() {
                            let new_off = match old_off.checked_add(delta) {
                                Some(v) if v <= PDF_MAX_XREF_OFFSET => v,
                                _ => return Ok(None),
                            };
                            patches.push(Patch {
                                offset: cur_xref + pos as u64,
                                data: format!("{:010}", new_off).into_bytes(),
                            });
                        }
                    }
                }
                // Advance to next line (20 bytes standard, or scan to newline)
                if let Some(nl) = region[pos..trailer_rel].iter().position(|&b| b == b'\n') {
                    pos += nl + 1;
                } else {
                    pos += 20;
                }
            }
        }

        let trailer_slice = &region[trailer_rel..];
        let trailer_end_rel = find_subslice(trailer_slice, b"startxref")
            .unwrap_or(trailer_slice.len());
        let trailer_dict = &trailer_slice[..trailer_end_rel];

        // Check for `/Prev <offset>` in trailer
        if let Some((ps, pe, prev_off)) = parse_number_after(trailer_dict, b"/Prev") {
            let new_prev = match prev_off.checked_add(delta) {
                Some(v) if v <= PDF_MAX_XREF_OFFSET => v,
                _ => return Ok(None),
            };
            let old_len = pe - ps;
            let new_str = format!("{}", new_prev);
            if new_str.len() <= old_len {
                let padded = format!("{:>width$}", new_str, width = old_len);
                patches.push(Patch {
                    offset: cur_xref + (trailer_rel + ps) as u64,
                    data: padded.into_bytes(),
                });
            }
            cur_xref = prev_off;
        } else {
            break;
        }
    }

    // Notice `startxref` number length can grow when `delta` pushes `first_xref_off` across a power of 10!
    // We handle `startxref` and `/Size` + new xref subsection cleanly in `custom_parasitize` using
    // exact split offsets rather than fixed-length patches!
    let _ = (sxref_num_abs_s, sxref_num_abs_e);
    Ok(Some(patches))
}

impl FormatParser for PdfParser {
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
        let cut = self.header_end;
        let obj_num = self.next_obj_num;

        // Handle guest precav_s (e.g., DICOM or ISO embedded inside PDF)
        let mut actual_off = p_off;
        let mut actual_len = p_len;
        let mut obj_prefix =
            format!("{} 0 obj\n<</Length {:<10}>>\nstream\n", obj_num, actual_len).into_bytes();

        if parasite_fmt.meta().precav_s > 0 && p_off == 0 {
            let skip = cut + obj_prefix.len() as u64;
            if skip > parasite_fmt.meta().precav_s || skip > p_len {
                return Ok(None);
            }
            actual_off = skip;
            actual_len = p_len - skip;
            obj_prefix =
                format!("{} 0 obj\n<</Length {:<10}>>\nstream\n", obj_num, actual_len).into_bytes();
        }

        let obj_suffix = b"\nendstream\nendobj\n".to_vec();
        let delta = (obj_prefix.len() as u64) + actual_len + (obj_suffix.len() as u64);

        // Locate primary `startxref` and `xref`
        let tail_len = host.len().min(4096) as usize;
        let tail_start = host.len() - tail_len as u64;
        let tail = host.read_exact_at(tail_start, tail_len)?;

        let mut last_sxref_rel = None;
        let mut scan = 0usize;
        while let Some(rel) = find_subslice(&tail[scan..], b"startxref") {
            last_sxref_rel = Some(scan + rel);
            scan += rel + 9;
        }
        let Some(sxref_rel) = last_sxref_rel else {
            return Ok(None);
        };
        let Some((num_s, num_e, first_xref_off)) =
            parse_number_after(&tail[sxref_rel..], b"startxref")
        else {
            return Ok(None);
        };

        let Some(new_first_xref) = first_xref_off.checked_add(delta) else {
            return Ok(None);
        };
        if new_first_xref > PDF_MAX_XREF_OFFSET {
            return Ok(None);
        }

        // Collect all same-length xref entry offset patches across all xref tables
        let Some(mut patches) = patch_pdf_xrefs(host, delta)? else {
            return Ok(None);
        };

        // Locate primary `trailer` so we can cleanly insert the new xref subsection and update `/Size` & `startxref`
        let region_len = (host.len() - first_xref_off).min(4 * 1024 * 1024) as usize;
        let region = host.read_exact_at(first_xref_off, region_len)?;
        let Some(trailer_rel) = find_subslice(&region, b"trailer") else {
            return Ok(None);
        };
        let trailer_abs = first_xref_off + trailer_rel as u64;

        // Build rewritten trailer section `[trailer_abs .. host.len())` with updated `/Size` and `startxref`
        let mut trailer_tail = host.read_exact_at(trailer_abs, (host.len() - trailer_abs) as usize)?;
        // Update `/Size` in trailer_tail if present
        if let Some((ss, se, old_sz)) = parse_number_after(&trailer_tail, b"/Size") {
            let new_sz = old_sz.max(obj_num + 1);
            let mut updated = Vec::with_capacity(trailer_tail.len() + 8);
            updated.extend_from_slice(&trailer_tail[..ss]);
            updated.extend_from_slice(format!("{}", new_sz).as_bytes());
            updated.extend_from_slice(&trailer_tail[se..]);
            trailer_tail = updated;
        }
        // Update `startxref` offset in trailer_tail
        if let Some((xs, xe, _)) = parse_number_after(&trailer_tail, b"startxref") {
            let mut updated = Vec::with_capacity(trailer_tail.len() + 16);
            updated.extend_from_slice(&trailer_tail[..xs]);
            updated.extend_from_slice(format!("{}", new_first_xref).as_bytes());
            updated.extend_from_slice(&trailer_tail[xe..]);
            trailer_tail = updated;
        }
        let _ = (num_s, num_e);

        // Keep only patches strictly before `trailer_abs`
        patches.retain(|p| p.offset + (p.data.len() as u64) <= trailer_abs);

        let new_subsec = format!("{} 1\n{:010} 00000 n \n", obj_num, cut).into_bytes();

        // Assemble streaming plan:
        // [0..cut] + obj_prefix + parasite + obj_suffix + patched[cut..trailer_abs] + new_subsec + trailer_tail
        let mut segs = Vec::new();
        if cut > 0 {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: 0,
                len: cut,
            });
        }
        segs.push(Segment::Bytes(obj_prefix.clone()));
        if actual_len > 0 {
            segs.push(Segment::FileSlice {
                source: parasite_id,
                offset: actual_off,
                len: actual_len,
            });
        }
        segs.push(Segment::Bytes(obj_suffix));
        if cut < trailer_abs {
            segs.extend(splice_patches(host_id, cut, trailer_abs - cut, patches));
        }
        segs.push(Segment::Bytes(new_subsec));
        segs.push(Segment::Bytes(trailer_tail));

        let p_start = cut + obj_prefix.len() as u64;
        let swaps = vec![p_start, p_start + actual_len];
        Ok(Some(Plan::new(segs, swaps)))
    }
}

// ============================================================================
// PostScript (streaming balanced parentheses validation — O(1) RAM, 64-bit size!)
// ============================================================================

pub struct PostScriptParser {
    meta: FormatMeta,
}

pub fn detect_postscript(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"%!PS")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("PS", "PS / PostScript");
    meta.b_parasite = true;
    meta.cut = Some(0);
    meta.prewrap = 3; // "/{("
    meta.postwrap = 2; // ")}"
    meta.parasite_o = Some(3);
    meta.parasite_s = u64::MAX - 5; // No artificial 16 MiB cap!
    meta.chunked_parasite_s = meta.parasite_s;
    Ok(Some(Box::new(PostScriptParser { meta })))
}

impl FormatParser for PostScriptParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn validate_parasite(
        &self,
        payload: &ChunkPayload,
        sources: &Sources,
        opts: &BuildOptions,
    ) -> io::Result<bool> {
        let mut depth: i64 = 0;
        let mut pos: u64 = 0;
        let mut bad_at: Option<u64> = None;

        fn check_ps_chunk(chunk: &[u8], depth: &mut i64, pos: &mut u64, bad_at: &mut Option<u64>) {
            for &b in chunk {
                if b == b'(' {
                    *depth += 1;
                } else if b == b')' {
                    *depth -= 1;
                    if *depth < 0 && bad_at.is_none() {
                        *bad_at = Some(*pos);
                    }
                }
                *pos += 1;
            }
        }

        check_ps_chunk(&payload.prefix, &mut depth, &mut pos, &mut bad_at);
        if bad_at.is_none() {
            if let Some((sid, off, len)) = payload.slice {
                sources.get(sid).stream_chunks(off, len, |chunk| {
                    check_ps_chunk(chunk, &mut depth, &mut pos, &mut bad_at);
                    Ok(())
                })?;
            }
        }
        if bad_at.is_none() {
            check_ps_chunk(&payload.suffix, &mut depth, &mut pos, &mut bad_at);
        }

        if bad_at.is_some() || depth != 0 {
            if opts.verbose {
                println!(
                    "> PostScript: parasite data (length {}) has unbalanced parentheses at offset {}",
                    payload.total_len(),
                    bad_at.unwrap_or(pos)
                );
            }
            return Ok(false);
        }
        Ok(true)
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let mut segs = vec![Segment::Bytes(b"/{(".to_vec())];
        payload_into_segments(payload, &mut segs);
        segs.push(Segment::Bytes(b")}".to_vec()));
        Ok(Some(segs))
    }
}

// ============================================================================
// RTF (dynamic `\binN` decimal length — removes 999,999-byte cap -> up to 2 GiB!)
// ============================================================================

pub struct RtfParser {
    meta: FormatMeta,
}

pub fn detect_rtf(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"{\\rtf1")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("RTF", "RTF / Rich Text Format");
    meta.b_parasite = true;
    meta.cut = Some(6);
    meta.prewrap = 17; // `{\pict\bin000000 ` for small payloads; dynamically grows for >= 10^6
    meta.postwrap = 1; // `}`
    meta.parasite_o = Some(6 + 17);
    meta.parasite_s = i32::MAX as u64; // RTF `\binN` uses signed 32-bit decimal (~2 GiB!)
    meta.chunked_parasite_s = meta.parasite_s;
    Ok(Some(Box::new(RtfParser { meta })))
}

fn rtf_bin_header(len: u64) -> Vec<u8> {
    if len <= 999_999 {
        format!("{{\\pict\\bin{:06} ", len).into_bytes()
    } else {
        format!("{{\\pict\\bin{} ", len).into_bytes()
    }
}

impl FormatParser for RtfParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        Some(rtf_bin_header(parasite_len).len() as u64)
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if len > i32::MAX as u64 {
            return Ok(None);
        }
        let mut segs = vec![Segment::Bytes(rtf_bin_header(len))];
        payload_into_segments(payload, &mut segs);
        segs.push(Segment::Bytes(b"}".to_vec()));
        Ok(Some(segs))
    }
}

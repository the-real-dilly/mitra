//! Polyglot layout strategies: Stack, Cavity, Parasite, Zipper, Overlap, OverlapPE.
//!
//! All layouts operate purely on streaming `Plan`s and 64-bit offsets so multi-gigabyte
//! inputs never require full-file RAM buffering.

use crate::format::{BuildOptions, FormatParser};
use crate::io::{ChunkPayload, InputFile, Plan, Segment, SourceId, Sources, WriteResult};
use crate::parsers::blob::BlobParser;
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutKind {
    Stack,
    Cavity,
    Parasite,
    Zipper,
    Overlap,
    OverlapPe,
}

#[derive(Debug, Clone)]
pub struct GeneratedPolyglot {
    pub kind: LayoutKind,
    pub host_type: &'static str,
    pub guest_type: &'static str,
    pub result: WriteResult,
}

fn dprint(opts: &BuildOptions, msg: impl AsRef<str>) {
    if opts.verbose {
        eprintln!("> {}", msg.as_ref());
    }
}

fn hit(opts: &BuildOptions, t1: &str, t2: &str) {
    if opts.verbose {
        let mut pair = [t1, t2];
        pair.sort_unstable();
        dprint(opts, format!("HIT {};{}", pair[0], pair[1]));
    }
}

fn format_swaps(swaps: &[u64]) -> String {
    if swaps.is_empty() {
        String::new()
    } else {
        let parts: Vec<String> = swaps.iter().map(|s| format!("{:x}", s)).collect();
        format!("({})", parts.join("-"))
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02X}", b);
    }
    s
}

/// Execute all applicable layouts for `(f1, f2)` and return metadata for every generated polyglot.
pub fn run_all_layouts(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Vec<GeneratedPolyglot>> {
    let mut results = Vec::new();

    if opts.layout_enabled("S") {
        if let Some(res) = try_stack(f1, id1, fmt1, f2, id2, fmt2, sources, opts)? {
            results.push(res);
        }
    }
    if opts.layout_enabled("P") {
        if let Some(res) = try_parasite(f1, id1, fmt1, f2, id2, fmt2, sources, opts)? {
            results.push(res);
        }
    }
    if opts.layout_enabled("Z") {
        if let Some(res) = try_zipper(f1, id1, fmt1, f2, id2, fmt2, sources, opts)? {
            results.push(res);
        }
    }
    if opts.layout_enabled("C") {
        if let Some(res) = try_cavity(f1, id1, fmt1, f2, id2, fmt2, sources, opts)? {
            results.push(res);
        }
    }
    if opts.overlap {
        if opts.layout_enabled("OR") {
            if let Some(res) = try_overlap_pe(f1, id1, fmt1, f2, id2, fmt2, sources, opts)? {
                results.push(res);
            }
        }
        if opts.layout_enabled("O") {
            if let Some(res) = try_overlap(f1, id1, fmt1, f2, id2, fmt2, sources, opts)? {
                results.push(res);
            }
        }
    }

    Ok(results)
}

fn finalize_plan(
    kind: LayoutKind,
    prefix: &str,
    exts: [String; 2],
    host_type: &'static str,
    guest_type: &'static str,
    plan: &Plan,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<GeneratedPolyglot> {
    hit(opts, host_type, guest_type);
    if opts.split && !plan.swaps.is_empty() && !opts.no_file {
        plan.write_split(sources, &opts.split_dir, prefix, &exts, opts.progress)?;
    }
    let result = plan.write_output(sources, &opts.out_dir, prefix, &exts, opts.no_file, opts.progress)?;
    Ok(GeneratedPolyglot {
        kind,
        host_type,
        guest_type,
        result,
    })
}

/// Stack layout: `File1 + wrappend(File2)` when File1 allows appended data and File2 can start after File1.
pub fn try_stack(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Option<GeneratedPolyglot>> {
    let m1 = fmt1.meta();
    let m2 = fmt2.meta();
    dprint(opts, format!("Stack: {}-{}", m1.short_type, m2.short_type));

    let mut ok = true;
    if !m1.b_app_data {
        dprint(
            opts,
            format!("! File type 1 ({}) doesn't support appended data.", m1.short_type),
        );
        ok = false;
    }
    if m2.start_o == 0 {
        dprint(
            opts,
            format!("! File type 2 ({}) starts at offset 0 - it can't be appended.", m2.short_type),
        );
        return Ok(None);
    } else if f1.len() >= m2.start_o {
        dprint(
            opts,
            format!(
                "! File 1 is too big (0x{:X}). File 2 should start at offset 0x{:X} or less.",
                f1.len(),
                m2.start_o
            ),
        );
        ok = false;
    }
    if !ok {
        return Ok(None);
    }

    let wrappend_hdr_len = fmt1.wrappend_header(f2.len()).len() as u64;
    let swap_o = f1.len().saturating_add(wrappend_hdr_len);
    if swap_o >= m2.start_o {
        dprint(
            opts,
            format!(
                "! File 1 + wrappend header is too big (0x{:X}) for File 2 start_o (0x{:X}).",
                swap_o, m2.start_o
            ),
        );
        return Ok(None);
    }

    eprintln!(
        "Stack: concatenation of File1 (type {}) and File2 (type {})",
        m1.short_type, m2.short_type
    );

    let mut segs = vec![Segment::FileSlice {
        source: id1,
        offset: 0,
        len: f1.len(),
    }];
    let app = fmt1.wrappend_segments(ChunkPayload::from_slice(id2, 0, f2.len()))?;
    segs.extend(app);

    let plan = Plan::new(segs, vec![swap_o]);
    let prefix = format!("S({:x})-{}-{}", swap_o, m1.short_type, m2.short_type);
    let generated = finalize_plan(
        LayoutKind::Stack,
        &prefix,
        [f2.extension(), f1.extension()],
        m1.short_type,
        m2.short_type,
        &plan,
        sources,
        opts,
    )?;
    Ok(Some(generated))
}

/// Cavity layout: File1 fills File2's leading pre-cavity (`precav_s`).
pub fn try_cavity(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Option<GeneratedPolyglot>> {
    let m1 = fmt1.meta();
    let m2 = fmt2.meta();
    dprint(opts, format!("Cavity: {}_{}", m1.short_type, m2.short_type));

    let mut ok = true;
    if !m1.b_app_data {
        dprint(
            opts,
            format!("! File type 1 ({}) doesn't support appended data.", m1.short_type),
        );
        ok = false;
    }
    if m2.precav_s == 0 {
        dprint(
            opts,
            format!("! File type 2 ({}) doesn't start with any cavity.", m2.short_type),
        );
        return Ok(None);
    } else if f1.len() > m2.precav_s {
        dprint(
            opts,
            format!(
                "! File 1 is too big (0x{:X}). File 2's cavity is only 0x{:X}.",
                f1.len(),
                m2.precav_s
            ),
        );
        ok = false;
    }
    if !ok {
        return Ok(None);
    }

    // Solve fixed point for wrappend header length (handles variable-length headers like WASM LEB128)
    let mut hdr_len = fmt1.wrappend_header(f2.len().saturating_sub(f1.len())).len() as u64;
    for _ in 0..4 {
        let filling_l = f1.len().saturating_add(hdr_len);
        if filling_l > m2.precav_s || filling_l > f2.len() {
            dprint(
                opts,
                format!(
                    "! File 1 + wrappend header (0x{:X}) exceeds File 2 cavity (0x{:X}).",
                    filling_l, m2.precav_s
                ),
            );
            return Ok(None);
        }
        let next_hdr = fmt1.wrappend_header(f2.len() - filling_l).len() as u64;
        if next_hdr == hdr_len {
            break;
        }
        hdr_len = next_hdr;
    }

    let filling_l = f1.len() + hdr_len;
    if filling_l > m2.precav_s || filling_l > f2.len() {
        return Ok(None);
    }

    eprintln!(
        "Cavity: File1 (type {}) into File2 (type {})",
        m1.short_type, m2.short_type
    );

    let mut segs = vec![Segment::FileSlice {
        source: id1,
        offset: 0,
        len: f1.len(),
    }];
    let tail_len = f2.len() - filling_l;
    let wrapped_tail = fmt1.wrappend_segments(ChunkPayload::from_slice(id2, filling_l, tail_len))?;
    segs.extend(wrapped_tail);

    let plan = Plan::new(segs, vec![filling_l]);
    let prefix = format!("C({:x})-{}-{}", filling_l, m1.short_type, m2.short_type);
    let generated = finalize_plan(
        LayoutKind::Cavity,
        &prefix,
        [f2.extension(), f1.extension()],
        m1.short_type,
        m2.short_type,
        &plan,
        sources,
        opts,
    )?;
    Ok(Some(generated))
}

/// Parasite layout: File2 embedded inside File1's parasite slot.
pub fn try_parasite(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Option<GeneratedPolyglot>> {
    let m1 = fmt1.meta();
    let m2 = fmt2.meta();
    dprint(
        opts,
        format!("Parasite: {}[{}]", m1.short_type, m2.short_type),
    );

    if !m1.b_parasite {
        dprint(
            opts,
            format!("! File type 1 ({}) doesn't support parasites.", m1.short_type),
        );
        return Ok(None);
    }

    let allow_chunked = opts.chunked || m2.short_type == "BIN";
    let max_size = if allow_chunked {
        m1.chunked_parasite_s.max(m1.parasite_s)
    } else {
        m1.parasite_s
    };

    let mut ok = true;
    let max_guest_start = m2.start_o.saturating_add(m2.precav_s);
    if let Some(po) = m1.parasite_o {
        if po > max_guest_start {
            dprint(
                opts,
                format!(
                    "! File type 1 ({}) can only host parasites at offset 0x{:X}. File 2 should start at offset 0x{:X} or less.",
                    m1.short_type, po, max_guest_start
                ),
            );
            ok = false;
        }
    }

    if f2.len() > max_size {
        dprint(
            opts,
            format!(
                "! File type 1 ({}) can accept parasites only of size 0x{:X} max. File 2 is too big (0x{:X}).",
                m1.short_type, max_size, f2.len()
            ),
        );
        ok = false;
    }

    if !ok {
        return Ok(None);
    }

    let Some(mut plan) =
        fmt1.parasitize_slice(f1, id1, f2, id2, fmt2, sources, opts, 0, f2.len())?
    else {
        return Ok(None);
    };

    eprintln!(
        "Parasite: hosting of File2 (type {}) in File1 (type {})",
        m2.short_type, m1.short_type
    );

    // Optional AES-GCM 16-byte alignment via wrappending
    if opts.aes_gcm && (plan.total_len() % 16) != 0 {
        let cur_len = plan.total_len();
        let use_f2 = m2.has_wrappend;
        let wrap_fmt: &dyn FormatParser = if use_f2 { fmt2 } else { fmt1 };
        for i in 17u64..32u64 {
            let pad_segs = wrap_fmt.wrappend_segments(ChunkPayload {
                prefix: Vec::new(),
                slice: None,
                suffix: Vec::new(),
                trailing_zeros: i,
            })?;
            let add_len: u64 = pad_segs.iter().map(|s| s.len()).sum();
            if (cur_len + add_len) % 16 == 0 {
                if use_f2 {
                    plan.swaps.push(cur_len);
                }
                plan.segments.extend(pad_segs);
                break;
            }
        }
    }

    let prefix = format!(
        "P{}-{}[{}]",
        format_swaps(&plan.swaps),
        m1.short_type,
        m2.short_type
    );
    let generated = finalize_plan(
        LayoutKind::Parasite,
        &prefix,
        [f1.extension(), f2.extension()],
        m1.short_type,
        m2.short_type,
        &plan,
        sources,
        opts,
    )?;
    Ok(Some(generated))
}

/// Zipper layout: mutual comment interleaving (DCM and TAR).
pub fn try_zipper(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Option<GeneratedPolyglot>> {
    let m1 = fmt1.meta();
    let m2 = fmt2.meta();
    dprint(opts, format!("Zipper: {}^{}", m1.short_type, m2.short_type));

    if !m1.b_zipper {
        dprint(
            opts,
            format!("! File type 1 ({}) doesn't support zippers.", m1.short_type),
        );
        return Ok(None);
    }
    if !m1.b_parasite {
        dprint(
            opts,
            format!("! File type 1 ({}) doesn't support parasites.", m1.short_type),
        );
        return Ok(None);
    }
    if !m2.b_parasite {
        dprint(
            opts,
            format!("! File type 2 ({}) doesn't support parasites.", m2.short_type),
        );
        return Ok(None);
    }

    let Some(plan) = fmt1.build_zipper(f1, id1, f2, id2, fmt2, sources, opts)? else {
        return Ok(None);
    };

    eprintln!(
        "Zipper: interleaving of File1 (type {}) and File2 (type {})",
        m1.short_type, m2.short_type
    );

    let prefix = format!(
        "Z{}-{}^{}",
        format_swaps(&plan.swaps),
        m1.short_type,
        m2.short_type
    );
    let generated = finalize_plan(
        LayoutKind::Zipper,
        &prefix,
        [f1.extension(), f2.extension()],
        m1.short_type,
        m2.short_type,
        &plan,
        sources,
        opts,
    )?;
    Ok(Some(generated))
}

/// Near-polyglot overlapping parasite (`--overlap`).
pub fn try_overlap(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Option<GeneratedPolyglot>> {
    let m1 = fmt1.meta();
    let m2 = fmt2.meta();
    dprint(opts, "Overlapping parasite");

    if !m1.b_parasite {
        dprint(opts, format!("! Parasite not supported. {}", m1.short_type));
        return Ok(None);
    }

    let Some(cut) = fmt1.cut(f1)? else {
        return Ok(None);
    };
    let est_prewrap = fmt1
        .prewrap_len(f2.len(), false)
        .unwrap_or(m1.prewrap);
    let overlap_l = m1.parasite_o.unwrap_or(cut + est_prewrap);

    if overlap_l > opts.overlap_threshold {
        dprint(
            opts,
            format!(
                "! Overlap (length:{}) too long (threshold:{}).",
                overlap_l, opts.overlap_threshold
            ),
        );
        return Ok(None);
    }
    if overlap_l > f2.len() {
        return Ok(None);
    }

    let blob_fmt = BlobParser::new();
    let Some(mut plan) = fmt1.parasitize_slice(
        f1,
        id1,
        f2,
        id2,
        &blob_fmt,
        sources,
        opts,
        overlap_l,
        f2.len() - overlap_l,
    )? else {
        return Ok(None);
    };

    let mut overlap = f2.read_exact_at(0, overlap_l as usize)?;

    // JPEG overlap optimization: reduce 6-byte overlap to 4 bytes (or 5 bytes via --jpeg-over 5)
    if m1.short_type == "JPG" && overlap.len() == 6 && plan.swaps.len() == 2 && plan.swaps[0] == 6 {
        if opts.jpeg_overlap_bytes == 4 {
            apply_jpeg_over4(&mut plan, f2, &mut overlap, opts)?;
        } else if opts.jpeg_overlap_bytes == 5 {
            apply_jpeg_over5(&mut plan, f2, &mut overlap, opts)?;
        }
    }

    plan.overlap = overlap.clone();
    let prefix = format!(
        "O{}-{}[{}]{{{}}}",
        format_swaps(&plan.swaps),
        m1.short_type,
        m2.short_type,
        hex_upper(&overlap)
    );
    let generated = finalize_plan(
        LayoutKind::Overlap,
        &prefix,
        [f1.extension(), f2.extension()],
        m1.short_type,
        m2.short_type,
        &plan,
        sources,
        opts,
    )?;
    eprintln!("Generic overlapping polyglot file created.");
    Ok(Some(generated))
}

fn apply_jpeg_over4(
    plan: &mut Plan,
    other: &InputFile,
    overlap: &mut Vec<u8>,
    opts: &BuildOptions,
) -> io::Result<()> {
    // Replace bytes [4..6] of the JPEG header with other[4..6]
    let other_4_6 = other.read_exact_at(4, 2)?;
    let total_before = plan.total_len();
    if total_before < 6 {
        return Ok(());
    }
    // Rewrite leading bytes in plan segments (first 6 bytes are always in small header Bytes/FileSlice)
    patch_plan_prefix(plan, 4, &other_4_6)?;
    plan.swaps[0] -= 2;
    overlap.truncate(4);
    dprint(opts, "Jpeg overlap file: reducing two bytes");
    dprint(opts, "  (don't forget to postprocess after bruteforcing)");
    Ok(())
}

fn apply_jpeg_over5(
    plan: &mut Plan,
    other: &InputFile,
    overlap: &mut Vec<u8>,
    opts: &BuildOptions,
) -> io::Result<()> {
    // Read bytes 4..6 from the JPEG COM segment header inside the plan
    // In our JPG parser, segment 0 is FileSlice(0..2), segment 1 is Bytes([0xFF, 0xFE, hi, lo]) or Chunked
    // Check if highnib < 0xff
    let other5 = other.read_u8(5)?;
    let (highnib, lownib) = match extract_plan_header_bytes(plan, 6) {
        Some(hdr) => (hdr[4], hdr[5]),
        None => return Ok(()),
    };
    if highnib == 0xff {
        return Ok(());
    }
    let delta = 0x100u64 - (lownib as u64);
    let offset = 4u64 + 0x100u64 * (highnib as u64) + (lownib as u64);
    patch_plan_prefix(plan, 4, &[highnib + 1, other5])?;
    insert_zero_fill_at(plan, offset, delta);
    plan.swaps[0] -= 1;
    plan.swaps[1] += delta;
    overlap.truncate(5);
    dprint(opts, "Jpeg overlap file: reducing one byte");
    dprint(opts, "  (don't forget to postprocess after bruteforcing)");
    Ok(())
}

fn extract_plan_header_bytes(plan: &Plan, needed: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(needed);
    for seg in &plan.segments {
        match seg {
            Segment::Bytes(b) => {
                let take = (needed - out.len()).min(b.len());
                out.extend_from_slice(&b[..take]);
            }
            Segment::Fill { byte, len } => {
                let take = ((needed - out.len()) as u64).min(*len) as usize;
                out.extend(std::iter::repeat_n(*byte, take));
            }
            _ => return None,
        }
        if out.len() >= needed {
            return Some(out);
        }
    }
    None
}

fn patch_plan_prefix(plan: &mut Plan, offset: u64, replacement: &[u8]) -> io::Result<()> {
    let end = offset + replacement.len() as u64;
    let mut new_segs = Vec::with_capacity(plan.segments.len() + 2);
    let mut pos = 0u64;
    let mut applied = false;

    for seg in plan.segments.drain(..) {
        let slen = seg.len();
        let seg_end = pos + slen;
        if seg_end <= offset || pos >= end {
            new_segs.push(seg);
        } else {
            // Segment overlaps [offset, end)
            if let Segment::Bytes(mut b) = seg {
                let ov_start = offset.max(pos);
                let ov_end = end.min(seg_end);
                let dst_s = (ov_start - pos) as usize;
                let dst_e = (ov_end - pos) as usize;
                let src_s = (ov_start - offset) as usize;
                let src_e = (ov_end - offset) as usize;
                b[dst_s..dst_e].copy_from_slice(&replacement[src_s..src_e]);
                new_segs.push(Segment::Bytes(b));
                applied = true;
            } else {
                // Split FileSlice around the patch
                if pos < offset {
                    if let Segment::FileSlice {
                        source,
                        offset: foff,
                        ..
                    } = seg
                    {
                        new_segs.push(Segment::FileSlice {
                            source,
                            offset: foff,
                            len: offset - pos,
                        });
                    }
                }
                if !applied {
                    new_segs.push(Segment::Bytes(replacement.to_vec()));
                    applied = true;
                }
                if seg_end > end {
                    if let Segment::FileSlice {
                        source,
                        offset: foff,
                        ..
                    } = seg
                    {
                        new_segs.push(Segment::FileSlice {
                            source,
                            offset: foff + (end - pos),
                            len: seg_end - end,
                        });
                    }
                }
            }
        }
        pos = seg_end;
    }

    plan.segments = new_segs;
    Ok(())
}

fn insert_zero_fill_at(plan: &mut Plan, target: u64, fill_len: u64) {
    let mut new_segs = Vec::with_capacity(plan.segments.len() + 2);
    let mut pos = 0u64;
    let mut inserted = false;

    for seg in plan.segments.drain(..) {
        let slen = seg.len();
        if !inserted && target >= pos && target <= pos + slen {
            let split = target - pos;
            if split == 0 {
                new_segs.push(Segment::Fill {
                    byte: 0,
                    len: fill_len,
                });
                new_segs.push(seg);
            } else if split == slen {
                new_segs.push(seg);
                new_segs.push(Segment::Fill {
                    byte: 0,
                    len: fill_len,
                });
            } else {
                match seg {
                    Segment::Bytes(b) => {
                        new_segs.push(Segment::Bytes(b[..split as usize].to_vec()));
                        new_segs.push(Segment::Fill {
                            byte: 0,
                            len: fill_len,
                        });
                        new_segs.push(Segment::Bytes(b[split as usize..].to_vec()));
                    }
                    Segment::FileSlice {
                        source,
                        offset,
                        len,
                    } => {
                        new_segs.push(Segment::FileSlice {
                            source,
                            offset,
                            len: split,
                        });
                        new_segs.push(Segment::Fill {
                            byte: 0,
                            len: fill_len,
                        });
                        new_segs.push(Segment::FileSlice {
                            source,
                            offset: offset + split,
                            len: len - split,
                        });
                    }
                    other => {
                        new_segs.push(other);
                        new_segs.push(Segment::Fill {
                            byte: 0,
                            len: fill_len,
                        });
                    }
                }
            }
            inserted = true;
        } else {
            new_segs.push(seg);
        }
        pos += slen;
    }

    plan.segments = new_segs;
}

/// Reverse PE overlapping parasite (`MZ` 2-byte overlap at offset 0, host header inside DOS stub < 0x3c).
pub fn try_overlap_pe(
    f1: &InputFile,
    id1: SourceId,
    fmt1: &dyn FormatParser,
    f2: &InputFile,
    id2: SourceId,
    fmt2: &dyn FormatParser,
    sources: &Sources,
    opts: &BuildOptions,
) -> io::Result<Option<GeneratedPolyglot>> {
    const SIG_L: u64 = 2;
    const ELFANEW_O: u64 = 0x3c;

    let m1 = fmt1.meta();
    let m2 = fmt2.meta();
    if !m2.short_type.starts_with("PE") {
        return Ok(None);
    }

    dprint(opts, "PE Reverse overlapping parasite");
    if !m1.b_parasite {
        return Ok(None);
    }

    let Some(cut) = fmt1.cut(f1)? else {
        return Ok(None);
    };

    // Solve fixed point for actual parasite offset (fixes mitra.py FIXME for BPG/CPIO/WASM!)
    let mut parasite_o = m1.parasite_o.unwrap_or(cut + m1.prewrap);
    for _ in 0..4 {
        if parasite_o > ELFANEW_O || parasite_o > f2.len() {
            dprint(
                opts,
                format!(
                    "! Parasite offset too far: type ({}) parasite offset (0x{:X})",
                    m1.short_type, parasite_o
                ),
            );
            return Ok(None);
        }
        let slice_len = f2.len() - parasite_o;
        let Some(pre) = fmt1.prewrap_len(slice_len, false) else {
            return Ok(None);
        };
        let next_o = cut + pre;
        if next_o == parasite_o {
            break;
        }
        parasite_o = next_o;
    }

    if parasite_o > ELFANEW_O || parasite_o > f2.len() {
        return Ok(None);
    }
    if f2.len() - parasite_o > m1.parasite_s {
        dprint(
            opts,
            format!(
                "! PE file (size:{}) can't fit in parasite (max: {}).",
                f2.len(),
                m1.parasite_s
            ),
        );
        return Ok(None);
    }

    let blob_fmt = BlobParser::new();
    let Some(mut plan) = fmt1.parasitize_slice(
        f1,
        id1,
        f2,
        id2,
        &blob_fmt,
        sources,
        opts,
        parasite_o,
        f2.len() - parasite_o,
    )? else {
        return Ok(None);
    };

    let overlap = f2.read_exact_at(0, SIG_L as usize)?;
    plan.overlap = overlap.clone();

    let prefix = format!(
        "OR{}-{}[{}]{{{}}}",
        format_swaps(&plan.swaps),
        m1.short_type,
        m2.short_type,
        hex_upper(&overlap)
    );
    let generated = finalize_plan(
        LayoutKind::OverlapPe,
        &prefix,
        [f1.extension(), f2.extension()],
        m1.short_type,
        m2.short_type,
        &plan,
        sources,
        opts,
    )?;
    eprintln!("Specific PE overlapping polyglot file created.");
    Ok(Some(generated))
}

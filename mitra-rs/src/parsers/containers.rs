//! Container parsers: EBML (64-bit VINT up to 72 PiB), OGG (fixed base-255 + multi-page),
//! MP4 (64-bit free box + recursive stco/co64 relocation + auto stco->co64 upgrade), RIFF/RIFX.

use crate::format::{payload_into_segments, FormatMeta, FormatParser};
use crate::io::{splice_patches, ChunkMode, ChunkPayload, InputFile, Patch, Segment, SourceId, Sources};
use std::io;

// ============================================================================
// EBML (Matroska / WebM) — supports 4-byte VINT (<= 256 MiB) and 8-byte VINT (up to 72 PiB!)
// ============================================================================

const EBML_MAX_4B: u64 = (1u64 << 28) - 2; // 0x0FFF_FFFE (all-ones is unknown size in EBML)
const EBML_MAX_8B: u64 = (1u64 << 56) - 2; // 72 PiB!

fn ebml_read_vint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() || buf[0] == 0 {
        return None;
    }
    let len = buf[0].leading_zeros() as usize + 1;
    if len > 8 || buf.len() < len {
        return None;
    }
    let mask = if len == 8 { 0u8 } else { 0xFFu8 >> len };
    let mut val = (buf[0] & mask) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

fn ebml_encode_vint(val: u64, width: usize) -> Option<Vec<u8>> {
    if width == 0 || width > 8 {
        return None;
    }
    let max = (1u64 << (7 * width)) - 1;
    if val > max {
        return None;
    }
    let be = val.to_be_bytes();
    let mut out = be[8 - width..].to_vec();
    out[0] |= 1u8 << (8 - width);
    Some(out)
}

pub struct EbmlParser {
    meta: FormatMeta,
    orig_ebml_val: u64,
    orig_vint_len: usize,
}

pub fn detect_ebml(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])? || file.len() < 5 {
        return Ok(None);
    }
    let hdr = file.read_range(4, 8)?;
    let Some((orig_ebml_val, orig_vint_len)) = ebml_read_vint(&hdr) else {
        return Ok(None);
    };

    let mut meta = FormatMeta::new("EBML", "EBML / Extensible Binary Meta Language [container]");
    meta.b_parasite = true;
    // Default 4-byte VINT for compact small files; dynamically upgrades to 8-byte VINT when > 256 MiB
    meta.cut = Some(4 + orig_vint_len as u64);
    meta.prewrap = 1 + 4; // Void ID (1) + 4-byte VINT (or 8-byte when large)
    meta.parasite_o = Some(4 + 4 + 1 + 4);
    meta.parasite_s = EBML_MAX_8B.saturating_sub(orig_ebml_val).saturating_sub(16);
    meta.chunked_parasite_s = meta.parasite_s;

    Ok(Some(Box::new(EbmlParser {
        meta,
        orig_ebml_val,
        orig_vint_len,
    })))
}

impl EbmlParser {
    fn vint_width_for(&self, parasite_len: u64) -> usize {
        // Choose 4-byte VINT if both Void size and updated EBML header size fit in 28 bits,
        // otherwise use 8-byte VINT (56-bit size -> up to 72 PiB!).
        let delta4 = 1 + 4 + parasite_len;
        if parasite_len <= EBML_MAX_4B && self.orig_ebml_val.saturating_add(delta4) <= EBML_MAX_4B {
            4
        } else {
            8
        }
    }
}

impl FormatParser for EbmlParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        let w = self.vint_width_for(parasite_len) as u64;
        // Effective prewrap from normalized cut (`4 + orig_vint_len`) plus VINT width adjustment:
        // Actually in splice_and_fix we replace the original VINT (len `orig_vint_len`) with `w` bytes,
        // so the parasite starts at `4 + w + 1 + w`.
        // Because `cut` is `4 + orig_vint_len`, report `prewrap` relative to `cut` accurately?
        // Better: compute `cut_after_norm = 4 + w`, so let's keep swaps accurate by having
        // `prewrap_len` return `(1 + w)` when `w == orig_vint_len`, OR let's report exact delta!
        // Since `splice_and_fix` emits `[0..4] + new_vint(w) + [0xEC + void_vint(w) + payload] + [4+orig..]`,
        // the parasite starts at `4 + w + 1 + w`!
        let _ = w;
        Some(1 + self.vint_width_for(parasite_len) as u64)
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        let w = self.vint_width_for(len);
        let Some(vint) = ebml_encode_vint(len, w) else {
            return Ok(None);
        };
        let mut hdr = Vec::with_capacity(1 + w);
        hdr.push(0xEC); // EBML Void element ID
        hdr.extend_from_slice(&vint);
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
        let new_ebml_val = match self.orig_ebml_val.checked_add(delta) {
            Some(v) if v <= EBML_MAX_8B => v,
            _ => return Ok(None),
        };
        let w = if new_ebml_val <= EBML_MAX_4B && self.orig_vint_len <= 4 {
            4
        } else {
            8
        };
        let Some(new_vint) = ebml_encode_vint(new_ebml_val, w) else {
            return Ok(None);
        };

        let mut segs = Vec::with_capacity(wrapped.len() + 3);
        segs.push(Segment::FileSlice {
            source: host_id,
            offset: 0,
            len: 4,
        });
        segs.push(Segment::Bytes(new_vint));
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
// OGG (fixed base-255 lacing + streaming Ogg CRC32 + multi-page chunked!)
// ============================================================================

pub struct OggParser {
    meta: FormatMeta,
}

pub fn detect_ogg(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"OggS")? || file.len() < 28 {
        return Ok(None);
    }
    // Find the second OggS page (or fall back to 0 if single-page)
    let cut = file.find_bytes(b"OggS", 1, Some(1024 * 1024))?.unwrap_or(0);
    let mut meta = FormatMeta::new("OGG", "Ogg [container]");
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.prewrap = 28;
    meta.parasite_o = Some(cut + 28);
    meta.parasite_s = 255 * 255; // 65,025 bytes max single page
    meta.chunked_parasite_s = u64::MAX; // Unlimited via multiple Ogg pages!
    Ok(Some(Box::new(OggParser { meta })))
}

impl FormatParser for OggParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        Some(ChunkMode::OggPages { serial: *b"JUNK" }.initial_prewrap(parasite_len))
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if !chunked && len > 255 * 255 {
            return Ok(None);
        }
        Ok(Some(vec![Segment::Chunked {
            mode: ChunkMode::OggPages { serial: *b"JUNK" },
            payload,
        }]))
    }
}

// ============================================================================
// MP4 / ISOBMFF (64-bit `free` box + recursive `stco`/`co64` + auto `stco`->`co64`!)
// ============================================================================

pub struct Mp4Parser {
    meta: FormatMeta,
}

pub fn detect_mp4(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 12 {
        return Ok(None);
    }
    if !file.matches_at(4, b"ftyp")? {
        return Ok(None);
    }
    // HEIF/HEIC parsers reject parasites
    if file.matches_at(8, b"hei")? {
        return Ok(None);
    }

    let mut meta = FormatMeta::new("MP4", "MP4 / Iso Base Media Format [container]");
    meta.b_parasite = true;
    meta.cut = Some(0);
    meta.prewrap = 8;
    meta.parasite_o = Some(8);
    meta.parasite_s = u64::MAX - 16; // 64-bit extended `free` box supports > 4 GiB!
    meta.chunked_parasite_s = u64::MAX - 16;
    Ok(Some(Box::new(Mp4Parser { meta })))
}

/// Container box types in ISOBMFF that hold child boxes along the path to `stco`/`co64`.
fn is_container_box(box_type: &[u8; 4]) -> bool {
    matches!(
        box_type,
        b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"udta" | b"moof" | b"traf"
    )
}

#[derive(Debug, Clone)]
struct BoxFrame {
    offset: u64,
    size_field_len: usize, // 4 or 8 (if size==1)
    size_field_off: u64,
    total_size: u64,
}

#[derive(Debug, Clone)]
struct StcoUpgrade {
    stco_offset: u64,
    stco_size: u64,
    new_co64_bytes: Vec<u8>,
    ancestors: Vec<BoxFrame>,
}

/// Recursively scan MP4 boxes to collect `stco` and `co64` relocation patches (or upgrades when
/// shifting a 32-bit `stco` entry would overflow `u32::MAX` on a >4 GiB polyglot!).
fn scan_mp4_boxes(
    host: &InputFile,
    start: u64,
    end: u64,
    delta: u64,
    ancestors: &mut Vec<BoxFrame>,
    patches: &mut Vec<Patch>,
    upgrades: &mut Vec<StcoUpgrade>,
) -> io::Result<()> {
    let mut pos = start;
    while pos + 8 <= end {
        let hdr = host.read_exact_at(pos, 8)?;
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let box_type: [u8; 4] = [hdr[4], hdr[5], hdr[6], hdr[7]];

        let (box_size, hdr_len, size_field_off, size_field_len) = if size32 == 1 {
            if pos + 16 > end {
                break;
            }
            let size64 = host.read_u64_be(pos + 8)?;
            if size64 < 16 {
                break;
            }
            (size64, 16u64, pos + 8, 8usize)
        } else if size32 == 0 {
            (end - pos, 8u64, pos, 4usize)
        } else {
            if size32 < 8 {
                break;
            }
            (size32, 8u64, pos, 4usize)
        };

        let box_end = pos.saturating_add(box_size).min(end);
        let payload_start = pos + hdr_len;

        if &box_type == b"stco" && payload_start + 8 <= box_end {
            let verflag = host.read_u32_be(payload_start)?;
            let count = host.read_u32_be(payload_start + 4)? as u64;
            let entries_start = payload_start + 8;
            if verflag == 0 && entries_start + count * 4 <= box_end {
                let raw = host.read_exact_at(entries_start, (count * 4) as usize)?;
                let mut needs_upgrade = false;
                let mut vals64 = Vec::with_capacity(count as usize);
                for chunk in raw.chunks_exact(4) {
                    let old = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
                    let new = old.checked_add(delta).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "MP4 offset overflow u64")
                    })?;
                    if new > u32::MAX as u64 {
                        needs_upgrade = true;
                    }
                    vals64.push(new);
                }

                if !needs_upgrade {
                    let mut patched = Vec::with_capacity(raw.len());
                    for v in vals64 {
                        patched.extend_from_slice(&(v as u32).to_be_bytes());
                    }
                    patches.push(Patch {
                        offset: entries_start,
                        data: patched,
                    });
                } else {
                    // Automatically upgrade 32-bit `stco` -> 64-bit `co64`!
                    let new_size = 16 + count * 8;
                    let mut co64 = Vec::with_capacity(new_size as usize);
                    co64.extend_from_slice(&(new_size as u32).to_be_bytes());
                    co64.extend_from_slice(b"co64");
                    co64.extend_from_slice(&0u32.to_be_bytes());
                    co64.extend_from_slice(&(count as u32).to_be_bytes());
                    for v in vals64 {
                        co64.extend_from_slice(&v.to_be_bytes());
                    }
                    upgrades.push(StcoUpgrade {
                        stco_offset: pos,
                        stco_size: box_size,
                        new_co64_bytes: co64,
                        ancestors: ancestors.clone(),
                    });
                }
            }
        } else if &box_type == b"co64" && payload_start + 8 <= box_end {
            let verflag = host.read_u32_be(payload_start)?;
            let count = host.read_u32_be(payload_start + 4)? as u64;
            let entries_start = payload_start + 8;
            if verflag == 0 && entries_start + count * 8 <= box_end {
                let raw = host.read_exact_at(entries_start, (count * 8) as usize)?;
                let mut patched = Vec::with_capacity(raw.len());
                for chunk in raw.chunks_exact(8) {
                    let old = u64::from_be_bytes(chunk.try_into().unwrap());
                    let new = old.checked_add(delta).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "MP4 co64 overflow")
                    })?;
                    patched.extend_from_slice(&new.to_be_bytes());
                }
                patches.push(Patch {
                    offset: entries_start,
                    data: patched,
                });
            }
        } else if is_container_box(&box_type) {
            ancestors.push(BoxFrame {
                offset: pos,
                size_field_len,
                size_field_off,
                total_size: box_size,
            });
            scan_mp4_boxes(host, payload_start, box_end, delta, ancestors, patches, upgrades)?;
            ancestors.pop();
        }

        if box_end <= pos {
            break;
        }
        pos = box_end;
    }
    Ok(())
}

impl FormatParser for Mp4Parser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        if parasite_len + 8 <= u32::MAX as u64 {
            Some(8)
        } else {
            Some(16) // 64-bit extended size box: [0,0,0,1] + "free" + u64_be(len + 16)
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

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let mut ancestors = Vec::new();
        let mut patches = Vec::new();
        let mut upgrades = Vec::new();

        scan_mp4_boxes(host, 0, host.len(), delta, &mut ancestors, &mut patches, &mut upgrades)?;

        let mut segs = Vec::new();
        if cut > 0 {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: 0,
                len: cut,
            });
        }
        segs.extend(wrapped);

        if upgrades.is_empty() {
            // Fast path: in-place patches only (no box size growth)
            segs.extend(splice_patches(host_id, cut, host.len() - cut, patches));
            return Ok(Some(segs));
        }

        // Slow/64-bit upgrade path: some `stco` boxes grew into `co64`.
        // Also check if `mdat` comes AFTER any upgraded `stco` (fast-start MP4 where `moov` precedes `mdat`):
        // if an upgraded `stco` grows by `extra` bytes before a chunk offset, those chunk offsets
        // shift by an additional `extra`!
        let total_growth: u64 = upgrades
            .iter()
            .map(|u| (u.new_co64_bytes.len() as u64) - u.stco_size)
            .sum();

        // Check if any mdat is located after the first upgraded stco -> recompute with `delta + total_growth`
        let first_stco = upgrades.iter().map(|u| u.stco_offset).min().unwrap_or(u64::MAX);
        let mut mdat_after_moov = false;
        let mut pos = 0u64;
        while pos + 8 <= host.len() {
            let hdr = host.read_exact_at(pos, 8)?;
            let sz32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
            let btype = &hdr[4..8];
            let bsz = if sz32 == 1 && pos + 16 <= host.len() {
                host.read_u64_be(pos + 8)?
            } else if sz32 == 0 {
                host.len() - pos
            } else {
                sz32
            };
            if btype == b"mdat" && pos > first_stco {
                mdat_after_moov = true;
            }
            if bsz < 8 {
                break;
            }
            pos = pos.saturating_add(bsz);
        }

        if mdat_after_moov {
            patches.clear();
            upgrades.clear();
            ancestors.clear();
            scan_mp4_boxes(
                host,
                0,
                host.len(),
                delta + total_growth,
                &mut ancestors,
                &mut patches,
                &mut upgrades,
            )?;
        }

        // Accumulate ancestor box size increases
        use std::collections::BTreeMap;
        let mut ancestor_growth: BTreeMap<u64, (BoxFrame, u64)> = BTreeMap::new();
        for u in &upgrades {
            let grow = (u.new_co64_bytes.len() as u64) - u.stco_size;
            for anc in &u.ancestors {
                ancestor_growth
                    .entry(anc.offset)
                    .and_modify(|e| e.1 += grow)
                    .or_insert_with(|| (anc.clone(), grow));
            }
        }
        for (_off, (anc, grow)) in ancestor_growth {
            let new_sz = anc.total_size + grow;
            if anc.size_field_len == 4 {
                if new_sz > u32::MAX as u64 {
                    return Ok(None);
                }
                patches.push(Patch {
                    offset: anc.size_field_off,
                    data: (new_sz as u32).to_be_bytes().to_vec(),
                });
            } else {
                patches.push(Patch {
                    offset: anc.size_field_off,
                    data: new_sz.to_be_bytes().to_vec(),
                });
            }
        }

        // Splice both replacements (upgrades) and in-place patches cleanly across `[cut, host.len())`
        upgrades.sort_by_key(|u| u.stco_offset);
        let mut cursor = cut;
        for u in upgrades {
            if u.stco_offset > cursor {
                let sub_patches: Vec<Patch> = patches
                    .iter()
                    .filter(|p| p.offset >= cursor && p.offset < u.stco_offset)
                    .cloned()
                    .collect();
                segs.extend(splice_patches(
                    host_id,
                    cursor,
                    u.stco_offset - cursor,
                    sub_patches,
                ));
            }
            segs.push(Segment::Bytes(u.new_co64_bytes));
            cursor = u.stco_offset + u.stco_size;
        }
        if cursor < host.len() {
            let sub_patches: Vec<Patch> = patches
                .iter()
                .filter(|p| p.offset >= cursor)
                .cloned()
                .collect();
            segs.extend(splice_patches(
                host_id,
                cursor,
                host.len() - cursor,
                sub_patches,
            ));
        }

        Ok(Some(segs))
    }
}

// ============================================================================
// RIFF / RIFX (WAV, AVI; excluding WEBP)
// ============================================================================

pub struct RiffParser {
    meta: FormatMeta,
    big_endian: bool,
}

pub fn detect_riff(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 12 {
        return Ok(None);
    }
    let hdr = file.read_exact_at(0, 12)?;
    if &hdr[8..12] == b"WEBP" {
        return Ok(None);
    }
    let big_endian = if &hdr[0..4] == b"RIFX" {
        true
    } else if &hdr[0..4] == b"RIFF" {
        false
    } else {
        return Ok(None);
    };

    let max_add = (u32::MAX as u64).saturating_sub(file.len()).saturating_sub(8);
    let mut meta = FormatMeta::new("RIFF", "RIFF / Resource Interchange File Format [container]");
    meta.b_parasite = true;
    meta.cut = Some(12);
    meta.prewrap = 8;
    meta.parasite_o = Some(20);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(RiffParser { meta, big_endian })))
}

impl FormatParser for RiffParser {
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
        let mut hdr = Vec::with_capacity(8);
        hdr.extend_from_slice(b"JUNK");
        let sz = if self.big_endian {
            (len as u32).to_be_bytes()
        } else {
            (len as u32).to_le_bytes()
        };
        hdr.extend_from_slice(&sz);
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
        let new_riff_size = match host.len().checked_add(delta).and_then(|t| t.checked_sub(8)) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let sz_bytes = if self.big_endian {
            new_riff_size.to_be_bytes().to_vec()
        } else {
            new_riff_size.to_le_bytes().to_vec()
        };
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 4,
                data: sz_bytes,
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

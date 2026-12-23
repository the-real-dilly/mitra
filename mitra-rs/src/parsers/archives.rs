//! Archive parsers:
//! - ZIP (streaming zero-recompression parasitizer + full ZIP64 support for > 4 GiB!)
//! - TAR (11-digit octal up to 8 GiB-1 + GNU base-256 for > 8 GiB + streaming Zipper!)
//! - AR (10-digit decimal up to ~9.3 GiB + wrappend)
//! - CAB (checked 32-bit cabinet/folder relocation)
//! - CPIO (fixed 32-bit PDP-11 filesize up to 4 GiB + 512-byte padding)
//! - GZIP (FEXTRA flag + TLV subfield)
//! - WAD (checked 32-bit lump table relocation)
//! - ZSTD / LZ4 (single & multi-frame skippable frames + wrappend)

use crate::format::{payload_into_segments, BuildOptions, FormatMeta, FormatParser};
use crate::io::{
    splice_patches, ChunkMode, ChunkPayload, InputFile, Patch, Plan, Segment, SourceId, Sources,
};
use std::io;

// ============================================================================
// ZIP (streaming zero-recompression + ZIP64 for > 4 GiB!)
// ============================================================================

struct ZipEocd {
    cd_offset: u64,
    cd_size: u64,
    cd_entries: u64,
    comment: Vec<u8>,
}

fn parse_zip_eocd(file: &InputFile) -> io::Result<Option<ZipEocd>> {
    // EOCD is at least 22 bytes, max 22 + 65535 bytes from end
    if file.len() < 22 {
        return Ok(None);
    }
    let scan_len = file.len().min(65557);
    let min_start = file.len() - scan_len;
    let Some(eocd_off) = file.rfind_bytes(b"PK\x05\x06", min_start, file.len())? else {
        return Ok(None);
    };
    if eocd_off + 22 > file.len() {
        return Ok(None);
    }
    let eocd = file.read_exact_at(eocd_off, 22)?;
    let entries16 = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
    let cd_size32 = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_off32 = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;
    let comment = if eocd_off + 22 + comment_len as u64 <= file.len() {
        file.read_exact_at(eocd_off + 22, comment_len)?
    } else {
        Vec::new()
    };

    // Check for ZIP64 EOCD Locator immediately before EOCD (`PK\x06\x07`, 20 bytes)
    let mut cd_offset = cd_off32;
    let mut cd_size = cd_size32;
    let mut cd_entries = entries16;

    if eocd_off >= 20 && file.matches_at(eocd_off - 20, b"PK\x06\x07")? {
        let z64_eocd_off = file.read_u64_le(eocd_off - 12)?;
        if z64_eocd_off + 56 <= file.len() && file.matches_at(z64_eocd_off, b"PK\x06\x06")? {
            let z64 = file.read_exact_at(z64_eocd_off, 56)?;
            cd_entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
            cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
            cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
        }
    }

    if cd_offset + cd_size > file.len() {
        return Ok(None);
    }

    Ok(Some(ZipEocd {
        cd_offset,
        cd_size,
        cd_entries,
        comment,
    }))
}

pub struct ZipParser {
    meta: FormatMeta,
}

pub fn detect_zip(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"PK\x03\x04")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("Zip", "Zip");
    meta.start_o = u64::MAX; // Lifted 4 MiB cap!
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(0);
    meta.prewrap = 0x1E; // 30-byte Local File Header (empty filename), or 0x32 with ZIP64 extra
    meta.parasite_o = Some(0x1E);
    meta.parasite_s = u64::MAX / 2; // ZIP64 supports > 4 GiB!
    meta.chunked_parasite_s = meta.parasite_s;
    Ok(Some(Box::new(ZipParser { meta })))
}

/// Shift `relative_offset_of_local_header` in a raw Central Directory buffer by `delta`,
/// upgrading individual entries to ZIP64 extra fields whenever the new offset >= `u32::MAX`!
fn relocate_zip_central_directory(cd_bytes: &[u8], delta: u64) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(cd_bytes.len() + 64);
    let mut pos = 0usize;

    while pos + 46 <= cd_bytes.len() {
        if &cd_bytes[pos..pos + 4] != b"PK\x01\x02" {
            return None;
        }
        let name_len = u16::from_le_bytes([cd_bytes[pos + 28], cd_bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_bytes[pos + 30], cd_bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_bytes[pos + 32], cd_bytes[pos + 33]]) as usize;
        let entry_end = pos + 46 + name_len + extra_len + comment_len;
        if entry_end > cd_bytes.len() {
            return None;
        }

        let mut hdr = cd_bytes[pos..pos + 46].to_vec();
        let name = &cd_bytes[pos + 46..pos + 46 + name_len];
        let orig_extra = &cd_bytes[pos + 46 + name_len..pos + 46 + name_len + extra_len];
        let comment = &cd_bytes[pos + 46 + name_len + extra_len..entry_end];

        let comp32 = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
        let uncomp32 = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
        let rel_off32 = u32::from_le_bytes([hdr[42], hdr[43], hdr[44], hdr[45]]);

        // Parse existing ZIP64 extra field (header ID 0x0001) if present
        let mut new_extra = Vec::with_capacity(orig_extra.len() + 12);
        let mut existing_z64_off: Option<u64> = None;
        let mut z64_patched = false;
        let mut ep = 0usize;
        while ep + 4 <= orig_extra.len() {
            let eid = u16::from_le_bytes([orig_extra[ep], orig_extra[ep + 1]]);
            let esz = u16::from_le_bytes([orig_extra[ep + 2], orig_extra[ep + 3]]) as usize;
            if ep + 4 + esz > orig_extra.len() {
                new_extra.extend_from_slice(&orig_extra[ep..]);
                break;
            }
            if eid == 0x0001 {
                let mut field = orig_extra[ep + 4..ep + 4 + esz].to_vec();
                // Order inside ZIP64 extra: uncomp (if 0xFFFFFFFF), comp (if 0xFFFFFFFF), rel_off (if 0xFFFFFFFF)
                let mut fpos = 0usize;
                if uncomp32 == u32::MAX {
                    fpos += 8;
                }
                if comp32 == u32::MAX {
                    fpos += 8;
                }
                if rel_off32 == u32::MAX && fpos + 8 <= field.len() {
                    let old64 = u64::from_le_bytes(field[fpos..fpos + 8].try_into().unwrap());
                    let new64 = old64.checked_add(delta)?;
                    field[fpos..fpos + 8].copy_from_slice(&new64.to_le_bytes());
                    existing_z64_off = Some(new64);
                    z64_patched = true;
                } else if rel_off32 != u32::MAX {
                    let new64 = (rel_off32 as u64).checked_add(delta)?;
                    if new64 >= u32::MAX as u64 {
                        // Append 8-byte local header offset to existing ZIP64 extra
                        hdr[42..46].copy_from_slice(&u32::MAX.to_le_bytes());
                        if hdr[4] < 45 {
                            hdr[4] = 45; // version needed 4.5 for ZIP64
                        }
                        field.extend_from_slice(&new64.to_le_bytes());
                        z64_patched = true;
                    }
                }
                new_extra.extend_from_slice(&0x0001u16.to_le_bytes());
                new_extra.extend_from_slice(&(field.len() as u16).to_le_bytes());
                new_extra.extend_from_slice(&field);
            } else {
                new_extra.extend_from_slice(&orig_extra[ep..ep + 4 + esz]);
            }
            ep += 4 + esz;
        }

        if !z64_patched && existing_z64_off.is_none() {
            let new64 = (rel_off32 as u64).checked_add(delta)?;
            if new64 < u32::MAX as u64 {
                hdr[42..46].copy_from_slice(&(new64 as u32).to_le_bytes());
            } else {
                hdr[42..46].copy_from_slice(&u32::MAX.to_le_bytes());
                if hdr[4] < 45 {
                    hdr[4] = 45;
                }
                new_extra.extend_from_slice(&0x0001u16.to_le_bytes());
                new_extra.extend_from_slice(&8u16.to_le_bytes());
                new_extra.extend_from_slice(&new64.to_le_bytes());
            }
        }

        hdr[30..32].copy_from_slice(&(new_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(name);
        out.extend_from_slice(&new_extra);
        out.extend_from_slice(comment);

        pos = entry_end;
    }

    Some(out)
}

impl FormatParser for ZipParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn uses_custom_parasitize(&self) -> bool {
        true
    }

    fn prewrap_len(&self, parasite_len: u64, _chunked: bool) -> Option<u64> {
        if parasite_len < u32::MAX as u64 {
            Some(30) // Standard Local File Header (empty filename)
        } else {
            Some(30 + 20) // Local File Header + 20-byte ZIP64 extra field
        }
    }

    /// Zero-recompression streaming ZIP parasitizer with full ZIP64 support!
    fn custom_parasitize(
        &self,
        host: &InputFile,
        host_id: SourceId,
        parasite: &InputFile,
        parasite_id: SourceId,
        parasite_fmt: &dyn FormatParser,
        _sources: &Sources,
        opts: &BuildOptions,
        p_off: u64,
        p_len: u64,
    ) -> io::Result<Option<Plan>> {
        let Some(eocd) = parse_zip_eocd(host)? else {
            return Ok(None);
        };

        // Handle guest precav_s if any
        let need_z64_entry_init = p_len >= u32::MAX as u64;
        let lfh_len = if need_z64_entry_init { 50u64 } else { 30u64 };

        let (actual_off, actual_len) = if parasite_fmt.meta().precav_s > 0 && p_off == 0 {
            if lfh_len > parasite_fmt.meta().precav_s || lfh_len > p_len {
                return Ok(None);
            }
            (lfh_len, p_len - lfh_len)
        } else {
            (p_off, p_len)
        };

        let need_z64_entry = actual_len >= u32::MAX as u64;
        let actual_lfh_len = if need_z64_entry { 50u64 } else { 30u64 };
        if parasite_fmt.meta().precav_s > 0 && p_off == 0 && actual_lfh_len != lfh_len {
            return Ok(None);
        }

        // Compute streaming IEEE CRC-32 over the parasite in O(1) RAM!
        let crc32 = parasite.crc32_range_with_progress(
            actual_off,
            actual_len,
            if opts.progress { Some("ZIP CRC32") } else { None },
        )?;

        // Invariant DOS timestamp: 1981-02-03 04:05:06 (matching mitra.py zip_.py!)
        let dos_time: u16 = (4 << 11) | (5 << 5) | (6 / 2);
        let dos_date: u16 = ((1981 - 1980) << 9) | (2 << 5) | 3;

        // 1. Build STORED Local File Header (with optional ZIP64 extra field)
        let mut lfh = Vec::with_capacity(actual_lfh_len as usize);
        lfh.extend_from_slice(b"PK\x03\x04");
        lfh.extend_from_slice(&(if need_z64_entry { 45u16 } else { 20u16 }).to_le_bytes()); // version needed
        lfh.extend_from_slice(&0u16.to_le_bytes()); // flags
        lfh.extend_from_slice(&0u16.to_le_bytes()); // compression = STORED
        lfh.extend_from_slice(&dos_time.to_le_bytes());
        lfh.extend_from_slice(&dos_date.to_le_bytes());
        lfh.extend_from_slice(&crc32.to_le_bytes());
        let size32 = if need_z64_entry { u32::MAX } else { actual_len as u32 };
        lfh.extend_from_slice(&size32.to_le_bytes()); // compressed size
        lfh.extend_from_slice(&size32.to_le_bytes()); // uncompressed size
        lfh.extend_from_slice(&0u16.to_le_bytes()); // filename len = 0
        lfh.extend_from_slice(&(if need_z64_entry { 20u16 } else { 0u16 }).to_le_bytes()); // extra len
        if need_z64_entry {
            lfh.extend_from_slice(&0x0001u16.to_le_bytes()); // ZIP64 tag
            lfh.extend_from_slice(&16u16.to_le_bytes());     // data size
            lfh.extend_from_slice(&actual_len.to_le_bytes()); // uncompressed size
            lfh.extend_from_slice(&actual_len.to_le_bytes()); // compressed size
        }
        debug_assert_eq!(lfh.len() as u64, actual_lfh_len);

        let delta = actual_lfh_len + actual_len;

        // 2. Build Central Directory entry for our prepended parasite (offset = 0)
        let mut new_cd_entry = Vec::with_capacity(66);
        new_cd_entry.extend_from_slice(b"PK\x01\x02");
        new_cd_entry.extend_from_slice(&(if need_z64_entry { 45u16 } else { 20u16 }).to_le_bytes()); // version made by
        new_cd_entry.extend_from_slice(&(if need_z64_entry { 45u16 } else { 20u16 }).to_le_bytes()); // version needed
        new_cd_entry.extend_from_slice(&0u16.to_le_bytes()); // flags
        new_cd_entry.extend_from_slice(&0u16.to_le_bytes()); // STORED
        new_cd_entry.extend_from_slice(&dos_time.to_le_bytes());
        new_cd_entry.extend_from_slice(&dos_date.to_le_bytes());
        new_cd_entry.extend_from_slice(&crc32.to_le_bytes());
        new_cd_entry.extend_from_slice(&size32.to_le_bytes());
        new_cd_entry.extend_from_slice(&size32.to_le_bytes());
        new_cd_entry.extend_from_slice(&0u16.to_le_bytes()); // filename len
        new_cd_entry.extend_from_slice(&(if need_z64_entry { 20u16 } else { 0u16 }).to_le_bytes()); // extra len
        new_cd_entry.extend_from_slice(&0u16.to_le_bytes()); // comment len
        new_cd_entry.extend_from_slice(&0u16.to_le_bytes()); // disk start
        new_cd_entry.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        new_cd_entry.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        new_cd_entry.extend_from_slice(&0u32.to_le_bytes()); // relative offset = 0
        if need_z64_entry {
            new_cd_entry.extend_from_slice(&0x0001u16.to_le_bytes());
            new_cd_entry.extend_from_slice(&16u16.to_le_bytes());
            new_cd_entry.extend_from_slice(&actual_len.to_le_bytes());
            new_cd_entry.extend_from_slice(&actual_len.to_le_bytes());
        }

        // 3. Read & relocate original Central Directory (only the directory metadata, NOT the file payloads!)
        let orig_cd = host.read_exact_at(eocd.cd_offset, eocd.cd_size as usize)?;
        let Some(reloc_cd) = relocate_zip_central_directory(&orig_cd, delta) else {
            return Ok(None);
        };

        let new_cd_offset = delta + eocd.cd_offset;
        let new_cd_size = (new_cd_entry.len() as u64) + (reloc_cd.len() as u64);
        let new_entries = eocd.cd_entries + 1;

        let need_z64_eocd = new_cd_offset >= u32::MAX as u64
            || new_cd_size >= u32::MAX as u64
            || new_entries >= u16::MAX as u64;

        let mut trailer = Vec::with_capacity(new_cd_entry.len() + reloc_cd.len() + 128 + eocd.comment.len());
        trailer.extend_from_slice(&new_cd_entry);
        trailer.extend_from_slice(&reloc_cd);

        if need_z64_eocd {
            let z64_eocd_offset = new_cd_offset + new_cd_size;
            // ZIP64 End of Central Directory record (56 bytes)
            trailer.extend_from_slice(b"PK\x06\x06");
            trailer.extend_from_slice(&44u64.to_le_bytes()); // remaining size
            trailer.extend_from_slice(&45u16.to_le_bytes()); // version made by
            trailer.extend_from_slice(&45u16.to_le_bytes()); // version needed
            trailer.extend_from_slice(&0u32.to_le_bytes());  // disk number
            trailer.extend_from_slice(&0u32.to_le_bytes());  // disk with CD
            trailer.extend_from_slice(&new_entries.to_le_bytes());
            trailer.extend_from_slice(&new_entries.to_le_bytes());
            trailer.extend_from_slice(&new_cd_size.to_le_bytes());
            trailer.extend_from_slice(&new_cd_offset.to_le_bytes());

            // ZIP64 End of Central Directory locator (20 bytes)
            trailer.extend_from_slice(b"PK\x06\x07");
            trailer.extend_from_slice(&0u32.to_le_bytes()); // disk with z64 EOCD
            trailer.extend_from_slice(&z64_eocd_offset.to_le_bytes());
            trailer.extend_from_slice(&1u32.to_le_bytes()); // total disks
        }

        // Classic End of Central Directory record (22 bytes + comment)
        trailer.extend_from_slice(b"PK\x05\x06");
        trailer.extend_from_slice(&0u16.to_le_bytes()); // disk
        trailer.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        let entries16 = new_entries.min(u16::MAX as u64) as u16;
        trailer.extend_from_slice(&entries16.to_le_bytes());
        trailer.extend_from_slice(&entries16.to_le_bytes());
        let cd_sz32 = new_cd_size.min(u32::MAX as u64) as u32;
        let cd_off32 = new_cd_offset.min(u32::MAX as u64) as u32;
        trailer.extend_from_slice(&cd_sz32.to_le_bytes());
        trailer.extend_from_slice(&cd_off32.to_le_bytes());
        trailer.extend_from_slice(&(eocd.comment.len() as u16).to_le_bytes());
        trailer.extend_from_slice(&eocd.comment);

        // Assemble streaming plan: LFH + parasite_slice + original_zip_entries[0..cd_offset] + trailer
        let mut segs = vec![Segment::Bytes(lfh)];
        if actual_len > 0 {
            segs.push(Segment::FileSlice {
                source: parasite_id,
                offset: actual_off,
                len: actual_len,
            });
        }
        if eocd.cd_offset > 0 {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: 0,
                len: eocd.cd_offset,
            });
        }
        segs.push(Segment::Bytes(trailer));

        let swaps = vec![actual_lfh_len, actual_lfh_len + actual_len];
        Ok(Some(Plan::new(segs, swaps)))
    }
}

// ============================================================================
// TAR (8 GiB octal + > 8 GiB GNU base-256 + streaming reverse-parasite Zipper!)
// ============================================================================

pub struct TarParser {
    meta: FormatMeta,
}

pub fn detect_tar(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.matches_at(0x100, b"\0ustar")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("TAR", "TAR / Tape Archive");
    meta.b_app_data = true;
    meta.start_o = 0;
    meta.b_parasite = true;
    meta.cut = Some(512);
    meta.parasite_o = Some(512);
    meta.parasite_s = u64::MAX - 1024; // Octal up to 8 GiB-1, GNU base-256 above 8 GiB!
    meta.chunked_parasite_s = meta.parasite_s;
    meta.b_zipper = true;
    Ok(Some(Box::new(TarParser { meta })))
}

fn tar_empty_hdr(size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[0] = b'.'; // filename (non-empty so tar doesn't treat as EOF)
    // mode, uid, gid (3 x 7 octal digits)
    let mut off = 0x64;
    for _ in 0..3 {
        h[off..off + 7].fill(b'0');
        off += 8;
    }
    // size (12 bytes at 0x7c): 11-digit octal up to 8 GiB - 1, or GNU base-256 (0x80 prefix) for >= 8 GiB!
    if size <= 0o777_7777_7777 {
        let s = format!("{:011o}", size);
        h[0x7c..0x7c + 11].copy_from_slice(s.as_bytes());
        h[0x7c + 11] = 0;
    } else {
        // GNU tar base-256 encoding: leading 0x80 followed by big-endian 88-bit unsigned integer
        h[0x7c] = 0x80;
        h[0x7c + 4..0x7c + 12].copy_from_slice(&size.to_be_bytes());
    }
    // mtime (11 octal digits at 0x88)
    h[0x88..0x88 + 11].fill(b'0');
    // ustar magic at 0x100
    h[0x100..0x108].copy_from_slice(b"\0ustar  ");
    tar_apply_checksum(&mut h);
    h
}

fn tar_apply_checksum(hdr: &mut [u8; 512]) {
    const CHECKSUM_O: usize = 0x94;
    hdr[CHECKSUM_O..CHECKSUM_O + 8].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let oct = format!("{:06o}", sum);
    hdr[CHECKSUM_O..CHECKSUM_O + 6].copy_from_slice(&oct.as_bytes()[..6]);
    hdr[CHECKSUM_O + 6] = 0;
    hdr[CHECKSUM_O + 7] = b' ';
}

impl FormatParser for TarParser {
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
        // Handle guest precav_s if any
        let (actual_off, actual_len) = if parasite_fmt.meta().precav_s > 0 && p_off == 0 {
            if 512 > parasite_fmt.meta().precav_s || 512 > p_len {
                return Ok(None);
            }
            (512, p_len - 512)
        } else {
            (p_off, p_len)
        };

        let rem = actual_len % 512;
        let pad = if rem == 0 { 0 } else { 512 - rem };
        let padded_len = actual_len + pad;
        let hdr = tar_empty_hdr(padded_len);

        let mut segs = vec![Segment::Bytes(hdr.to_vec())];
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
        segs.push(Segment::FileSlice {
            source: host_id,
            offset: 0,
            len: host.len(),
        });

        let swaps = vec![512, 512 + padded_len];
        Ok(Some(Plan::new(segs, swaps)))
    }

    /// Streaming TAR reverse-parasite zipper with any zero-offset format whose `cut + prewrap <= 0x63`
    /// (fits inside the 100-byte TAR filename field!).
    fn build_zipper(
        &self,
        tar: &InputFile,
        tar_id: SourceId,
        zero: &InputFile,
        zero_id: SourceId,
        zero_fmt: &dyn FormatParser,
        sources: &Sources,
        opts: &BuildOptions,
    ) -> io::Result<Option<Plan>> {
        let zmeta = zero_fmt.meta();
        if !zmeta.b_parasite || zero_fmt.uses_custom_parasitize() {
            return Ok(None);
        }
        let Some(zcut) = zero_fmt.cut(zero)? else {
            return Ok(None);
        };

        // Solve fixed point for `tcut = zcut + zero.prewrap(512 - tcut + tar.len())`
        let mut tcut = zcut + zmeta.prewrap;
        for _ in 0..4 {
            if tcut > 0x63 {
                if opts.verbose {
                    println!("> RevParasite: Header too big to fit in Tar header.");
                }
                return Ok(None);
            }
            let payload_len = (512 - tcut) + tar.len();
            let Some(pre) = zero_fmt.prewrap_len(payload_len, false) else {
                return Ok(None);
            };
            let next_tcut = zcut + pre;
            if next_tcut == tcut {
                break;
            }
            tcut = next_tcut;
        }

        if tcut > 0x63 {
            return Ok(None);
        }
        let payload_len = (512 - tcut) + tar.len();
        if payload_len > zmeta.parasite_s {
            return Ok(None);
        }

        // First build the TAR header with size=0, place `zero[..zcut] + zero_wrap_hdr` at bytes `0..tcut`
        // to compute the EXACT TAR header checksum!
        // Wait: `zero`'s wrap header depends only on `payload_len` (except OGG/PNG CRC which sits AFTER
        // the payload for PNG, or inside the header for OGG!).
        // For formats whose wrap header does NOT depend on the TAR checksum (PNG, JPG, GIF, MP4, JP2,
        // FLAC, ZST, WASM, RIFF, TIFF, BMP, FLV, DCM, PSD, BPG, EBML, etc.), we can:
        // 1. Build a draft 512-byte TAR header with size=0,
        // 2. Wrap `draft[tcut..512] + tar[0..]` using `zero_fmt`,
        // 3. Read the first `tcut` bytes of the resulting plan (the `zero` header + `zero` wrap header),
        // 4. Copy those `tcut` bytes into `hdr[0..tcut]`, compute `tar_apply_checksum(&mut hdr)`,
        // 5. Re-wrap `hdr[tcut..512] + tar[0..]` so even formats with a trailing CRC (like PNG!)
        //    get the exact checksummed TAR header bytes in their CRC!
        let mut hdr = tar_empty_hdr(0);

        let build_with_hdr = |h: &[u8; 512]| -> io::Result<Option<Plan>> {
            let payload = ChunkPayload {
                prefix: h[tcut as usize..512].to_vec(),
                slice: if tar.is_empty() {
                    None
                } else {
                    Some((tar_id, 0, tar.len()))
                },
                suffix: Vec::new(),
                trailing_zeros: 0,
            };
            let Some(wrapped) = zero_fmt.wrap_payload(payload, sources, false)? else {
                return Ok(None);
            };
            let delta: u64 = wrapped.iter().map(|s| s.len()).sum();
            let Some(segs) = zero_fmt.splice_and_fix(zero, zero_id, zcut, wrapped, delta)? else {
                return Ok(None);
            };
            let zpost = zero_fmt.postwrap_len(payload_len, false);
            let swaps = vec![tcut, zcut + delta - zpost];
            Ok(Some(Plan::new(segs, swaps)))
        };

        let Some(draft_plan) = build_with_hdr(&hdr)? else {
            return Ok(None);
        };

        // Extract first `tcut` bytes from `draft_plan` (O(1): stops after `tcut <= 99` bytes!)
        let mut prefix_bytes = Vec::with_capacity(tcut as usize);
        let _ = draft_plan.stream_to(sources, |chunk| {
            if prefix_bytes.len() < tcut as usize {
                let take = (tcut as usize - prefix_bytes.len()).min(chunk.len());
                prefix_bytes.extend_from_slice(&chunk[..take]);
            }
            if prefix_bytes.len() >= tcut as usize {
                Err(io::Error::new(io::ErrorKind::Interrupted, "done"))
            } else {
                Ok(())
            }
        });
        if prefix_bytes.len() != tcut as usize {
            return Ok(None);
        }

        // Compute exact TAR header checksum with `prefix_bytes` occupying filename[0..tcut]
        hdr[..tcut as usize].copy_from_slice(&prefix_bytes);
        tar_apply_checksum(&mut hdr);

        // Rebuild final plan with the checksummed TAR header (so PNG CRC32 etc. are 100% valid!)
        build_with_hdr(&hdr)
    }
}

// ============================================================================
// AR (Unix archiver — up to 9,999,999,999 bytes (~9.3 GiB) + wrappend!)
// ============================================================================

const AR_MAX_SIZE: u64 = 9_999_999_999;

pub struct ArParser {
    meta: FormatMeta,
}

pub fn detect_ar(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"!<arch>\n")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("AR", "Ar / Unix archiver");
    meta.b_app_data = true;
    meta.has_wrappend = true;
    meta.b_parasite = true;
    meta.cut = Some(8);
    meta.prewrap = 60;
    meta.parasite_o = Some(68);
    meta.parasite_s = AR_MAX_SIZE;
    meta.chunked_parasite_s = AR_MAX_SIZE;
    Ok(Some(Box::new(ArParser { meta })))
}

fn ar_make_hdr(filename: &str, size: u64) -> Vec<u8> {
    let s = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        filename, 0, 0, 0, "000", size
    );
    debug_assert_eq!(s.len(), 60);
    s.into_bytes()
}

impl FormatParser for ArParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrappend_header(&self, payload_len: u64) -> Vec<u8> {
        ar_make_hdr("#1/0", payload_len)
    }

    fn wrappend_footer(&self, payload_len: u64) -> Vec<u8> {
        if payload_len % 2 == 1 {
            vec![b'\n']
        } else {
            Vec::new()
        }
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let len = payload.total_len();
        if len > AR_MAX_SIZE {
            return Ok(None);
        }
        let mut segs = vec![Segment::Bytes(ar_make_hdr("#1/0", len))];
        payload_into_segments(payload, &mut segs);
        if len % 2 == 1 {
            segs.push(Segment::Bytes(vec![b'\n']));
        }
        Ok(Some(segs))
    }
}

// ============================================================================
// CAB (Microsoft Cabinet — lifted 16 MiB cap to checked u32::MAX)
// ============================================================================

pub struct CabParser {
    meta: FormatMeta,
    orig_cb_cabinet: u32,
    orig_coff_files: u32,
    c_folders: u16,
}

pub fn detect_cab(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"MSCF")? || file.len() < 0x24 {
        return Ok(None);
    }
    let orig_cb_cabinet = file.read_u32_le(0x08)?;
    let orig_coff_files = file.read_u32_le(0x10)?;
    let c_folders = file.read_u16_le(0x1a)?;
    let cut = 0x24u64 + (c_folders as u64) * 8;
    if cut > file.len() {
        return Ok(None);
    }
    let max_add = (u32::MAX as u64).saturating_sub(orig_cb_cabinet.max(file.len() as u32) as u64);

    let mut meta = FormatMeta::new("CAB", "CAB / Microsoft Cabinet");
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.parasite_o = Some(cut);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(CabParser {
        meta,
        orig_cb_cabinet,
        orig_coff_files,
        c_folders,
    })))
}

impl FormatParser for CabParser {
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
        let new_cb = match (self.orig_cb_cabinet as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let new_cf = match (self.orig_coff_files as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };

        let mut patches = vec![
            Patch {
                offset: 0x08,
                data: new_cb.to_le_bytes().to_vec(),
            },
            Patch {
                offset: 0x10,
                data: new_cf.to_le_bytes().to_vec(),
            },
        ];

        for i in 0..self.c_folders as u64 {
            let off = 0x24 + i * 8;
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
// CPIO (binary old-format — fixed 32-bit PDP-11 filesize up to 4 GiB!)
// ============================================================================

pub struct CpioParser {
    meta: FormatMeta,
}

pub fn detect_cpio(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0xc7, 0x71])? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("CPIO", "CPIO");
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(0);
    meta.prewrap = 0x1C;
    meta.parasite_o = Some(0x1C);
    meta.parasite_s = u32::MAX as u64;
    meta.chunked_parasite_s = u32::MAX as u64;
    Ok(Some(Box::new(CpioParser { meta })))
}

impl FormatParser for CpioParser {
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
        let sz = len as u32;
        // PDP-11 32-bit word order: high 16 bits (LE), then low 16 bits (LE) — fixes mitra.py 16-bit truncation bug!
        let hi = (sz >> 16) as u16;
        let lo = (sz & 0xFFFF) as u16;

        let mut hdr = vec![0u8; 0x1C];
        hdr[0..2].copy_from_slice(&[0xc7, 0x71]); // magic 070707o
        hdr[20..22].copy_from_slice(&1u16.to_le_bytes()); // namesize = 1 (just NUL)
        hdr[22..24].copy_from_slice(&hi.to_le_bytes());   // filesize high word
        hdr[24..26].copy_from_slice(&lo.to_le_bytes());   // filesize low word
        // hdr[26] = 0 (NUL filename), hdr[27] = 0 (even padding)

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
        let mut segs = Vec::with_capacity(wrapped.len() + 3);
        if cut > 0 {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: 0,
                len: cut,
            });
        }
        segs.extend(wrapped);
        if cut < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: cut,
                len: host.len() - cut,
            });
        }
        let total = host.len() + delta;
        let rem = total % 512;
        if rem != 0 {
            segs.push(Segment::Fill {
                byte: 0,
                len: 512 - rem,
            });
        }
        Ok(Some(segs))
    }
}

// ============================================================================
// GZIP
// ============================================================================

pub struct GzipParser {
    meta: FormatMeta,
    orig_flags: u8,
}

pub fn detect_gzip(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0x1f, 0x8b])? || file.len() < 10 {
        return Ok(None);
    }
    let orig_flags = file.read_u8(3)?;
    let mut meta = FormatMeta::new("GZ", "gzip");
    meta.b_parasite = (orig_flags & (1 << 2)) == 0; // FEXTRA not already set
    meta.cut = Some(10);
    meta.prewrap = 6; // XLEN(2) + "Id"(2) + SLEN(2)
    meta.parasite_o = Some(16);
    meta.parasite_s = 0xFFFF - 4;
    meta.chunked_parasite_s = 0xFFFF - 4;
    Ok(Some(Box::new(GzipParser { meta, orig_flags })))
}

impl FormatParser for GzipParser {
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
        if len + 4 > 0xFFFF {
            return Ok(None);
        }
        let mut hdr = Vec::with_capacity(6);
        hdr.extend_from_slice(&((len + 4) as u16).to_le_bytes()); // XLEN
        hdr.extend_from_slice(b"Id");                             // subfield ID
        hdr.extend_from_slice(&(len as u16).to_le_bytes());       // subfield len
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
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 3,
                data: vec![self.orig_flags | (1 << 2)],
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
// WAD (Doom IWAD / PWAD — lifted 256 MiB cap to checked u32::MAX)
// ============================================================================

pub struct WadParser {
    meta: FormatMeta,
    num_lumps: u32,
    lumps_o: u32,
}

pub fn detect_wad(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 12 {
        return Ok(None);
    }
    if !file.starts_with(b"IWAD")? && !file.starts_with(b"PWAD")? {
        return Ok(None);
    }
    let num_lumps = file.read_u32_le(4)?;
    let lumps_o = file.read_u32_le(8)?;
    if (lumps_o as u64) + (num_lumps as u64) * 16 > file.len() {
        return Ok(None);
    }
    let max_add = (u32::MAX as u64).saturating_sub(file.len());
    let mut meta = FormatMeta::new("WAD", "WAD / Doom's Where's All the Data ?");
    meta.b_parasite = true;
    meta.cut = Some(12);
    meta.parasite_o = Some(12);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(WadParser {
        meta,
        num_lumps,
        lumps_o,
    })))
}

impl FormatParser for WadParser {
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
        let new_lumps_o = match (self.lumps_o as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let head_patches = vec![Patch {
            offset: 8,
            data: new_lumps_o.to_le_bytes().to_vec(),
        }];

        let mut tail_patches = Vec::new();
        for i in 0..self.num_lumps as u64 {
            let entry = (self.lumps_o as u64) + i * 16;
            let lump_size = host.read_u32_le(entry + 4)?;
            if lump_size != 0 {
                let old_pos = host.read_u32_le(entry)? as u64;
                let new_pos = match old_pos.checked_add(delta) {
                    Some(v) if v <= u32::MAX as u64 => v as u32,
                    _ => return Ok(None),
                };
                tail_patches.push(Patch {
                    offset: entry,
                    data: new_pos.to_le_bytes().to_vec(),
                });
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
// ZSTD / LZ4 (single skippable frame up to 4 GiB, unlimited multi-frame + wrappend!)
// ============================================================================

pub struct ZstdParser {
    meta: FormatMeta,
}

pub fn detect_zstd(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 4 {
        return Ok(None);
    }
    let m = file.read_exact_at(0, 4)?;
    let is_zstd = m == [0x28, 0xB5, 0x2F, 0xFD]
        || m == [0x04, 0x22, 0x4D, 0x18] // LZ4 frame
        || m == [0x02, 0x21, 0x4C, 0x18] // Legacy LZ4
        || ((0x50..=0x5F).contains(&m[0]) && &m[1..4] == [0x2A, 0x4D, 0x18]); // Skippable frames 0..F
    if !is_zstd {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("ZST", "Zstandard / LZ4");
    meta.b_app_data = true;
    meta.has_wrappend = true;
    meta.b_parasite = true;
    meta.cut = Some(0);
    meta.prewrap = 8;
    meta.parasite_o = Some(8);
    meta.parasite_s = u32::MAX as u64;
    meta.chunked_parasite_s = u64::MAX; // Unlimited via consecutive skippable frames!
    Ok(Some(Box::new(ZstdParser { meta })))
}

impl FormatParser for ZstdParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrappend_header(&self, payload_len: u64) -> Vec<u8> {
        // For wrappend <= 4 GiB emit single skippable frame header
        let mut hdr = Vec::with_capacity(8);
        hdr.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18]);
        hdr.extend_from_slice(&(payload_len.min(u32::MAX as u64) as u32).to_le_bytes());
        hdr
    }

    fn wrappend_segments(&self, payload: ChunkPayload) -> io::Result<Vec<Segment>> {
        Ok(vec![Segment::Chunked {
            mode: ChunkMode::ZstdSkippableFrames,
            payload,
        }])
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        if !chunked && payload.total_len() > u32::MAX as u64 {
            return Ok(None);
        }
        Ok(Some(vec![Segment::Chunked {
            mode: ChunkMode::ZstdSkippableFrames,
            payload,
        }]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip64_cd_relocation_over_4gib() {
        // Minimal 46-byte Central Directory header with local header offset = 0x100
        let mut cd = vec![0u8; 46];
        cd[0..4].copy_from_slice(b"PK\x01\x02");
        cd[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed
        cd[42..46].copy_from_slice(&0x100u32.to_le_bytes()); // rel offset = 0x100

        let delta: u64 = 5_000_000_000; // > 4 GiB
        let reloc = relocate_zip_central_directory(&cd, delta).expect("relocation failed");

        // Must set 32-bit offset to 0xFFFFFFFF and append 12-byte ZIP64 extra field (id=1, len=8, off64)
        assert_eq!(&reloc[42..46], &u32::MAX.to_le_bytes());
        assert_eq!(u16::from_le_bytes([reloc[30], reloc[31]]), 12);
        assert_eq!(&reloc[46..48], &0x0001u16.to_le_bytes());
        assert_eq!(&reloc[48..50], &8u16.to_le_bytes());
        let off64 = u64::from_le_bytes(reloc[50..58].try_into().unwrap());
        assert_eq!(off64, 0x100 + delta);
    }
}


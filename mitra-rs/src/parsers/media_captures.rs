//! Media and packet capture parsers: ID3v2, FLAC, FLV, PCAP, PCAPNG.

use crate::format::{payload_into_segments, FormatMeta, FormatParser};
use crate::io::{splice_patches, ChunkMode, ChunkPayload, InputFile, Patch, Segment, SourceId, Sources};
use std::io;

// ============================================================================
// ID3v2
// ============================================================================

fn syncsafe_decode(b: &[u8]) -> Option<u32> {
    if b.len() < 4 || b[0] >= 0x80 || b[1] >= 0x80 || b[2] >= 0x80 || b[3] >= 0x80 {
        return None;
    }
    Some(
        ((b[0] as u32) << 21)
            | ((b[1] as u32) << 14)
            | ((b[2] as u32) << 7)
            | (b[3] as u32),
    )
}

fn syncsafe_encode(mut n: u32) -> [u8; 4] {
    let mut out = [0u8; 4];
    for i in (0..4).rev() {
        out[i] = (n & 0x7f) as u8;
        n >>= 7;
    }
    out
}

pub struct Id3v2Parser {
    meta: FormatMeta,
    orig_tag_size: u32,
}

pub fn detect_id3v2(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if file.len() < 10 {
        return Ok(None);
    }
    let hdr = file.read_exact_at(0, 10)?;
    // Support ID3v2.3 and ID3v2.4
    if &hdr[0..3] != b"ID3" || (hdr[3] != 3 && hdr[3] != 4) || hdr[4] != 0 {
        return Ok(None);
    }
    let Some(tag_size) = syncsafe_decode(&hdr[6..10]) else {
        return Ok(None);
    };
    let max_add = 0x0FFF_FFFFu32.saturating_sub(tag_size).saturating_sub(10) as u64;
    let mut meta = FormatMeta::new("ID3v2", "ID3v2 [Tag]");
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(0xA);
    meta.prewrap = 10;
    meta.parasite_o = Some(0x14);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(Id3v2Parser {
        meta,
        orig_tag_size: tag_size,
    })))
}

impl FormatParser for Id3v2Parser {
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
            if len > 0x0FFF_FFFF {
                return Ok(None);
            }
            let mut hdr = Vec::with_capacity(10);
            hdr.extend_from_slice(b"JUNK");
            hdr.extend_from_slice(&syncsafe_encode(len as u32));
            hdr.extend_from_slice(&[0, 0]);
            let mut segs = vec![Segment::Bytes(hdr)];
            payload_into_segments(payload, &mut segs);
            Ok(Some(segs))
        } else {
            Ok(Some(vec![Segment::Chunked {
                mode: ChunkMode::Id3v2Frames { frame_id: *b"JUNK" },
                payload,
            }]))
        }
    }

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let new_size = match (self.orig_tag_size as u64).checked_add(delta) {
            Some(v) if v <= 0x0FFF_FFFF => v as u32,
            _ => return Ok(None),
        };
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 6,
                data: syncsafe_encode(new_size).to_vec(),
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
// FLAC (fixed last-metadata-block flag + multi-block chunked support!)
// ============================================================================

pub struct FlacParser {
    meta: FormatMeta,
    first_hdr_byte: u8,
}

pub fn detect_flac(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"fLaC")? || file.len() < 8 {
        return Ok(None);
    }
    let hdr = file.read_exact_at(4, 4)?;
    let first_hdr_byte = hdr[0];
    let first_len = u32::from_be_bytes([0, hdr[1], hdr[2], hdr[3]]) as u64;
    let cut = 8 + first_len;
    if cut > file.len() {
        return Ok(None);
    }

    let mut meta = FormatMeta::new("Flac", "Flac / native Free Lossless Audio Codec");
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.cut = Some(cut);
    meta.prewrap = 8;
    meta.parasite_o = Some(cut + 8);
    meta.parasite_s = 0x00FF_FFFB; // 24-bit block length minus 4-byte application ID
    meta.chunked_parasite_s = u64::MAX; // Unlimited via multiple APPLICATION blocks!
    Ok(Some(Box::new(FlacParser {
        meta,
        first_hdr_byte,
    })))
}

impl FormatParser for FlacParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let was_last = (self.first_hdr_byte & 0x80) != 0;
        if !chunked {
            let len = payload.total_len();
            if len > 0x00FF_FFFB {
                return Ok(None);
            }
            let block_len = (len as u32) + 4;
            let be = block_len.to_be_bytes();
            let flag = if was_last { 0x84 } else { 0x04 };
            let mut hdr = vec![flag, be[1], be[2], be[3]];
            hdr.extend_from_slice(b"junk");
            let mut segs = vec![Segment::Bytes(hdr)];
            payload_into_segments(payload, &mut segs);
            Ok(Some(segs))
        } else {
            Ok(Some(vec![Segment::Chunked {
                mode: ChunkMode::FlacAppBlocks {
                    app_id: *b"junk",
                    mark_last: was_last,
                },
                payload,
            }]))
        }
    }

    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        _delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        // If STREAMINFO had the last-metadata-block flag (0x80) set, clear it because our
        // APPLICATION block now follows it (and carries the 0x80 flag instead).
        let mut segs = if (self.first_hdr_byte & 0x80) != 0 {
            splice_patches(
                host_id,
                0,
                cut,
                vec![Patch {
                    offset: 4,
                    data: vec![self.first_hdr_byte & 0x7F],
                }],
            )
        } else {
            vec![Segment::FileSlice {
                source: host_id,
                offset: 0,
                len: cut,
            }]
        };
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
// FLV (Flash Video)
// ============================================================================

pub struct FlvParser {
    meta: FormatMeta,
    orig_data_offset: u32,
}

pub fn detect_flv(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(b"FLV\x01")? || file.len() < 9 {
        return Ok(None);
    }
    let orig_data_offset = file.read_u32_be(5)?;
    let max_add = (u32::MAX as u64).saturating_sub(orig_data_offset as u64);
    let mut meta = FormatMeta::new("FLV", "FLV / Flash Video");
    meta.b_parasite = true;
    meta.cut = Some(9);
    meta.parasite_o = Some(9);
    meta.parasite_s = max_add;
    meta.chunked_parasite_s = max_add;
    Ok(Some(Box::new(FlvParser {
        meta,
        orig_data_offset,
    })))
}

impl FormatParser for FlvParser {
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
        let new_off = match (self.orig_data_offset as u64).checked_add(delta) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let mut segs = splice_patches(
            host_id,
            0,
            cut,
            vec![Patch {
                offset: 5,
                data: new_off.to_be_bytes().to_vec(),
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
// PCAP (Libpcap)
// ============================================================================

pub struct PcapParser {
    meta: FormatMeta,
}

pub fn detect_pcap(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0xd4, 0xc3, 0xb2, 0xa1])? || file.len() < 0x18 {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("PCAP", "PCAP / Packet Capture");
    meta.b_app_data = false;
    meta.b_parasite = true;
    meta.cut = Some(0x18);
    meta.prewrap = 70;
    meta.parasite_o = Some(0x5E);
    meta.parasite_s = 2_621_444; // MAXIMUM_SNAPLEN
    meta.chunked_parasite_s = 2_621_444;
    Ok(Some(Box::new(PcapParser { meta })))
}

impl FormatParser for PcapParser {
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
        let pkt_len = match len.checked_add(54) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let mut hdr = Vec::with_capacity(70);
        // Packet header (16 bytes)
        hdr.extend_from_slice(&[0u8; 8]); // ts_sec, ts_usec
        hdr.extend_from_slice(&pkt_len.to_le_bytes()); // incl_len
        hdr.extend_from_slice(&pkt_len.to_le_bytes()); // orig_len
        // Ethernet header (14 bytes)
        hdr.extend_from_slice(&[0u8; 12]); // dst/src MAC
        hdr.extend_from_slice(&[0x08, 0x00]); // IPv4
        // IPv4 header (20 bytes)
        hdr.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        ]);
        // TCP header (20 bytes)
        hdr.extend_from_slice(&[
            0x00, 0x00, 0x00, 0x00, // ports
            0x00, 0x00, 0x00, 0x00, // seq
            0x00, 0x00, 0x00, 0x00, // ack
            0x50, 0x18, 0x02, 0x00, // hdrlen, PSH+ACK, window
            0x00, 0x00, 0x00, 0x00, // checksum, urgent
        ]);
        debug_assert_eq!(hdr.len(), 70);

        let mut segs = vec![Segment::Bytes(hdr)];
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }
}

// ============================================================================
// PCAPNG
// ============================================================================

pub struct PcapngParser {
    meta: FormatMeta,
}

pub fn detect_pcapng(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a])? || file.len() < 0x1c {
        return Ok(None);
    }
    let mut meta = FormatMeta::new("PCAPNG", "PCAPNG / Packet Capture Next Generation");
    meta.b_app_data = false;
    meta.b_parasite = true;
    meta.cut = Some(0x1c);
    meta.prewrap = 12;
    meta.postwrap = 4;
    meta.parasite_o = Some(0x28);
    meta.parasite_s = (u32::MAX as u64) - 16;
    meta.chunked_parasite_s = (u32::MAX as u64) - 16;
    Ok(Some(Box::new(PcapngParser { meta })))
}

impl FormatParser for PcapngParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn parasite_pad_len(&self, raw_len: u64) -> u64 {
        let rem = raw_len % 4;
        if rem == 0 { 0 } else { 4 - rem }
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let total = payload.total_len();
        let block_len = match total.checked_add(16) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(None),
        };
        let len_le = block_len.to_le_bytes();
        let mut hdr = Vec::with_capacity(12);
        hdr.extend_from_slice(&[0xAD, 0x0B, 0x00, 0x40]); // non-copied custom block
        hdr.extend_from_slice(&len_le);
        hdr.extend_from_slice(b"Ange");

        let mut segs = vec![Segment::Bytes(hdr)];
        payload_into_segments(payload, &mut segs);
        segs.push(Segment::Bytes(len_le.to_vec()));
        Ok(Some(segs))
    }
}

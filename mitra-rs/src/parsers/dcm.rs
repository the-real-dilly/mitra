//! DICOM medical imaging parser (128-byte pre-cavity, OB private tag parasite, streaming Zipper).

use crate::format::{payload_into_segments, BuildOptions, FormatMeta, FormatParser};
use crate::io::{ChunkPayload, InputFile, Plan, Segment, SourceId, Sources};
use std::io;

pub struct DcmParser {
    meta: FormatMeta,
}

pub fn detect_dcm(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    if !file.matches_at(0x80, b"DICM")? {
        return Ok(None);
    }
    let mut meta = FormatMeta::new(
        "DCM",
        "DICOM / Digital Imaging and Communications in Medicine",
    );
    meta.precav_s = 128;
    meta.cut = Some(0x84);
    meta.b_app_data = true;
    meta.b_parasite = true;
    meta.parasite_o = Some(0x90);
    meta.parasite_s = u32::MAX as u64;
    meta.chunked_parasite_s = u32::MAX as u64;
    meta.prewrap = 12;
    meta.b_zipper = true;
    Ok(Some(Box::new(DcmParser { meta })))
}

fn dcm_wrap_header(payload_len: u64) -> Option<Vec<u8>> {
    if payload_len > u32::MAX as u64 {
        return None;
    }
    let mut hdr = Vec::with_capacity(12);
    hdr.extend_from_slice(&[0x09, 0x00]); // PRIVATE GROUP
    hdr.extend_from_slice(&[0x00, 0x00]); // EMPTY TAG
    hdr.extend_from_slice(b"OB");         // Other Byte (long)
    hdr.extend_from_slice(&[0x00, 0x00]); // reserved
    hdr.extend_from_slice(&(payload_len as u32).to_le_bytes());
    Some(hdr)
}

impl FormatParser for DcmParser {
    fn meta(&self) -> &FormatMeta {
        &self.meta
    }

    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let Some(hdr) = dcm_wrap_header(payload.total_len()) else {
            return Ok(None);
        };
        let mut segs = vec![Segment::Bytes(hdr)];
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }

    /// Streaming DICOM zipper with any zero-offset parasite-capable format.
    ///
    /// Layout:
    /// `[zero_head (0..zcut)] + zero.wrap(nhead) + [zero_body (zcut..)] + [dcm_body (ncut..)]`
    /// where `nhead = dcm[zcut + zpre .. ncut] + dcm_wrap_hdr(zpost + zero_body_len)`!
    /// Streams both `zero_body` and `dcm_body` directly from disk in O(1) RAM!
    fn build_zipper(
        &self,
        dcm: &InputFile,
        dcm_id: SourceId,
        zero: &InputFile,
        zero_id: SourceId,
        zero_fmt: &dyn FormatParser,
        sources: &Sources,
        opts: &BuildOptions,
    ) -> io::Result<Option<Plan>> {
        let zmeta = zero_fmt.meta();
        if !zmeta.b_app_data || !zmeta.b_parasite || zero_fmt.uses_custom_parasitize() {
            return Ok(None);
        }

        let Some(zcut) = zero_fmt.cut(zero)? else {
            return Ok(None);
        };
        let ncut: u64 = 0x84;
        let dcm_prewrap: u64 = 12;

        // Solve fixed point for zero's prewrap length over `nhead`
        let mut zpre = zmeta.prewrap;
        for _ in 0..4 {
            if zcut + zpre > self.meta.precav_s {
                return Ok(None);
            }
            let nhead_len = (ncut + dcm_prewrap) - (zcut + zpre);
            let Some(next_pre) = zero_fmt.prewrap_len(nhead_len, false) else {
                return Ok(None);
            };
            if next_pre == zpre {
                break;
            }
            zpre = next_pre;
        }

        if zcut + zpre > self.meta.precav_s {
            if opts.verbose {
                println!("> {} Header too big to fit in Dicom cavity.", zmeta.short_type);
            }
            return Ok(None);
        }

        let nhead_len = (ncut + dcm_prewrap) - (zcut + zpre);
        if nhead_len > zmeta.parasite_s {
            return Ok(None);
        }

        let zpost = zero_fmt.postwrap_len(nhead_len, false);
        let zbody_len = zero.len().saturating_sub(zcut);
        let par_z_len = zpost.saturating_add(zbody_len);

        let Some(dcm_hdr) = dcm_wrap_header(par_z_len) else {
            return Ok(None);
        };

        // Construct `nhead` (small: <= 144 bytes): dcm[zcut + zpre .. ncut] + dcm_hdr
        let mut nhead = dcm.read_exact_at(zcut + zpre, (ncut - (zcut + zpre)) as usize)?;
        nhead.extend_from_slice(&dcm_hdr);
        debug_assert_eq!(nhead.len() as u64, nhead_len);

        // Wrap `nhead` with `zero_fmt`
        let nhead_payload = ChunkPayload {
            prefix: nhead,
            slice: None,
            suffix: Vec::new(),
            trailing_zeros: 0,
        };
        let Some(nhead_wrapped) = zero_fmt.wrap_payload(nhead_payload, sources, false)? else {
            return Ok(None);
        };
        let delta: u64 = nhead_wrapped.iter().map(|s| s.len()).sum();

        // Now assemble: zero[..zcut] + nhead_wrapped + zero[zcut..] + dcm[ncut..],
        // applying `zero_fmt.splice_and_fix` on `zero` with `wrapped = nhead_wrapped`,
        // then appending `dcm[ncut..]`.
        let Some(mut segs) = zero_fmt.splice_and_fix(zero, zero_id, zcut, nhead_wrapped, delta)? else {
            return Ok(None);
        };
        if ncut < dcm.len() {
            segs.push(Segment::FileSlice {
                source: dcm_id,
                offset: ncut,
                len: dcm.len() - ncut,
            });
        }

        let swaps = vec![
            self.meta.precav_s,
            ncut + dcm_prewrap,
            ncut + dcm_prewrap + par_z_len,
        ];

        Ok(Some(Plan::new(segs, swaps)))
    }
}

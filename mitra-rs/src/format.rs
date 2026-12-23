//! Core format parser trait, metadata, and generic streaming parasitization pipeline.

use crate::io::{ChunkPayload, InputFile, Plan, Segment, SourceId, Sources};
use std::io;

/// Runtime options controlling polyglot generation.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub verbose: bool,
    pub reverse: bool,
    pub split: bool,
    pub force_blob: bool,
    pub no_file: bool,
    pub aes_gcm: bool,
    pub overlap: bool,
    pub overlap_threshold: u64,
    pub jpeg_overlap_bytes: u8, // 4, 5, or 6 (default 4, matching mitra.py)
    pub chunked: bool,
    pub progress: bool,
    pub verify: bool,
    /// Allowed layout prefixes (S, C, P, Z, O, OR). Empty = all.
    pub layouts: Vec<String>,
    pub pad_bytes: u64,
    pub out_dir: std::path::PathBuf,
    pub split_dir: std::path::PathBuf,
}

impl BuildOptions {
    /// True if the layout with this prefix letter(s) is enabled.
    pub fn layout_enabled(&self, prefix: &str) -> bool {
        self.layouts.is_empty() || self.layouts.iter().any(|l| l.eq_ignore_ascii_case(prefix))
    }
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            verbose: false,
            reverse: false,
            split: false,
            force_blob: false,
            no_file: false,
            aes_gcm: false,
            overlap: false,
            overlap_threshold: 6,
            jpeg_overlap_bytes: 4,
            chunked: false,
            progress: false,
            verify: false,
            layouts: Vec::new(),
            pad_bytes: 0,
            out_dir: std::path::PathBuf::new(),
            split_dir: std::path::PathBuf::new(),
        }
    }
}

/// Capabilities and structural offsets of a recognized file format.
#[derive(Debug, Clone)]
pub struct FormatMeta {
    pub short_type: &'static str,
    pub desc: &'static str,
    /// Maximum offset where this format can start (0 = must start at offset 0; u64::MAX = any offset).
    pub start_o: u64,
    /// Whether appended trailing data is tolerated (natively or via `wrappend`).
    pub b_app_data: bool,
    /// Whether this format can host an embedded parasite.
    pub b_parasite: bool,
    /// Minimum offset at which a parasite can start inside this format.
    pub parasite_o: Option<u64>,
    /// Maximum contiguous parasite payload size (single chunk / single record).
    pub parasite_s: u64,
    /// Maximum parasite payload size when multi-chunk mode (`--chunked` or blob) is allowed.
    pub chunked_parasite_s: u64,
    /// Whether this format implements zipper interleaving.
    pub b_zipper: bool,
    /// Pre-cavity offset (usually 0).
    pub precav_o: u64,
    /// Pre-cavity size in bytes (0 if none).
    pub precav_s: u64,
    /// Default cut offset in host.
    pub cut: Option<u64>,
    /// Default prewrap overhead before parasite payload.
    pub prewrap: u64,
    /// Default postwrap overhead after parasite payload.
    pub postwrap: u64,
    /// Whether this format uses `wrappend` to wrap trailing appended data.
    pub has_wrappend: bool,
}

impl FormatMeta {
    pub fn new(short_type: &'static str, desc: &'static str) -> Self {
        Self {
            short_type,
            desc,
            start_o: 0,
            b_app_data: true,
            b_parasite: false,
            parasite_o: None,
            parasite_s: 0,
            chunked_parasite_s: 0,
            b_zipper: false,
            precav_o: 0,
            precav_s: 0,
            cut: None,
            prewrap: 0,
            postwrap: 0,
            has_wrappend: false,
        }
    }
}

/// Trait implemented by every file format parser in `mitra-rs`.
pub trait FormatParser: Send + Sync {
    fn meta(&self) -> &FormatMeta;

    /// Compute the cut offset for this specific host file.
    fn cut(&self, _host: &InputFile) -> io::Result<Option<u64>> {
        Ok(self.meta().cut)
    }

    /// Compute the prewrap byte length for a parasite of `parasite_len` bytes in O(1).
    fn prewrap_len(&self, _parasite_len: u64, _chunked: bool) -> Option<u64> {
        Some(self.meta().prewrap)
    }

    /// Compute the postwrap byte length for a parasite of `parasite_len` bytes in O(1).
    fn postwrap_len(&self, _parasite_len: u64, _chunked: bool) -> u64 {
        self.meta().postwrap
    }

    /// Extra trailing zero-padding bytes required for a parasite of `raw_len` bytes.
    fn parasite_pad_len(&self, _raw_len: u64) -> u64 {
        0
    }

    /// Header bytes prepended by `wrappend` when wrapping appended data of `payload_len` bytes.
    fn wrappend_header(&self, _payload_len: u64) -> Vec<u8> {
        Vec::new()
    }

    /// Optional trailing pad byte(s) appended by `wrappend` for `payload_len` bytes (e.g. AR odd-byte `\n`).
    fn wrappend_footer(&self, _payload_len: u64) -> Vec<u8> {
        Vec::new()
    }

    /// Wrap an appended payload (used by Stack, Cavity, and AES-GCM alignment).
    fn wrappend_segments(&self, payload: ChunkPayload) -> io::Result<Vec<Segment>> {
        let len = payload.total_len();
        let hdr = self.wrappend_header(len);
        let ftr = self.wrappend_footer(len);
        let mut segs = Vec::new();
        if !hdr.is_empty() {
            segs.push(Segment::Bytes(hdr));
        }
        payload_into_segments(payload, &mut segs);
        if !ftr.is_empty() {
            segs.push(Segment::Bytes(ftr));
        }
        Ok(segs)
    }

    /// Validate parasite payload contents before wrapping (e.g., PostScript balanced parentheses).
    fn validate_parasite(
        &self,
        _payload: &ChunkPayload,
        _sources: &Sources,
        _opts: &BuildOptions,
    ) -> io::Result<bool> {
        Ok(true)
    }

    /// Wrap a parasite payload into format-specific container segments.
    fn wrap_payload(
        &self,
        payload: ChunkPayload,
        _sources: &Sources,
        _chunked: bool,
    ) -> io::Result<Option<Vec<Segment>>> {
        let mut segs = Vec::new();
        payload_into_segments(payload, &mut segs);
        Ok(Some(segs))
    }

    /// Splice `wrapped` (of total byte length `delta`) into `host` at `cut` and apply any format fixups.
    fn splice_and_fix(
        &self,
        host: &InputFile,
        host_id: SourceId,
        cut: u64,
        wrapped: Vec<Segment>,
        _delta: u64,
    ) -> io::Result<Option<Vec<Segment>>> {
        let mut segs = Vec::with_capacity(wrapped.len() + 2);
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
        Ok(Some(segs))
    }

    /// Optional complete override for formats whose parasitization doesn't follow cut/wrap/splice
    /// (e.g., ZIP, PDF, PE(hdr), PE(sec), TAR, ICC, EBML, SVG).
    fn custom_parasitize(
        &self,
        _host: &InputFile,
        _host_id: SourceId,
        _parasite: &InputFile,
        _parasite_id: SourceId,
        _parasite_fmt: &dyn FormatParser,
        _sources: &Sources,
        _opts: &BuildOptions,
        _parasite_offset: u64,
        _parasite_len: u64,
    ) -> io::Result<Option<Plan>> {
        Ok(None)
    }

    /// Returns true if this format uses `custom_parasitize` instead of the generic pipeline.
    fn uses_custom_parasitize(&self) -> bool {
        false
    }

    /// Build a zipper polyglot interleaving `self` (non-zero format) with `other` (zero-offset format).
    fn build_zipper(
        &self,
        _host: &InputFile,
        _host_id: SourceId,
        _other: &InputFile,
        _other_id: SourceId,
        _other_fmt: &dyn FormatParser,
        _sources: &Sources,
        _opts: &BuildOptions,
    ) -> io::Result<Option<Plan>> {
        Ok(None)
    }

    /// Build a parasitized file with a raw slice of `parasite` (`[p_off, p_off + p_len)`).
    /// Handles both generic formats and custom-parasitize formats seamlessly.
    fn parasitize_slice(
        &self,
        host: &InputFile,
        host_id: SourceId,
        parasite: &InputFile,
        parasite_id: SourceId,
        parasite_fmt: &dyn FormatParser,
        sources: &Sources,
        opts: &BuildOptions,
        p_off: u64,
        p_len: u64,
    ) -> io::Result<Option<Plan>> {
        if self.uses_custom_parasitize() {
            return self.custom_parasitize(
                host,
                host_id,
                parasite,
                parasite_id,
                parasite_fmt,
                sources,
                opts,
                p_off,
                p_len,
            );
        }

        let hmeta = self.meta();
        let pmeta = parasite_fmt.meta();
        let allow_chunked = opts.chunked || pmeta.short_type == "BIN";

        let Some(cut) = self.cut(host)? else {
            return Ok(None);
        };

        // 1. Base payload slice + alignment padding
        let pad = self.parasite_pad_len(p_len);
        let padded_len = match p_len.checked_add(pad) {
            Some(v) => v,
            None => return Ok(None),
        };

        // Determine single-chunk vs multi-chunk mode
        let chunked = if padded_len <= hmeta.parasite_s {
            false
        } else if allow_chunked && padded_len <= hmeta.chunked_parasite_s {
            true
        } else {
            return Ok(None);
        };

        // 2. Build payload and handle guest `wrappend` (wrapparasite)
        let mut payload = ChunkPayload {
            prefix: Vec::new(),
            slice: if p_len > 0 {
                Some((parasite_id, p_off, p_len))
            } else {
                None
            },
            suffix: Vec::new(),
            trailing_zeros: pad,
        };

        if pmeta.has_wrappend {
            let post = self.postwrap_len(payload.total_len(), chunked);
            let host_tail_len = host.len().saturating_sub(cut);
            let wrappended_len = post.saturating_add(host_tail_len);
            let whdr = parasite_fmt.wrappend_header(wrappended_len);
            if !whdr.is_empty() {
                payload.suffix.extend_from_slice(&whdr);
                // Re-pad if adding wrappend header broke host alignment
                let new_raw = p_len + payload.suffix.len() as u64;
                let new_pad = self.parasite_pad_len(new_raw);
                payload.trailing_zeros = new_pad;
            }
        }

        // 3. Handle guest pre-cavity slicing (cutparasite)
        let prewrap_s = match self.prewrap_len(payload.total_len(), chunked) {
            Some(v) => v,
            None => return Ok(None),
        };

        if pmeta.precav_s > 0 && p_off == 0 {
            let skip = cut.saturating_add(prewrap_s);
            if skip > pmeta.precav_s || skip > p_len {
                return Ok(None);
            }
            let remaining_len = p_len - skip;
            let new_pad = self.parasite_pad_len(remaining_len + payload.suffix.len() as u64);
            let new_total = remaining_len + payload.suffix.len() as u64 + new_pad;
            let prewrap2 = match self.prewrap_len(new_total, chunked) {
                Some(v) => v,
                None => return Ok(None),
            };
            if prewrap2 != prewrap_s {
                return Ok(None);
            }
            payload.slice = if remaining_len > 0 {
                Some((parasite_id, p_off + skip, remaining_len))
            } else {
                None
            };
            payload.trailing_zeros = new_pad;
        }

        // Re-check max size after wrappend/padding adjustments
        let final_payload_len = payload.total_len();
        let max_allowed = if chunked {
            hmeta.chunked_parasite_s
        } else {
            hmeta.parasite_s
        };
        if final_payload_len > max_allowed {
            return Ok(None);
        }

        // 4. Validate parasite content (e.g. PostScript balanced parens)
        if !self.validate_parasite(&payload, sources, opts)? {
            return Ok(None);
        }

        // 5. Wrap payload
        let postwrap_s = self.postwrap_len(final_payload_len, chunked);
        let Some(wrapped) = self.wrap_payload(payload, sources, chunked)? else {
            return Ok(None);
        };
        let delta: u64 = wrapped.iter().map(|s| s.len()).sum();

        // 6. Splice & fix host
        let Some(segs) = self.splice_and_fix(host, host_id, cut, wrapped, delta)? else {
            return Ok(None);
        };

        let swaps = vec![cut + prewrap_s, cut + delta - postwrap_s];
        Ok(Some(Plan::new(segs, swaps)))
    }
}

pub fn payload_into_segments(payload: ChunkPayload, out: &mut Vec<Segment>) {
    if !payload.prefix.is_empty() {
        out.push(Segment::Bytes(payload.prefix));
    }
    if let Some((source, offset, len)) = payload.slice {
        if len > 0 {
            out.push(Segment::FileSlice {
                source,
                offset,
                len,
            });
        }
    }
    if !payload.suffix.is_empty() {
        out.push(Segment::Bytes(payload.suffix));
    }
    if payload.trailing_zeros > 0 {
        out.push(Segment::Fill {
            byte: 0,
            len: payload.trailing_zeros,
        });
    }
}

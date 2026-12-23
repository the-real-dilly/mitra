//! Streaming random-access input files and zero-copy piece-table output plans.
//!
//! Designed so multi-gigabyte (> 4 GiB) files are inspected, patched, hashed,
//! written, and split using constant O(1) memory (~1 MiB I/O buffers).

use crate::crypto::{Crc32, Crc32Ogg, FastPrng, Sha256};
use crate::progress::ProgressBar;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::FileExt;

pub const STREAM_BUF_SIZE: usize = 1024 * 1024; // 1 MiB

/// Identifier for an input source stored in `Sources`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceId(pub usize);

/// Backing store for an `InputFile`.
enum Backing {
    File(File),
    Memory(Arc<Vec<u8>>),
}

/// Random-access, streaming-capable input file with optional virtual trailing padding.
pub struct InputFile {
    name: String,
    path: Option<PathBuf>,
    backing: Backing,
    actual_len: u64,
    virtual_len: u64,
    pad_byte: u8,
}

impl InputFile {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = File::open(&path)?;
        let actual_len = file.metadata()?.len();
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        Ok(Self {
            name,
            path: Some(path),
            backing: Backing::File(file),
            actual_len,
            virtual_len: actual_len,
            pad_byte: 0x01,
        })
    }

    pub fn from_bytes(name: impl Into<String>, data: Vec<u8>) -> Self {
        let len = data.len() as u64;
        Self {
            name: name.into(),
            path: None,
            backing: Backing::Memory(Arc::new(data)),
            actual_len: len,
            virtual_len: len,
            pad_byte: 0x01,
        }
    }

    /// Virtually pad the file up to `min_len` bytes with `pad_byte` (matching `mitra.py --pad`)
    /// without allocating any memory.
    pub fn set_min_pad(&mut self, min_len: u64, pad_byte: u8) {
        if min_len > self.actual_len {
            self.virtual_len = min_len;
            self.pad_byte = pad_byte;
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn extension(&self) -> String {
        self.path
            .as_deref()
            .and_then(|p| p.extension())
            .map(|e| format!(".{}", e.to_string_lossy()))
            .or_else(|| {
                let n = &self.name;
                n.rfind('.').map(|i| n[i..].to_string())
            })
            .unwrap_or_default()
    }

    pub fn len(&self) -> u64 {
        self.virtual_len
    }

    pub fn is_empty(&self) -> bool {
        self.virtual_len == 0
    }

    pub fn actual_len(&self) -> u64 {
        self.actual_len
    }

    /// Read up to `buf.len()` bytes starting at `offset` (respecting virtual padding).
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.virtual_len || buf.is_empty() {
            return Ok(0);
        }
        let avail = (self.virtual_len - offset).min(buf.len() as u64) as usize;
        let target = &mut buf[..avail];

        let real_part = if offset < self.actual_len {
            (self.actual_len - offset).min(avail as u64) as usize
        } else {
            0
        };

        if real_part > 0 {
            self.read_raw_exact(offset, &mut target[..real_part])?;
        }
        if real_part < avail {
            target[real_part..].fill(self.pad_byte);
        }
        Ok(avail)
    }

    fn read_raw_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        match &self.backing {
            Backing::Memory(mem) => {
                let start = offset as usize;
                let end = start + buf.len();
                buf.copy_from_slice(&mem[start..end]);
                Ok(())
            }
            Backing::File(file) => {
                while !buf.is_empty() {
                    #[cfg(unix)]
                    let n = file.read_at(buf, offset)?;
                    #[cfg(not(unix))]
                    let n = {
                        use std::io::{Read, Seek, SeekFrom};
                        let mut cloned = file.try_clone()?;
                        cloned.seek(SeekFrom::Start(offset))?;
                        cloned.read(buf)?
                    };
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF while reading input file",
                        ));
                    }
                    offset += n as u64;
                    buf = &mut buf[n..];
                }
                Ok(())
            }
        }
    }

    /// Read exactly `len` bytes at `offset` (returns error if out of bounds).
    pub fn read_exact_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.virtual_len)
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read out of bounds: offset=0x{:x} len={} file_len=0x{:x}",
                    offset, len, self.virtual_len
                ),
            ));
        }
        let mut buf = vec![0u8; len];
        let n = self.read_at(offset, &mut buf)?;
        if n != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read in read_exact_at",
            ));
        }
        Ok(buf)
    }

    /// Read up to `max_len` bytes from `offset`.
    pub fn read_range(&self, offset: u64, max_len: usize) -> io::Result<Vec<u8>> {
        if offset >= self.virtual_len {
            return Ok(Vec::new());
        }
        let n = (self.virtual_len - offset).min(max_len as u64) as usize;
        self.read_exact_at(offset, n)
    }

    pub fn read_head(&self, max_len: usize) -> io::Result<Vec<u8>> {
        self.read_range(0, max_len)
    }

    pub fn read_tail(&self, max_len: usize) -> io::Result<Vec<u8>> {
        let len = (max_len as u64).min(self.virtual_len);
        self.read_exact_at(self.virtual_len - len, len as usize)
    }

    pub fn starts_with(&self, magic: &[u8]) -> io::Result<bool> {
        if (magic.len() as u64) > self.virtual_len {
            return Ok(false);
        }
        let head = self.read_exact_at(0, magic.len())?;
        Ok(head.as_slice() == magic)
    }

    pub fn matches_at(&self, offset: u64, magic: &[u8]) -> io::Result<bool> {
        if offset
            .checked_add(magic.len() as u64)
            .is_none_or(|end| end > self.virtual_len)
        {
            return Ok(false);
        }
        let slice = self.read_exact_at(offset, magic.len())?;
        Ok(slice.as_slice() == magic)
    }

    pub fn read_u8(&self, offset: u64) -> io::Result<u8> {
        let mut b = [0u8; 1];
        if self.read_at(offset, &mut b)? != 1 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading u8"));
        }
        Ok(b[0])
    }

    pub fn read_u16_le(&self, offset: u64) -> io::Result<u16> {
        let b = self.read_exact_at(offset, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn read_u16_be(&self, offset: u64) -> io::Result<u16> {
        let b = self.read_exact_at(offset, 2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_u32_le(&self, offset: u64) -> io::Result<u32> {
        let b = self.read_exact_at(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u32_be(&self, offset: u64) -> io::Result<u32> {
        let b = self.read_exact_at(offset, 4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64_le(&self, offset: u64) -> io::Result<u64> {
        let b = self.read_exact_at(offset, 8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn read_u64_be(&self, offset: u64) -> io::Result<u64> {
        let b = self.read_exact_at(offset, 8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    /// Streaming forward search for `needle` starting at `start`, optionally bounded by `max_end`.
    /// Uses O(1) memory regardless of file size.
    pub fn find_bytes(
        &self,
        needle: &[u8],
        start: u64,
        max_end: Option<u64>,
    ) -> io::Result<Option<u64>> {
        if needle.is_empty() {
            return Ok(Some(start));
        }
        let end = max_end.unwrap_or(self.virtual_len).min(self.virtual_len);
        if start >= end || (needle.len() as u64) > (end - start) {
            return Ok(None);
        }

        let chunk_sz = STREAM_BUF_SIZE.max(needle.len() * 2);
        let overlap = needle.len() - 1;
        let mut buf = vec![0u8; chunk_sz];
        let mut pos = start;

        while pos < end {
            let to_read = (end - pos).min(chunk_sz as u64) as usize;
            let n = self.read_at(pos, &mut buf[..to_read])?;
            if n < needle.len() {
                break;
            }
            if let Some(rel) = find_subslice(&buf[..n], needle) {
                return Ok(Some(pos + rel as u64));
            }
            let advance = n - overlap;
            if advance == 0 {
                break;
            }
            pos += advance as u64;
        }
        Ok(None)
    }

    /// Streaming reverse search for `needle` within `[min_start, end)`.
    pub fn rfind_bytes(
        &self,
        needle: &[u8],
        min_start: u64,
        end: u64,
    ) -> io::Result<Option<u64>> {
        if needle.is_empty() {
            return Ok(Some(end));
        }
        let end = end.min(self.virtual_len);
        if min_start >= end || (needle.len() as u64) > (end - min_start) {
            return Ok(None);
        }

        let chunk_sz = STREAM_BUF_SIZE.max(needle.len() * 2);
        let overlap = needle.len() - 1;
        let mut buf = vec![0u8; chunk_sz];
        let mut cur_end = end;

        while cur_end > min_start {
            let cur_start = cur_end.saturating_sub(chunk_sz as u64).max(min_start);
            let to_read = (cur_end - cur_start) as usize;
            let n = self.read_at(cur_start, &mut buf[..to_read])?;
            if n >= needle.len() {
                if let Some(rel) = rfind_subslice(&buf[..n], needle) {
                    return Ok(Some(cur_start + rel as u64));
                }
            }
            if cur_start == min_start {
                break;
            }
            cur_end = cur_start + overlap as u64;
        }
        Ok(None)
    }

    /// Stream `[offset, offset + len)` through a callback in 1 MiB chunks.
    pub fn stream_chunks(
        &self,
        mut offset: u64,
        mut len: u64,
        mut f: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut buf = vec![0u8; STREAM_BUF_SIZE.min(len as usize).max(1)];
        while len > 0 {
            let want = (buf.len() as u64).min(len) as usize;
            let n = self.read_at(offset, &mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during streaming",
                ));
            }
            f(&buf[..n])?;
            offset += n as u64;
            len -= n as u64;
        }
        Ok(())
    }

    /// Compute IEEE CRC-32 over `[offset, offset + len)` in O(1) memory.
    pub fn crc32_range(&self, offset: u64, len: u64) -> io::Result<u32> {
        self.crc32_range_with_progress(offset, len, None)
    }

    /// Compute IEEE CRC-32 over `[offset, offset + len)` in O(1) memory with optional live progress bar.
    pub fn crc32_range_with_progress(
        &self,
        offset: u64,
        len: u64,
        progress_label: Option<&str>,
    ) -> io::Result<u32> {
        let mut crc = Crc32::new();
        let mut pb = ProgressBar::new(
            progress_label.unwrap_or("CRC32"),
            len,
            progress_label.is_some(),
        );
        self.stream_chunks(offset, len, |chunk| {
            crc.update(chunk);
            pb.inc(chunk.len() as u64);
            Ok(())
        })?;
        pb.finish();
        Ok(crc.finalize())
    }
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = haystack.len() - needle.len();
    loop {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    None
}

/// Registry of input sources referenced by `Segment::FileSlice` and `Segment::Chunked`.
#[derive(Default)]
pub struct Sources {
    files: Vec<Arc<InputFile>>,
}

impl Sources {
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    pub fn add(&mut self, file: Arc<InputFile>) -> SourceId {
        let id = SourceId(self.files.len());
        self.files.push(file);
        id
    }

    pub fn get(&self, id: SourceId) -> &InputFile {
        &self.files[id.0]
    }
}

/// A byte patch to apply at a specific offset within a `FileSlice` without copying the whole file.
#[derive(Debug, Clone)]
pub struct Patch {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Splice scattered `patches` (absolute source offsets) into a source range `[start, start + len)`,
/// producing a compact piece-table of `Segment`s in O(K log K) time and O(patch bytes) memory.
pub fn splice_patches(
    source: SourceId,
    start: u64,
    len: u64,
    mut patches: Vec<Patch>,
) -> Vec<Segment> {
    let end = start + len;
    patches.retain(|p| !p.data.is_empty() && p.offset < end && p.offset + (p.data.len() as u64) > start);
    patches.sort_by_key(|p| p.offset);

    let mut out = Vec::with_capacity(patches.len() * 2 + 1);
    let mut cur = start;

    for p in patches {
        let p_start = p.offset.max(start);
        let p_end = (p.offset + p.data.len() as u64).min(end);
        if p_start > cur {
            out.push(Segment::FileSlice {
                source,
                offset: cur,
                len: p_start - cur,
            });
        }
        let slice_start = (p_start - p.offset) as usize;
        let slice_end = (p_end - p.offset) as usize;
        if p_start >= cur {
            out.push(Segment::Bytes(p.data[slice_start..slice_end].to_vec()));
            cur = p_end;
        } else if p_end > cur {
            // Partially overlapping patch: take only the non-overlapping tail
            let skip = (cur - p.offset) as usize;
            out.push(Segment::Bytes(p.data[skip..slice_end].to_vec()));
            cur = p_end;
        }
    }

    if cur < end {
        out.push(Segment::FileSlice {
            source,
            offset: cur,
            len: end - cur,
        });
    }
    out
}

/// Streaming multi-chunk wrapper strategies for embedding arbitrarily large payloads
/// into formats whose single chunk/segment size is bounded.
#[derive(Debug, Clone)]
pub enum ChunkMode {
    /// GIF Comment Extension: `!\xfe` + 255-byte subblocks + `\x00` terminator.
    GifSubblocks,
    /// JPEG COM segments (`\xff\xfe` + be16(len + 2) + data), max 65533 bytes per segment.
    JpegCom,
    /// PNG chunks (`be32(len)` + `chunk_type` + data + `be32(crc32)`), max `max_chunk` bytes per chunk.
    PngChunks {
        chunk_type: [u8; 4],
        max_chunk: u32,
    },
    /// FLAC Application metadata blocks (`0x04 | last` + be24(len + 4) + `app_id` + data), max 0xFFFFFB bytes each.
    FlacAppBlocks {
        app_id: [u8; 4],
        mark_last: bool,
    },
    /// Ogg pages (base-255 lacing, Ogg CRC32), max 65025 bytes per page.
    OggPages {
        serial: [u8; 4],
    },
    /// Zstandard/LZ4 skippable frames (`0x184D2A50` LE + le32(len) + data), max u32::MAX bytes per frame.
    ZstdSkippableFrames,
    /// ID3v2 frames (`frame_id` + syncsafe32(len) + `\0\0` + data), max `0x0FFF_FFFF` bytes per frame.
    Id3v2Frames {
        frame_id: [u8; 4],
    },
}

impl ChunkMode {
    /// Exact encoded output length for a payload of `payload_len` bytes, computed in O(1).
    pub fn encoded_len(&self, payload_len: u64) -> u64 {
        match self {
            ChunkMode::GifSubblocks => {
                // "!\xfe" (2) + chunks*(1 + chunk_len) + "\x00" (1)
                let num_chunks = if payload_len == 0 {
                    0
                } else {
                    payload_len.div_ceil(255)
                };
                2 + payload_len + num_chunks + 1
            }
            ChunkMode::JpegCom => {
                const MAX: u64 = 0xFFFD;
                let num = if payload_len == 0 {
                    1
                } else {
                    payload_len.div_ceil(MAX)
                };
                payload_len + num * 4
            }
            ChunkMode::PngChunks { max_chunk, .. } => {
                let max = (*max_chunk as u64).max(1);
                let num = if payload_len == 0 {
                    1
                } else {
                    payload_len.div_ceil(max)
                };
                payload_len + num * 12
            }
            ChunkMode::FlacAppBlocks { .. } => {
                const MAX: u64 = 0x00FF_FFFB;
                let num = if payload_len == 0 {
                    1
                } else {
                    payload_len.div_ceil(MAX)
                };
                payload_len + num * 8
            }
            ChunkMode::OggPages { .. } => {
                const MAX_PAGE: u64 = 255 * 255; // 65025
                if payload_len == 0 {
                    return 27 + 1; // 27-byte header + 1-byte segment table [0]
                }
                let full_pages = payload_len / MAX_PAGE;
                let rem = payload_len % MAX_PAGE;
                // Each full page has 255 segments (255 bytes lacing) + 27 header + 65025 payload
                let mut total = full_pages * (27 + 255 + MAX_PAGE);
                if rem > 0 {
                    let segs = (rem / 255) + 1;
                    total += 27 + segs + rem;
                }
                total
            }
            ChunkMode::ZstdSkippableFrames => {
                let max = u32::MAX as u64;
                let num = if payload_len == 0 {
                    1
                } else {
                    payload_len.div_ceil(max)
                };
                payload_len + num * 8
            }
            ChunkMode::Id3v2Frames { .. } => {
                const MAX: u64 = 0x0FFF_FFFF;
                let num = if payload_len == 0 {
                    1
                } else {
                    payload_len.div_ceil(MAX)
                };
                payload_len + num * 10
            }
        }
    }

    /// Overhead of the first chunk header before the first payload byte.
    pub fn initial_prewrap(&self, payload_len: u64) -> u64 {
        match self {
            ChunkMode::GifSubblocks => {
                if payload_len == 0 {
                    2
                } else {
                    3 // "!\xfe" + subblock length byte
                }
            }
            ChunkMode::JpegCom => 4,
            ChunkMode::PngChunks { .. } => 8,
            ChunkMode::FlacAppBlocks { .. } => 8,
            ChunkMode::OggPages { .. } => {
                const MAX_PAGE: u64 = 255 * 255;
                let first_len = payload_len.min(MAX_PAGE);
                let segs = if first_len == 0 {
                    1
                } else if first_len == MAX_PAGE {
                    255
                } else {
                    (first_len / 255) + 1
                };
                27 + segs
            }
            ChunkMode::ZstdSkippableFrames => 8,
            ChunkMode::Id3v2Frames { .. } => 10,
        }
    }

    pub fn final_postwrap(&self) -> u64 {
        match self {
            ChunkMode::GifSubblocks => 1, // terminator 0x00
            ChunkMode::PngChunks { .. } => 4, // CRC32
            _ => 0,
        }
    }

    /// Whether a payload of `payload_len` fits in a single contiguous chunk (no mid-payload headers).
    pub fn is_single_chunk(&self, payload_len: u64) -> bool {
        match self {
            ChunkMode::GifSubblocks => payload_len <= 255,
            ChunkMode::JpegCom => payload_len <= 0xFFFD,
            ChunkMode::PngChunks { max_chunk, .. } => payload_len <= *max_chunk as u64,
            ChunkMode::FlacAppBlocks { .. } => payload_len <= 0x00FF_FFFB,
            ChunkMode::OggPages { .. } => payload_len <= 255 * 255,
            ChunkMode::ZstdSkippableFrames => payload_len <= u32::MAX as u64,
            ChunkMode::Id3v2Frames { .. } => payload_len <= 0x0FFF_FFFF,
        }
    }
}

/// A payload source that can be wrapped inside a `Chunked` segment:
/// either a raw `FileSlice` plus optional suffix bytes (e.g., parasite wrappend header or zero-padding).
#[derive(Debug, Clone)]
pub struct ChunkPayload {
    pub prefix: Vec<u8>,
    pub slice: Option<(SourceId, u64, u64)>,
    pub suffix: Vec<u8>,
    pub trailing_zeros: u64,
}

impl ChunkPayload {
    pub fn from_slice(source: SourceId, offset: u64, len: u64) -> Self {
        Self {
            prefix: Vec::new(),
            slice: Some((source, offset, len)),
            suffix: Vec::new(),
            trailing_zeros: 0,
        }
    }

    pub fn total_len(&self) -> u64 {
        let slice_len = self.slice.map(|(_, _, l)| l).unwrap_or(0);
        self.prefix.len() as u64 + slice_len + self.suffix.len() as u64 + self.trailing_zeros
    }

    /// Stream `[pos, pos + count)` out of this virtual payload to `cb`.
    fn stream_subrange(
        &self,
        sources: &Sources,
        mut pos: u64,
        mut count: u64,
        cb: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        // 1. prefix
        let p_len = self.prefix.len() as u64;
        if pos < p_len && count > 0 {
            let take = (p_len - pos).min(count) as usize;
            cb(&self.prefix[pos as usize..pos as usize + take])?;
            pos += take as u64;
            count -= take as u64;
        }
        let mut cursor = p_len;

        // 2. file slice
        if let Some((sid, s_off, s_len)) = self.slice {
            if pos < cursor + s_len && count > 0 {
                let rel = pos - cursor;
                let take = (s_len - rel).min(count);
                sources.get(sid).stream_chunks(s_off + rel, take, &mut *cb)?;
                pos += take;
                count -= take;
            }
            cursor += s_len;
        }

        // 3. suffix
        let suf_len = self.suffix.len() as u64;
        if pos < cursor + suf_len && count > 0 {
            let rel = (pos - cursor) as usize;
            let take = (suf_len - rel as u64).min(count) as usize;
            cb(&self.suffix[rel..rel + take])?;
            pos += take as u64;
            count -= take as u64;
        }
        cursor += suf_len;

        // 4. trailing zeros
        if pos < cursor + self.trailing_zeros && count > 0 {
            let rel = pos - cursor;
            let mut rem = (self.trailing_zeros - rel).min(count);
            let zeros = vec![0u8; STREAM_BUF_SIZE.min(rem as usize)];
            while rem > 0 {
                let take = (zeros.len() as u64).min(rem) as usize;
                cb(&zeros[..take])?;
                rem -= take as u64;
            }
        }
        Ok(())
    }
}

/// Piece-table segment in an output `Plan`.
#[derive(Debug, Clone)]
pub enum Segment {
    Bytes(Vec<u8>),
    FileSlice {
        source: SourceId,
        offset: u64,
        len: u64,
    },
    Fill {
        byte: u8,
        len: u64,
    },
    Chunked {
        mode: ChunkMode,
        payload: ChunkPayload,
    },
}

impl Segment {
    pub fn len(&self) -> u64 {
        match self {
            Segment::Bytes(b) => b.len() as u64,
            Segment::FileSlice { len, .. } => *len,
            Segment::Fill { len, .. } => *len,
            Segment::Chunked { mode, payload } => mode.encoded_len(payload.total_len()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Complete, streaming blueprint for a generated polyglot or polymock.
#[derive(Debug, Clone)]
pub struct Plan {
    pub segments: Vec<Segment>,
    pub swaps: Vec<u64>,
    pub overlap: Vec<u8>,
}

/// Result metadata returned after executing a `Plan`.
#[derive(Debug, Clone)]
pub struct WriteResult {
    pub filename: String,
    pub path: Option<PathBuf>,
    pub sha256_prefix: String,
    pub total_len: u64,
    pub swaps: Vec<u64>,
}

fn encode_syncsafe_u32(mut n: u32) -> [u8; 4] {
    let mut out = [0u8; 4];
    for i in (0..4).rev() {
        out[i] = (n & 0x7f) as u8;
        n >>= 7;
    }
    out
}

impl Plan {
    pub fn new(segments: Vec<Segment>, swaps: Vec<u64>) -> Self {
        Self {
            segments,
            swaps,
            overlap: Vec::new(),
        }
    }

    pub fn with_overlap(mut self, overlap: Vec<u8>) -> Self {
        self.overlap = overlap;
        self
    }

    pub fn total_len(&self) -> u64 {
        self.segments.iter().map(|s| s.len()).sum()
    }

    /// Stream every byte of the plan into `sink` in O(1) memory.
    pub fn stream_to(&self, sources: &Sources, mut sink: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        for seg in &self.segments {
            stream_segment(seg, sources, &mut sink)?;
        }
        Ok(())
    }

    /// Materialize the plan into memory (useful for small files and unit tests).
    pub fn to_vec(&self, sources: &Sources) -> io::Result<Vec<u8>> {
        let len = usize::try_from(self.total_len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "plan too large for RAM"))?;
        let mut out = Vec::with_capacity(len);
        self.stream_to(sources, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(out)
    }

    /// Stream the plan to disk (computing SHA-256 on the fly) and rename atomically to
    /// `<name_prefix>.<sha256_8>.<exts>`.
    pub fn write_output(
        &self,
        sources: &Sources,
        out_dir: &Path,
        name_prefix: &str,
        exts: &[String],
        no_file: bool,
        show_progress: bool,
    ) -> io::Result<WriteResult> {
        let total_len = self.total_len();
        let mut sha = Sha256::new();
        let mut pb = ProgressBar::new(
            format!("{} {}", if no_file { "Hash" } else { "Write" }, name_prefix),
            total_len,
            show_progress,
        );

        let ext_suffix: String = exts
            .iter()
            .filter(|e| !e.is_empty())
            .map(|e| e.trim_start_matches('.'))
            .collect::<Vec<_>>()
            .join(".");

        if no_file {
            self.stream_to(sources, |chunk| {
                sha.update(chunk);
                pb.inc(chunk.len() as u64);
                Ok(())
            })?;
            pb.finish();
            let hash8 = sha.finalize_hex()[..8].to_string();
            let filename = if ext_suffix.is_empty() {
                format!("{}.{}", name_prefix, hash8)
            } else {
                format!("{}.{}.{}", name_prefix, hash8, ext_suffix)
            };
            return Ok(WriteResult {
                filename,
                path: None,
                sha256_prefix: hash8,
                total_len,
                swaps: self.swaps.clone(),
            });
        }

        if !out_dir.as_os_str().is_empty() {
            fs::create_dir_all(out_dir)?;
        }

        let tmp_name = format!(
            ".mitra-tmp-{}-{}.part",
            std::process::id(),
            total_len
        );
        let tmp_path = if out_dir.as_os_str().is_empty() {
            PathBuf::from(&tmp_name)
        } else {
            out_dir.join(&tmp_name)
        };

        let write_res = (|| -> io::Result<String> {
            let file = File::create(&tmp_path)?;
            let mut writer = BufWriter::with_capacity(STREAM_BUF_SIZE, file);
            self.stream_to(sources, |chunk| {
                sha.update(chunk);
                writer.write_all(chunk)?;
                pb.inc(chunk.len() as u64);
                Ok(())
            })?;
            writer.flush()?;
            pb.finish();
            Ok(sha.finalize_hex()[..8].to_string())
        })();

        let hash8 = match write_res {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

        let filename = if ext_suffix.is_empty() {
            format!("{}.{}", name_prefix, hash8)
        } else {
            format!("{}.{}.{}", name_prefix, hash8, ext_suffix)
        };
        let final_path = if out_dir.as_os_str().is_empty() {
            PathBuf::from(&filename)
        } else {
            out_dir.join(&filename)
        };

        fs::rename(&tmp_path, &final_path)?;

        Ok(WriteResult {
            filename,
            path: Some(final_path),
            sha256_prefix: hash8,
            total_len,
            swaps: self.swaps.clone(),
        })
    }

    /// Stream separated crypto-polyglot payloads (`-s`) in O(1) memory using a fast deterministic PRNG.
    pub fn write_split(
        &self,
        sources: &Sources,
        split_dir: &Path,
        name_prefix: &str,
        exts: &[String],
        show_progress: bool,
    ) -> io::Result<()> {
        if self.swaps.is_empty() {
            return Ok(());
        }
        if !split_dir.as_os_str().is_empty() {
            fs::create_dir_all(split_dir)?;
        }

        let ext1 = exts.first().map(|s| s.trim_start_matches('.')).unwrap_or("bin");
        let ext2 = exts.get(1).map(|s| s.trim_start_matches('.')).unwrap_or("bin");

        let p1_name = format!("{}.{}", name_prefix, ext1);
        let p2_name = format!("{}.{}", name_prefix, ext2);
        let p1_path = if split_dir.as_os_str().is_empty() {
            PathBuf::from(&p1_name)
        } else {
            split_dir.join(&p1_name)
        };
        let p2_path = if split_dir.as_os_str().is_empty() {
            PathBuf::from(&p2_name)
        } else {
            split_dir.join(&p2_name)
        };

        let mut w1 = BufWriter::with_capacity(STREAM_BUF_SIZE, File::create(&p1_path)?);
        let mut w2 = BufWriter::with_capacity(STREAM_BUF_SIZE, File::create(&p2_path)?);

        let mut prng = FastPrng::from_seed(0);
        let mut rand_buf = vec![0u8; STREAM_BUF_SIZE];
        let mut global_pos: u64 = 0;
        let mut swap_idx: usize = 0;
        let mut side_1_gets_real = true;
        let overlap = &self.overlap;
        let mut pb = ProgressBar::new(
            format!("Split {}", name_prefix),
            self.total_len(),
            show_progress,
        );

        if self.swaps.len() % 2 == 1 {
            side_1_gets_real = false;
        }

        self.stream_to(sources, |mut chunk| {
            let chunk_total = chunk.len() as u64;
            while !chunk.is_empty() {
                while swap_idx < self.swaps.len() && global_pos >= self.swaps[swap_idx] {
                    side_1_gets_real = !side_1_gets_real;
                    swap_idx += 1;
                }
                let next_boundary = if swap_idx < self.swaps.len() {
                    self.swaps[swap_idx]
                } else {
                    u64::MAX
                };
                let take = (next_boundary - global_pos).min(chunk.len() as u64) as usize;
                let piece = &chunk[..take];

                prng.fill_bytes(&mut rand_buf[..take]);

                if side_1_gets_real {
                    w1.write_all(piece)?;
                    write_with_overlap(&mut w2, &rand_buf[..take], global_pos, overlap)?;
                } else {
                    w1.write_all(&rand_buf[..take])?;
                    write_with_overlap(&mut w2, piece, global_pos, overlap)?;
                }

                global_pos += take as u64;
                chunk = &chunk[take..];
            }
            pb.inc(chunk_total);
            Ok(())
        })?;

        w1.flush()?;
        w2.flush()?;
        pb.finish();
        Ok(())
    }
}

fn write_with_overlap(
    w: &mut impl Write,
    data: &[u8],
    global_pos: u64,
    overlap: &[u8],
) -> io::Result<()> {
    let ov_len = overlap.len() as u64;
    if global_pos >= ov_len {
        return w.write_all(data);
    }
    let start = global_pos as usize;
    let ov_take = (overlap.len() - start).min(data.len());
    w.write_all(&overlap[start..start + ov_take])?;
    if ov_take < data.len() {
        w.write_all(&data[ov_take..])?;
    }
    Ok(())
}

fn stream_segment(
    seg: &Segment,
    sources: &Sources,
    sink: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    match seg {
        Segment::Bytes(b) => {
            if !b.is_empty() {
                sink(b)?;
            }
            Ok(())
        }
        Segment::FileSlice {
            source,
            offset,
            len,
        } => {
            if *len > 0 {
                sources.get(*source).stream_chunks(*offset, *len, &mut *sink)?;
            }
            Ok(())
        }
        Segment::Fill { byte, len } => {
            let mut rem = *len;
            if rem == 0 {
                return Ok(());
            }
            let buf = vec![*byte; STREAM_BUF_SIZE.min(rem as usize)];
            while rem > 0 {
                let take = (buf.len() as u64).min(rem) as usize;
                sink(&buf[..take])?;
                rem -= take as u64;
            }
            Ok(())
        }
        Segment::Chunked { mode, payload } => stream_chunked(mode, payload, sources, sink),
    }
}

fn stream_chunked(
    mode: &ChunkMode,
    payload: &ChunkPayload,
    sources: &Sources,
    sink: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let total = payload.total_len();
    match mode {
        ChunkMode::GifSubblocks => {
            sink(b"!\xfe")?;
            let mut pos = 0u64;
            while pos < total {
                let take = (total - pos).min(255);
                sink(&[take as u8])?;
                payload.stream_subrange(sources, pos, take, sink)?;
                pos += take;
            }
            sink(&[0u8])?;
            Ok(())
        }
        ChunkMode::JpegCom => {
            const MAX: u64 = 0xFFFD;
            if total == 0 {
                sink(&[0xFF, 0xFE, 0x00, 0x02])?;
                return Ok(());
            }
            let mut pos = 0u64;
            while pos < total {
                let take = (total - pos).min(MAX);
                let len16 = (take as u16) + 2;
                let mut hdr = [0xFF, 0xFE, 0, 0];
                hdr[2..4].copy_from_slice(&len16.to_be_bytes());
                sink(&hdr)?;
                payload.stream_subrange(sources, pos, take, sink)?;
                pos += take;
            }
            Ok(())
        }
        ChunkMode::PngChunks {
            chunk_type,
            max_chunk,
        } => {
            let max = (*max_chunk as u64).max(1);
            if total == 0 {
                let mut hdr = [0u8; 8];
                hdr[4..8].copy_from_slice(chunk_type);
                sink(&hdr)?;
                let crc = Crc32::hash(chunk_type);
                sink(&crc.to_be_bytes())?;
                return Ok(());
            }
            let mut pos = 0u64;
            while pos < total {
                let take = (total - pos).min(max);
                let mut hdr = [0u8; 8];
                hdr[0..4].copy_from_slice(&(take as u32).to_be_bytes());
                hdr[4..8].copy_from_slice(chunk_type);
                sink(&hdr)?;
                let mut crc = Crc32::new();
                crc.update(chunk_type);
                payload.stream_subrange(sources, pos, take, &mut |chunk: &[u8]| {
                    crc.update(chunk);
                    sink(chunk)
                })?;
                sink(&crc.finalize().to_be_bytes())?;
                pos += take;
            }
            Ok(())
        }
        ChunkMode::FlacAppBlocks { app_id, mark_last } => {
            const MAX: u64 = 0x00FF_FFFB;
            if total == 0 {
                let flag = if *mark_last { 0x84 } else { 0x04 };
                let mut hdr = [flag, 0, 0, 4, 0, 0, 0, 0];
                hdr[4..8].copy_from_slice(app_id);
                sink(&hdr)?;
                return Ok(());
            }
            let mut pos = 0u64;
            while pos < total {
                let take = (total - pos).min(MAX);
                let is_last = pos + take == total;
                let flag = if *mark_last && is_last { 0x84 } else { 0x04 };
                let block_len = (take as u32) + 4;
                let len_be = block_len.to_be_bytes();
                let mut hdr = [flag, len_be[1], len_be[2], len_be[3], 0, 0, 0, 0];
                hdr[4..8].copy_from_slice(app_id);
                sink(&hdr)?;
                payload.stream_subrange(sources, pos, take, sink)?;
                pos += take;
            }
            Ok(())
        }
        ChunkMode::OggPages { serial } => {
            const MAX_PAGE: u64 = 255 * 255;
            let mut seq: u32 = 0;
            let mut pos = 0u64;
            loop {
                let take = (total - pos).min(MAX_PAGE);
                let mut page_data = Vec::with_capacity(take as usize);
                if take > 0 {
                    payload.stream_subrange(sources, pos, take, &mut |c: &[u8]| {
                        page_data.extend_from_slice(c);
                        Ok(())
                    })?;
                }
                let segs: Vec<u8> = if take == 0 {
                    vec![0]
                } else if take == MAX_PAGE {
                    vec![255; 255]
                } else {
                    let full = (take / 255) as usize;
                    let rem = (take % 255) as u8;
                    let mut v = vec![255u8; full + 1];
                    v[full] = rem;
                    v
                };
                let mut header = Vec::with_capacity(27 + segs.len());
                header.extend_from_slice(b"OggS");
                header.push(0); // version
                header.push(if seq == 0 { 2 } else { 0 }); // BOS on first page
                header.extend_from_slice(&[0u8; 8]); // granule
                header.extend_from_slice(serial);
                header.extend_from_slice(&seq.to_le_bytes());
                header.extend_from_slice(&[0u8; 4]); // CRC placeholder
                header.push(segs.len() as u8);
                header.extend_from_slice(&segs);

                let mut crc = Crc32Ogg::new();
                crc.update(&header);
                crc.update(&page_data);
                header[22..26].copy_from_slice(&crc.finalize().to_le_bytes());

                sink(&header)?;
                if !page_data.is_empty() {
                    sink(&page_data)?;
                }
                pos += take;
                seq = seq.wrapping_add(1);
                if pos >= total {
                    break;
                }
            }
            Ok(())
        }
        ChunkMode::ZstdSkippableFrames => {
            let max = u32::MAX as u64;
            if total == 0 {
                let mut hdr = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0];
                hdr[4..8].copy_from_slice(&0u32.to_le_bytes());
                sink(&hdr)?;
                return Ok(());
            }
            let mut pos = 0u64;
            while pos < total {
                let take = (total - pos).min(max);
                let mut hdr = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0];
                hdr[4..8].copy_from_slice(&(take as u32).to_le_bytes());
                sink(&hdr)?;
                payload.stream_subrange(sources, pos, take, sink)?;
                pos += take;
            }
            Ok(())
        }
        ChunkMode::Id3v2Frames { frame_id } => {
            const MAX: u64 = 0x0FFF_FFFF;
            if total == 0 {
                let mut hdr = [0u8; 10];
                hdr[0..4].copy_from_slice(frame_id);
                sink(&hdr)?;
                return Ok(());
            }
            let mut pos = 0u64;
            while pos < total {
                let take = (total - pos).min(MAX);
                let mut hdr = [0u8; 10];
                hdr[0..4].copy_from_slice(frame_id);
                hdr[4..8].copy_from_slice(&encode_syncsafe_u32(take as u32));
                sink(&hdr)?;
                payload.stream_subrange(sources, pos, take, sink)?;
                pos += take;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_splice_patches() {
        let data: Vec<u8> = (0u8..20).collect();
        let mut sources = Sources::new();
        let sid = sources.add(Arc::new(InputFile::from_bytes("test.bin", data)));

        let segs = splice_patches(
            sid,
            2,
            16,
            vec![
                Patch {
                    offset: 10,
                    data: vec![0xAA, 0xBB],
                },
                Patch {
                    offset: 4,
                    data: vec![0xFF],
                },
            ],
        );
        let plan = Plan::new(segs, vec![]);
        let out = plan.to_vec(&sources).unwrap();
        assert_eq!(
            out,
            vec![2, 3, 0xFF, 5, 6, 7, 8, 9, 0xAA, 0xBB, 12, 13, 14, 15, 16, 17]
        );
    }

    #[test]
    fn test_chunk_mode_encoded_len_matches_stream() {
        let mut sources = Sources::new();
        let payload_bytes: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let sid = sources.add(Arc::new(InputFile::from_bytes("p.bin", payload_bytes)));

        let modes = vec![
            ChunkMode::GifSubblocks,
            ChunkMode::JpegCom,
            ChunkMode::PngChunks {
                chunk_type: *b"cOMM",
                max_chunk: 16384,
            },
            ChunkMode::FlacAppBlocks {
                app_id: *b"junk",
                mark_last: true,
            },
            ChunkMode::OggPages { serial: *b"JUNK" },
            ChunkMode::ZstdSkippableFrames,
            ChunkMode::Id3v2Frames { frame_id: *b"JUNK" },
        ];

        for mode in modes {
            for &len in &[0u64, 1, 255, 256, 65025, 65026, 70_000] {
                let seg = Segment::Chunked {
                    mode: mode.clone(),
                    payload: ChunkPayload::from_slice(sid, 0, len),
                };
                let expected = seg.len();
                let plan = Plan::new(vec![seg], vec![]);
                let out = plan.to_vec(&sources).unwrap();
                assert_eq!(
                    out.len() as u64,
                    expected,
                    "mismatch for mode {:?} len {}",
                    mode,
                    len
                );
            }
        }
    }
}
